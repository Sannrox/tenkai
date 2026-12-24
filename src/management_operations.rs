//! Authenticated management operations shared by network adapters.
//!
//! This deep module owns management authentication, tenant-aware application
//! dispatch, reconciliation audit ordering, and public failure classification.
//! Transport adapters retain credential extraction and response encoding.

use std::sync::Arc;

mod debug_elevations;
mod debug_sessions;
mod exports;
mod grant_rules;
mod identity_issuer;
mod runtime_enrollment;
pub use debug_elevations::{
    DebugElevationApproveRequest, DebugElevationList, DebugElevationOpenRequest,
    DebugElevationRevokeRequest,
};
pub use debug_sessions::{
    DebugSessionCloseRequest, DebugSessionList, DebugSessionOpenRequest, DebugSessionQuery,
};
pub use exports::ExportRequest;
pub use grant_rules::{CreateGrantRuleRequest, GrantRuleList, RemoveGrantRuleRequest};
pub use runtime_enrollment::{
    EnvironmentRecipient, EnvironmentRecipients, RuntimeCredentialRevoked, RuntimeEnrollmentIssued,
    RuntimeEnrollmentRequest, RuntimeRevokeRequest, RuntimeRunner, RuntimeRunnerAttestation,
    RuntimeRunnerInstance, RuntimeRunnerList,
};

use crate::auth_context::{
    AuthMode, AuthStack, AuthenticatedRequestContext, CredentialMaterial, DeliveryCapability,
};
use crate::catalog::{ChannelPage, ReleasePage};
use crate::client::Ctx;
use crate::deployment_history::{DeploymentHistoryPage, DeploymentHistoryQuery};
use crate::environment_dependencies::EnvironmentDependencies;
use crate::exposure::{AdvisoryFeedStatus, ExposureQueryRequest, ExposureQueryResult};
use crate::host_identity::AuthSession;
use crate::instance_explain::InstanceExplainReport;
use crate::management_lifecycle::{
    self, ApplyRequest, ApproveRequest, ChannelAdmitRequest, ChannelConfigureRequest,
    ChannelExposureGraceRequest, ChannelHoldRequest, ChannelPolicyPauseRequest,
    ChannelRecallRuleRequest, ChannelRemoveRequest, DeliveryFailureThresholdRequest,
    DeliveryFreezeRequest, DeliveryHoldRequest, ExposureGraceRequest, ExposureWaiverClearRequest,
    ExposureWaiverRequest, ManagementLifecycleOperation, ManagementLifecycleResult, PlanRequest,
    PromoteRequest, PublishRequest, RecallRequest, ReleaseLabelRequest, RetryFailedTargetRequest,
    RollbackRequest, StartRequest, StopRequest, SubscribeRequest, WithdrawRequest,
};
use crate::observed_runtime::EnvironmentRuntimeReport;
use crate::package_migration::{
    self, MigrationAuthorization, MigrationPage, PackageMigrationApplyRequest,
    PackageMigrationMutateRequest, PackageMigrationPreviewRequest, PackageMigrationResult,
    RemoteApprovalFiles,
};
use crate::page::{PageQuery, page_items};
use crate::plan::{EnvironmentInspectReport, EnvironmentListEntry, FleetStatusReport, StatusRow};
use crate::providers::TerminalOutcomeProjection;
use crate::reconciler::TickReport;
use crate::runtime_delivery::ReconcilePort;
use crate::signature_verification::TrustRoots;
use crate::storage::{AuditRecord, OperationalStore};
use crate::tenant_environment::{TenantEnvironmentError, TenantEnvironmentOperations};
use crate::tenant_isolation::NON_DISCLOSING_DENY;
use crate::tenant_store::TenantOperationalStore;

/// Non-disclosing body for every rejected management credential.
pub const INVALID_CREDENTIAL: &str = "invalid management credential";
/// Body when no bearer token or assertion was sent.
pub const MISSING_CREDENTIAL: &str = "missing bearer token";

#[derive(Debug, thiserror::Error)]
pub enum ManagementError {
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Conflict(String),
    /// The operation ran, but one or more delivery steps did not succeed.
    #[error("{0}")]
    ExecutionFailed(String),
    /// An apply ran, but one or more of its steps did not succeed: the
    /// message as [`Self::ExecutionFailed`] carries it, plus every step.
    #[error("{message}")]
    StepsFailed {
        message: String,
        steps: Vec<crate::management_lifecycle::ApplyStepResult>,
    },
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Internal(String),
    /// A selector that does not parse. HTTP 400 naming the bad clause.
    #[error(transparent)]
    InvalidSelector(#[from] crate::labels::SelectorError),
    /// Named gate refusal. HTTP 400 with `ErrorBody.reason`.
    #[error("{message}")]
    Denied {
        message: String,
        reason: crate::command_result::CommandRefusalReason,
    },
}

/// What a mutating management call does when its token's actor chain names
/// an agent (see [`AuthenticatedRequestContext::acting_agent`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AgentActorPolicy {
    /// An agent may create plans and rollback plans. They go through the
    /// environment's approval policy like any plan; rollback always needs a
    /// human-signed envelope. Every other mutation, including apply and
    /// approve, is refused.
    #[default]
    RequireApproval,
    /// An agent may not mutate anything.
    Forbid,
}

impl std::str::FromStr for AgentActorPolicy {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "require_approval" => Ok(Self::RequireApproval),
            "forbid" => Ok(Self::Forbid),
            other => Err(format!(
                "unknown agent actor policy `{other}`: expected require_approval or forbid"
            )),
        }
    }
}

pub struct ManagementOperations {
    agent_actor_policy: AgentActorPolicy,
    auth: AuthStack,
    tenant_mode: bool,
    reconciler: Arc<dyn ReconcilePort>,
    store: Arc<dyn OperationalStore>,
    tenant_store: Option<Arc<dyn TenantOperationalStore>>,
    tenant_environments: Option<TenantEnvironmentOperations>,
    package_migration_trust_roots: Option<TrustRoots>,
    release_trust_roots: Option<std::path::PathBuf>,
    environment_grants: std::collections::HashMap<String, String>,
    /// `(token digest, environment)` of each configured static runtime
    /// token, listed read-only by the runner registry (#673).
    static_runtime_runners: Vec<(String, String)>,
    /// Runner certificates reach this server (#675); without them runner
    /// attestation cannot be enabled through it.
    runner_certificates_admitted: bool,
}

impl ManagementOperations {
    #[expect(
        clippy::too_many_arguments,
        reason = "public signature; grouping the arguments would break its callers"
    )]
    pub fn new(
        auth: AuthStack,
        tenant_mode: bool,
        reconciler: Arc<dyn ReconcilePort>,
        store: Arc<dyn OperationalStore>,
        tenant_store: Option<Arc<dyn TenantOperationalStore>>,
        package_migration_trust_roots: Option<TrustRoots>,
        release_trust_roots: Option<std::path::PathBuf>,
        environment_grants: std::collections::HashMap<String, String>,
    ) -> Self {
        let tenant_environments = tenant_store.clone().map(TenantEnvironmentOperations::new);
        Self {
            agent_actor_policy: AgentActorPolicy::default(),
            auth,
            tenant_mode,
            reconciler,
            store,
            tenant_store,
            tenant_environments,
            package_migration_trust_roots,
            release_trust_roots,
            environment_grants,
            static_runtime_runners: Vec::new(),
            runner_certificates_admitted: false,
        }
    }

    pub fn authenticate(
        &self,
        credential: &CredentialMaterial,
    ) -> Result<AuthenticatedRequestContext, ManagementError> {
        match self.auth.authenticate(credential) {
            Ok(context) => {
                if self.auth.mode() == AuthMode::Community && context.tenant().is_some() {
                    return Err(ManagementError::Internal(
                        "community auth stack produced tenant context".into(),
                    ));
                }
                Ok(context)
            }
            // A rejected credential (unknown, expired, wrong issuer or audience,
            // bad signature) is an authentication failure: 401, so clients
            // prompt for new credentials. A valid credential the authenticator
            // refuses to admit (grant conflict, tenant) stays 403, like a
            // missing capability; signing in again would not help.
            Err(crate::auth_context::AuthError::Unauthorized(_)) => {
                Err(ManagementError::Unauthorized(INVALID_CREDENTIAL.into()))
            }
            Err(crate::auth_context::AuthError::InvalidCredential(_)) => {
                Err(ManagementError::Unauthorized(INVALID_CREDENTIAL.into()))
            }
            Err(crate::auth_context::AuthError::Forbidden(_)) => {
                Err(ManagementError::Forbidden(INVALID_CREDENTIAL.into()))
            }
            Err(error) => {
                eprintln!("management authentication failed: {error}");
                Err(ManagementError::Forbidden(
                    "invalid management credential".into(),
                ))
            }
        }
    }

    /// `GET /v1/auth/me`: the authenticated principal, including host identity.
    pub fn session(&self, credential: &CredentialMaterial) -> Result<AuthSession, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        Ok(AuthSession::from_context(&context))
    }

    pub fn with_agent_actor_policy(mut self, policy: AgentActorPolicy) -> Self {
        self.agent_actor_policy = policy;
        self
    }

    /// List the configured static runtime tokens (token to environment) in
    /// the runner registry, by digest; the tokens themselves are not kept.
    /// Whether runner certificates reach this server: a runner CA and
    /// native TLS with a client CA (#675).
    pub fn with_runner_certificates_admitted(mut self, admitted: bool) -> Self {
        self.runner_certificates_admitted = admitted;
        self
    }

    pub fn with_static_runtime_runners(
        mut self,
        assignments: &std::collections::HashMap<String, String>,
    ) -> Self {
        let mut runners: Vec<(String, String)> = assignments
            .iter()
            .map(|(token, environment)| {
                (
                    crate::runtime_credentials::digest(token),
                    environment.clone(),
                )
            })
            .collect();
        runners.sort();
        self.static_runtime_runners = runners;
        self
    }

    /// Refuse a mutation whose actor chain names an agent, and audit the
    /// refusal under both the subject and the actors. HTTP handlers that
    /// mutate outside these operations call it too.
    pub fn refuse_agent(
        &self,
        context: &AuthenticatedRequestContext,
        operation: &str,
    ) -> Result<(), ManagementError> {
        if context.acting_agent().is_none() {
            return Ok(());
        }
        self.audit(&context.audit_principal(), &format!("{operation}.refused"))?;
        Err(ManagementError::Forbidden(
            "agent-initiated changes require a human principal".into(),
        ))
    }

    /// A plan only waits for approval, so an agent may create one unless the
    /// policy forbids agent-initiated changes.
    fn admit_agent_plan(
        &self,
        context: &AuthenticatedRequestContext,
        operation: &str,
    ) -> Result<(), ManagementError> {
        match self.agent_actor_policy {
            AgentActorPolicy::RequireApproval => Ok(()),
            AgentActorPolicy::Forbid => self.refuse_agent(context, operation),
        }
    }

    /// Name an over-budget agent apply only after the same capability and
    /// environment-scope checks a human apply uses, so a scoped token cannot
    /// probe plan ids or policy reasons. Returns `None` to keep the generic
    /// agent refusal.
    async fn named_agent_apply_refusal(
        &self,
        credential: &CredentialMaterial,
        context: &AuthenticatedRequestContext,
        plan_id: &str,
    ) -> Option<crate::command_result::CommandRefusal> {
        Self::require_capability(context, DeliveryCapability::Management).ok()?;
        let mut ctx = self.catalog_ctx(context).ok()?;
        let stored = crate::plan::load(&mut ctx, plan_id).await.ok()?;
        self.require_environment_visible(context, &stored.environment)
            .await
            .ok()?;
        self.require_environment_grant(
            credential,
            context,
            Some(&stored.environment),
            "plan.apply",
        )
        .ok()?;
        let brief = stored
            .approval_brief
            .as_ref()
            .filter(|brief| brief.policy.budget == "over")?;
        Some(crate::command_result::CommandRefusal::agent_budget(
            brief.policy.reason.as_deref().unwrap_or("require_human"),
        ))
    }

    fn require_capability(
        context: &AuthenticatedRequestContext,
        required: DeliveryCapability,
    ) -> Result<(), ManagementError> {
        if context.has_delivery_capability(required) {
            Ok(())
        } else {
            Err(ManagementError::Forbidden(
                "insufficient delivery capability".into(),
            ))
        }
    }

    fn require_channel_binding(
        context: &AuthenticatedRequestContext,
        channel: &str,
    ) -> Result<(), ManagementError> {
        let bindings = context.channel_bindings();
        if bindings.is_empty() || bindings.contains(channel) {
            Ok(())
        } else {
            Err(ManagementError::Forbidden(
                "insufficient delivery capability".into(),
            ))
        }
    }

    pub async fn fleet_status(
        &self,
        credential: &CredentialMaterial,
    ) -> Result<FleetStatusReport, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        if self.tenant_mode {
            return self
                .tenant_operations()?
                .fleet_status(&context)
                .await
                .map_err(map_tenant_error);
        }
        self.reconciler.fleet_status().await.map_err(internal)
    }

    /// `POST /v1/backups`: take one backup now. Hub-wide, so it needs fleet
    /// management; an environment-scoped credential is refused.
    pub async fn take_backup(
        &self,
        credential: &CredentialMaterial,
        backups: Arc<crate::backup::Backups>,
    ) -> Result<crate::backup::BackupManifest, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "backup.take")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_environment_grant(credential, &context, None, "backup")?;
        self.refuse_tenant_backups()?;
        let actor = &context.audit_principal();
        self.audit(actor, "backup.take.requested")?;
        let manifest = tokio::task::spawn_blocking(move || backups.take(crate::now_millis()))
            .await
            .map_err(|error| ManagementError::Internal(error.to_string()))?
            .map_err(|error| ManagementError::ExecutionFailed(format!("{error:#}")))?;
        self.audit(actor, "backup.take.completed")?;
        Ok(manifest)
    }

    /// `GET /v1/backups`: last success, last failure and last drill.
    pub async fn backup_status(
        &self,
        credential: &CredentialMaterial,
        backups: Arc<crate::backup::Backups>,
    ) -> Result<crate::backup::BackupStatus, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, None, "backup status")?;
        self.refuse_tenant_backups()?;
        tokio::task::spawn_blocking(move || backups.status())
            .await
            .map_err(|error| ManagementError::Internal(error.to_string()))?
            .map_err(internal)
    }

    /// `GET /v1/imports/staged`: bundles in the host's staging directory.
    pub async fn staged_imports(
        &self,
        credential: &CredentialMaterial,
        settings: &crate::offline_import::ImportSettings,
    ) -> Result<Vec<crate::offline_import::StagedBundle>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_environment_grant(credential, &context, None, "import listing")?;
        self.require_community_catalog_host()?;
        let mut ctx = self.application_ctx()?;
        crate::offline_import::list_staged_with_upgrades(&mut ctx, &settings.staging)
            .await
            .map_err(internal)
    }

    /// `GET /v1/imports` (#821): this host's import jobs, dry runs and
    /// imports, newest first. An environment-scoped credential sees its
    /// environment's jobs only.
    pub async fn import_jobs(
        &self,
        credential: &CredentialMaterial,
        settings: &crate::offline_import::ImportSettings,
    ) -> Result<crate::offline_import::ImportJobList, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_community_catalog_host()?;
        let granted = self.granted_environment(credential, &context);
        let mut jobs = crate::offline_import::list_jobs(&settings.staging).map_err(internal)?;
        jobs.retain(|job| granted.is_none_or(|granted| granted == job.environment));
        Ok(crate::offline_import::ImportJobList { jobs })
    }

    /// `POST /v1/imports`: verify a staged bundle with the host trust roots
    /// and bind it, or preview the bind. A refusal is a `failed` job.
    pub async fn import_bundle(
        &self,
        credential: &CredentialMaterial,
        settings: &crate::offline_import::ImportSettings,
        request: crate::offline_import::ImportRequest,
    ) -> Result<crate::offline_import::ImportJob, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "offline.import")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_community_catalog_host()?;
        self.require_environment_grant(credential, &context, Some(&request.environment), "import")?;
        management_lifecycle::require_management_lifecycle_api_version(request.version)
            .map_err(|error| ManagementError::BadRequest(error.to_string()))?;
        if request.operation != "import" {
            return Err(ManagementError::BadRequest(format!(
                "operation {} is not valid on this route; expected import",
                request.operation
            )));
        }
        let trust_roots = crate::release_signing::TrustRoots::load(
            &settings.trust_roots,
            crate::signature_verification::TrustRootKind::Release,
        )
        .map_err(|error| ManagementError::Unavailable(format!("{error:#}")))?;
        let actor = &context.audit_principal();
        self.audit(actor, "offline.import.requested")?;
        let mut ctx = self.application_ctx()?;
        let (staging, owner) = (settings.staging.clone(), actor.clone());
        // Verification hashes and copies whole bundles: keep it off the
        // request workers, on the bounded blocking pool with its own runtime.
        let job = tokio::task::spawn_blocking(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(crate::offline_import::run(
                    &mut ctx,
                    &staging,
                    &request,
                    &trust_roots,
                    &owner,
                ))
        })
        .await
        .map_err(|error| ManagementError::Internal(error.to_string()))?
        .map_err(|error| {
            let message = format!("{error:#}");
            if message.contains("already running") {
                ManagementError::Conflict(message)
            } else {
                ManagementError::Internal(message)
            }
        })?;
        self.audit(actor, "offline.import.completed")?;
        if job.state == crate::offline_import::ImportState::Failed
            && let Ok(mut ctx) = self.application_ctx()
        {
            // Best effort here; the server retries unannounced failures.
            crate::operational_events::announce_failed_imports(
                &mut ctx,
                &*self.store,
                &settings.staging,
                crate::now_millis(),
            )
            .await;
        }
        Ok(job)
    }

    /// `GET /v1/imports/{id}`.
    pub async fn import_job(
        &self,
        credential: &CredentialMaterial,
        settings: &crate::offline_import::ImportSettings,
        id: &str,
    ) -> Result<crate::offline_import::ImportJob, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_community_catalog_host()?;
        let job = crate::offline_import::job(&settings.staging, id);
        // An environment-scoped credential learns nothing about imports
        // outside its environment: another environment's id answers exactly
        // like an id that does not exist.
        if let Some(granted) = self.granted_environment(credential, &context) {
            return match job {
                Ok(job) if job.environment == granted => Ok(job),
                _ => Err(ManagementError::NotFound(format!("unknown import {id}"))),
            };
        }
        job.map_err(|error| ManagementError::NotFound(format!("{error:#}")))
    }

    /// `GET /v1/environments/{environment}/webhooks/deliveries`, or for the
    /// host webhooks `GET /v1/webhooks/deliveries` (`environment` `None`).
    pub async fn webhook_deliveries(
        &self,
        credential: &CredentialMaterial,
        environment: Option<&str>,
        query: &crate::page::PageQuery,
    ) -> Result<crate::operational_events::WebhookDeliveryPage, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_community_catalog_host()?;
        self.require_environment_grant(credential, &context, environment, "webhook deliveries")?;
        let (limit, after) = delivery_page_query(query)?;
        let first_page = after.is_none();
        let scope = environment.unwrap_or(crate::operational_events::HOST_SCOPE);
        let mut page = crate::operational_events::delivery_page(
            &*self.store,
            &[scope.to_string()],
            after,
            limit,
            |_| true,
        )
        .map_err(internal)?;
        if first_page
            && let Some(environment) = environment
            && let Ok(mut ctx) = self.application_ctx()
            && let Ok(Some(owner)) = crate::owner::environment_owner(&mut ctx, environment).await
            && owner.endpoints.is_empty()
        {
            page.items.insert(
                0,
                crate::operational_events::WebhookDelivery {
                    id: format!("tenkai:owner-unconfigured:{environment}"),
                    event: "owner.unconfigured".into(),
                    url: String::new(),
                    state: "unconfigured".into(),
                    attempts: 0,
                    next_attempt_at: 0,
                    delivered_at: None,
                    sources: Vec::new(),
                    last_error: format!("owner {} has no notification endpoint", owner.contact),
                },
            );
        }
        Ok(page)
    }

    /// `GET /v1/content/inventory`: release content present and missing here.
    /// `GET /v1/trust` (#676): this host's signing trust and certificate
    /// expiry. Fleet-wide, so environment-scoped credentials are refused.
    pub fn trust_posture(
        &self,
        credential: &CredentialMaterial,
        sources: &crate::trust_posture::TrustSources,
    ) -> Result<crate::trust_posture::TrustPosture, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, None, "trust posture")?;
        Ok(crate::trust_posture::posture(
            sources,
            crate::now_millis() / 1_000,
        ))
    }

    /// `GET /v1/trust/runway` (#811): each environment's plan waiting to
    /// apply and the first certificate that lapses before it can.
    pub async fn trust_runway(
        &self,
        credential: &CredentialMaterial,
    ) -> Result<crate::trust_posture::PlanRunways, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, None, "trust runway")?;
        self.require_community_catalog_host()?;
        let mut ctx = self.application_ctx()?;
        crate::trust_posture::plan_runways(&mut ctx)
            .await
            .map_err(internal)
    }

    /// With `imports`, chunks staged for import are listed under their
    /// layer or weight (#827).
    pub async fn content_inventory(
        &self,
        credential: &CredentialMaterial,
        imports: Option<&crate::offline_import::ImportSettings>,
    ) -> Result<crate::content_inventory::ContentInventory, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, None, "content inventory")?;
        self.require_community_catalog_host()?;
        let mut ctx = self.application_ctx()?;
        let staging = imports.map(|settings| settings.staging.as_path());
        let mut inventory = crate::content_inventory::inventory(&mut ctx, staging)
            .await
            .map_err(internal)?;
        // Product-bound credentials see only their products, as for releases.
        let products = context.product_bindings();
        if !products.is_empty() {
            inventory.retain_products(|product| products.contains(product));
        }
        Ok(inventory)
    }

    pub async fn list_environments(
        &self,
        credential: &CredentialMaterial,
    ) -> Result<Vec<EnvironmentListEntry>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        if self.tenant_mode {
            return self
                .tenant_operations()?
                .list(&context)
                .await
                .map_err(map_tenant_error);
        }
        self.reconciler.list_environments().await.map_err(internal)
    }

    pub async fn list_environment_labels(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
    ) -> Result<std::collections::BTreeMap<String, crate::labels::LabelView>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_visible(&context, environment)
            .await?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::labels::list_environment(&mut ctx, environment)
            .await
            .map_err(internal)
    }

    /// `GET /v1/environments/{environment}/labels/history`: recorded label
    /// changes, oldest first.
    pub async fn environment_label_history(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
    ) -> Result<Vec<crate::labels::LabelChange>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, Some(environment), "label history")?;
        self.require_environment_visible(&context, environment)
            .await?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::labels::environment_history(&mut ctx, environment)
            .await
            .map_err(internal)
    }

    pub async fn list_environments_matching(
        &self,
        credential: &CredentialMaterial,
        selector: &str,
    ) -> Result<Vec<EnvironmentListEntry>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        let parsed = crate::labels::parse_selector(selector)?;
        let mut ctx = self.catalog_ctx(&context)?;
        let names: std::collections::BTreeSet<String> =
            crate::labels::matching_environments(&mut ctx, &parsed)
                .await
                .map_err(internal)?
                .into_iter()
                .collect();
        let mut entries = self.list_environments(credential).await?;
        entries.retain(|entry| names.contains(&entry.name));
        Ok(entries)
    }

    pub async fn list_change_events(
        &self,
        credential: &CredentialMaterial,
        cursor: Option<&str>,
        limit: Option<&str>,
    ) -> Result<crate::change_stream::ChangeEventPage, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        let parsed_cursor = crate::change_stream::parse_cursor(cursor)
            .map_err(|_| ManagementError::BadRequest("change-event cursor is invalid".into()))?;
        let parsed_limit = crate::change_stream::parse_limit(limit).map_err(|_| {
            ManagementError::BadRequest("change-event page limit is invalid".into())
        })?;
        let mut events = if self.tenant_mode {
            self.tenant_operations()?
                .list_change_events(&context, parsed_cursor, parsed_limit)
                .await
                .map_err(map_tenant_error)?
        } else {
            self.store
                .list_change_events_after(parsed_cursor, parsed_limit)
                .map_err(|error| ManagementError::Unavailable(error.to_string()))?
        };
        // Advance through the durable log before environment-grant filtering so
        // a scoped credential cannot stall on a page of other-environment rows.
        let next_cursor = crate::change_stream::next_cursor(&events, parsed_cursor);
        if let Some(granted) = self.granted_environment(credential, &context) {
            events.retain(|event| event.environment.as_deref() == Some(granted));
        }
        Ok(crate::change_stream::ChangeEventPage {
            next_cursor,
            events,
        })
    }

    pub async fn query_exposures(
        &self,
        credential: &CredentialMaterial,
        query: ExposureQueryRequest,
    ) -> Result<ExposureQueryResult, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        if query.component.trim().is_empty() || query.range.trim().is_empty() {
            return Err(ManagementError::BadRequest(
                "component and range are required".into(),
            ));
        }
        let mut ctx = self.catalog_ctx(&context)?;
        let mut result = crate::exposure::query_with(&mut ctx, &query)
            .await
            .map_err(internal)?;
        if !context.product_bindings().is_empty() {
            result
                .matches
                .retain(|item| context.product_bindings().contains(&item.product));
        }
        if !context.channel_bindings().is_empty() {
            for item in &mut result.matches {
                item.channels.retain(|channel| {
                    let name = channel.rsplit('/').next().unwrap_or(channel.as_str());
                    context.channel_bindings().contains(name)
                });
            }
        }
        if let Some(granted) = self.granted_environment(credential, &context) {
            for item in &mut result.matches {
                item.environments
                    .retain(|environment| environment.environment == granted);
                let env_max = item
                    .environments
                    .iter()
                    .filter_map(|environment| environment.criticality)
                    .max();
                item.criticality = crate::criticality::higher(item.product_criticality, env_max);
            }
            if let Some(min) = query.min_criticality {
                result
                    .matches
                    .retain(|item| item.criticality.is_some_and(|got| got >= min));
            }
            result.matches.sort_by(|left, right| {
                right
                    .criticality
                    .cmp(&left.criticality)
                    .then(left.release_id.cmp(&right.release_id))
            });
        }
        Ok(result)
    }

    pub async fn inspect_advisory_feed(
        &self,
        credential: &CredentialMaterial,
    ) -> Result<AdvisoryFeedStatus, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        let mut ctx = self.catalog_ctx(&context)?;
        let mut status = crate::exposure::inspect(&mut ctx).await.map_err(internal)?;
        if !context.product_bindings().is_empty() {
            status.matches.retain(|item| {
                item.release
                    .split_once('@')
                    .is_some_and(|(product, _)| context.product_bindings().contains(product))
            });
        }
        if let Some(granted) = self.granted_environment(credential, &context) {
            for item in &mut status.matches {
                item.grace.retain(|grace| grace.environment == granted);
            }
        }
        Ok(status)
    }

    /// Stored advisory waivers. A product-bound credential sees catalog-wide
    /// (global and component) waivers plus those on its own products.
    pub async fn list_exposure_waivers(
        &self,
        credential: &CredentialMaterial,
        include_expired: bool,
    ) -> Result<crate::exposure::ExposureWaiverList, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        let mut ctx = self.catalog_ctx(&context)?;
        let mut waivers =
            crate::exposure::list_waivers(&mut ctx, crate::now_millis(), include_expired)
                .await
                .map_err(internal)?;
        let bindings = context.product_bindings();
        if !bindings.is_empty() {
            waivers.retain(|waiver| {
                let product = waiver.product.as_deref().or_else(|| {
                    waiver
                        .release_id
                        .as_deref()
                        .and_then(|id| id.strip_prefix("tenkai:release:"))
                        .and_then(|spec| spec.split_once('@'))
                        .map(|(product, _)| product)
                });
                product.is_none_or(|product| bindings.contains(product))
            });
        }
        Ok(crate::exposure::ExposureWaiverList { waivers })
    }

    pub async fn list_releases(
        &self,
        credential: &CredentialMaterial,
        query: PageQuery,
    ) -> Result<ReleasePage, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        let limit = query.limit().map_err(ManagementError::BadRequest)?;
        let mut ctx = self.catalog_ctx(&context)?;
        let mut items = crate::catalog::list_releases(&mut ctx)
            .await
            .map_err(internal)?;
        if !context.product_bindings().is_empty() {
            items.retain(|item| context.product_bindings().contains(&item.product));
        }
        Ok(page_items(items, limit, query.cursor.as_deref(), |item| {
            item.id.as_str()
        })
        .into())
    }

    pub async fn list_channels(
        &self,
        credential: &CredentialMaterial,
        query: PageQuery,
    ) -> Result<ChannelPage, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        let limit = query.limit().map_err(ManagementError::BadRequest)?;
        let mut ctx = self.catalog_ctx(&context)?;
        let mut items = crate::catalog::list_channels(&mut ctx)
            .await
            .map_err(internal)?;
        if !context.product_bindings().is_empty() {
            items.retain(|item| context.product_bindings().contains(&item.product));
        }
        if !context.channel_bindings().is_empty() {
            items.retain(|item| context.channel_bindings().contains(&item.name));
        }
        Ok(page_items(items, limit, query.cursor.as_deref(), |item| {
            item.id.as_str()
        })
        .into())
    }

    pub async fn list_migrations(
        &self,
        credential: &CredentialMaterial,
        query: PageQuery,
    ) -> Result<MigrationPage, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        let limit = query.limit().map_err(ManagementError::BadRequest)?;
        let partition = self.migration_partition(&context)?;
        let mut ctx = self.application_ctx()?;
        let mut items = package_migration::list_in(&mut ctx, partition)
            .await
            .map_err(map_migration_error)?;
        if self.tenant_mode {
            let visible = self
                .tenant_operations()?
                .list(&context)
                .await
                .map_err(map_tenant_error)?;
            let names = visible
                .into_iter()
                .map(|entry| entry.name)
                .collect::<std::collections::HashSet<_>>();
            items.retain(|item| names.contains(&item.environment));
        }
        Ok(page_items(items, limit, query.cursor.as_deref(), |item| {
            item.id.as_str()
        })
        .into())
    }

    pub async fn inspect_environment(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
    ) -> Result<EnvironmentInspectReport, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        if self.tenant_mode {
            // Partition-local inspect plus the catalog apply lease. Subscriptions,
            // latest plan, and hold stay on the typed operational inspect path;
            // this slice enables catalog lifecycle for publish, promote, plan, and apply.
            let mut report = self
                .tenant_operations()?
                .inspect(&context, environment)
                .await
                .map_err(map_tenant_error)?;
            if let Ok(mut ctx) = self.catalog_ctx(&context)
                && let Ok(lease) =
                    crate::apply::inspect_environment_lease(&mut ctx, environment).await
            {
                report.lease = lease;
            }
            return Ok(report);
        }
        let mut report = self
            .reconciler
            .inspect_environment(environment.to_string())
            .await
            .map_err(map_environment_error)?;
        if report.terminal_outcomes.is_empty() {
            report.terminal_outcomes =
                terminal_outcomes_from_store(self.store.as_ref(), environment).map_err(internal)?;
        }
        if let Some(owner) = report.owner.take() {
            // Recent deliveries give the last success; failing ones are read
            // separately so newer traffic cannot hide a delivery still failing.
            let recent = crate::operational_events::deliveries(&*self.store, environment, 100)
                .map_err(internal)?;
            let failing =
                crate::operational_events::failing_deliveries(&*self.store, environment, 128)
                    .map_err(internal)?;
            report.owner = Some(owner.with_reachability(&recent, &failing));
        }
        Ok(report)
    }

    pub async fn environment_approval_policy(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
    ) -> Result<crate::approval_policy::EffectiveApprovalPolicy, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, Some(environment), "approval policy")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let env = crate::environment::environment(&mut ctx, environment)
            .await
            .map_err(map_catalog_error)?;
        crate::approval_policy::effective_policy(&env.properties)
            .map_err(|_| ManagementError::Unavailable("approval policy is unreadable".into()))
    }

    pub async fn inspect_plan(
        &self,
        credential: &CredentialMaterial,
        plan_id: &str,
    ) -> Result<crate::environment::EnvironmentPlanSummary, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        let mut ctx = self.catalog_ctx(&context)?;
        let stored = crate::plan::load(&mut ctx, plan_id)
            .await
            .map_err(map_plan_lifecycle_error)?;
        self.require_environment_visible(&context, &stored.environment)
            .await?;
        crate::environment::environment_plan_summary_full(stored).map_err(internal)
    }

    pub async fn plan_approvals(
        &self,
        credential: &CredentialMaterial,
        plan_id: &str,
    ) -> Result<crate::plan_approval::PlanApprovalsView, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        crate::clock_guard::require_trusted_time("plan approvals")
            .map_err(|error| ManagementError::Unavailable(error.to_string()))?;
        let mut ctx = self.catalog_ctx(&context)?;
        let stored = crate::plan::load(&mut ctx, plan_id)
            .await
            .map_err(map_plan_lifecycle_error)?;
        self.require_environment_visible(&context, &stored.environment)
            .await?;
        let view = crate::plan_approval::approvals_view(
            &mut ctx,
            &stored,
            None,
            crate::now_millis(),
            false,
            Some(context.principal_id()),
        )
        .await
        .map_err(map_plan_lifecycle_error)?;
        // Eligibility comes from the roots execution verifies with, read per
        // request like other trust roots; without them it stays absent.
        let Some(path) = std::env::var_os(crate::plan_approval::TRUST_ROOTS_ENV) else {
            return Ok(view);
        };
        let roots = crate::plan_approval::TrustRoots::load(
            std::path::Path::new(&path),
            crate::signature_verification::TrustRootKind::PlanApproval,
        )
        .map_err(|error| ManagementError::Unavailable(format!("{error:#}")))?;
        Ok(view.with_eligible(&roots, &stored.environment, Some(context.principal_id())))
    }

    pub async fn software_compatibility_report(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        release: &str,
    ) -> Result<Option<crate::software_compatibility::CompatibilityReport>, ManagementError> {
        Ok(self
            .software_compatibility_outcome(credential, environment, release)
            .await?
            .map(Into::into))
    }

    pub async fn software_compatibility_outcome(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        release: &str,
    ) -> Result<Option<crate::software_compatibility::CompatibilityOutcome>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_community_catalog_host()?;
        self.require_environment_grant(
            credential,
            &context,
            Some(environment),
            "software compatibility",
        )?;
        let mut ctx = self.application_ctx()?;
        crate::environment::environment(&mut ctx, environment)
            .await
            .map_err(map_environment_error)?;
        crate::software_compatibility::report_outcome(&mut ctx, environment, release)
            .await
            .map_err(|error| {
                let not_published = error
                    .chain()
                    .any(|cause| cause.is::<crate::software_compatibility::ReleaseNotPublished>());
                if not_published {
                    ManagementError::NotFound(format!("{error:#}"))
                } else if is_invalid_identifier(&error)
                    || error.chain().any(|cause| {
                        cause.is::<crate::software_compatibility::MalformedReleaseSpec>()
                    })
                {
                    ManagementError::BadRequest(format!("{error:#}"))
                } else {
                    ManagementError::Unavailable(
                        "software compatibility preflight unavailable".into(),
                    )
                }
            })
    }

    pub async fn record_software_compatibility_evidence(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        evidence: crate::software_compatibility::CompatibilityEvidence,
    ) -> Result<(), ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "software_compatibility.record")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_community_catalog_host()?;
        management_lifecycle::authorize_management_lifecycle_scope(
            context.principal.kind,
            self.granted_environment(credential, &context),
            ManagementLifecycleOperation::Subscribe,
            Some(environment),
        )
        .map_err(map_lifecycle_error)?;
        self.audit(
            &context.audit_principal(),
            "software_compatibility.record.requested",
        )?;
        let mut ctx = self.application_ctx()?;
        let release_digest = evidence.release_digest.clone();
        crate::software_compatibility::record_evidence(&mut ctx, environment, evidence)
            .await
            .map_err(map_catalog_error)?;
        self.audit(
            &context.audit_principal(),
            "software_compatibility.record.completed",
        )?;
        self.record_change(
            &context,
            crate::change_stream::ChangeEventKind::CompatibilityResultRecorded,
            &release_digest,
            Some(environment),
        )?;
        Ok(())
    }

    pub async fn install_model_evaluation_trust(
        &self,
        credential: &CredentialMaterial,
        roots: TrustRoots,
    ) -> Result<(), ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "model_evaluation.trust")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_community_catalog_host()?;
        self.audit(
            &context.audit_principal(),
            "model_evaluation.trust.requested",
        )?;
        let mut ctx = self.application_ctx()?;
        crate::model_release_evidence::install_evaluation_trust_roots(&mut ctx, &context, &roots)
            .await
            .map_err(map_catalog_error)?;
        self.audit(
            &context.audit_principal(),
            "model_evaluation.trust.completed",
        )?;
        Ok(())
    }

    pub async fn record_model_evaluation_evidence(
        &self,
        credential: &CredentialMaterial,
        evidence: crate::model_release_evidence::ModelEvaluationEvidence,
    ) -> Result<(), ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "model_evaluation.record")?;
        Self::require_capability(&context, DeliveryCapability::Publish)?;
        Self::require_product_grant(&context, &evidence.identity.model)?;
        self.require_community_catalog_host()?;
        self.audit(
            &context.audit_principal(),
            "model_evaluation.record.requested",
        )?;
        let mut ctx = self.application_ctx()?;
        crate::model_release_evidence::record_evaluation_evidence(&mut ctx, &context, evidence)
            .await
            .map_err(map_catalog_error)?;
        self.audit(
            &context.audit_principal(),
            "model_evaluation.record.completed",
        )?;
        Ok(())
    }

    pub async fn retire_environment(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: crate::management_lifecycle::RetireEnvironmentRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "environment.retire")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_retire_environment(
            &request,
            environment,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        let actor = &context.audit_principal();
        self.audit(actor, "environment.retire.requested")?;
        let result = if self.tenant_mode {
            let retirement = self
                .tenant_operations()?
                .retire(&context, environment, &request.reason, actor)
                .await
                .map_err(map_tenant_error)?;
            ManagementLifecycleResult::new(
                ManagementLifecycleOperation::Retire,
                format!(
                    "environment {environment} retired at {} by {}: {}",
                    retirement.retired_at, retirement.actor, retirement.reason
                ),
                Some(environment.to_owned()),
            )
        } else {
            let mut ctx = self.application_ctx()?;
            if !ctx.is_embedded() {
                return Err(ManagementError::Conflict(
                    "environment retirement requires a Tenkai-owned operational store; remote provider mode cannot atomically retire environments".into(),
                ));
            }
            let retirement = crate::environment::retire_environment(
                &mut ctx,
                environment,
                &request.reason,
                actor,
            )
            .await
            .map_err(map_environment_error)?;
            ManagementLifecycleResult::new(
                ManagementLifecycleOperation::Retire,
                format!(
                    "environment {environment} retired at {} by {}: {}",
                    retirement.retired_at, retirement.actor, retirement.reason
                ),
                Some(environment.to_owned()),
            )
        };
        self.audit(actor, "environment.retire.completed")?;
        Ok(result)
    }

    pub async fn environment_status(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
    ) -> Result<Vec<StatusRow>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        if self.tenant_mode {
            return self
                .tenant_operations()?
                .status(&context, environment)
                .await
                .map_err(map_tenant_error);
        }
        self.reconciler
            .environment_status(environment.to_string())
            .await
            .map_err(map_environment_error)
    }

    pub async fn explain_instance(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        instance: &str,
    ) -> Result<InstanceExplainReport, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        if self.tenant_mode {
            return self
                .tenant_operations()?
                .explain(&context, environment, instance)
                .await
                .map_err(map_tenant_error);
        }
        self.reconciler
            .explain_instance(environment.to_string(), instance.to_string())
            .await
            .map_err(map_environment_error)
    }

    pub async fn environment_dependencies(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
    ) -> Result<EnvironmentDependencies, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        if self.tenant_mode {
            return self
                .tenant_operations()?
                .dependencies(&context, environment)
                .await
                .map_err(map_tenant_error);
        }
        self.reconciler
            .environment_dependencies(environment.to_string())
            .await
            .map_err(map_environment_error)
    }

    pub async fn environment_history(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        query: DeploymentHistoryQuery,
    ) -> Result<DeploymentHistoryPage, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        if self.tenant_mode {
            return self
                .tenant_operations()?
                .history(&context, environment)
                .await
                .map_err(map_tenant_error);
        }
        let mut ctx = self.application_ctx()?;
        crate::deployment_history::list_deployment_history(&mut ctx, environment, &query)
            .await
            .map_err(map_history_error)
    }

    /// `GET /v1/environments/{environment}/delivery-report` (#1083).
    pub async fn delivery_report(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        query: crate::delivery_report::DeliveryReportQuery,
    ) -> Result<crate::delivery_report::DeliveryReport, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        if self.tenant_mode {
            return self
                .tenant_operations()?
                .delivery_report(&context, environment, &query)
                .await
                .map_err(map_tenant_error);
        }
        let mut ctx = self.application_ctx()?;
        crate::delivery_report::delivery_report(&mut ctx, environment, &query)
            .await
            .map_err(map_history_error)
    }

    pub async fn observed_runtime(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
    ) -> Result<EnvironmentRuntimeReport, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        if self.tenant_mode {
            self.tenant_operations()?
                .inspect(&context, environment)
                .await
                .map_err(map_tenant_error)?;
            // Tenant inspect already isolated the name. Snapshots live on the
            // community apply store and must not be joined across partitions.
            // Missing catalog still returns this view; apply stays the fence.
            let (supported_executors, supported_engines) =
                match crate::software_executor::SoftwareExecutors::try_from_process() {
                    Err(error) => (
                        crate::execution_capabilities::SupportedExecutors::Unknown {
                            reason: error.to_string(),
                            processes: Vec::new(),
                        },
                        crate::execution_capabilities::SupportedEngines::Unknown {
                            reason: error.to_string(),
                            processes: Vec::new(),
                        },
                    ),
                    Ok(executors) => match self.application_ctx() {
                        Ok(mut ctx) => {
                            let supported_executors = crate::execution_capabilities::supported_for(
                                &mut ctx,
                                environment,
                                &executors,
                            )
                            .await
                            .unwrap_or_else(|error| {
                                crate::execution_capabilities::SupportedExecutors::Unknown {
                                    reason: error.to_string(),
                                    processes: Vec::new(),
                                }
                            });
                            let supported_engines =
                                crate::execution_capabilities::supported_engines_for(
                                    &mut ctx,
                                    environment,
                                    &executors,
                                )
                                .await
                                .unwrap_or_else(|error| {
                                    crate::execution_capabilities::SupportedEngines::Unknown {
                                        reason: error.to_string(),
                                        processes: Vec::new(),
                                    }
                                });
                            (supported_executors, supported_engines)
                        }
                        Err(_) => (
                            crate::execution_capabilities::this_process(&executors),
                            crate::execution_capabilities::this_process_engines(&executors),
                        ),
                    },
                };
            return Ok(EnvironmentRuntimeReport {
                environment: environment.to_string(),
                components: Vec::new(),
                supported_executors: Some(supported_executors),
                supported_engines: Some(supported_engines),
            });
        }
        let mut ctx = self.application_ctx()?;
        crate::observed_runtime::report(&mut ctx, environment)
            .await
            .map_err(map_environment_error)
    }

    pub async fn reconcile(
        &self,
        credential: &CredentialMaterial,
    ) -> Result<TickReport, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "reconcile")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_environment_grant(credential, &context, None, "reconcile")?;
        let tenant_operations = if self.tenant_mode {
            if context.tenant().is_none() {
                return Err(ManagementError::Forbidden("unauthenticated".into()));
            }
            Some(self.tenant_operations()?)
        } else {
            None
        };
        let actor = &context.audit_principal();
        self.audit(actor, "reconcile.requested")?;
        let result = crate::telemetry::scope_operation(context.request_id.clone(), async {
            if let Some(tenant_operations) = tenant_operations {
                tenant_operations
                    .reconcile(&context)
                    .await
                    .map_err(map_tenant_error)
            } else {
                self.reconciler.reconcile().await.map_err(internal)
            }
        })
        .await;
        match result {
            Ok(report) => {
                let outcome = if report.failures() == 0 {
                    "reconcile.completed"
                } else {
                    "reconcile.failed"
                };
                self.audit(actor, outcome)?;
                Ok(report)
            }
            Err(error) => match self.audit(actor, "reconcile.failed") {
                Ok(()) => Err(error),
                Err(audit_error) => Err(ManagementError::Unavailable(format!(
                    "reconciliation failed: {error}; recording failure audit also failed: {audit_error}"
                ))),
            },
        }
    }

    pub async fn preview_package_migration(
        &self,
        credential: &CredentialMaterial,
        name: &str,
        request: PackageMigrationPreviewRequest,
    ) -> Result<PackageMigrationResult, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        package_migration::require_migration_api_version(request.version)
            .map_err(map_migration_error)?;
        self.require_environment_visible(&context, &request.environment)
            .await?;
        let partition = self.migration_partition(&context)?;
        let mut ctx = self.application_ctx()?;
        let record = package_migration::preview_in(
            &mut ctx,
            name,
            &request.environment,
            request.declaration,
            request.backup_receipt_digest.as_deref(),
            partition,
        )
        .await
        .map_err(map_migration_error)?;
        Ok(PackageMigrationResult::from_record(record))
    }

    pub async fn apply_package_migration(
        &self,
        credential: &CredentialMaterial,
        name: &str,
        request: PackageMigrationApplyRequest,
    ) -> Result<PackageMigrationResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "package_migration.apply")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_environment_grant(
            credential,
            &context,
            Some(&request.environment),
            "package migration apply",
        )?;
        package_migration::require_migration_api_version(request.version)
            .map_err(map_migration_error)?;
        self.require_matching_migration_trust_roots(&request.trust_roots)?;
        let files = RemoteApprovalFiles::materialize_async(
            request.approval.clone(),
            request.trust_roots.clone(),
            request.plan_approvals.clone(),
        )
        .await
        .map_err(map_migration_error)?;
        let authorization = MigrationAuthorization::Signed {
            approval: &files.approval,
            trust_roots: &files.trust_roots,
        };
        let partition = self.migration_partition(&context)?;
        let mut ctx = self.application_ctx()?;
        match package_migration::load_in(&mut ctx, name, partition).await {
            Ok(stored) => {
                self.require_environment_visible(&context, &stored.environment)
                    .await?;
                if stored.identity_digest
                    != request
                        .declaration
                        .identity_digest(
                            &request.environment,
                            request.backup_receipt_digest.as_deref(),
                        )
                        .map_err(map_migration_error)?
                    || stored.environment != request.environment
                {
                    return Err(ManagementError::Conflict(format!(
                        "package migration {name} already exists with a different identity"
                    )));
                }
                package_migration::verify_authorization(&stored, authorization)
                    .map_err(map_migration_error)?;
                if stored.fence_generation != request.expected_generation {
                    return Err(ManagementError::Conflict(format!(
                        "stale fencing generation {} for package migration {name}; current is {}",
                        request.expected_generation, stored.fence_generation
                    )));
                }
            }
            Err(error) => {
                let mapped = map_migration_error(error);
                if !matches!(mapped, ManagementError::NotFound(_)) {
                    return Err(mapped);
                }
                self.require_environment_visible(&context, &request.environment)
                    .await?;
                let previewed = package_migration::preview_in(
                    &mut ctx,
                    name,
                    &request.environment,
                    request.declaration.clone(),
                    request.backup_receipt_digest.as_deref(),
                    partition,
                )
                .await
                .map_err(map_migration_error)?;
                package_migration::verify_authorization(&previewed, authorization)
                    .map_err(map_migration_error)?;
                if previewed.fence_generation != request.expected_generation {
                    return Err(ManagementError::Conflict(format!(
                        "stale fencing generation {} for package migration {name}; current is {}",
                        request.expected_generation, previewed.fence_generation
                    )));
                }
            }
        }
        let actor = &context.audit_principal();
        self.audit(actor, "package_migration.apply.requested")?;
        let record = package_migration::run_until_blocked_in(
            &mut ctx,
            name,
            &request.environment,
            request.declaration,
            request.backup_receipt_digest.as_deref(),
            authorization,
            Some(request.expected_generation),
            partition,
        )
        .await
        .map_err(map_migration_error)?;
        self.audit(actor, "package_migration.apply.completed")?;
        Ok(PackageMigrationResult::from_record(record))
    }

    pub async fn package_migration_status(
        &self,
        credential: &CredentialMaterial,
        name: &str,
    ) -> Result<PackageMigrationResult, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        let partition = self.migration_partition(&context)?;
        let mut ctx = self.application_ctx()?;
        let record = package_migration::load_in(&mut ctx, name, partition)
            .await
            .map_err(map_migration_error)
            .map_err(|error| self.hide_missing_migration(error))?;
        self.require_environment_visible(&context, &record.environment)
            .await?;
        Ok(PackageMigrationResult::from_record(record))
    }

    pub async fn resume_package_migration(
        &self,
        credential: &CredentialMaterial,
        name: &str,
        request: PackageMigrationMutateRequest,
    ) -> Result<PackageMigrationResult, ManagementError> {
        self.mutate_package_migration(credential, name, request, true)
            .await
    }

    pub async fn rollback_package_migration(
        &self,
        credential: &CredentialMaterial,
        name: &str,
        request: PackageMigrationMutateRequest,
    ) -> Result<PackageMigrationResult, ManagementError> {
        self.mutate_package_migration(credential, name, request, false)
            .await
    }

    async fn mutate_package_migration(
        &self,
        credential: &CredentialMaterial,
        name: &str,
        request: PackageMigrationMutateRequest,
        resume: bool,
    ) -> Result<PackageMigrationResult, ManagementError> {
        let context = self.authenticate(credential)?;
        let op = if resume {
            "package_migration.resume"
        } else {
            "package_migration.rollback"
        };
        self.refuse_agent(&context, op)?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        package_migration::require_migration_api_version(request.version)
            .map_err(map_migration_error)?;
        let partition = self.migration_partition(&context)?;
        let mut ctx = self.application_ctx()?;
        let stored = package_migration::load_in(&mut ctx, name, partition)
            .await
            .map_err(map_migration_error)
            .map_err(|error| self.hide_missing_migration(error))?;
        self.require_environment_visible(&context, &stored.environment)
            .await?;
        self.require_environment_grant(
            credential,
            &context,
            Some(&stored.environment),
            "package migration mutate",
        )?;
        self.require_matching_migration_trust_roots(&request.trust_roots)?;
        let files = RemoteApprovalFiles::materialize_async(
            request.approval.clone(),
            request.trust_roots.clone(),
            request.plan_approvals.clone(),
        )
        .await
        .map_err(map_migration_error)?;
        let authorization = MigrationAuthorization::Signed {
            approval: &files.approval,
            trust_roots: &files.trust_roots,
        };
        let actor = &context.audit_principal();
        self.audit(actor, &format!("{op}.requested"))?;
        let record = if resume {
            package_migration::resume_in(
                &mut ctx,
                name,
                authorization,
                Some(request.expected_generation),
                partition,
            )
            .await
        } else {
            package_migration::rollback_in(
                &mut ctx,
                name,
                authorization,
                Some(request.expected_generation),
                partition,
            )
            .await
        }
        .map_err(map_migration_error)?;
        self.audit(actor, &format!("{op}.completed"))?;
        Ok(PackageMigrationResult::from_record(record))
    }

    /// Environment a credential's management is confined to: a configured
    /// environment-scoped token, or a binding set by a verifying authenticator.
    fn granted_environment<'a>(
        &'a self,
        credential: &CredentialMaterial,
        context: &'a AuthenticatedRequestContext,
    ) -> Option<&'a str> {
        credential
            .bearer_token
            .as_deref()
            .and_then(|token| self.environment_grants.get(token))
            .map(String::as_str)
            .or_else(|| context.environment_binding())
    }

    /// Confine an environment-bound credential to its environment: refuse
    /// fleet-wide operations (`environment` is `None`) and other environments.
    fn require_environment_grant(
        &self,
        credential: &CredentialMaterial,
        context: &AuthenticatedRequestContext,
        environment: Option<&str>,
        operation: &str,
    ) -> Result<(), ManagementError> {
        match (self.granted_environment(credential, context), environment) {
            (None, _) => Ok(()),
            (Some(granted), Some(requested)) if granted == requested => Ok(()),
            (Some(_), Some(_)) => Err(ManagementError::Forbidden(
                "environment-scoped credentials cannot act on another environment".into(),
            )),
            (Some(_), None) => Err(ManagementError::Forbidden(format!(
                "environment-scoped credentials cannot call fleet-wide {operation}"
            ))),
        }
    }

    /// A tenant-mode hub's backups cover every tenant, and every tenant-mode
    /// credential belongs to one tenant: none may read or take them.
    /// Operators record and read PostgreSQL backup evidence on the host.
    fn refuse_tenant_backups(&self) -> Result<(), ManagementError> {
        if self.tenant_mode {
            return Err(ManagementError::Forbidden(
                "tenant credentials cannot read or take hub-wide backups".into(),
            ));
        }
        Ok(())
    }

    fn require_community_catalog_host(&self) -> Result<(), ManagementError> {
        if self.tenant_mode {
            return Err(ManagementError::Unavailable(
                "remote catalog lifecycle is not available in tenant mode".into(),
            ));
        }
        Ok(())
    }

    /// Community hosts use the embedded catalog. Tenant-mode hubs bind the
    /// request tenant onto a catalog adapter (ADR 0038).
    fn catalog_ctx(&self, context: &AuthenticatedRequestContext) -> Result<Ctx, ManagementError> {
        if self.tenant_mode {
            let ctx = match self.application_ctx() {
                Ok(ctx) if ctx.has_catalog() => ctx,
                _ => {
                    return Err(ManagementError::Unavailable(
                        "remote catalog lifecycle is not available in tenant mode".into(),
                    ));
                }
            };
            let tenant = context
                .tenant()
                .ok_or_else(|| ManagementError::Forbidden(NON_DISCLOSING_DENY.into()))?;
            let mut ctx = ctx.with_catalog_tenant(tenant.tenant_id());
            ctx.set_plan_proposer(crate::plan::PlanProposer {
                principal: context.principal_id().to_string(),
                actor_chain: context.actor_chain().to_vec(),
            });
            return Ok(ctx);
        }
        let mut ctx = self.application_ctx()?;
        ctx.set_plan_proposer(crate::plan::PlanProposer {
            principal: context.principal_id().to_string(),
            actor_chain: context.actor_chain().to_vec(),
        });
        Ok(ctx)
    }

    pub async fn publish_release(
        &self,
        credential: &CredentialMaterial,
        request: PublishRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.publish")?;
        Self::require_capability(&context, DeliveryCapability::Publish)?;
        let manifest = crate::manifest::parse_raw(&request.manifest).map_err(map_catalog_error)?;
        Self::require_product_grant(&context, &manifest.product.name)?;
        management_lifecycle::admit_publish(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let release_trust_roots = self.release_trust_roots.as_ref().ok_or_else(|| {
            ManagementError::Unavailable(
                "remote publication requires server-configured release trust roots".into(),
            )
        })?;
        let trusted_roots = crate::release_signing::TrustRoots::load(
            release_trust_roots,
            crate::signature_verification::TrustRootKind::Release,
        )
        .map_err(|error| ManagementError::Internal(error.to_string()))?;
        let files = management_lifecycle::RemotePublishFiles::materialize(
            &request.manifest,
            &request.signature,
            &trusted_roots,
            &request.inputs,
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.publish.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        // Promotion needs this schema. A release is immutable, so refuse it
        // here instead of leaving one that cannot reach a channel (#1707).
        crate::ontology::require_canary_schema(&mut ctx)
            .await
            .map_err(map_catalog_error)?;
        let published = crate::catalog::publish_with_result(
            &mut ctx,
            &files.manifest,
            &crate::catalog::PublishOptions {
                signature: Some(files.signature.clone()),
                trust_roots: Some(release_trust_roots.clone()),
                allow_unsigned_development: false,
                state_dir: Some(
                    management_lifecycle::remote_catalog_state_dir()
                        .map_err(map_lifecycle_error)?,
                ),
                artifact_registry: crate::oci_artifact::selected_registry()
                    .map_err(map_catalog_error)?,
                ..Default::default()
            },
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.publish.completed")?;
        self.record_change(
            &context,
            crate::change_stream::ChangeEventKind::ReleasePublished,
            &published.release,
            None,
        )?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Publish,
            published.message,
            Some(published.release),
        ))
    }

    fn require_product_grant(
        context: &AuthenticatedRequestContext,
        product: &str,
    ) -> Result<(), ManagementError> {
        if !context.product_bindings().is_empty() && !context.product_bindings().contains(product) {
            return Err(ManagementError::Forbidden(
                "product is outside the publication grant".into(),
            ));
        }
        Ok(())
    }

    /// Restricted credentials may waive only their products. Channel bindings
    /// and global/component scopes are catalog-wide and stay forbidden.
    fn require_waiver_product_grant(
        context: &AuthenticatedRequestContext,
        scope: crate::exposure::WaiverScopeKind,
        product: Option<&str>,
        release_id: Option<&str>,
    ) -> Result<(), ManagementError> {
        if !context.channel_bindings().is_empty() {
            return Err(ManagementError::Forbidden(
                "channel-restricted credentials cannot set catalog-wide waivers".into(),
            ));
        }
        if context.product_bindings().is_empty() {
            return Ok(());
        }
        let product = match scope {
            crate::exposure::WaiverScopeKind::Product => product.filter(|value| !value.is_empty()),
            crate::exposure::WaiverScopeKind::Release => {
                release_id.and_then(product_from_release_id)
            }
            crate::exposure::WaiverScopeKind::Component
            | crate::exposure::WaiverScopeKind::Global => {
                return Err(ManagementError::Forbidden(
                    "product-restricted credentials cannot set catalog-wide waivers".into(),
                ));
            }
        };
        let Some(product) = product else {
            return Err(ManagementError::BadRequest(
                "waiver is outside the publication grant".into(),
            ));
        };
        Self::require_product_grant(context, product)
    }

    pub async fn promote_release(
        &self,
        credential: &CredentialMaterial,
        channel: &str,
        request: PromoteRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        self.promote_release_expecting(credential, channel, request, None)
            .await
    }

    /// [`Self::promote_release`], refused unless the channel is empty, heads
    /// `spec`, or heads `expected_head` (#1158).
    pub async fn promote_release_expecting(
        &self,
        credential: &CredentialMaterial,
        channel: &str,
        request: PromoteRequest,
        expected_head: Option<&str>,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.promote")?;
        Self::require_capability(&context, DeliveryCapability::Publish)?;
        Self::require_channel_binding(&context, channel)?;
        let product = request
            .spec
            .split_once('@')
            .map(|(product, _)| product)
            .unwrap_or(&request.spec);
        Self::require_product_grant(&context, product)?;
        management_lifecycle::admit_promote(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        management_lifecycle::require_promote_expected_head(&request.spec, expected_head)
            .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.promote.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let outcome = crate::catalog::promote_expecting_outcome(
            &mut ctx,
            &context,
            &request.spec,
            channel,
            expected_head,
        )
        .await
        .map_err(map_catalog_error)?;
        // Releases are immutable, so the digest read after the move is the
        // content the channel now heads.
        let digest = crate::catalog::release_digest(&mut ctx, &request.spec)
            .await
            .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.promote.completed")?;
        self.record_change(
            &context,
            crate::change_stream::ChangeEventKind::ReleasePromoted,
            &request.spec,
            None,
        )?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Promote,
            outcome.message,
            Some(request.spec),
        )
        .with_digest(digest)
        .with_replaced_head(outcome.replaced_head))
    }

    pub async fn recall_release(
        &self,
        credential: &CredentialMaterial,
        release: &str,
        request: RecallRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.recall")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_recall(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.recall.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let message =
            crate::catalog::recall_with_scope(&mut ctx, &context, release, &request.environments)
                .await
                .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.recall.completed")?;
        self.record_change(
            &context,
            crate::change_stream::ChangeEventKind::ReleaseRecalled,
            release,
            None,
        )?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Recall,
            message,
            Some(release.to_string()),
        ))
    }

    pub async fn widen_recall(
        &self,
        credential: &CredentialMaterial,
        release: &str,
        request: crate::management_lifecycle::RecallWidenRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.recall")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_recall_widen(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.recall.widen.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let message = crate::catalog::widen_recall(
            &mut ctx,
            &context,
            release,
            &request.environments,
            request.fleet_wide,
            &request.reason,
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.recall.widen.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Recall,
            message,
            Some(release.to_string()),
        ))
    }

    pub async fn inspect_recall(
        &self,
        credential: &CredentialMaterial,
        release: &str,
    ) -> Result<crate::catalog::RecallView, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, None, "recall")?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::catalog::inspect_recall(&mut ctx, release)
            .await
            .map_err(map_catalog_error)
    }

    pub async fn list_recall_ranges(
        &self,
        credential: &CredentialMaterial,
        product: &str,
    ) -> Result<crate::catalog::RecallRangePage, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, None, "recall")?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::owner::require_product(&mut ctx, product)
            .await
            .map_err(map_product_lookup_error)?;
        crate::catalog::list_recall_ranges(&mut ctx, product)
            .await
            .map_err(map_catalog_error)
    }

    pub async fn record_recall_range(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        request: crate::management_lifecycle::RecallRangeRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.recall")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_recall_range(
            &request,
            product,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.recall.range.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let message = crate::catalog::record_recall_range(
            &mut ctx,
            &context,
            product,
            &request.from,
            request.before.as_deref(),
            &request.reason,
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.recall.range.completed")?;
        self.record_change(
            &context,
            crate::change_stream::ChangeEventKind::ReleaseRecalled,
            product,
            None,
        )?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Recall,
            message,
            Some(product.to_string()),
        ))
    }

    pub async fn close_recall_range(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        request: crate::management_lifecycle::RecallRangeCloseRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.recall")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_recall_range_close(
            &request,
            product,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.recall.range.close.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let message = crate::catalog::close_recall_range(
            &mut ctx,
            &context,
            product,
            &request.from,
            &request.before,
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.recall.range.close.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Recall,
            message,
            Some(product.to_string()),
        ))
    }

    pub async fn exclude_from_recall_range(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        request: crate::management_lifecycle::RecallRangeExcludeRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.recall")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_recall_range_exclude(
            &request,
            product,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.recall.range.exclude.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let message = crate::catalog::exclude_from_recall_range(
            &mut ctx,
            &context,
            product,
            &request.from,
            &request.excluded_version,
            &request.reason,
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.recall.range.exclude.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Recall,
            message,
            Some(product.to_string()),
        ))
    }

    pub async fn remove_recall_range_exclusion(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        request: crate::management_lifecycle::RecallRangeExcludeRemoveRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.recall")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_recall_range_exclude_remove(
            &request,
            product,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.recall.range.exclude.remove.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let message = crate::catalog::remove_recall_range_exclusion(
            &mut ctx,
            &context,
            product,
            &request.from,
            &request.excluded_version,
            &request.reason,
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.recall.range.exclude.remove.completed")?;
        self.record_change(
            &context,
            crate::change_stream::ChangeEventKind::ReleaseRecalled,
            product,
            None,
        )?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Recall,
            message,
            Some(product.to_string()),
        ))
    }

    pub async fn subscribe_environment(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: SubscribeRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.subscribe")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_subscribe(
            &request,
            environment,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let Some((product, channel)) = request.spec.split_once('=') else {
            return Err(ManagementError::BadRequest(
                "subscribe requires <product>=<channel>".into(),
            ));
        };
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.subscribe.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let message = crate::environment::subscribe_instance(
            &mut ctx,
            environment,
            product,
            channel,
            request.instance.as_deref(),
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.subscribe.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Subscribe,
            message,
            Some(environment.to_string()),
        ))
    }

    /// `DELETE /v1/environments/{environment}/subscriptions/{product}`:
    /// remove a product from the environment's desired state, as
    /// `env unsubscribe` does.
    pub async fn unsubscribe_environment(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        product: &str,
        request: management_lifecycle::UnsubscribeRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.unsubscribe")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_unsubscribe(
            &request,
            environment,
            product,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.unsubscribe.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let executors = crate::software_executor::SoftwareExecutors::try_from_process()
            .map_err(map_catalog_error)?;
        let expected = request.expected_generation;
        let message = crate::environment::unsubscribe_instance(
            &mut ctx,
            environment,
            product,
            request.instance.as_deref(),
            request.expected_version.as_deref(),
            &executors,
            |superseded| management_lifecycle::require_expected_generation(expected, superseded),
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.unsubscribe.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Unsubscribe,
            message,
            Some(environment.to_string()),
        ))
    }

    /// `POST /v1/environments/{environment}/deployments/{product}/reconcile`:
    /// record reconciled deployment state as `env reconcile` does (#1201),
    /// without stopping the server.
    pub async fn reconcile_deployment(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        product: &str,
        request: management_lifecycle::ReconcileDeploymentRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "deployment.reconcile")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_reconcile_deployment(
            &request,
            environment,
            product,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = &context.audit_principal();
        self.audit(actor, "deployment.reconcile.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let expected = request.expected_generation;
        let message = crate::environment::reconcile_deployment_fenced(
            &mut ctx,
            environment,
            product,
            request.instance.as_deref(),
            request.deployed.as_deref(),
            |superseded| management_lifecycle::require_expected_generation(expected, superseded),
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(actor, "deployment.reconcile.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Reconcile,
            message,
            Some(environment.to_string()),
        ))
    }

    /// `POST /v1/environments`: register an environment as `env add` does.
    pub async fn register_environment(
        &self,
        credential: &CredentialMaterial,
        request: crate::environment_config::RegisterEnvironmentRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "environment.register")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_community_catalog_host()?;
        management_lifecycle::admit_register_environment(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "environment.register.requested")?;
        let mut ctx = self.application_ctx()?;
        let message = crate::environment_config::register(&mut ctx, &request, actor)
            .await
            .map_err(map_config_error)?;
        self.audit(actor, "environment.register.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Register,
            message,
            Some(request.environment),
        ))
    }

    /// `POST /v1/environments/preview`: admit a branch-pin preview as
    /// `env preview` does.
    pub async fn provision_preview(
        &self,
        credential: &CredentialMaterial,
        request: crate::environment_config::ProvisionPreviewRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "environment.preview")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_community_catalog_host()?;
        management_lifecycle::admit_provision_preview(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let expires_at =
            crate::preview::parse_expires_at(&request.expires_at).map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "environment.preview.requested")?;
        let mut ctx = self.application_ctx()?;
        let message = crate::preview::provision(
            &mut ctx,
            &request.environment,
            request.pin,
            expires_at,
            &request.description,
            crate::now_millis(),
        )
        .await
        .map_err(map_preview_error)?;
        self.audit(actor, "environment.preview.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Preview,
            message,
            Some(request.environment),
        ))
    }

    /// `POST /v1/environments/{environment}/close-preview`: record branch
    /// close as `env close-preview` does.
    pub async fn close_preview(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: crate::environment_config::ClosePreviewRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "environment.close_preview")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_community_catalog_host()?;
        management_lifecycle::admit_close_preview(
            &request,
            environment,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        let actor = &context.audit_principal();
        self.audit(actor, "environment.close_preview.requested")?;
        let mut ctx = self.application_ctx()?;
        let evidence = crate::preview::close_branch(&mut ctx, environment, crate::now_millis())
            .await
            .map_err(map_preview_error)?;
        let status = crate::environment::environment(&mut ctx, environment)
            .await
            .ok()
            .and_then(|object| crate::preview::inspect_from_object(&object).ok().flatten())
            .map(|inspect| inspect.status)
            .unwrap_or_default();
        let message = crate::preview::format_close_message(&evidence, &status);
        self.audit(actor, "environment.close_preview.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::ClosePreview,
            message,
            Some(environment.to_string()),
        ))
    }

    /// Generation-fenced `PUT`/`DELETE` under `/v1/environments/{environment}/`.
    /// `route` is the resource, whether the method is `DELETE`, and the
    /// maintenance window named in the path.
    pub async fn configure_environment(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        route: (
            crate::environment_config::ConfigResource,
            bool,
            Option<&str>,
        ),
        request: crate::environment_config::EnvironmentConfigRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "environment.configure")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_community_catalog_host()?;
        management_lifecycle::admit_environment_config(
            &request,
            environment,
            route,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        // Under the policy only runner certificates admit work, and behind a
        // TLS-terminating proxy none reach this server: every runner would
        // be locked out.
        if matches!(
            request.change,
            crate::environment_config::EnvironmentConfigChange::SetRunnerAttestation { .. }
        ) && !self.runner_certificates_admitted
        {
            return Err(ManagementError::BadRequest(
                "runner attestation needs runner certificates to reach this server: \
                 a runner CA (TENKAI_RUNNER_CA_CERT) and native TLS with TENKAI_TLS_CLIENT_CA; \
                 behind a TLS-terminating proxy it cannot be enabled"
                    .into(),
            ));
        }
        // A wrap for a key the server does not offer would reach no runtime.
        if let crate::environment_config::EnvironmentConfigChange::SetSealedSecret {
            sealed, ..
        } = &request.change
        {
            let recipients = self.sealed_recipient_fingerprints(environment).await?;
            crate::sealed_secret::require_recipients(environment, sealed, &recipients)
                .map_err(|error| ManagementError::BadRequest(error.to_string()))?;
        }
        let actor = &context.audit_principal();
        let action = request.change.action();
        self.audit(actor, &format!("environment.configure.{action}.requested"))?;
        let mut ctx = self.application_ctx()?;
        let expected = request.expected_generation;
        let message = crate::environment_config::apply(
            &mut ctx,
            environment,
            &request.change,
            &request.reason,
            actor,
            |superseded| management_lifecycle::require_expected_generation(expected, superseded),
        )
        .await
        .map_err(map_config_error)?;
        self.audit(actor, &format!("environment.configure.{action}.completed"))?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Configure,
            message,
            Some(environment.to_string()),
        ))
    }

    fn require_fleet_management(
        &self,
        credential: &CredentialMaterial,
        context: &crate::auth_context::AuthenticatedRequestContext,
        operation: &str,
    ) -> Result<(), ManagementError> {
        if self.granted_environment(credential, context).is_some() {
            return Err(ManagementError::Forbidden(format!(
                "environment-scoped credentials cannot call {operation}"
            )));
        }
        Ok(())
    }

    pub async fn inspect_product_criticality(
        &self,
        credential: &CredentialMaterial,
        product: &str,
    ) -> Result<crate::criticality::EffectiveCriticality, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        Self::require_product_grant(&context, product)?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::criticality_store::inspect_product(&mut ctx, product)
            .await
            .map_err(internal)
    }

    pub async fn set_product_criticality(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        request: crate::criticality::SetCriticalityRequest,
    ) -> Result<crate::criticality::EffectiveCriticality, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.criticality.set")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_fleet_management(credential, &context, "product criticality")?;
        Self::require_product_grant(&context, product)?;
        request
            .validate()
            .map_err(|error| ManagementError::BadRequest(error.to_string()))?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.criticality.set.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::criticality_store::set_product(&mut ctx, product, &request)
            .await
            .map_err(map_config_error)?;
        let view = crate::criticality_store::inspect_product(&mut ctx, product)
            .await
            .map_err(internal)?;
        self.audit(actor, "catalog.criticality.set.completed")?;
        Ok(view)
    }

    pub async fn inspect_product_owner(
        &self,
        credential: &CredentialMaterial,
        product: &str,
    ) -> Result<Option<crate::owner::OwnerView>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        Self::require_product_grant(&context, product)?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::owner::require_product(&mut ctx, product)
            .await
            .map_err(map_product_lookup_error)?;
        let owner = crate::owner::product_owner(&mut ctx, product)
            .await
            .map_err(internal)?;
        // Delivery records are readable on community hosts only, as for
        // environment inspect.
        match owner {
            Some(owner) if !self.tenant_mode => {
                let (recent, failing) = self.product_delivery_reads(credential, product).await?;
                Ok(Some(owner.with_reachability(&recent, &failing)))
            }
            owner => Ok(owner),
        }
    }

    /// `GET /v1/products/{product}/webhooks/deliveries`: deliveries a product
    /// endpoint is a source of, in every environment the credential may read
    /// and, for fleet credentials, the host scope, at most 100 of each kind
    /// per scope.
    pub async fn product_webhook_deliveries(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        query: &crate::page::PageQuery,
    ) -> Result<crate::operational_events::WebhookDeliveryPage, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        Self::require_product_grant(&context, product)?;
        self.require_community_catalog_host()?;
        crate::ontology::validate_identifier("product", product)
            .map_err(|error| ManagementError::BadRequest(error.to_string()))?;
        let (limit, after) = delivery_page_query(query)?;
        let scopes = self.product_delivery_scopes(credential).await?;
        let source = crate::deploy_webhook::DeliverySource::Product(product.to_string());
        crate::operational_events::delivery_page(
            &*self.store,
            &scopes.into_iter().collect::<Vec<_>>(),
            after,
            limit,
            |delivery| delivery.sources.contains(&source),
        )
        .map_err(internal)
    }

    /// Scopes a product delivery read covers, following the grants of
    /// `webhook_deliveries`: every environment the credential may read, plus
    /// the host scope for fleet credentials. The environment list has a row
    /// per subscription, so each name is read once.
    async fn product_delivery_scopes(
        &self,
        credential: &CredentialMaterial,
    ) -> Result<std::collections::BTreeSet<String>, ManagementError> {
        let context = self.authenticate(credential)?;
        let mut scopes: std::collections::BTreeSet<String> = self
            .list_environments(credential)
            .await?
            .into_iter()
            .map(|entry| entry.name)
            .filter(|name| {
                self.require_environment_grant(credential, &context, Some(name), "")
                    .is_ok()
            })
            .collect();
        if self
            .require_environment_grant(credential, &context, None, "")
            .is_ok()
        {
            scopes.insert(crate::operational_events::HOST_SCOPE.to_string());
        }
        Ok(scopes)
    }

    /// Recent and failing deliveries attributed to `product`, read per
    /// scope of [`Self::product_delivery_scopes`]. The failing bound is the
    /// highest of any scope, so cut-off rows still make reachability unknown.
    async fn product_delivery_reads(
        &self,
        credential: &CredentialMaterial,
        product: &str,
    ) -> Result<
        (
            Vec<crate::operational_events::WebhookDelivery>,
            crate::operational_events::FailingDeliveries,
        ),
        ManagementError,
    > {
        let source = crate::deploy_webhook::DeliverySource::Product(product.to_string());
        let scopes = self.product_delivery_scopes(credential).await?;
        let mut recent = Vec::new();
        let mut failing = crate::operational_events::FailingDeliveries::default();
        for scope in &scopes {
            let attributed = |delivery: &crate::operational_events::WebhookDelivery| {
                delivery.sources.contains(&source)
            };
            recent.extend(
                crate::operational_events::deliveries(&*self.store, scope, 100)
                    .map_err(internal)?
                    .into_iter()
                    .filter(attributed),
            );
            let scoped = crate::operational_events::failing_deliveries(&*self.store, scope, 128)
                .map_err(internal)?;
            failing
                .deliveries
                .extend(scoped.deliveries.into_iter().filter(attributed));
            failing.hidden_max_attempts =
                failing.hidden_max_attempts.max(scoped.hidden_max_attempts);
        }
        Ok((recent, failing))
    }

    pub async fn set_product_owner(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        request: crate::owner::SetOwnerRequest,
    ) -> Result<crate::owner::OwnerView, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.owner.set")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_fleet_management(credential, &context, "product owner")?;
        Self::require_product_grant(&context, product)?;
        request
            .validate()
            .map_err(|error| ManagementError::BadRequest(error.to_string()))?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.owner.set.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::owner::set_product_owner(&mut ctx, product, &request.contact)
            .await
            .map_err(map_config_error)?;
        let view = crate::owner::product_owner(&mut ctx, product)
            .await
            .map_err(internal)?
            .ok_or_else(|| ManagementError::Internal("product owner vanished after set".into()))?;
        self.audit(actor, "catalog.owner.set.completed")?;
        Ok(view)
    }

    pub async fn clear_product_owner(
        &self,
        credential: &CredentialMaterial,
        product: &str,
    ) -> Result<Option<crate::owner::OwnerView>, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.owner.clear")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_fleet_management(credential, &context, "product owner")?;
        Self::require_product_grant(&context, product)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.owner.clear.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::owner::clear_product_owner(&mut ctx, product)
            .await
            .map_err(map_config_error)?;
        let view = crate::owner::product_owner(&mut ctx, product)
            .await
            .map_err(internal)?;
        self.audit(actor, "catalog.owner.clear.completed")?;
        Ok(view)
    }

    pub async fn list_product_webhooks(
        &self,
        credential: &CredentialMaterial,
        product: &str,
    ) -> Result<Vec<crate::deploy_webhook::WebhookEndpoint>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        Self::require_product_grant(&context, product)?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::owner::list_product_webhooks(&mut ctx, product)
            .await
            .map_err(internal)
    }

    pub async fn set_product_webhook(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        endpoint: crate::deploy_webhook::WebhookEndpoint,
    ) -> Result<String, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.webhooks.set")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_fleet_management(credential, &context, "product webhooks")?;
        Self::require_product_grant(&context, product)?;
        endpoint
            .validate()
            .map_err(|error| ManagementError::BadRequest(error.to_string()))?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.webhooks.set.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let message = crate::owner::set_product_webhook(&mut ctx, product, endpoint)
            .await
            .map_err(map_config_error)?;
        self.audit(actor, "catalog.webhooks.set.completed")?;
        Ok(message)
    }

    pub async fn clear_product_webhooks(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        url: Option<&str>,
    ) -> Result<String, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.webhooks.clear")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_fleet_management(credential, &context, "product webhooks")?;
        Self::require_product_grant(&context, product)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.webhooks.clear.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let message = crate::owner::clear_product_webhooks(&mut ctx, product, url)
            .await
            .map_err(map_config_error)?;
        self.audit(actor, "catalog.webhooks.clear.completed")?;
        Ok(message)
    }

    pub async fn clear_product_criticality(
        &self,
        credential: &CredentialMaterial,
        product: &str,
    ) -> Result<crate::criticality::EffectiveCriticality, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.criticality.clear")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_fleet_management(credential, &context, "product criticality")?;
        Self::require_product_grant(&context, product)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.criticality.clear.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::criticality_store::clear_product(&mut ctx, product)
            .await
            .map_err(map_config_error)?;
        let view = crate::criticality_store::inspect_product(&mut ctx, product)
            .await
            .map_err(internal)?;
        self.audit(actor, "catalog.criticality.clear.completed")?;
        Ok(view)
    }

    /// Verify and apply a derived-criticality envelope from its received
    /// bytes. The signature is checked before the statement is read, then
    /// product assignments are checked against the caller's grants.
    pub async fn import_derived_criticality(
        &self,
        credential: &CredentialMaterial,
        envelope: &[u8],
    ) -> Result<crate::criticality::DerivedImportResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.criticality.derived")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_fleet_management(credential, &context, "derived criticality import")?;
        let envelope = crate::criticality::parse_envelope(envelope)
            .map_err(|error| ManagementError::BadRequest(format!("{error:#}")))?;
        let roots = crate::criticality_store::configured_trust_roots()
            .map_err(|error| ManagementError::BadRequest(error.to_string()))?
            .ok_or_else(|| {
                ManagementError::BadRequest(format!(
                    "{} is not set",
                    crate::criticality::CRITICALITY_TRUST_ROOTS_ENV
                ))
            })?;
        self.import_derived_with(&context, &envelope, &roots).await
    }

    async fn import_derived_with(
        &self,
        context: &AuthenticatedRequestContext,
        envelope: &crate::criticality::ReceivedEnvelope,
        roots: &crate::release_signing::TrustRoots,
    ) -> Result<crate::criticality::DerivedImportResult, ManagementError> {
        let verified = crate::criticality_store::verify_envelope(envelope, roots)
            .map_err(|error| ManagementError::BadRequest(format!("{error:#}")))?;
        for assignment in &verified.statement.assignments {
            if assignment.kind == crate::criticality::CriticalityTargetKind::Product {
                Self::require_product_grant(context, &assignment.name)?;
            }
        }
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.criticality.derived.requested")?;
        let mut ctx = self.catalog_ctx(context)?;
        let applied =
            crate::criticality_store::apply_verified(&mut ctx, &verified, crate::now_millis())
                .await
                .map_err(map_config_error)?;
        self.audit(actor, "catalog.criticality.derived.completed")?;
        Ok(crate::criticality::DerivedImportResult { applied })
    }

    pub async fn environment_hold(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
    ) -> Result<crate::delivery_hold::DeliveryHoldView, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, Some(environment), "delivery hold")?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::delivery_hold::view(
            &mut ctx,
            &crate::delivery_hold::HoldScope::environment(environment),
        )
        .await
        .map_err(map_catalog_error)
    }

    pub async fn set_environment_hold(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: DeliveryHoldRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        self.mutate_environment_hold(
            credential,
            environment,
            request,
            ManagementLifecycleOperation::Hold,
        )
        .await
    }

    pub async fn release_environment_hold(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: DeliveryHoldRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        self.mutate_environment_hold(
            credential,
            environment,
            request,
            ManagementLifecycleOperation::Release,
        )
        .await
    }

    /// Resolve `selector` over the environments the credential can see, now:
    /// the canonical selector and each matching environment name once.
    async fn resolve_selector(
        &self,
        credential: &CredentialMaterial,
        selector: &str,
    ) -> Result<crate::delivery_hold::HoldSelector, ManagementError> {
        let source = crate::labels::parse_selector(selector)?
            .source()
            .to_string();
        // The list has a row per environment and subscription; keep names once.
        let environments: Vec<String> = self
            .list_environments_matching(credential, &source)
            .await?
            .into_iter()
            .map(|entry| entry.name)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok(crate::delivery_hold::HoldSelector {
            selector: source,
            environments,
        })
    }

    /// Resolve the selector a hold is placed by. Refuses when `environment`
    /// does not match now.
    async fn hold_selector(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        selector: &str,
    ) -> Result<crate::delivery_hold::HoldSelector, ManagementError> {
        let resolved = self.resolve_selector(credential, selector).await?;
        if !resolved.environments.iter().any(|name| name == environment) {
            return Err(ManagementError::Conflict(format!(
                "environment {environment} does not match selector {}",
                resolved.selector
            )));
        }
        Ok(resolved)
    }

    /// `POST /v1/canaries`: resolve and validate every environment before
    /// writing, then designate each under its own apply lease. A failed
    /// write leaves earlier ones in place; repeating the request finishes it.
    pub async fn designate_canaries(
        &self,
        credential: &CredentialMaterial,
        request: crate::canary::CanaryDesignationRequest,
    ) -> Result<crate::canary::CanaryDesignationResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "canary.designation.set")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        self.require_fleet_management(credential, &context, "canary designation")?;
        self.require_community_catalog_host()?;
        let (environments, selector) = match (request.selector.as_deref(), request.environments) {
            (Some(selector), names) if names.is_empty() => {
                let resolved = self.resolve_selector(credential, selector).await?;
                if resolved.environments.is_empty() {
                    return Err(ManagementError::Conflict(format!(
                        "selector {} matches no environment",
                        resolved.selector
                    )));
                }
                (resolved.environments.clone(), Some(resolved))
            }
            (None, names) if !names.is_empty() => {
                let visible: std::collections::BTreeSet<String> = self
                    .list_environments(credential)
                    .await?
                    .into_iter()
                    .map(|entry| entry.name)
                    .collect();
                let names: std::collections::BTreeSet<String> = names.into_iter().collect();
                for name in &names {
                    crate::ontology::validate_identifier("environment", name)
                        .map_err(|error| ManagementError::BadRequest(error.to_string()))?;
                    if !visible.contains(name) {
                        return Err(ManagementError::NotFound(format!(
                            "environment {name} is not registered"
                        )));
                    }
                }
                (names.into_iter().collect(), None)
            }
            _ => {
                return Err(ManagementError::BadRequest(
                    "give exactly one of selector or environments".into(),
                ));
            }
        };
        let actor = &context.audit_principal();
        self.audit(actor, "canary.designation.set.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        // The selector is provenance of a designation; clearing keeps none.
        let recorded = selector.as_ref().filter(|_| request.designated);
        for environment in &environments {
            crate::canary::set_designated_by(
                &mut ctx,
                &context,
                environment,
                request.designated,
                recorded,
            )
            .await
            .map_err(map_catalog_error)?;
        }
        self.audit(actor, "canary.designation.set.completed")?;
        Ok(crate::canary::CanaryDesignationResult {
            designated: request.designated,
            environments,
            selector: recorded.cloned(),
        })
    }

    /// `GET /v1/canaries`: designated canary environments the credential can
    /// read, with who designated each, when, and by which selector.
    pub async fn canary_designations(
        &self,
        credential: &CredentialMaterial,
    ) -> Result<Vec<crate::canary::CanaryDesignation>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_community_catalog_host()?;
        let mut ctx = self.catalog_ctx(&context)?;
        let mut designations = crate::canary::designations(&mut ctx)
            .await
            .map_err(internal)?;
        designations.retain(|designation| {
            self.require_environment_grant(credential, &context, Some(&designation.environment), "")
                .is_ok()
        });
        Ok(designations)
    }

    async fn mutate_environment_hold(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: DeliveryHoldRequest,
        operation: ManagementLifecycleOperation,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, &format!("delivery.hold.{}", operation.as_str()))?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_delivery_hold(
            &request,
            environment,
            operation,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        // Resolve before the generation fence, so a label change that
        // bumped the generation before this check refuses as stale. The
        // record is provenance of this resolution, not a lease-held fence:
        // a hold must still land while an apply holds the lease.
        let selector = match request.selector.as_deref() {
            Some(selector) => Some(
                self.hold_selector(credential, environment, selector)
                    .await?,
            ),
            None => None,
        };
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = &context.audit_principal();
        let verb = operation.as_str();
        self.audit(actor, &format!("delivery.hold.{verb}.requested"))?;
        let mut ctx = self.catalog_ctx(&context)?;
        let scope = crate::delivery_hold::HoldScope::environment(environment);
        let hold = match operation {
            ManagementLifecycleOperation::Hold => {
                crate::delivery_hold::set_by(
                    &mut ctx,
                    &scope,
                    request.reason.as_deref().unwrap_or(""),
                    actor,
                    selector,
                )
                .await
            }
            ManagementLifecycleOperation::Release => {
                crate::delivery_hold::clear(&mut ctx, &scope, actor).await
            }
            _ => {
                return Err(ManagementError::Internal(
                    "unsupported delivery hold operation".into(),
                ));
            }
        }
        .map_err(map_catalog_error)?;
        self.audit(actor, &format!("delivery.hold.{verb}.completed"))?;
        self.record_change(
            &context,
            match operation {
                ManagementLifecycleOperation::Hold => {
                    crate::change_stream::ChangeEventKind::HoldSet
                }
                _ => crate::change_stream::ChangeEventKind::HoldReleased,
            },
            environment,
            Some(environment),
        )?;
        let message = match operation {
            ManagementLifecycleOperation::Hold => format!(
                "held {environment} at {} by {}: {}",
                hold.held_at, hold.actor, hold.reason
            ),
            _ => format!("cleared {environment} hold: {}", hold.reason),
        };
        Ok(ManagementLifecycleResult::new(
            operation,
            message,
            Some(environment.to_string()),
        ))
    }

    pub async fn schedule_environment_freeze(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: DeliveryFreezeRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        self.mutate_environment_freeze(
            credential,
            environment,
            request,
            ManagementLifecycleOperation::HoldSchedule,
        )
        .await
    }

    pub async fn cancel_environment_freeze(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: DeliveryFreezeRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        self.mutate_environment_freeze(
            credential,
            environment,
            request,
            ManagementLifecycleOperation::HoldCancel,
        )
        .await
    }

    async fn mutate_environment_freeze(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: DeliveryFreezeRequest,
        operation: ManagementLifecycleOperation,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, &format!("delivery.hold.{}", operation.as_str()))?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_delivery_freeze(
            &request,
            environment,
            operation,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = &context.audit_principal();
        let verb = operation.as_str();
        self.audit(actor, &format!("delivery.hold.{verb}.requested"))?;
        let mut ctx = self.catalog_ctx(&context)?;
        let freeze = match operation {
            ManagementLifecycleOperation::HoldSchedule => {
                let from_ms = match request.from.as_deref() {
                    Some(from) => crate::delivery_hold::parse_freeze_instant("--from", from)
                        .map_err(map_catalog_error)?,
                    None => crate::now_millis(),
                };
                let until = request.until.as_deref().unwrap_or("");
                let until_ms = crate::delivery_hold::parse_freeze_instant("--until", until)
                    .map_err(map_catalog_error)?;
                crate::delivery_hold::schedule_freeze(
                    &mut ctx,
                    environment,
                    &request.name,
                    from_ms,
                    until_ms,
                    request.reason.as_deref().unwrap_or(""),
                    actor,
                )
                .await
            }
            ManagementLifecycleOperation::HoldCancel => {
                crate::delivery_hold::cancel_freeze(&mut ctx, environment, &request.name, actor)
                    .await
            }
            _ => {
                return Err(ManagementError::Internal(
                    "unsupported delivery freeze operation".into(),
                ));
            }
        }
        .map_err(map_catalog_error)?;
        self.audit(actor, &format!("delivery.hold.{verb}.completed"))?;
        self.record_change(
            &context,
            match operation {
                ManagementLifecycleOperation::HoldSchedule => {
                    crate::change_stream::ChangeEventKind::HoldSet
                }
                _ => crate::change_stream::ChangeEventKind::HoldReleased,
            },
            environment,
            Some(environment),
        )?;
        let message = match operation {
            ManagementLifecycleOperation::HoldSchedule => format!(
                "scheduled freeze {} on {environment} from {} until {} by {}: {}",
                freeze.name,
                crate::delivery_hold::format_freeze_instant(freeze.from_ms),
                crate::delivery_hold::format_freeze_instant(freeze.until_ms),
                freeze.actor,
                freeze.reason
            ),
            _ => format!(
                "cancelled freeze {} on {environment}: {}",
                freeze.name, freeze.reason
            ),
        };
        Ok(ManagementLifecycleResult::new(
            operation,
            message,
            Some(environment.to_string()),
        ))
    }

    pub async fn set_environment_failure_threshold(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: DeliveryFailureThresholdRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        self.mutate_environment_failure_threshold(
            credential,
            environment,
            request,
            ManagementLifecycleOperation::HoldThreshold,
        )
        .await
    }

    pub async fn clear_environment_failure_threshold(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: DeliveryFailureThresholdRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        self.mutate_environment_failure_threshold(
            credential,
            environment,
            request,
            ManagementLifecycleOperation::HoldThresholdClear,
        )
        .await
    }

    async fn mutate_environment_failure_threshold(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: DeliveryFailureThresholdRequest,
        operation: ManagementLifecycleOperation,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, &format!("delivery.hold.{}", operation.as_str()))?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_delivery_failure_threshold(
            &request,
            environment,
            operation,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = &context.audit_principal();
        let verb = operation.as_str();
        self.audit(actor, &format!("delivery.hold.{verb}.requested"))?;
        let mut ctx = self.catalog_ctx(&context)?;
        let message = match operation {
            ManagementLifecycleOperation::HoldThreshold => {
                let count = request.count.unwrap_or(0);
                let window = request.window.as_deref().unwrap_or("");
                let window_ms = crate::delivery_hold::parse_failure_window(window)
                    .map_err(map_catalog_error)?;
                let threshold = crate::delivery_hold::set_failure_threshold(
                    &mut ctx,
                    environment,
                    count,
                    window_ms,
                    actor,
                )
                .await
                .map_err(map_catalog_error)?;
                format!(
                    "threshold on {environment}: more than {} failed targets in {}ms",
                    threshold.count, threshold.window_ms
                )
            }
            ManagementLifecycleOperation::HoldThresholdClear => {
                crate::delivery_hold::clear_failure_threshold(&mut ctx, environment, actor)
                    .await
                    .map_err(map_catalog_error)?;
                format!("cleared failure threshold on {environment}")
            }
            _ => {
                return Err(ManagementError::Internal(
                    "unsupported delivery failure threshold operation".into(),
                ));
            }
        };
        self.audit(actor, &format!("delivery.hold.{verb}.completed"))?;
        Ok(ManagementLifecycleResult::new(
            operation,
            message,
            Some(environment.to_string()),
        ))
    }

    pub async fn channel_hold(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
    ) -> Result<crate::delivery_hold::DeliveryHoldView, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, None, "channel hold")?;
        Self::require_channel_binding(&context, channel)?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::delivery_hold::view(
            &mut ctx,
            &crate::delivery_hold::HoldScope::channel(product, channel),
        )
        .await
        .map_err(map_catalog_error)
    }

    pub async fn set_channel_hold(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
        request: ChannelHoldRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        self.mutate_channel_hold(
            credential,
            product,
            channel,
            request,
            ManagementLifecycleOperation::ChannelHold,
        )
        .await
    }

    pub async fn release_channel_hold(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
        request: ChannelHoldRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        self.mutate_channel_hold(
            credential,
            product,
            channel,
            request,
            ManagementLifecycleOperation::ChannelRelease,
        )
        .await
    }

    /// Remove `product`'s head from `channel`: the channel stops delivering
    /// it, installed instances stay until their environments unsubscribe.
    /// A channel without a head succeeds too. Every success appends a
    /// change event, like promote, so a retry after a crash between the
    /// head write and the event still delivers it (at least once).
    pub async fn remove_channel_head(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
        request: ChannelRemoveRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.channel_remove")?;
        Self::require_capability(&context, DeliveryCapability::Publish)?;
        Self::require_channel_binding(&context, channel)?;
        Self::require_product_grant(&context, product)?;
        management_lifecycle::admit_channel_remove(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.channel_remove.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let removed = crate::catalog::remove_channel_head(
            &mut ctx,
            &context,
            product,
            channel,
            request.expected_head.as_deref(),
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.channel_remove.completed")?;
        let resource = format!("{product}/{channel}");
        self.record_change(
            &context,
            crate::change_stream::ChangeEventKind::ChannelHeadRemoved,
            &resource,
            None,
        )?;
        let message = match &removed {
            Some(head) => format!("removed {head} from channel {resource}"),
            None => format!("channel {resource} has no head"),
        };
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::ChannelRemove,
            message,
            Some(resource),
        ))
    }

    pub async fn configure_channel_pace(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
        request: ChannelConfigureRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.channel_configure")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        Self::require_channel_binding(&context, channel)?;
        Self::require_product_grant(&context, product)?;
        management_lifecycle::admit_channel_configure(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.channel_configure.requested")?;
        let pace =
            crate::upgrade_pace::parse_pace(&request.upgrade_pace).map_err(map_catalog_error)?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::upgrade_pace::configure(&mut ctx, product, channel, pace)
            .await
            .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.channel_configure.completed")?;
        let resource = format!("{product}/{channel}");
        let message = match pace {
            Some(ms) => format!("upgrade pace {ms}ms for {resource}"),
            None => format!("upgrade pace off for {resource}"),
        };
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::ChannelConfigure,
            message,
            Some(resource),
        ))
    }

    pub async fn channel_promotion_policy(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
    ) -> Result<crate::channel_promotion::ChannelPromotionPolicyView, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, None, "channel promotion policy")?;
        Self::require_channel_binding(&context, channel)?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::channel_promotion::view(&mut ctx, product, channel)
            .await
            .map_err(map_catalog_error)
    }

    /// Upgrade pacing progress on the channel head (#1276). Read-only, like
    /// the promotion policy view.
    pub async fn channel_pace_progress(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
    ) -> Result<crate::upgrade_pace::PaceProgress, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        self.require_environment_grant(credential, &context, None, "channel upgrade pace")?;
        Self::require_channel_binding(&context, channel)?;
        Self::require_product_grant(&context, product)?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::upgrade_pace::progress(&mut ctx, product, channel, crate::now_millis())
            .await
            .map_err(map_catalog_error)
    }

    /// Replace the recall rule of the channel's active promotion policy,
    /// fenced by the policy version in `expected_generation`.
    pub async fn set_channel_recall_rule(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
        request: ChannelRecallRuleRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.channel_policy_configure")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        Self::require_channel_binding(&context, channel)?;
        Self::require_product_grant(&context, product)?;
        management_lifecycle::admit_channel_recall_rule(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "catalog.channel_policy_configure.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let active = crate::channel_promotion::set_recall_rule(
            &mut ctx,
            &context,
            product,
            channel,
            request.expected_generation,
            crate::channel_promotion::ChannelRecallRule {
                soak_duration_ms: request.soak_duration_ms,
                failing_max_share: request.failing_max_share,
                failing_max_instances: request.failing_max_instances,
                recall_on_failing: request.recall_on_failing,
            },
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(actor, "catalog.channel_policy_configure.completed")?;
        let resource = format!("{product}/{channel}");
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::ChannelConfigure,
            format!(
                "channel promotion policy {} recall rule set for {resource}",
                active.id()
            ),
            Some(resource),
        ))
    }

    pub async fn pause_channel_policy(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
        request: ChannelPolicyPauseRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        self.set_channel_policy_paused(
            credential,
            product,
            channel,
            request,
            ManagementLifecycleOperation::ChannelPolicyPause,
            true,
        )
        .await
    }

    pub async fn resume_channel_policy(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
        request: ChannelPolicyPauseRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        self.set_channel_policy_paused(
            credential,
            product,
            channel,
            request,
            ManagementLifecycleOperation::ChannelPolicyResume,
            false,
        )
        .await
    }

    async fn set_channel_policy_paused(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
        request: ChannelPolicyPauseRequest,
        operation: ManagementLifecycleOperation,
        paused: bool,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let verb = if paused { "pause" } else { "resume" };
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, &format!("catalog.channel_policy_{verb}"))?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        Self::require_channel_binding(&context, channel)?;
        Self::require_product_grant(&context, product)?;
        management_lifecycle::admit_channel_policy_pause(
            &request,
            operation,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, &format!("catalog.channel_policy_{verb}.requested"))?;
        let mut ctx = self.catalog_ctx(&context)?;
        let active =
            crate::channel_promotion::set_paused(&mut ctx, &context, product, channel, paused)
                .await
                .map_err(map_catalog_error)?;
        self.audit(actor, &format!("catalog.channel_policy_{verb}.completed"))?;
        let resource = format!("{product}/{channel}");
        let message = format!(
            "channel promotion policy {} {} for {resource}",
            active.id(),
            if active.paused { "paused" } else { "resumed" }
        );
        Ok(ManagementLifecycleResult::new(
            operation,
            message,
            Some(resource),
        ))
    }

    pub async fn admit_channel_instance(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
        request: ChannelAdmitRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.channel_admit")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        Self::require_channel_binding(&context, channel)?;
        Self::require_product_grant(&context, product)?;
        management_lifecycle::admit_channel_admit(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, &request.environment)
            .await?;
        let actor = context.audit_principal();
        self.audit(&actor, "catalog.channel_admit.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let event = crate::upgrade_pace::admit_early(
            &mut ctx,
            product,
            channel,
            &request.environment,
            &request.instance,
            &request.reason,
            &actor,
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(&actor, "catalog.channel_admit.completed")?;
        let resource = format!(
            "{product}/{channel}:{}:{}",
            request.environment, request.instance
        );
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::ChannelAdmit,
            format!(
                "admitted {}/{} onto {product}/{channel} by {}: {}",
                request.environment, request.instance, event.actor, event.reason
            ),
            Some(resource),
        ))
    }

    pub async fn set_exposure_waiver(
        &self,
        credential: &CredentialMaterial,
        request: ExposureWaiverRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.waiver_set")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_exposure_waiver(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let scope =
            crate::exposure::WaiverScopeKind::parse(&request.scope).map_err(map_catalog_error)?;
        Self::require_waiver_product_grant(
            &context,
            scope,
            request.product.as_deref(),
            request.release_id.as_deref(),
        )?;
        let actor = context.audit_principal();
        self.audit(&actor, "catalog.waiver_set.requested")?;
        let now_ms = crate::now_millis();
        let waiver = crate::exposure::ExposureWaiver {
            advisory_id: request.advisory_id.clone(),
            scope,
            release_id: request.release_id.clone(),
            product: request.product.clone(),
            component: request.component.clone(),
            category: crate::exposure::WaiverCategory::parse(&request.category)
                .map_err(map_catalog_error)?,
            reason: request.reason.clone(),
            actor: actor.clone(),
            expires_at: crate::exposure::parse_expiry(&request.expires, now_ms)
                .map_err(map_catalog_error)?,
        };
        let mut ctx = self.catalog_ctx(&context)?;
        crate::exposure::set_waiver(&mut ctx, waiver, now_ms)
            .await
            .map_err(map_catalog_error)?;
        self.audit(&actor, "catalog.waiver_set.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::WaiverSet,
            format!(
                "waived {} at {} until {}",
                request.advisory_id, request.scope, request.expires
            ),
            Some(request.advisory_id),
        ))
    }

    pub async fn clear_exposure_waiver(
        &self,
        credential: &CredentialMaterial,
        request: ExposureWaiverClearRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.waiver_clear")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_exposure_waiver_clear(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let scope =
            crate::exposure::WaiverScopeKind::parse(&request.scope).map_err(map_catalog_error)?;
        Self::require_waiver_product_grant(
            &context,
            scope,
            request.product.as_deref(),
            request.release_id.as_deref(),
        )?;
        let actor = context.audit_principal();
        self.audit(&actor, "catalog.waiver_clear.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::exposure::clear_waiver(
            &mut ctx,
            crate::exposure::ExposureWaiver {
                advisory_id: request.advisory_id.clone(),
                scope,
                release_id: request.release_id.clone(),
                product: request.product.clone(),
                component: request.component.clone(),
                category: crate::exposure::WaiverCategory::FalsePositive,
                reason: request.reason.clone(),
                actor: actor.clone(),
                expires_at: crate::now_millis().saturating_add(1),
            },
            crate::now_millis(),
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(&actor, "catalog.waiver_clear.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::WaiverClear,
            format!(
                "cleared {} waiver for {}",
                request.scope, request.advisory_id
            ),
            Some(request.advisory_id),
        ))
    }

    pub async fn configure_environment_exposure_grace(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: ExposureGraceRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "delivery.exposure_grace")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_exposure_grace(
            &request,
            environment,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = context.audit_principal();
        self.audit(&actor, "delivery.exposure_grace.requested")?;
        let grace = crate::exposure::parse_grace(&request.grace).map_err(map_catalog_error)?;
        let mut ctx = self.catalog_ctx(&context)?;
        let expected = request.expected_generation;
        crate::exposure::configure_environment_grace(&mut ctx, environment, grace, |superseded| {
            management_lifecycle::require_expected_generation(expected, superseded)
        })
        .await
        .map_err(map_catalog_error)?;
        self.audit(&actor, "delivery.exposure_grace.completed")?;
        let message = match grace {
            Some(ms) => format!("exposure grace {ms}ms for {environment}"),
            None => format!("exposure grace off for {environment}"),
        };
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::ExposureGrace,
            message,
            Some(environment.to_string()),
        ))
    }

    pub async fn set_release_label(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        version: &str,
        request: ReleaseLabelRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.release_label_set")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        Self::require_product_grant(&context, product)?;
        management_lifecycle::admit_release_label(
            &request,
            ManagementLifecycleOperation::ReleaseLabelSet,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let value = request.value.as_deref().ok_or_else(|| {
            ManagementError::BadRequest("release label set requires value".into())
        })?;
        let actor = context.audit_principal();
        self.audit(&actor, "catalog.release_label_set.requested")?;
        let spec = format!("{product}@{version}");
        let mut ctx = self.catalog_ctx(&context)?;
        let message = crate::labels::set_release(
            &mut ctx,
            &spec,
            &request.key,
            value,
            &actor,
            &request.reason,
        )
        .await
        .map_err(map_catalog_error)?;
        self.audit(&actor, "catalog.release_label_set.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::ReleaseLabelSet,
            message,
            Some(spec),
        ))
    }

    pub async fn clear_release_label(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        version: &str,
        request: ReleaseLabelRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.release_label_clear")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        Self::require_product_grant(&context, product)?;
        management_lifecycle::admit_release_label(
            &request,
            ManagementLifecycleOperation::ReleaseLabelClear,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = context.audit_principal();
        self.audit(&actor, "catalog.release_label_clear.requested")?;
        let spec = format!("{product}@{version}");
        let mut ctx = self.catalog_ctx(&context)?;
        let message =
            crate::labels::clear_release(&mut ctx, &spec, &request.key, &actor, &request.reason)
                .await
                .map_err(map_catalog_error)?;
        self.audit(&actor, "catalog.release_label_clear.completed")?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::ReleaseLabelClear,
            message,
            Some(spec),
        ))
    }

    /// `GET /v1/releases/{product}/{version}/verification`: the evidence
    /// recorded when the release was published.
    pub async fn inspect_release(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        version: &str,
    ) -> Result<crate::catalog::ReleaseVerificationView, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        Self::require_product_grant(&context, product)?;
        let spec = format!("{product}@{version}");
        let mut ctx = self.catalog_ctx(&context)?;
        crate::catalog::inspect_release(&mut ctx, &spec)
            .await
            .map_err(map_catalog_error)
    }

    pub async fn list_release_labels(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        version: &str,
    ) -> Result<std::collections::BTreeMap<String, crate::labels::LabelView>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        Self::require_product_grant(&context, product)?;
        let spec = format!("{product}@{version}");
        let mut ctx = self.catalog_ctx(&context)?;
        crate::labels::list_release(&mut ctx, &spec)
            .await
            .map_err(map_catalog_error)
    }

    /// `GET /v1/releases/{product}/{version}/labels/history`: recorded label
    /// changes, oldest first.
    pub async fn release_label_history(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        version: &str,
    ) -> Result<Vec<crate::labels::LabelChange>, ManagementError> {
        let context = self.authenticate(credential)?;
        Self::require_capability(&context, DeliveryCapability::Read)?;
        Self::require_product_grant(&context, product)?;
        let spec = format!("{product}@{version}");
        let mut ctx = self.catalog_ctx(&context)?;
        crate::labels::release_history(&mut ctx, &spec)
            .await
            .map_err(map_catalog_error)
    }

    pub async fn configure_channel_exposure_grace(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
        request: ChannelExposureGraceRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "catalog.channel_exposure_grace")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        Self::require_channel_binding(&context, channel)?;
        Self::require_product_grant(&context, product)?;
        management_lifecycle::admit_channel_exposure_grace(
            &request,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = context.audit_principal();
        self.audit(&actor, "catalog.channel_exposure_grace.requested")?;
        let grace = crate::exposure::parse_grace(&request.grace).map_err(map_catalog_error)?;
        let mut ctx = self.catalog_ctx(&context)?;
        crate::exposure::configure_channel_grace(&mut ctx, product, channel, grace)
            .await
            .map_err(map_catalog_error)?;
        self.audit(&actor, "catalog.channel_exposure_grace.completed")?;
        let resource = format!("{product}/{channel}");
        let message = match grace {
            Some(ms) => format!("exposure grace {ms}ms for {resource}"),
            None => format!("exposure grace off for {resource}"),
        };
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::ChannelExposureGrace,
            message,
            Some(resource),
        ))
    }

    async fn mutate_channel_hold(
        &self,
        credential: &CredentialMaterial,
        product: &str,
        channel: &str,
        request: ChannelHoldRequest,
        operation: ManagementLifecycleOperation,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, &format!("delivery.hold.{}", operation.as_str()))?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        Self::require_channel_binding(&context, channel)?;
        management_lifecycle::admit_channel_hold(
            &request,
            operation,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        let verb = operation.as_str();
        self.audit(actor, &format!("delivery.hold.{verb}.requested"))?;
        let mut ctx = self.catalog_ctx(&context)?;
        let scope = crate::delivery_hold::HoldScope::channel(product, channel);
        let hold = match operation {
            ManagementLifecycleOperation::ChannelHold => {
                crate::delivery_hold::set(
                    &mut ctx,
                    &scope,
                    request.reason.as_deref().unwrap_or(""),
                    actor,
                )
                .await
            }
            ManagementLifecycleOperation::ChannelRelease => {
                crate::delivery_hold::clear(&mut ctx, &scope, actor).await
            }
            _ => {
                return Err(ManagementError::Internal(
                    "unsupported delivery hold operation".into(),
                ));
            }
        }
        .map_err(map_catalog_error)?;
        self.audit(actor, &format!("delivery.hold.{verb}.completed"))?;
        let label = scope.key();
        self.record_change(
            &context,
            match operation {
                ManagementLifecycleOperation::ChannelHold => {
                    crate::change_stream::ChangeEventKind::HoldSet
                }
                _ => crate::change_stream::ChangeEventKind::HoldReleased,
            },
            &label,
            None,
        )?;
        let message = match operation {
            ManagementLifecycleOperation::ChannelHold => format!(
                "held {label} at {} by {}: {}",
                hold.held_at, hold.actor, hold.reason
            ),
            _ => format!("cleared {label} hold: {}", hold.reason),
        };
        Ok(ManagementLifecycleResult::new(
            operation,
            message,
            Some(label),
        ))
    }

    pub async fn retry_failed_target(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        product: &str,
        request: RetryFailedTargetRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "target.retry")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_retry_failed_target(
            &request,
            environment,
            product,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = &context.audit_principal();
        self.audit(actor, "delivery.failed_target.retry.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let env_obj = crate::environment::environment(&mut ctx, environment)
            .await
            .map_err(map_catalog_error)?;
        let Some(release) =
            crate::environment::held_failed_target_release(&env_obj.properties, product)
        else {
            return Err(ManagementError::Conflict(format!(
                "environment {environment} has no held failed target for {product}"
            )));
        };
        let release = release.to_string();
        let reason = request.reason.as_deref().unwrap_or("");
        let stored = crate::plan::create_for_held_target(&mut ctx, environment, product, &release)
            .await
            .map_err(map_plan_lifecycle_error)?;
        crate::delivery_hold::record_retry(&mut ctx, environment, reason, actor)
            .await
            .map_err(map_catalog_error)?;
        self.audit(actor, "delivery.failed_target.retry.completed")?;
        self.record_change(
            &context,
            crate::change_stream::ChangeEventKind::TargetRetried,
            product,
            Some(environment),
        )?;
        let digest = format!(
            "sha256:{}",
            stored
                .executable_digest()
                .map_err(map_plan_lifecycle_error)?
        );
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Retry,
            format!(
                "planned retry of {product} ({release}) with {} step(s) for {environment}",
                stored.steps.len()
            ),
            Some(stored.id),
        )
        .with_digest(digest))
    }

    pub async fn plan_environment(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: PlanRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.admit_agent_plan(&context, "plan")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_plan(
            &request,
            environment,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = &context.audit_principal();
        self.audit(actor, "plan.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        // An agent gets the reconciler's own plan: held failed targets stay
        // held, so the plan authorizes nothing the reconciler would not run.
        let stored = if context.acting_agent().is_some() {
            crate::plan::create_holding_failed_targets(&mut ctx, environment).await
        } else if let Some(reason) = request.recalled_upgrade_reason.as_deref() {
            crate::plan::create_with_recalled_upgrade(&mut ctx, environment, reason).await
        } else {
            crate::plan::create(&mut ctx, environment).await
        }
        .map_err(map_plan_lifecycle_error)?;
        self.audit(actor, "plan.completed")?;
        self.record_change(
            &context,
            crate::change_stream::ChangeEventKind::PlanCreated,
            &stored.id,
            Some(environment),
        )?;
        let digest = format!(
            "sha256:{}",
            stored
                .executable_digest()
                .map_err(map_plan_lifecycle_error)?
        );
        let message = if stored.steps.is_empty() {
            format!("{environment} is up to date")
        } else {
            format!("planned {} step(s) for {environment}", stored.steps.len())
        };
        let message = match &stored.credential_runway {
            Some(runway) => format!("{message}; {}", runway.summary()),
            None => message,
        };
        let unverifiable = stored
            .artifact_availability
            .iter()
            .filter(|result| result.state == crate::plan::ArtifactState::Unverifiable)
            .count();
        let message = if unverifiable == 0 {
            message
        } else {
            format!("{message}; {unverifiable} artifact digest(s) unverifiable at planning")
        };
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Plan,
            message,
            Some(stored.id),
        )
        .with_digest(digest))
    }

    pub async fn approve_plan(
        &self,
        credential: &CredentialMaterial,
        plan_id: &str,
        request: ApproveRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "plan.approve")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        crate::clock_guard::require_trusted_time("plan approval")
            .map_err(|error| ManagementError::Unavailable(error.to_string()))?;
        management_lifecycle::admit_approve(
            &request,
            plan_id,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, &request.environment)
            .await?;
        self.require_current_generation(
            &context,
            &request.environment,
            request.expected_generation,
        )
        .await?;
        let files = management_lifecycle::RemoteApprovalFiles::materialize(
            &request.approval,
            &request.trust_roots,
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "plan.approve.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let stored = crate::plan::load(&mut ctx, plan_id)
            .await
            .map_err(map_plan_lifecycle_error)?;
        if stored.environment != request.environment {
            return Err(ManagementError::BadRequest(format!(
                "approve environment {} does not match plan {}",
                request.environment, stored.environment
            )));
        }
        let now = crate::now_millis();
        let envelope = crate::plan_approval::load_envelopes(&files.approval)
            .map_err(map_plan_lifecycle_error)?
            .into_iter()
            .next()
            .ok_or_else(|| ManagementError::BadRequest("missing approval evidence".into()))?;
        let roots = crate::plan_approval::TrustRoots::load(
            &files.trust_roots,
            crate::signature_verification::TrustRootKind::PlanApproval,
        )
        .map_err(map_plan_lifecycle_error)?;
        crate::plan_approval::collect_envelope(&mut ctx, &stored, &envelope, &roots, now)
            .await
            .map_err(map_plan_lifecycle_error)?;
        let skip_gates = envelope.statement.skip_gates;
        let view = crate::plan_approval::approvals_view(
            &mut ctx,
            &stored,
            Some(&roots),
            now,
            skip_gates,
            Some(context.principal_id()),
        )
        .await
        .map_err(map_plan_lifecycle_error)?;
        let evidence = if view.missing == 0 {
            let evidence = crate::plan_approval::verify_for_execution_named(
                &mut ctx,
                &stored,
                &files.approval,
                &files.trust_roots,
                now,
                skip_gates,
                Some(context.principal_id()),
            )
            .await
            .map_err(map_plan_lifecycle_error)?;
            crate::plan_approval::record(&mut ctx, &evidence)
                .await
                .map_err(map_plan_lifecycle_error)?;
            evidence
        } else {
            crate::plan_approval::verify_envelope(&stored, &envelope, &roots, now, skip_gates)
                .map_err(map_plan_lifecycle_error)?
        };
        self.audit(actor, "plan.approve.completed")?;
        self.record_change(
            &context,
            crate::change_stream::ChangeEventKind::PlanApproved,
            plan_id,
            Some(&request.environment),
        )?;
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Approve,
            format!("recorded approval for {plan_id}"),
            Some(stored.id),
        )
        .with_digest(evidence.plan_digest))
    }

    pub async fn apply_plan(
        &self,
        credential: &CredentialMaterial,
        plan_id: &str,
        request: ApplyRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        if context.acting_agent().is_some() {
            if let Some(refusal) = self
                .named_agent_apply_refusal(credential, &context, plan_id)
                .await
            {
                self.audit(&context.audit_principal(), "plan.apply.refused")?;
                return Err(ManagementError::Denied {
                    message: refusal.to_string(),
                    reason: refusal.reason(),
                });
            }
            self.refuse_agent(&context, "plan.apply")?;
        }
        Self::require_capability(&context, DeliveryCapability::Management)?;
        crate::clock_guard::require_trusted_time("plan apply")
            .map_err(|error| ManagementError::Unavailable(error.to_string()))?;
        management_lifecycle::admit_apply(
            &request,
            plan_id,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, &request.environment)
            .await?;
        self.require_current_generation(
            &context,
            &request.environment,
            request.expected_generation,
        )
        .await?;
        let files = management_lifecycle::RemoteApprovalFiles::materialize_set(
            &request.approval,
            &request.approvals,
            &request.trust_roots,
        )
        .map_err(map_lifecycle_error)?;
        let actor = &context.audit_principal();
        self.audit(actor, "plan.apply.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let stored = crate::plan::load(&mut ctx, plan_id)
            .await
            .map_err(map_plan_lifecycle_error)?;
        if stored.environment != request.environment {
            return Err(ManagementError::BadRequest(format!(
                "apply environment {} does not match plan {}",
                request.environment, stored.environment
            )));
        }
        let digest = format!(
            "sha256:{}",
            stored
                .executable_digest()
                .map_err(map_plan_lifecycle_error)?
        );
        // Like embedded `rollback --no-hold`, but the execution never sets
        // the hold, so a hold someone else sets meanwhile stays.
        if request.no_hold_reason.is_some()
            && (stored.steps.is_empty()
                || stored
                    .steps
                    .iter()
                    .any(|step| step.action != crate::plan::Action::Rollback))
        {
            return Err(ManagementError::BadRequest(format!(
                "no_hold_reason applies only to a rollback plan; {plan_id} is not one"
            )));
        }
        let outcomes = crate::apply::execute_with_options(
            &mut ctx,
            plan_id,
            crate::apply::ExecutionOptions {
                rollback_hold: request.no_hold_reason.is_none(),
                skip_gates: request.skip_gates,
                emergency_reason: request.emergency_reason.as_deref(),
                authorization: crate::apply::ExecutionAuthorization::Signed {
                    approval: &files.approval,
                    trust_roots: &files.trust_roots,
                    requester: Some(context.principal_id()),
                },
                software_executors: crate::software_executor::SoftwareExecutors::try_from_process()
                    .map_err(map_plan_lifecycle_error)?,
                model_runtime_executor:
                    crate::model_runtime::selected_model_runtime_executor_factory(),
                worker_lifecycle: None,
                artifact_registry: None,
                delivery_adapter: None,
            },
        )
        .await
        .map_err(map_plan_lifecycle_error)?;
        let steps = outcomes
            .iter()
            .map(crate::management_lifecycle::ApplyStepResult::from_outcome)
            .collect::<anyhow::Result<Vec<_>>>()
            .map_err(map_plan_lifecycle_error)?;
        if let Some(message) =
            failed_steps_message(plan_id, &outcomes).map_err(map_plan_lifecycle_error)?
        {
            self.audit(actor, "plan.apply.failed")?;
            self.record_change(
                &context,
                crate::change_stream::ChangeEventKind::TargetFailed,
                plan_id,
                Some(&request.environment),
            )?;
            return Err(ManagementError::StepsFailed { message, steps });
        }
        let mut message = format!("applied {} step(s) for {plan_id}", outcomes.len());
        if let Some(reason) = request.no_hold_reason.as_deref() {
            self.audit(actor, "plan.rollback.hold.skipped")?;
            message.push_str(&format!("; skipped the rollback hold: {reason}"));
        }
        self.audit(actor, "plan.apply.completed")?;
        self.record_change(
            &context,
            crate::change_stream::ChangeEventKind::PlanApplied,
            plan_id,
            Some(&request.environment),
        )?;
        let mut result = ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Apply,
            message,
            Some(stored.id),
        )
        .with_digest(digest);
        result.steps = steps;
        Ok(result)
    }

    /// Withdraw a plan that has not started (#1606). A new withdrawal is
    /// audited; repeating one returns the same plan and audits nothing.
    pub async fn withdraw_plan(
        &self,
        credential: &CredentialMaterial,
        plan_id: &str,
        request: WithdrawRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "plan.withdraw")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_withdraw(
            &request,
            plan_id,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, &request.environment)
            .await?;
        let actor = &context.audit_principal();
        let mut ctx = self.catalog_ctx(&context)?;
        let withdrawal = crate::plan_withdrawal::withdraw_with_claims(
            &mut ctx,
            &*self.store,
            &request.environment,
            plan_id,
            actor,
            &request.reason,
        )
        .await
        .map_err(map_plan_lifecycle_error)?;
        if withdrawal.newly_withdrawn {
            self.audit(actor, "plan.withdraw.completed")?;
        }
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Withdraw,
            format!("plan {plan_id} {}", withdrawal.plan.status_detail),
            Some(withdrawal.plan.id),
        ))
    }

    pub async fn cancel_apply(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: DeliveryHoldRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.refuse_agent(&context, "plan.apply.cancel")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_cancel_apply(
            &request,
            environment,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        let actor = &context.audit_principal();
        self.audit(actor, "plan.apply.cancel.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let report = crate::apply::cancel_apply(
            &mut ctx,
            environment,
            Some(request.expected_generation),
            request.reason.as_deref(),
            actor,
        )
        .await
        .map_err(map_plan_lifecycle_error)?;
        self.audit(actor, "plan.apply.cancel.completed")?;
        if report.matched {
            self.record_change(
                &context,
                crate::change_stream::ChangeEventKind::HoldSet,
                environment,
                Some(environment),
            )?;
        }
        let mut result = ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Cancel,
            report.message.clone(),
            Some(environment.into()),
        );
        result.cancel = Some(crate::management_lifecycle::ApplyCancelResult::from_report(
            &report,
        ));
        Ok(result)
    }

    pub async fn rollback_environment(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: RollbackRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.admit_agent_plan(&context, "plan.rollback")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_rollback(
            &request,
            environment,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = &context.audit_principal();
        self.audit(actor, "plan.rollback.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let recovery = request.recovery_reason.as_deref();
        let step = crate::plan::rollback_step_with_recovery(
            &mut ctx,
            environment,
            &request.product,
            recovery,
        )
        .await
        .map_err(map_plan_lifecycle_error)?;
        let stored = if let Some(reason) = recovery {
            crate::plan::create_from_steps_with_recovery(
                &mut ctx,
                environment,
                vec![step],
                reason.to_string(),
            )
            .await
            .map_err(map_plan_lifecycle_error)?
        } else {
            crate::plan::create_from_steps(&mut ctx, environment, vec![step])
                .await
                .map_err(map_plan_lifecycle_error)?
        };
        self.audit(actor, "plan.rollback.completed")?;
        let digest = format!(
            "sha256:{}",
            stored
                .executable_digest()
                .map_err(map_plan_lifecycle_error)?
        );
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Rollback,
            format!("rollback plan {} requires signed approval", stored.id),
            Some(stored.id),
        )
        .with_digest(digest))
    }

    pub async fn stop_environment(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: StopRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.admit_agent_plan(&context, "plan.stop")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_stop(
            &request,
            environment,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = &context.audit_principal();
        self.audit(actor, "plan.stop.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let step = crate::plan::stop_step(&mut ctx, environment, &request.product, &request.reason)
            .await
            .map_err(map_plan_lifecycle_error)?;
        let stored = crate::plan::create_from_steps(&mut ctx, environment, vec![step])
            .await
            .map_err(map_plan_lifecycle_error)?;
        self.audit(actor, "plan.stop.completed")?;
        let digest = format!(
            "sha256:{}",
            stored
                .executable_digest()
                .map_err(map_plan_lifecycle_error)?
        );
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Stop,
            format!("stop plan {} requires signed approval", stored.id),
            Some(stored.id),
        )
        .with_digest(digest))
    }

    pub async fn start_environment(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: StartRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.admit_agent_plan(&context, "plan.start")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_start(
            &request,
            environment,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = &context.audit_principal();
        self.audit(actor, "plan.start.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let step = crate::plan::start_step(&mut ctx, environment, &request.product)
            .await
            .map_err(map_plan_lifecycle_error)?;
        let stored = crate::plan::create_from_steps(&mut ctx, environment, vec![step])
            .await
            .map_err(map_plan_lifecycle_error)?;
        self.audit(actor, "plan.start.completed")?;
        let digest = format!(
            "sha256:{}",
            stored
                .executable_digest()
                .map_err(map_plan_lifecycle_error)?
        );
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Start,
            format!("start plan {} requires signed approval", stored.id),
            Some(stored.id),
        )
        .with_digest(digest))
    }

    pub async fn adopt_environment(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: management_lifecycle::AdoptRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.admit_agent_plan(&context, "plan.adopt")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_adopt(
            &request,
            environment,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let actor = &context.audit_principal();
        self.audit(actor, "plan.adopt.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let step = crate::plan::adopt_step(
            &mut ctx,
            environment,
            &request.release,
            request.instance.as_deref(),
        )
        .await
        .map_err(map_plan_lifecycle_error)?;
        let stored = crate::plan::create_from_steps(&mut ctx, environment, vec![step])
            .await
            .map_err(map_plan_lifecycle_error)?;
        self.audit(actor, "plan.adopt.completed")?;
        let digest = format!(
            "sha256:{}",
            stored
                .executable_digest()
                .map_err(map_plan_lifecycle_error)?
        );
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Adopt,
            format!("adopt plan {} requires signed approval", stored.id),
            Some(stored.id),
        )
        .with_digest(digest))
    }

    /// A plan that re-wraps every sealed value of `environment` for one more
    /// recipient (ADR 0045 §5). The recipient must be an unrevoked runtime
    /// key of the environment. The plan needs signed approval, and only a
    /// runtime that can open the values runs it.
    pub async fn rewrap_sealed_secrets(
        &self,
        credential: &CredentialMaterial,
        environment: &str,
        request: management_lifecycle::SealedRewrapRequest,
    ) -> Result<ManagementLifecycleResult, ManagementError> {
        let context = self.authenticate(credential)?;
        self.admit_agent_plan(&context, "plan.rewrap")?;
        Self::require_capability(&context, DeliveryCapability::Management)?;
        management_lifecycle::admit_sealed_rewrap(
            &request,
            environment,
            context.principal.kind,
            self.granted_environment(credential, &context),
        )
        .map_err(map_lifecycle_error)?;
        self.require_environment_visible(&context, environment)
            .await?;
        self.require_current_generation(&context, environment, request.expected_generation)
            .await?;
        let recipient = crate::sealing_key::normalize_fingerprint(&request.recipient)
            .map_err(|error| ManagementError::BadRequest(error.to_string()))?;
        if !self
            .environment_recipient_fingerprints(environment)?
            .contains(&recipient)
        {
            // The recovery key is a recipient too (ADR 0045 §7): re-wrapping
            // for it covers values sealed before it was set. Recovered wraps
            // are for a runtime, never for the recovery key itself.
            let recovery = self.sealed_recovery_fingerprint(environment).await?;
            if recovery.as_deref() != Some(recipient.as_str()) || !request.recovered.is_empty() {
                return Err(ManagementError::BadRequest(format!(
                    "{recipient} is not an unrevoked runtime recipient key of {environment}"
                )));
            }
        }
        let actor = &context.audit_principal();
        self.audit(actor, "plan.rewrap.requested")?;
        let mut ctx = self.catalog_ctx(&context)?;
        let (steps, undeployed) =
            crate::plan::rewrap_steps(&mut ctx, environment, &recipient, &request.recovered)
                .await
                .map_err(map_plan_lifecycle_error)?;
        if steps.is_empty() {
            return Err(ManagementError::BadRequest(if undeployed.is_empty() {
                format!("{environment} has no sealed values to re-wrap")
            } else {
                format!(
                    "{environment} has sealed values only for instances with nothing deployed ({}); re-wrap once they are installed",
                    undeployed.join(", ")
                )
            }));
        }
        let stored = crate::plan::create_from_steps(&mut ctx, environment, steps)
            .await
            .map_err(map_plan_lifecycle_error)?;
        self.audit(actor, "plan.rewrap.completed")?;
        let digest = format!(
            "sha256:{}",
            stored
                .executable_digest()
                .map_err(map_plan_lifecycle_error)?
        );
        let mut message = format!(
            "re-wrap plan {} for {recipient} requires signed approval",
            stored.id
        );
        if !undeployed.is_empty() {
            message.push_str(&format!(
                "; not re-wrapped, nothing deployed yet: {}",
                undeployed.join(", ")
            ));
        }
        Ok(ManagementLifecycleResult::new(
            ManagementLifecycleOperation::Plan,
            message,
            Some(stored.id),
        )
        .with_digest(digest))
    }

    /// The sealing public key with `fingerprint`: an unrevoked runtime key
    /// of `environment`, or its recovery key.
    async fn recipient_key(
        &self,
        environment: &str,
        fingerprint: &str,
    ) -> Result<crate::sealing_key::SealingPublicKey, ManagementError> {
        let runtime = self
            .store
            .runtime_sealing_keys(environment)
            .map_err(|error| ManagementError::Unavailable(error.to_string()))?
            .into_iter()
            .filter_map(|record| {
                crate::sealing_key::SealingPublicKey::from_wire(&record.public_key).ok()
            })
            .find(|key| key.fingerprint() == fingerprint);
        if let Some(key) = runtime {
            return Ok(key);
        }
        let mut ctx = self.application_ctx()?;
        crate::sealed_secret::stored_recovery_key(&mut ctx, environment)
            .await
            .map_err(internal)?
            .filter(|key| key.fingerprint() == fingerprint)
            .ok_or_else(|| {
                ManagementError::BadRequest(format!(
                    "{fingerprint} is not a recipient key of {environment}"
                ))
            })
    }

    /// Every recipient a sealed value of `environment` may be wrapped for:
    /// its unrevoked runtime keys and its recovery key (ADR 0045 §7).
    async fn sealed_recipient_fingerprints(
        &self,
        environment: &str,
    ) -> Result<std::collections::BTreeSet<String>, ManagementError> {
        let mut recipients = self.environment_recipient_fingerprints(environment)?;
        recipients.extend(self.sealed_recovery_fingerprint(environment).await?);
        Ok(recipients)
    }

    /// Fingerprint of `environment`'s recovery key, if one is set.
    async fn sealed_recovery_fingerprint(
        &self,
        environment: &str,
    ) -> Result<Option<String>, ManagementError> {
        let mut ctx = self.application_ctx()?;
        Ok(
            crate::sealed_secret::stored_recovery_key(&mut ctx, environment)
                .await
                .map_err(internal)?
                .map(|key| key.fingerprint()),
        )
    }

    /// Refuse `expected` unless it is the environment's current execution
    /// lease generation: the value `env inspect` reports and every apply
    /// advances, so remote `--generation` and inspect share one counter
    /// (#703). Tenant-mode hubs bind the request tenant onto the catalog.
    async fn require_current_generation(
        &self,
        context: &AuthenticatedRequestContext,
        environment: &str,
        expected: u64,
    ) -> Result<(), ManagementError> {
        let mut ctx = self.catalog_ctx(context)?;
        let lease = crate::apply::inspect_environment_lease(&mut ctx, environment)
            .await
            .map_err(|error| ManagementError::Unavailable(error.to_string()))?;
        let current = management_lifecycle::environment_fence_generation(lease.generation);
        management_lifecycle::require_expected_generation(expected, current)
            .map_err(map_lifecycle_error)
    }

    fn application_ctx(&self) -> Result<Ctx, ManagementError> {
        self.reconciler
            .application_ctx()
            .map(|ctx| ctx.with_release_trust_roots(self.release_trust_roots.clone()))
            .ok_or_else(|| {
                ManagementError::Unavailable(
                    "application core is not available on this host".into(),
                )
            })
    }

    fn require_matching_migration_trust_roots(
        &self,
        request_roots: &TrustRoots,
    ) -> Result<(), ManagementError> {
        let configured = self.package_migration_trust_roots.as_ref().ok_or_else(|| {
            ManagementError::Forbidden(
                "package migration trust roots are not configured on this host".into(),
            )
        })?;
        if configured != request_roots {
            return Err(ManagementError::Forbidden(
                "package migration trust roots do not match this host".into(),
            ));
        }
        Ok(())
    }

    fn hide_missing_migration(&self, error: ManagementError) -> ManagementError {
        if self.tenant_mode && matches!(error, ManagementError::NotFound(_)) {
            ManagementError::NotFound(NON_DISCLOSING_DENY.into())
        } else {
            error
        }
    }

    fn migration_partition<'a>(
        &self,
        context: &'a AuthenticatedRequestContext,
    ) -> Result<Option<&'a str>, ManagementError> {
        if !self.tenant_mode {
            return Ok(None);
        }
        let tenant = context
            .tenant()
            .ok_or_else(|| ManagementError::Forbidden(NON_DISCLOSING_DENY.into()))?;
        Ok(Some(tenant.tenant_id()))
    }

    /// Tenant isolation for migrations uses the caller partition as the catalog
    /// key. Environment visibility is a second gate and is not a global name.
    async fn require_environment_visible(
        &self,
        context: &AuthenticatedRequestContext,
        environment: &str,
    ) -> Result<(), ManagementError> {
        if !self.tenant_mode {
            return Ok(());
        }
        self.tenant_operations()?
            .inspect(context, environment)
            .await
            .map(|_| ())
            .map_err(map_tenant_error)
    }

    fn tenant_operations(&self) -> Result<&TenantEnvironmentOperations, ManagementError> {
        self.tenant_environments
            .as_ref()
            .ok_or_else(|| ManagementError::Unavailable("tenant store unavailable".into()))
    }

    fn audit(&self, principal: &str, operation: &str) -> Result<(), ManagementError> {
        self.store
            .append_audit(&AuditRecord {
                id: uuid::Uuid::new_v4().to_string(),
                occurred_at: crate::now_millis(),
                principal: principal.into(),
                operation: operation.into(),
                resource: "*".into(),
                outcome: operation.rsplit('.').next().unwrap_or(operation).into(),
            })
            .map_err(|error| ManagementError::Unavailable(error.to_string()))
    }

    /// Append after a completed management mutation. Reconcile and runtime
    /// completion write the same domain records without a second producer here;
    /// those paths stay a follow-up so this slice owns the stream contract.
    fn record_change(
        &self,
        context: &AuthenticatedRequestContext,
        kind: crate::change_stream::ChangeEventKind,
        resource: &str,
        environment: Option<&str>,
    ) -> Result<(), ManagementError> {
        if self.tenant_mode {
            let store = self
                .tenant_store
                .as_ref()
                .ok_or_else(|| ManagementError::Unavailable("tenant store unavailable".into()))?;
            store
                .append_change_event_for(
                    context,
                    crate::now_millis(),
                    kind.as_str(),
                    resource,
                    environment.unwrap_or(""),
                )
                .map(|_| ())
                .map_err(|error| ManagementError::Unavailable(error.to_string()))
        } else {
            self.store
                .append_change_event(
                    crate::now_millis(),
                    kind.as_str(),
                    resource,
                    environment.unwrap_or(""),
                )
                .map(|_| ())
                .map_err(|error| ManagementError::Unavailable(error.to_string()))
        }
    }
}

fn terminal_outcomes_from_store(
    store: &dyn OperationalStore,
    environment: &str,
) -> anyhow::Result<Vec<TerminalOutcomeProjection>> {
    let records =
        store.list_provider_events(crate::providers::OUTCOME_PROVIDER_KIND, environment, 128)?;
    crate::providers::project_terminal_outcomes(&records, environment, crate::now_millis())
        .map_err(anyhow::Error::from)
}

fn map_tenant_error(error: TenantEnvironmentError) -> ManagementError {
    match error {
        TenantEnvironmentError::StoreUnavailable => {
            ManagementError::Unavailable("tenant store unavailable".into())
        }
        TenantEnvironmentError::NotFound => ManagementError::NotFound(NON_DISCLOSING_DENY.into()),
        TenantEnvironmentError::Conflict(message) => ManagementError::Conflict(message),
        TenantEnvironmentError::Denied(message) => ManagementError::Forbidden(message),
        TenantEnvironmentError::Internal(message) => ManagementError::Internal(message),
    }
}

fn product_from_release_id(release_id: &str) -> Option<&str> {
    release_id
        .strip_prefix("tenkai:release:")
        .and_then(|rest| rest.split_once('@'))
        .map(|(product, _)| product)
        .or_else(|| release_id.split_once('@').map(|(product, _)| product))
        .filter(|product| !product.is_empty())
}

fn map_lifecycle_error(error: anyhow::Error) -> ManagementError {
    let message = format!("{error:#}");
    if message.contains("unsupported management lifecycle")
        || message.contains("unknown management lifecycle")
        || message.contains("unknown field")
        || message.contains("not valid on this route")
        || message.contains("requires")
        || message.contains("forbids")
        || message.contains("does not match path")
        || message.contains("must not be empty")
    {
        ManagementError::BadRequest(message)
    } else if message.contains("runtime credentials")
        || message.contains("environment-scoped credentials")
        || message.contains("cannot act on another environment")
        || message.contains("cannot call catalog-wide")
    {
        ManagementError::Forbidden(message)
    } else if message.contains("stale fencing generation") {
        ManagementError::Conflict(message)
    } else {
        ManagementError::BadRequest(message)
    }
}

fn map_catalog_error(error: anyhow::Error) -> ManagementError {
    let message = format!("{error:#}");
    if message.contains("already published")
        || message.contains("refusing to replace")
        || message.contains("refusing to remove")
        || message.contains("no delivery hold")
        || message.contains("no held failed target")
    {
        ManagementError::Conflict(message)
    } else if message.contains("insufficient delivery capability") {
        ManagementError::Forbidden(message)
    } else if message.contains("not published")
        || message.contains("not registered")
        || message.contains("does not exist")
        || message.contains("no channel promotion policy")
        || message.contains("is not recalled")
        || message.contains("has no upgrade pace")
    {
        ManagementError::NotFound(message)
    } else if message.contains("digest")
        || message.contains("signature")
        || message.contains("trust")
        || message.contains("unsigned")
        || message.contains("conflict")
        || message.contains("immutable")
    {
        ManagementError::Conflict(message)
    } else {
        ManagementError::BadRequest(message)
    }
}

/// Error for an apply whose steps did not all succeed: the first failed
/// step and its recorded cause lead, then the count (#982). `None` when every
/// step succeeded.
fn failed_steps_message(
    plan_id: &str,
    outcomes: &[crate::apply::Outcome],
) -> anyhow::Result<Option<String>> {
    let mut failed = Vec::new();
    for outcome in outcomes {
        let status = outcome.classified_status()?;
        if !status.is_success() {
            failed.push((outcome, status));
        }
    }
    let Some((first, status)) = failed.first() else {
        return Ok(None);
    };
    let detail: String = first.detail.chars().take(2_000).collect();
    Ok(Some(format!(
        "step {} {status}: {detail}; {} of {} step(s) for {plan_id} did not succeed",
        first.step.product,
        failed.len(),
        outcomes.len()
    )))
}

fn map_plan_lifecycle_error(error: anyhow::Error) -> ManagementError {
    if let Some(refusal) = crate::command_result::CommandRefusal::from_error(&error) {
        return ManagementError::Denied {
            message: refusal.to_string(),
            reason: refusal.reason(),
        };
    }
    let message = format!("{error:#}");
    if error.chain().any(|cause| {
        cause.is::<crate::plan_withdrawal::PlanWithdrawn>()
            || cause.is::<crate::plan_withdrawal::PlanNotWithdrawable>()
    }) {
        return ManagementError::Conflict(message);
    }
    if error
        .chain()
        .any(|cause| cause.is::<crate::plan::PlanNotFound>())
        || message.contains("not registered")
        || message.contains("does not exist")
        || message.contains("is not stored")
        || message.contains("unknown plan")
    {
        ManagementError::NotFound(message)
    } else if message.contains("stale fencing generation") {
        ManagementError::Conflict(message)
    } else if message.contains("missing approval")
        || message.contains("unapproved development")
        || message.contains("restricted to the built-in local")
        || message.contains("approval is bound")
        || message.contains("approval expired")
        || message.contains("approval is not valid")
        || (message.contains("need ")
            && message.contains(" approvals")
            && message.contains("missing "))
        || message.contains("signer")
        || message.contains("signature")
        || message.contains("trust")
    {
        ManagementError::Forbidden(message)
    } else if message.contains("only computed or blocked")
        || message.contains("nothing to roll back")
        || message.contains("cannot roll back onto recalled")
        || message.contains("did not include held failed target")
    {
        ManagementError::Conflict(message)
    } else {
        ManagementError::BadRequest(message)
    }
}

fn map_history_error(error: anyhow::Error) -> ManagementError {
    let message = format!("{error:#}");
    if message.contains("limit must be")
        || message.contains("history cursor is invalid")
        || message.contains("delivery report period is empty")
    {
        ManagementError::BadRequest(message)
    } else {
        map_environment_error(error)
    }
}

fn map_environment_error(error: anyhow::Error) -> ManagementError {
    let message = format!("{error:#}");
    if is_invalid_identifier(&error) {
        ManagementError::BadRequest(message)
    } else if message.contains("not registered") || message.contains("has no instance") {
        ManagementError::NotFound(message)
    } else if message.contains("apply in progress")
        || message.contains("active delivery work")
        || message.contains("retired environment")
    {
        ManagementError::Conflict(message)
    } else {
        ManagementError::Internal(message)
    }
}

/// Errors after admission: requests are validated already, so what is left
/// is a missing environment or entry, a busy environment, or a change the
/// host could not carry out (for example an unreadable policy file).
fn map_preview_error(error: anyhow::Error) -> ManagementError {
    let message = format!("{error:#}");
    if message.contains("not registered") {
        ManagementError::NotFound(message)
    } else if message.contains("different branch pin")
        || message.contains("different expiry")
        || message.contains("was torn down")
        || message.contains("not a preview environment")
        || message.contains("already registered")
    {
        ManagementError::Conflict(message)
    } else {
        ManagementError::BadRequest(message)
    }
}

fn map_config_error(error: anyhow::Error) -> ManagementError {
    let message = format!("{error:#}");
    if crate::clock_guard::is_clock_refusal(&message) {
        ManagementError::Unavailable(message)
    } else if message.contains("not registered")
        || message.contains(" has no ")
        || message.contains("is not configured")
    {
        ManagementError::NotFound(message)
    } else if message.contains("apply in progress")
        || message.contains("retired environment")
        || message.contains("stale fencing generation")
    {
        ManagementError::Conflict(message)
    } else {
        ManagementError::ExecutionFailed(message)
    }
}

/// Page size and start position of a delivery list query; a malformed
/// limit or cursor is the caller's error.
fn delivery_page_query(
    query: &crate::page::PageQuery,
) -> Result<(usize, Option<crate::storage::ProviderEventPosition>), ManagementError> {
    let limit = query.limit().map_err(ManagementError::BadRequest)?;
    let after = query
        .cursor
        .as_deref()
        .map(|cursor| {
            crate::operational_events::parse_delivery_cursor(cursor)
                .ok_or_else(|| ManagementError::BadRequest("delivery cursor is invalid".into()))
        })
        .transpose()?;
    Ok((limit, after))
}

/// Fallback for core errors with no finer mapping. A malformed identifier
/// stays the caller's error even here.
fn internal(error: anyhow::Error) -> ManagementError {
    let message = format!("{error:#}");
    if is_invalid_identifier(&error) {
        ManagementError::BadRequest(message)
    } else {
        ManagementError::Internal(message)
    }
}

/// A product read on a name the catalog does not hold is not found.
fn map_product_lookup_error(error: anyhow::Error) -> ManagementError {
    if error
        .chain()
        .any(|cause| cause.is::<crate::owner::ProductNotInCatalog>())
    {
        ManagementError::NotFound(format!("{error:#}"))
    } else {
        internal(error)
    }
}

fn is_invalid_identifier(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<crate::ontology::InvalidIdentifier>())
}

fn map_migration_error(error: anyhow::Error) -> ManagementError {
    let message = format!("{error:#}");
    if message.contains("unsupported package migration API version")
        || message.contains("unknown package migration")
        || message.contains("invalid package migration")
        || message.contains("not a safe file name")
        || message.contains("trust roots must use version")
    {
        ManagementError::BadRequest(message)
    } else if message.contains("is not stored") || message.contains("not registered") {
        ManagementError::NotFound(message)
    } else if message.contains("stale fencing generation")
        || message.contains("already exists with a different identity")
    {
        ManagementError::Conflict(message)
    } else if message.contains("unapproved development")
        || message.contains("restricted to the built-in local")
        || message.contains("approval does not match")
        || message.contains("is not approved")
        || message.contains("approval is bound")
        || message.contains("approval expired")
        || message.contains("signer")
    {
        ManagementError::Forbidden(message)
    } else {
        ManagementError::Internal(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assertion_verifier::{
        JwtAssertionVerifier, JwtEnterpriseAuthExtension, JwtTrustedKey, JwtVerifierConfig,
    };
    use crate::auth_context::{
        AUTH_CONTEXT_CONTRACT_VERSION, AuthHostConfig, AuthenticatedRequestContext,
        AuthenticatedRequestContextBuilder, CommunityTokenAuthenticator, CredentialAuthenticator,
        DeliveryCapability, PrincipalIdentity, PrincipalKind, build_auth_stack,
    };
    use crate::runtime_delivery::{
        CompletionFuture, FleetStatusFuture, HealthFuture, InspectEnvFuture, InventoryFuture,
        ListEnvFuture, ReconcileFuture, StatusEnvFuture, WorkFuture,
    };
    use crate::storage::MemoryCatalogGraph;
    use base64::Engine as _;
    use ed25519_dalek::{Signer as _, SigningKey};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    #[test]
    fn a_failed_apply_names_the_first_failed_step_and_its_cause() {
        let step = |product: &str| crate::plan::Step {
            id: format!("step-{product}"),
            order: 0,
            product: product.into(),
            instance: String::new(),
            action: crate::plan::Action::Install,
            from: None,
            to: "1.0.0".into(),
            release_id: format!("tenkai:release:{product}@1.0.0"),
            release_digest: "sha256:release".into(),
            artifact_digest: "sha256:artifact".into(),
            workdir: ".".into(),
            host: None,
            sealed: Vec::new(),
            restore: None,
            rewrap: None,
            issuer: None,
            identity: None,
            restore_identity: None,
            target_changes: Vec::new(),
            reason: String::new(),
            cluster_namespace: None,
            provision: None,
        };
        use crate::apply::{Outcome, StepOutcomeStatus};
        let outcomes = [
            Outcome::new(step("db"), StepOutcomeStatus::Succeeded, ""),
            Outcome::new(
                step("web"),
                StepOutcomeStatus::Failed,
                "Deployment web cannot become Available: pod web-1 container nginx CrashLoopBackOff after 3 restarts",
            ),
        ];
        let message = failed_steps_message("plan-1", &outcomes).unwrap().unwrap();
        assert_eq!(
            message,
            "step web failed: Deployment web cannot become Available: pod web-1 container nginx CrashLoopBackOff after 3 restarts; 1 of 2 step(s) for plan-1 did not succeed"
        );
        assert_eq!(
            failed_steps_message("plan-1", &outcomes[..1]).unwrap(),
            None
        );
    }

    struct FixedReconciler;

    impl ReconcilePort for FixedReconciler {
        fn reconcile(&self) -> ReconcileFuture<'_> {
            Box::pin(async {
                Ok(TickReport {
                    environments: vec![crate::reconciler::EnvironmentResult {
                        environment: "prod".into(),
                        status: crate::reconciler::EnvironmentStatus::Current,
                    }],
                })
            })
        }

        fn pending_work(&self, environment: String) -> WorkFuture<'_> {
            Box::pin(async move {
                Ok(Some(crate::plan::Plan {
                    format_version: 1,
                    id: "plan-1".into(),
                    content_id: "sha256:plan".into(),
                    environment,
                    created_at: 1,
                    inputs: Vec::new(),
                    steps: Vec::new(),
                    state: crate::plan::PlanState::Computed,
                    gates_skipped: None,
                    status_detail: String::new(),
                    maintenance_blocked: false,
                    prior_warnings: Vec::new(),
                    recalled_recovery_reason: None,
                    recalled_upgrade: Vec::new(),
                    credential_runway: None,
                    artifact_availability: Vec::new(),
                    config_presets: Vec::new(),
                    approval_brief: None,
                }))
            })
        }

        fn check_health(&self) -> HealthFuture<'_> {
            Box::pin(async { Ok(()) })
        }

        fn complete_work(
            &self,
            _environment: String,
            _completion: crate::runtime_delivery::RuntimeCompletion,
        ) -> CompletionFuture<'_> {
            Box::pin(async { Ok(()) })
        }

        fn validate_completion(
            &self,
            _environment: String,
            _completion: crate::runtime_delivery::RuntimeCompletion,
        ) -> CompletionFuture<'_> {
            Box::pin(async { Ok(()) })
        }

        fn list_environments(&self) -> ListEnvFuture<'_> {
            Box::pin(async {
                Ok(vec![EnvironmentListEntry {
                    name: "prod".into(),
                    id: "tenkai:env:prod".into(),
                    description: "fixture".into(),
                    subscription_count: 0,
                    deployed_product_count: 0,
                    lease_held: false,
                    delivery_held: false,
                }])
            })
        }

        fn inspect_environment(&self, environment: String) -> InspectEnvFuture<'_> {
            Box::pin(async move {
                Ok(EnvironmentInspectReport {
                    name: environment,
                    id: "tenkai:env:prod".into(),
                    description: "fixture".into(),
                    subscriptions: Vec::new(),
                    facts: Default::default(),
                    overlays: Default::default(),
                    config: Vec::new(),
                    lease: crate::apply::EnvironmentLeaseInspect {
                        held: false,
                        owner: None,
                        generation: None,
                        expires_at_ms: None,
                        status: "absent".into(),
                    },
                    latest_plan: None,
                    maintenance: None,
                    constraints: Vec::new(),
                    webhooks: Vec::new(),
                    owner: None,
                    approval_policy: None,
                    exposure_grace_ms: None,
                    terminal_outcomes: Vec::new(),
                    execution_note: "fixture".into(),
                    observed_type_digest: None,
                    observed_runtime_digest: None,
                    module_activations: Vec::new(),
                    retirement: None,
                    preview: None,
                    delivery_hold: None,
                    delivery_freezes: Vec::new(),
                    criticality: None,
                    latest_failures: Vec::new(),
                    sealed_recovery_warning: None,
                    identity_issuer: None,
                    identity_issuer_waiting: Vec::new(),
                    cluster_namespaces: Vec::new(),
                })
            })
        }

        fn environment_status(&self, _environment: String) -> StatusEnvFuture<'_> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn fleet_status(&self) -> FleetStatusFuture<'_> {
            Box::pin(async {
                Ok(FleetStatusReport {
                    server_version: String::new(),
                    environments: Vec::new(),
                    environment_count: 0,
                    environments_current: 0,
                    environments_behind: 0,
                    environments_unhealthy: 0,
                    environments_empty: 0,
                    promotion_policies: Vec::new(),
                    replicas: Vec::new(),
                })
            })
        }

        fn apply_inventory_facts(
            &self,
            _environment: String,
            _facts: BTreeMap<String, String>,
        ) -> InventoryFuture<'_> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn diagnostics_snapshot(&self) -> crate::reconciler::ReconcileDiagnostics {
            crate::reconciler::ReconcileDiagnostics {
                ticks_total: 0,
                ticks_failed: 0,
                last_outcome: "ok".into(),
                last_environments_total: 0,
                last_environments_failed: 0,
                environments_busy_total: 0,
            }
        }
    }

    fn keypair() -> (SigningKey, String) {
        let signing = SigningKey::from_bytes(&[11_u8; 32]);
        let public_b64 =
            base64::engine::general_purpose::STANDARD.encode(signing.verifying_key().as_bytes());
        (signing, public_b64)
    }

    fn mint_jwt(signing_key: &SigningKey, claims: &BTreeMap<String, serde_json::Value>) -> String {
        let header = serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": "k1" });
        let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).unwrap());
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = signing_key.sign(signing_input.as_bytes());
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes());
        format!("{header_b64}.{payload_b64}.{sig_b64}")
    }

    fn enterprise_ops(public_b64: &str) -> ManagementOperations {
        let verifier = JwtAssertionVerifier::new(JwtVerifierConfig {
            issuer: "https://idp.example.test/".into(),
            audience: "tenkai-control-plane".into(),
            keys: vec![JwtTrustedKey {
                key_id: Some("k1".into()),
                public_key: public_b64.into(),
            }],
            clock_skew_secs: 60,
        })
        .unwrap();
        let extension = Arc::new(JwtEnterpriseAuthExtension::from_jwt_verifier(
            "jwt-ref", verifier, false,
        ));
        let community = Arc::new(
            CommunityTokenAuthenticator::new(
                "auth.community",
                [(
                    "management-secret".into(),
                    PrincipalIdentity {
                        id: "management".into(),
                        kind: PrincipalKind::Management,
                    },
                )],
            )
            .unwrap(),
        );
        let auth = build_auth_stack(
            &AuthHostConfig {
                required_extension_id: Some("jwt-ref".into()),
                expected_contract_version: AUTH_CONTEXT_CONTRACT_VERSION,
                expected_audience: Some("tenkai-control-plane".into()),
            },
            Some(extension),
            community,
        )
        .unwrap();
        ManagementOperations::new(
            auth,
            false,
            Arc::new(FixedReconciler),
            Arc::new(MemoryCatalogGraph::open_in_memory().unwrap()),
            None,
            None,
            None,
            std::collections::HashMap::new(),
        )
    }

    fn human_claims(
        now: i64,
        capabilities: Option<Vec<&str>>,
    ) -> BTreeMap<String, serde_json::Value> {
        let mut claims = BTreeMap::from([
            (
                "iss".into(),
                serde_json::Value::String("https://idp.example.test/".into()),
            ),
            (
                "aud".into(),
                serde_json::Value::String("tenkai-control-plane".into()),
            ),
            ("sub".into(), serde_json::Value::String("user-42".into())),
            ("exp".into(), serde_json::json!(now + 3600)),
            (
                "principal_kind".into(),
                serde_json::Value::String("human".into()),
            ),
        ]);
        if let Some(capabilities) = capabilities {
            claims.insert(
                "tenkai_capabilities".into(),
                serde_json::Value::Array(
                    capabilities
                        .into_iter()
                        .map(|value| serde_json::Value::String(value.into()))
                        .collect(),
                ),
            );
        }
        claims
    }

    #[tokio::test]
    async fn jwt_without_management_capability_cannot_reconcile_or_read_fleet() {
        let (signing, public_b64) = keypair();
        let ops = enterprise_ops(&public_b64);
        let now = crate::assertion_verifier::now_unix_secs();
        let token = mint_jwt(&signing, &human_claims(now, None));
        let credential = CredentialMaterial {
            request_id: "req-human".into(),
            bearer_token: None,
            assertion: Some(token.into_bytes()),
            peer_credentials: None,
        };

        let reconcile = ops.reconcile(&credential).await.unwrap_err();
        assert!(
            matches!(reconcile, ManagementError::Forbidden(ref msg) if msg.contains("capability")),
            "{reconcile:?}"
        );
        let fleet = ops.fleet_status(&credential).await.unwrap_err();
        assert!(
            matches!(fleet, ManagementError::Forbidden(ref msg) if msg.contains("capability")),
            "{fleet:?}"
        );
    }

    #[tokio::test]
    async fn jwt_with_read_only_capability_cannot_reconcile() {
        let (signing, public_b64) = keypair();
        let ops = enterprise_ops(&public_b64);
        let now = crate::assertion_verifier::now_unix_secs();
        let token = mint_jwt(&signing, &human_claims(now, Some(vec!["read"])));
        let credential = CredentialMaterial {
            request_id: "req-read".into(),
            bearer_token: None,
            assertion: Some(token.into_bytes()),
            peer_credentials: None,
        };

        ops.fleet_status(&credential).await.unwrap();
        let reconcile = ops.reconcile(&credential).await.unwrap_err();
        assert!(
            matches!(reconcile, ManagementError::Forbidden(ref msg) if msg.contains("capability")),
            "{reconcile:?}"
        );
    }

    #[tokio::test]
    async fn jwt_with_management_capability_can_reconcile() {
        let (signing, public_b64) = keypair();
        let ops = enterprise_ops(&public_b64);
        let now = crate::assertion_verifier::now_unix_secs();
        let token = mint_jwt(
            &signing,
            &human_claims(now, Some(vec!["read", "management"])),
        );
        let credential = CredentialMaterial {
            request_id: "req-mgmt".into(),
            bearer_token: None,
            assertion: Some(token.into_bytes()),
            peer_credentials: None,
        };
        let report = ops.reconcile(&credential).await.unwrap();
        assert_eq!(report.environments.len(), 1);
    }

    #[tokio::test]
    async fn community_management_token_remains_usable_under_enterprise_dual_stack() {
        let (_, public_b64) = keypair();
        let ops = enterprise_ops(&public_b64);
        let credential = CredentialMaterial {
            request_id: "req-community".into(),
            bearer_token: Some("management-secret".into()),
            assertion: None,
            peer_credentials: None,
        };
        let report = ops.reconcile(&credential).await.unwrap();
        assert_eq!(report.environments[0].environment, "prod");
        ops.fleet_status(&credential).await.unwrap();
    }

    struct GrantAuth {
        capabilities: BTreeSet<DeliveryCapability>,
        channels: BTreeSet<String>,
    }

    impl CredentialAuthenticator for GrantAuth {
        fn authenticator_id(&self) -> &str {
            "test-grant"
        }

        fn authenticate(
            &self,
            credential: &CredentialMaterial,
        ) -> Result<AuthenticatedRequestContext, crate::auth_context::AuthError> {
            AuthenticatedRequestContextBuilder::new(
                credential.request_id.clone(),
                PrincipalIdentity {
                    id: "ci".into(),
                    kind: PrincipalKind::Service,
                },
                "test-grant",
            )
            .with_delivery_capabilities(self.capabilities.clone())
            .with_channel_bindings(self.channels.clone())
            .with_product_bindings(["api".into()])
            .with_actor_chain(agent_chain(credential))
            .build()
        }
    }

    /// The bearer `agent` stands for a token whose `act` names an AI agent.
    fn agent_chain(credential: &CredentialMaterial) -> Vec<crate::actor_chain::Actor> {
        match credential.bearer_token.as_deref() {
            Some("agent") => vec![crate::actor_chain::Actor {
                id: "assistant-7".into(),
                kind: crate::actor_chain::ActorKind::Agent,
            }],
            _ => Vec::new(),
        }
    }

    fn grant_credential() -> CredentialMaterial {
        CredentialMaterial {
            request_id: "req-grant".into(),
            bearer_token: Some("unused".into()),
            assertion: None,
            peer_credentials: None,
        }
    }

    fn grant_auth(
        capabilities: impl IntoIterator<Item = DeliveryCapability>,
        channels: impl IntoIterator<Item = &'static str>,
    ) -> Arc<GrantAuth> {
        Arc::new(GrantAuth {
            capabilities: capabilities.into_iter().collect(),
            channels: channels.into_iter().map(str::to_string).collect(),
        })
    }

    async fn catalog_ops(
        root: &std::path::Path,
        authenticator: Arc<dyn CredentialAuthenticator>,
    ) -> ManagementOperations {
        let database = root.join("tenkai.db");
        let mut ctx = crate::client::Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        crate::plan::env_add(&mut ctx, "stage", "fixture")
            .await
            .unwrap();
        let reconciler =
            crate::reconciler::Reconciler::new(ctx, crate::reconciler::Config::default()).unwrap();
        let store = Arc::new(MemoryCatalogGraph::open(&database).unwrap());
        store
            .put_environment(&crate::storage::EnvironmentRecord {
                id: "stage".into(),
                revision: 0,
                configuration_json: "{}".into(),
            })
            .unwrap();
        let auth = build_auth_stack(&AuthHostConfig::community(), None, authenticator).unwrap();
        ManagementOperations::new(
            auth,
            false,
            Arc::new(reconciler),
            store,
            None,
            None,
            Some(root.join("trust-roots.toml")),
            std::collections::HashMap::new(),
        )
    }

    fn signed_publish_request(root: &std::path::Path, version: &str) -> PublishRequest {
        let manifest = root.join("tenkai.toml");
        std::fs::write(
            &manifest,
            format!(
                "[product]\nname = \"api\"\nversion = \"{version}\"\n\n[deploy]\ninstall = \"true\"\n"
            ),
        )
        .unwrap();
        let keys = root.join("keys");
        let signature = root.join("signature.json");
        let trust_roots = root.join("trust-roots.toml");
        crate::dev_sign::sign_release(&keys, &manifest, &signature, &trust_roots).unwrap();
        crate::management_lifecycle::load_publish_request(&manifest, &signature, &trust_roots)
            .unwrap()
    }

    fn dummy_apply_request() -> ApplyRequest {
        serde_json::from_str(
            r#"{"version":1,"operation":"apply","environment":"stage","expected_generation":0,"approval":{"schema":"tenkai.plan-approval.v1","key_id":"k","statement":{"plan_digest":"sha256:aa","environment":"stage","purpose":"execute_plan","skip_gates":false,"issued_at":1,"expires_at":2,"policy_provider":"builtin","policy_evidence_id":"d","policy_digest":"sha256:bb"},"signature":"c2ln"},"trust_roots":{"version":1,"signers":[{"key_id":"k","identity":"dev","public_key":"cA=="}]}}"#,
        )
        .unwrap()
    }

    fn capability_forbidden(error: ManagementError) {
        assert!(
            matches!(error, ManagementError::Forbidden(ref msg) if msg.contains("capability")),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn publish_release_keeps_nested_workdir_inputs_after_staging_cleanup() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!(
            "tenkai-publish-nested-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(root.join("payload")).unwrap();
        std::fs::write(
            root.join("tenkai.toml"),
            "[product]\nname = \"api\"\nversion = \"1.0.0\"\n\n[deploy]\ninstall = \"true\"\nworkdir = \"payload\"\ninputs = [\"deploy.sh\"]\n",
        )
        .unwrap();
        let script = root.join("payload/deploy.sh");
        std::fs::write(&script, b"#!/bin/sh\ntrue\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let keys = root.join("keys");
        let signature = root.join("signature.json");
        let trust_roots = root.join("trust-roots.toml");
        crate::dev_sign::sign_release(&keys, &root.join("tenkai.toml"), &signature, &trust_roots)
            .unwrap();
        let request = crate::management_lifecycle::load_publish_request(
            &root.join("tenkai.toml"),
            &signature,
            &trust_roots,
        )
        .unwrap();
        let ops = catalog_ops(&root, grant_auth([DeliveryCapability::Publish], [])).await;
        ops.publish_release(&grant_credential(), request)
            .await
            .unwrap();
        let mut ctx = ops.application_ctx().unwrap();
        let release = ctx
            .get(&crate::ontology::release_id("api", "1.0.0"))
            .await
            .unwrap()
            .unwrap();
        let workdir = std::path::PathBuf::from(release.properties.get("workdir").unwrap());
        assert!(
            workdir.join("deploy.sh").is_file(),
            "snapshot {} was deleted with publish staging",
            workdir.display()
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// #1690: the server checks declared artifact digests against its own
    /// store, and publishes nothing when one is missing or altered. #1708: a
    /// release it already holds needs no store; changed content is immutable.
    #[tokio::test]
    async fn publish_release_verifies_artifacts_in_the_server_store() {
        use sha2::{Digest as _, Sha256};
        let root = std::env::temp_dir().join(format!(
            "tenkai-publish-oci-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let artifact = crate::oci_artifact::OciArtifactRef {
            registry: "registry.example".into(),
            repository: "edge/api".into(),
            digest: format!("sha256:{:x}", Sha256::digest(b"image")),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            sbom: None,
        };
        let manifest = root.join("tenkai.toml");
        std::fs::write(
            &manifest,
            format!(
                "[product]\nname = \"api\"\nversion = \"1.0.0\"\n\n[deploy]\ninstall = \"true\"\n\n\
                 [[artifacts]]\nregistry = \"{}\"\nrepository = \"{}\"\ndigest = \"{}\"\nmedia_type = \"{}\"\n",
                artifact.registry, artifact.repository, artifact.digest, artifact.media_type
            ),
        )
        .unwrap();
        let (signature, trust) = (root.join("signature.json"), root.join("trust-roots.toml"));
        crate::dev_sign::sign_release(&root.join("keys"), &manifest, &signature, &trust).unwrap();
        let request =
            crate::management_lifecycle::load_publish_request(&manifest, &signature, &trust)
                .unwrap();
        let ops = catalog_ops(&root, grant_auth([DeliveryCapability::Publish], [])).await;
        let credential = grant_credential();
        let store = root.join("oci");
        let blob = store
            .join("registry.example/edge/api")
            .join(artifact.digest.replace(':', "-"));

        {
            let _unset = crate::host_env::overlay::set([("TENKAI_OCI_STORE", None)]);
            let refused = ops.publish_release(&credential, request.clone()).await;
            let refused = format!("{:?}", refused.unwrap_err());
            assert!(refused.contains("TENKAI_OCI_STORE"), "{refused}");
        }
        let _store = crate::host_env::overlay::set([("TENKAI_OCI_STORE", Some(store.as_os_str()))]);
        for altered in [false, true] {
            if altered {
                std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
                std::fs::write(&blob, b"altered").unwrap();
            }
            let refused = ops.publish_release(&credential, request.clone()).await;
            let refused = format!("{:?}", refused.unwrap_err());
            assert!(refused.contains(&artifact.digest), "{refused}");
            assert!(!refused.contains(store.to_str().unwrap()), "{refused}");
        }
        let release = crate::ontology::release_id("api", "1.0.0");
        let mut ctx = ops.application_ctx().unwrap();
        assert!(ctx.get(&release).await.unwrap().is_none());

        std::fs::write(&blob, b"image").unwrap();
        ops.publish_release(&credential, request.clone())
            .await
            .unwrap();
        let published = ctx.get(&release).await.unwrap().unwrap();

        std::fs::remove_file(&blob).unwrap();
        ops.publish_release(&credential, request).await.unwrap();
        let repeated = ctx.get(&release).await.unwrap().unwrap();
        assert_eq!(repeated.properties, published.properties);

        let changed = std::fs::read_to_string(&manifest)
            .unwrap()
            .replace("install = \"true\"", "install = \"echo changed\"");
        std::fs::write(&manifest, changed).unwrap();
        crate::dev_sign::sign_release(&root.join("keys"), &manifest, &signature, &trust).unwrap();
        let changed =
            crate::management_lifecycle::load_publish_request(&manifest, &signature, &trust)
                .unwrap();
        let refused = ops.publish_release(&credential, changed).await;
        let refused = format!("{:?}", refused.unwrap_err());
        assert!(refused.contains("immutable"), "{refused}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn publish_only_principal_can_publish_and_promote_but_not_mutate_environments() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-publish-grant-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ops = catalog_ops(&root, grant_auth([DeliveryCapability::Publish], [])).await;
        let credential = grant_credential();
        let mut request = signed_publish_request(&root, "1.0.0");
        request.trust_roots.signers[0].public_key = "caller-supplied-key-is-ignored".into();
        let published = ops.publish_release(&credential, request).await.unwrap();
        assert!(published.message.contains("api@1.0.0"), "{published:?}");
        let mut ctx = ops.application_ctx().unwrap();
        let release = ctx
            .get(&crate::ontology::release_id("api", "1.0.0"))
            .await
            .unwrap()
            .unwrap();
        crate::catalog::require_deployable_trust(&mut ctx, &release, "stage")
            .await
            .unwrap();
        let attacker = root.join("attacker");
        std::fs::create_dir_all(&attacker).unwrap();
        let forged = signed_publish_request(&attacker, "2.0.0");
        assert!(ops.publish_release(&credential, forged).await.is_err());
        let original_roots = std::fs::read(root.join("trust-roots.toml")).unwrap();
        std::fs::copy(
            attacker.join("trust-roots.toml"),
            root.join("trust-roots.toml"),
        )
        .unwrap();
        assert!(
            crate::catalog::require_deployable_trust(&mut ctx, &release, "stage")
                .await
                .is_err()
        );
        std::fs::write(root.join("trust-roots.toml"), original_roots).unwrap();
        let mut foreign_product = signed_publish_request(&root, "3.0.0");
        foreign_product.manifest = foreign_product
            .manifest
            .replace("name = \"api\"", "name = \"other\"");
        assert!(matches!(
            ops.publish_release(&credential, foreign_product).await,
            Err(ManagementError::Forbidden(_))
        ));
        ops.promote_release(
            &credential,
            "stable",
            PromoteRequest {
                version: 1,
                operation: "promote".into(),
                spec: "api@1.0.0".into(),
            },
        )
        .await
        .unwrap();

        capability_forbidden(
            ops.subscribe_environment(
                &credential,
                "stage",
                SubscribeRequest {
                    version: 1,
                    operation: "subscribe".into(),
                    environment: "stage".into(),
                    expected_generation: 0,
                    spec: "api=stable".into(),
                    instance: None,
                },
            )
            .await
            .unwrap_err(),
        );
        capability_forbidden(
            ops.plan_environment(
                &credential,
                "stage",
                PlanRequest {
                    version: 1,
                    operation: "plan".into(),
                    environment: "stage".into(),
                    expected_generation: 0,
                    recalled_upgrade_reason: None,
                },
            )
            .await
            .unwrap_err(),
        );
        capability_forbidden(
            ops.apply_plan(&credential, "plan-1", dummy_apply_request())
                .await
                .unwrap_err(),
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Product-restricted Management may waive its products; global and
    /// foreign-release scopes stay forbidden.
    #[tokio::test]
    async fn product_restricted_management_cannot_set_global_or_foreign_waivers() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-waiver-grant-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ops = catalog_ops(&root, grant_auth([DeliveryCapability::Management], [])).await;
        let credential = grant_credential();
        let global = ExposureWaiverRequest {
            version: 1,
            operation: "waiver_set".into(),
            advisory_id: "TENKAI-2026-1".into(),
            scope: "global".into(),
            category: "false_positive".into(),
            reason: "scanner noise".into(),
            expires: "7d".into(),
            release_id: None,
            product: None,
            component: None,
        };
        assert!(
            matches!(
                ops.set_exposure_waiver(&credential, global.clone()).await,
                Err(ManagementError::Forbidden(_))
            ),
            "global waiver must stay catalog-wide"
        );
        let mut foreign = global.clone();
        foreign.scope = "release".into();
        foreign.release_id = Some("tenkai:release:other@1.0.0".into());
        assert!(matches!(
            ops.set_exposure_waiver(&credential, foreign).await,
            Err(ManagementError::Forbidden(_))
        ));
        let mut own = global.clone();
        own.scope = "release".into();
        own.release_id = Some("tenkai:release:api@1.0.0".into());
        ops.set_exposure_waiver(&credential, own.clone())
            .await
            .unwrap();
        let channel_root = root.join("channel");
        std::fs::create_dir_all(&channel_root).unwrap();
        let channel_ops = catalog_ops(
            &channel_root,
            grant_auth([DeliveryCapability::Management], ["stable"]),
        )
        .await;
        assert!(matches!(
            channel_ops.set_exposure_waiver(&credential, own).await,
            Err(ManagementError::Forbidden(_))
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn pace_progress_refuses_products_outside_the_publication_grant() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-pace-grant-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ops = catalog_ops(&root, grant_auth([DeliveryCapability::Read], [])).await;
        assert!(matches!(
            ops.channel_pace_progress(&grant_credential(), "other", "stable")
                .await,
            Err(ManagementError::Forbidden(message)) if message.contains("publication grant")
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn waiver_list_hides_other_products_from_a_product_grant() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-waiver-list-grant-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ops = catalog_ops(&root, grant_auth([DeliveryCapability::Read], [])).await;
        let mut ctx = ops.application_ctx().unwrap();
        let now_ms = crate::now_millis();
        let waiver = |scope, product: Option<&str>, release_id: Option<&str>| {
            crate::exposure::ExposureWaiver {
                advisory_id: "TENKAI-2026-1".into(),
                scope,
                release_id: release_id.map(Into::into),
                product: product.map(Into::into),
                component: None,
                category: crate::exposure::WaiverCategory::Mitigated,
                reason: "patched".into(),
                actor: "operator".into(),
                expires_at: now_ms + 86_400_000,
            }
        };
        use crate::exposure::WaiverScopeKind::{Global, Product, Release};
        for waiver in [
            waiver(Global, None, None),
            waiver(Product, Some("api"), None),
            waiver(Product, Some("other"), None),
            waiver(Release, None, Some("tenkai:release:other@1.0.0")),
        ] {
            crate::exposure::set_waiver(&mut ctx, waiver, now_ms)
                .await
                .unwrap();
        }
        let listed = ops
            .list_exposure_waivers(&grant_credential(), false)
            .await
            .unwrap()
            .waivers;
        let visible = listed
            .iter()
            .map(|waiver| (waiver.scope, waiver.product.as_deref()))
            .collect::<Vec<_>>();
        assert_eq!(visible, [(Global, None), (Product, Some("api"))]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn derived_import_refuses_products_outside_the_publication_grant() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-criticality-grant-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ops = catalog_ops(&root, grant_auth([DeliveryCapability::Management], [])).await;
        let seed = [7u8; 32];
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = key.verifying_key().to_bytes();
        let key_id = crate::signature_verification::key_id(&public);
        let statement = br#"{"generated_at":1,"max_age_ms":1,"assignments":[{"kind":"product","name":"other","level":"high","source":"governance-catalog"}]}"#;
        let signature = ed25519_dalek::Signer::sign(
            &key,
            &[crate::criticality::SIGNING_DOMAIN, &statement[..]].concat(),
        );
        let envelope = crate::criticality::parse_envelope(
            &serde_json::to_vec(&serde_json::json!({
                "schema": crate::criticality::DERIVED_SCHEMA,
                "key_id": key_id,
                "statement": base64::engine::general_purpose::STANDARD.encode(statement),
                "signature": base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
            }))
            .unwrap(),
        )
        .unwrap();
        let roots = crate::release_signing::TrustRoots {
            version: 1,
            signers: vec![crate::release_signing::TrustedSigner::new(
                key_id,
                "governance",
                base64::engine::general_purpose::STANDARD.encode(public),
            )],
        };
        let context = ops.authenticate(&grant_credential()).unwrap();
        assert!(matches!(
            ops.import_derived_with(&context, &envelope, &roots).await,
            Err(ManagementError::Forbidden(ref msg)) if msg.contains("product")
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// #1201: remote `env reconcile` clears an unknown deployment through a
    /// generation-fenced route; a stale generation or a held apply lease
    /// refuses it and leaves the recorded state alone.
    #[tokio::test]
    async fn remote_reconcile_is_fenced_by_generation_and_the_apply_lease() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-remote-reconcile-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ops = catalog_ops(
            &root,
            grant_auth(
                [DeliveryCapability::Read, DeliveryCapability::Management],
                [],
            ),
        )
        .await;
        let credential = grant_credential();
        let mut ctx = crate::client::Ctx::embedded(root.join("tenkai.db")).unwrap();
        let mut stage = crate::environment::environment(&mut ctx, "stage")
            .await
            .unwrap();
        stage
            .properties
            .insert("deployment_health.api".into(), "unknown".into());
        ctx.put(stage).await.unwrap();
        async fn health(ctx: &mut crate::client::Ctx) -> Option<String> {
            crate::environment::environment(ctx, "stage")
                .await
                .unwrap()
                .properties
                .get("deployment_health.api")
                .cloned()
        }
        let request = |expected_generation| management_lifecycle::ReconcileDeploymentRequest {
            version: 1,
            operation: "reconcile".into(),
            environment: "stage".into(),
            expected_generation,
            product: "api".into(),
            instance: None,
            deployed: None,
        };
        let generation = current_generation(&ops, &credential, "stage").await;

        let stale = ops
            .reconcile_deployment(&credential, "stage", "api", request(generation + 1))
            .await
            .unwrap_err();
        assert!(format!("{stale:?}").contains("generation"), "{stale:?}");
        assert_eq!(health(&mut ctx).await.as_deref(), Some("unknown"));

        let lease = crate::apply::claim_environment(&mut ctx, "stage", "apply:test")
            .await
            .unwrap();
        let held = current_generation(&ops, &credential, "stage").await;
        assert!(
            ops.reconcile_deployment(&credential, "stage", "api", request(held))
                .await
                .is_err()
        );
        assert_eq!(health(&mut ctx).await.as_deref(), Some("unknown"));
        crate::apply::release_environment(&mut ctx, &lease)
            .await
            .unwrap();

        let current = current_generation(&ops, &credential, "stage").await;
        let result = ops
            .reconcile_deployment(&credential, "stage", "api", request(current))
            .await
            .unwrap();
        assert!(
            result.message.contains("cleared unknown deployment state"),
            "{}",
            result.message
        );
        assert_ne!(health(&mut ctx).await.as_deref(), Some("unknown"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn channel_bindings_confine_promote_and_ignore_publish() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-channel-grant-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ops = catalog_ops(&root, grant_auth([DeliveryCapability::Publish], ["stable"])).await;
        let credential = grant_credential();
        ops.publish_release(&credential, signed_publish_request(&root, "1.0.0"))
            .await
            .unwrap();
        ops.promote_release(
            &credential,
            "stable",
            PromoteRequest {
                version: 1,
                operation: "promote".into(),
                spec: "api@1.0.0".into(),
            },
        )
        .await
        .unwrap();
        capability_forbidden(
            ops.promote_release(
                &credential,
                "beta",
                PromoteRequest {
                    version: 1,
                    operation: "promote".into(),
                    spec: "api@1.0.0".into(),
                },
            )
            .await
            .unwrap_err(),
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn management_principal_can_publish_promote_and_subscribe() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-management-grant-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ops = catalog_ops(
            &root,
            grant_auth(
                [DeliveryCapability::Read, DeliveryCapability::Management],
                [],
            ),
        )
        .await;
        let credential = grant_credential();
        ops.publish_release(&credential, signed_publish_request(&root, "1.0.0"))
            .await
            .unwrap();
        ops.promote_release(
            &credential,
            "stable",
            PromoteRequest {
                version: 1,
                operation: "promote".into(),
                spec: "api@1.0.0".into(),
            },
        )
        .await
        .unwrap();
        ops.subscribe_environment(
            &credential,
            "stage",
            SubscribeRequest {
                version: 1,
                operation: "subscribe".into(),
                environment: "stage".into(),
                expected_generation: current_generation(&ops, &credential, "stage").await,
                spec: "api=stable".into(),
                instance: None,
            },
        )
        .await
        .unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The generation `env inspect` reports, which remote mutations pass (#703).
    async fn current_generation(
        ops: &ManagementOperations,
        credential: &CredentialMaterial,
        environment: &str,
    ) -> u64 {
        ops.inspect_environment(credential, environment)
            .await
            .unwrap()
            .lease
            .generation
            .unwrap_or(0)
    }

    fn agent_refused(error: ManagementError) {
        assert!(
            matches!(error, ManagementError::Forbidden(ref msg) if msg.contains("agent-initiated")),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn agent_actor_plans_await_a_human_and_other_mutations_are_refused() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-agent-actor-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ops = catalog_ops(
            &root,
            grant_auth(
                [DeliveryCapability::Read, DeliveryCapability::Management],
                [],
            ),
        )
        .await;
        let human = grant_credential();
        let agent = CredentialMaterial {
            request_id: "req-agent".into(),
            bearer_token: Some("agent".into()),
            assertion: None,
            peer_credentials: None,
        };
        ops.publish_release(&human, signed_publish_request(&root, "1.0.0"))
            .await
            .unwrap();
        ops.promote_release(
            &human,
            "stable",
            PromoteRequest {
                version: 1,
                operation: "promote".into(),
                spec: "api@1.0.0".into(),
            },
        )
        .await
        .unwrap();
        ops.subscribe_environment(
            &human,
            "stage",
            SubscribeRequest {
                version: 1,
                operation: "subscribe".into(),
                environment: "stage".into(),
                expected_generation: current_generation(&ops, &human, "stage").await,
                spec: "api=stable".into(),
                instance: None,
            },
        )
        .await
        .unwrap();

        ops.list_environments(&agent).await.unwrap();
        let plan_request = PlanRequest {
            version: 1,
            operation: "plan".into(),
            environment: "stage".into(),
            expected_generation: current_generation(&ops, &human, "stage").await,
            recalled_upgrade_reason: None,
        };
        let planned = ops
            .plan_environment(&agent, "stage", plan_request.clone())
            .await
            .unwrap();
        let plan_id = planned.resource.expect("plan id");
        match ops
            .apply_plan(&agent, &plan_id, dummy_apply_request())
            .await
            .unwrap_err()
        {
            ManagementError::Denied { reason, message } => {
                assert_eq!(reason.code, crate::command_result::REFUSAL_AGENT_BUDGET);
                assert!(
                    reason
                        .next
                        .starts_with("human principal must approve and apply:"),
                    "{}",
                    reason.next
                );
                assert!(message.contains("approval budget"), "{message}");
            }
            other => panic!("over-budget agent apply must name the budget: {other:?}"),
        }
        agent_refused(
            ops.publish_release(&agent, signed_publish_request(&root, "2.0.0"))
                .await
                .unwrap_err(),
        );

        let audit = ops.store.audit_events().unwrap();
        let refused = audit
            .iter()
            .find(|record| record.operation == "plan.apply.refused")
            .expect("refused apply is audited");
        assert_eq!(refused.principal, "ci (act: assistant-7)");
        assert!(
            audit
                .iter()
                .all(|record| record.operation != "plan.apply.requested"),
            "agent apply must not start execution: {audit:?}"
        );

        let mut ctx = ops.application_ctx().unwrap();
        let mut stage = crate::environment::environment(&mut ctx, "stage")
            .await
            .unwrap();
        stage.properties.insert(
            "failed_target.api".into(),
            crate::ontology::release_id("api", "1.0.0"),
        );
        ctx.put(stage).await.unwrap();
        let held = ops
            .plan_environment(&agent, "stage", plan_request.clone())
            .await
            .unwrap();
        assert!(
            held.message.contains("up to date"),
            "agent plan must not retry a held failed target: {held:?}"
        );
        let mut ctx = ops.application_ctx().unwrap();
        crate::plan::load(&mut ctx, held.resource.as_deref().unwrap())
            .await
            .expect("an empty agent plan is persisted");
        let audit = ops.store.audit_events().unwrap();
        assert!(audit.iter().any(|record| {
            record.operation == "plan.completed" && record.principal == "ci (act: assistant-7)"
        }));
        let retry = ops
            .plan_environment(&human, "stage", plan_request.clone())
            .await
            .unwrap();
        assert!(
            !retry.message.contains("up to date"),
            "a human plan still retries the held target: {retry:?}"
        );

        let ops = ops.with_agent_actor_policy(AgentActorPolicy::Forbid);
        agent_refused(
            ops.plan_environment(&agent, "stage", plan_request)
                .await
                .unwrap_err(),
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn platform_jwt_act_claim_names_the_agent() {
        let (signing, public_b64) = keypair();
        let ops = enterprise_ops(&public_b64);
        let now = crate::assertion_verifier::now_unix_secs();
        let mut claims = human_claims(now, Some(vec!["read", "management"]));
        claims.insert("act".into(), serde_json::json!({"sub": "assistant-7"}));
        let credential = CredentialMaterial {
            request_id: "req-agent-jwt".into(),
            bearer_token: None,
            assertion: Some(mint_jwt(&signing, &claims).into_bytes()),
            peer_credentials: None,
        };
        let context = ops.authenticate(&credential).unwrap();
        assert_eq!(context.principal_id(), "user-42");
        assert_eq!(
            context.acting_agent().map(|actor| actor.id.as_str()),
            Some("assistant-7")
        );
        ops.fleet_status(&credential).await.unwrap();
        agent_refused(ops.reconcile(&credential).await.unwrap_err());
    }
}
