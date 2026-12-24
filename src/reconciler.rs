//! Concurrent, retrying convergence of registered environments.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::client::Ctx;
use crate::plan;

mod change_scope;
mod environment_lifecycle;
mod tick_admission;

use tick_admission::{EnvironmentIndex, SchedulerState};

// Preserve the public protocol path while runtime delivery owns the types.
pub use crate::runtime_delivery::{RuntimeCompletion, RuntimeStepReceipt};

#[derive(Debug, Clone)]
pub struct Config {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_concurrency: usize,
    pub skip_gates: bool,
    pub unapproved_development_reason: Option<String>,
    pub approval_directory: Option<PathBuf>,
    pub approval_trust_roots: Option<PathBuf>,
    /// Evaluate channel promotion policies each tick. Old replicas omit the
    /// loop; new replicas default on.
    pub channel_promotion_policies: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_secs(5),
            max_backoff: Duration::from_secs(5 * 60),
            max_concurrency: 8,
            skip_gates: false,
            unapproved_development_reason: None,
            approval_directory: std::env::var_os("TENKAI_PLAN_APPROVAL_DIR").map(PathBuf::from),
            approval_trust_roots: std::env::var_os(crate::plan_approval::TRUST_ROOTS_ENV)
                .map(PathBuf::from),
            channel_promotion_policies: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum EnvironmentStatus {
    Current,
    Applied {
        plan_id: String,
        steps: usize,
    },
    AwaitingRuntime {
        plan_id: String,
        steps: usize,
    },
    AwaitingApproval {
        plan_id: String,
        steps: usize,
        /// Why an automatic approval policy did not approve the plan (#1688).
        /// Omitted when the environment has no automatic policy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(transform = crate::schema_contract::omitted_when_none)]
        reason: Option<String>,
    },
    Held {
        plan_id: String,
        steps: usize,
        reason: String,
        scope: String,
    },
    Failed {
        error: String,
    },
    Deferred {
        retry_at: i64,
    },
    Busy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EnvironmentResult {
    pub environment: String,
    pub status: EnvironmentStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TickReport {
    pub environments: Vec<EnvironmentResult>,
}

impl TickReport {
    pub fn failures(&self) -> usize {
        self.environments
            .iter()
            .filter(|result| matches!(result.status, EnvironmentStatus::Failed { .. }))
            .count()
    }

    pub fn successes(&self) -> usize {
        self.environments
            .len()
            .saturating_sub(self.failures())
            .saturating_sub(
                self.environments
                    .iter()
                    .filter(|result| {
                        matches!(
                            result.status,
                            EnvironmentStatus::Busy
                                | EnvironmentStatus::Deferred { .. }
                                | EnvironmentStatus::Held { .. }
                        )
                    })
                    .count(),
            )
    }

    /// Operator diagnostics without secrets or tenant identifiers beyond env names.
    pub fn diagnostics(&self) -> TickDiagnostics {
        let mut failed = 0usize;
        let mut busy = 0usize;
        let mut deferred = 0usize;
        let mut applied = 0usize;
        let mut current = 0usize;
        let mut awaiting_runtime = 0usize;
        let mut awaiting_approval = 0usize;
        let mut held = 0usize;
        for result in &self.environments {
            match &result.status {
                EnvironmentStatus::Failed { .. } => failed += 1,
                EnvironmentStatus::Busy => busy += 1,
                EnvironmentStatus::Deferred { .. } => deferred += 1,
                EnvironmentStatus::Applied { .. } => applied += 1,
                EnvironmentStatus::Current => current += 1,
                EnvironmentStatus::AwaitingRuntime { .. } => awaiting_runtime += 1,
                EnvironmentStatus::AwaitingApproval { .. } => awaiting_approval += 1,
                EnvironmentStatus::Held { .. } => held += 1,
            }
        }
        TickDiagnostics {
            environments_total: self.environments.len(),
            environments_failed: failed,
            environments_busy: busy,
            environments_deferred: deferred,
            environments_applied: applied,
            environments_current: current,
            environments_awaiting_runtime: awaiting_runtime,
            environments_awaiting_approval: awaiting_approval,
            environments_held: held,
            outcome: if failed == 0 { "ok" } else { "degraded" },
        }
    }
}

/// Stable diagnostic fields for logging and operator tooling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TickDiagnostics {
    pub environments_total: usize,
    pub environments_failed: usize,
    pub environments_busy: usize,
    pub environments_deferred: usize,
    pub environments_applied: usize,
    pub environments_current: usize,
    pub environments_awaiting_runtime: usize,
    pub environments_awaiting_approval: usize,
    pub environments_held: usize,
    /// `ok` when no environment failed this tick; otherwise `degraded`.
    pub outcome: &'static str,
}

/// Cumulative counters retained across ticks for diagnostics and OpenMetrics (#137).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileDiagnostics {
    pub ticks_total: u64,
    pub ticks_failed: u64,
    pub last_outcome: String,
    pub last_environments_total: usize,
    pub last_environments_failed: usize,
    /// Cumulative `EnvironmentStatus::Busy` admissions (environment already in flight).
    pub environments_busy_total: u64,
}

impl ReconcileDiagnostics {
    pub fn record_tick(&mut self, report: &TickReport) {
        self.ticks_total = self.ticks_total.saturating_add(1);
        let diag = report.diagnostics();
        if diag.environments_failed > 0 {
            self.ticks_failed = self.ticks_failed.saturating_add(1);
        }
        self.last_outcome = diag.outcome.into();
        self.last_environments_total = diag.environments_total;
        self.last_environments_failed = diag.environments_failed;
        self.environments_busy_total = self
            .environments_busy_total
            .saturating_add(diag.environments_busy as u64);
    }

    pub fn record_tick_error(&mut self) {
        self.ticks_total = self.ticks_total.saturating_add(1);
        self.ticks_failed = self.ticks_failed.saturating_add(1);
        self.last_outcome = "error".into();
    }
}

#[derive(Clone)]
pub struct Reconciler {
    ctx: Ctx,
    config: Config,
    state: Arc<Mutex<SchedulerState>>,
    environment_index: Arc<Mutex<EnvironmentIndex>>,
    tick_lock: Arc<tokio::sync::Mutex<()>>,
    runtime_environments: Arc<HashSet<String>>,
    diagnostics: Arc<Mutex<ReconcileDiagnostics>>,
    change_scope: Arc<Mutex<change_scope::ChangeScope>>,
}

impl Reconciler {
    pub fn new(ctx: Ctx, config: Config) -> Result<Self> {
        if config.initial_backoff.is_zero() {
            bail!("initial reconciler backoff must be greater than zero");
        }
        if config.max_backoff < config.initial_backoff {
            bail!("maximum reconciler backoff must not be smaller than the initial backoff");
        }
        if config.max_concurrency == 0 {
            bail!("reconciler maximum concurrency must be greater than zero");
        }
        Ok(Self {
            ctx,
            config,
            state: Arc::new(Mutex::new(SchedulerState::default())),
            environment_index: Arc::new(Mutex::new(EnvironmentIndex::default())),
            tick_lock: Arc::new(tokio::sync::Mutex::new(())),
            runtime_environments: Arc::new(HashSet::new()),
            diagnostics: Arc::new(Mutex::new(ReconcileDiagnostics::default())),
            change_scope: Arc::new(Mutex::new(change_scope::ChangeScope::default())),
        })
    }

    /// Forget which environments are quiet, so the next periodic tick
    /// evaluates every environment. A host calls this while it is not the
    /// writer, so a writer-lease takeover starts with a full tick (#1569).
    #[expect(
        clippy::expect_used,
        reason = "a poisoned reconciler lock means a tick panicked mid-update; stop rather than schedule from torn state"
    )]
    pub fn reset_change_scope(&self) {
        self.change_scope.lock().expect("change scope lock").reset();
    }

    pub fn with_runtime_environments(mut self, environments: HashSet<String>) -> Self {
        self.runtime_environments = Arc::new(environments);
        self
    }

    #[expect(
        clippy::expect_used,
        reason = "a poisoned reconciler lock means a tick panicked mid-update; stop rather than schedule from torn state"
    )]
    pub fn diagnostics_snapshot(&self) -> ReconcileDiagnostics {
        self.diagnostics
            .lock()
            .expect("reconciler diagnostics lock")
            .clone()
    }

    pub fn ctx_clone(&self) -> Ctx {
        self.ctx.clone()
    }

    pub(crate) fn execution_policy(&self) -> crate::approval_policy::ExecutionPolicy {
        crate::approval_policy::ExecutionPolicy {
            skip_gates: self.config.skip_gates,
            auto_signing: self.config.approval_directory.is_some()
                && self.config.approval_trust_roots.is_some(),
            trust_roots: self.config.approval_trust_roots.clone(),
            approval_directory: self.config.approval_directory.clone(),
            local_development_reason: self
                .ctx
                .is_embedded()
                .then(|| self.config.unapproved_development_reason.clone())
                .flatten(),
        }
    }

    /// Reconcile every registered environment once. Environments run concurrently.
    pub async fn run_once(&self) -> Result<TickReport> {
        self.run_once_bounded(None).await
    }

    /// Reconcile only the registered environments admitted by the caller's
    /// already-verified authority boundary.
    pub async fn run_once_for(&self, allowed_environments: &[String]) -> Result<TickReport> {
        self.run_once_bounded(Some(allowed_environments.iter().cloned().collect()))
            .await
    }

    async fn run_once_bounded(
        &self,
        allowed_environments: Option<HashSet<String>>,
    ) -> Result<TickReport> {
        let started = std::time::Instant::now();
        let mut span = crate::telemetry::start_span(
            "tenkai.reconcile",
            &crate::telemetry::DeliveryAttributes::new(crate::telemetry::Operation::Reconcile),
        );
        // Applies and health checks of this tick are children of its span.
        let result = crate::telemetry::in_trace(
            span.context(),
            tick_admission::run(tick_admission::TickRequest {
                ctx: self.ctx.clone(),
                config: self.config.clone(),
                state: Arc::clone(&self.state),
                environment_index: Arc::clone(&self.environment_index),
                tick_lock: self.tick_lock.as_ref(),
                runtime_environments: Arc::clone(&self.runtime_environments),
                diagnostics: Arc::clone(&self.diagnostics),
                allowed_environments,
                change_scope: Arc::clone(&self.change_scope),
            }),
        )
        .await;
        crate::telemetry::record_metric(
            crate::telemetry::METRIC_RECONCILE_LATENCY_MS,
            started.elapsed().as_millis() as f64,
            &crate::telemetry::DeliveryAttributes::new(crate::telemetry::Operation::Reconcile),
        );
        match &result {
            Ok(_) => span.succeed(),
            Err(_) => span.fail(),
        }
        result
    }

    /// Return the oldest executable plan visible to this environment in the
    /// current operational authority. The server enforces environment scope
    /// before calling this application operation.
    ///
    /// Plan work selection is **environment-scoped** (property-indexed query),
    /// not a full plan catalog scan.
    pub async fn pending_work(&self, environment: &str) -> Result<Option<plan::Plan>> {
        let mut ctx = self.ctx.clone();
        if crate::environment::environment_retirement(&mut ctx, environment)
            .await?
            .is_some()
        {
            return Ok(None);
        }
        plan::require_environment_indexes_match_payloads(&mut ctx, environment).await?;
        environment_lifecycle::next_runtime_plan(&mut ctx, environment).await
    }

    pub async fn check_provider_health(&self) -> Result<()> {
        let mut ctx = self.ctx.clone();
        let _ = ctx.get("tenkai:server:health-probe").await?;
        Ok(())
    }

    /// Compatibility shim; runtime delivery owns completion validation.
    #[deprecated(note = "use the runtime_delivery interface")]
    pub async fn validate_runtime_completion(
        &self,
        environment: &str,
        completion: &RuntimeCompletion,
    ) -> Result<()> {
        let mut ctx = self.ctx.clone();
        crate::runtime_delivery::validate_runtime_completion(&mut ctx, environment, completion)
            .await
    }

    /// Compatibility shim; runtime delivery owns durable completion effects.
    #[deprecated(note = "use the runtime_delivery interface")]
    pub async fn complete_runtime_work(
        &self,
        environment: &str,
        completion: &RuntimeCompletion,
    ) -> Result<()> {
        let mut ctx = self.ctx.clone();
        crate::runtime_delivery::complete_runtime_work(&mut ctx, environment, completion).await
    }

    /// Run complete ticks until SIGINT or SIGTERM. A slow tick never overlaps its successor.
    pub async fn run_until<H>(&self, interval: Duration, mut handle_report: H) -> Result<()>
    where
        H: FnMut(Result<TickReport>),
    {
        if interval.is_zero() {
            bail!("reconciler interval must be greater than zero");
        }
        let mut timer = tokio::time::interval(interval);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Listen before the first tick, so a signal during any tick is not lost.
        let shutdown =
            crate::shutdown::listen().context("installing reconciler shutdown handler")?;
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = timer.tick() => handle_report(self.run_once().await),
                _ = &mut shutdown => {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::tick_admission::Admission;
    use super::*;
    use crate::client::Ctx;
    use crate::plan::{self, Plan, PlanState};

    fn config() -> Config {
        Config {
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(250),
            max_concurrency: 2,
            skip_gates: false,
            unapproved_development_reason: Some("reconciler test".into()),
            approval_directory: None,
            approval_trust_roots: None,
            channel_promotion_policies: true,
        }
    }

    fn temp_ctx(label: &str) -> (std::path::PathBuf, Ctx) {
        let database = std::env::temp_dir().join(format!(
            "tenkai-{label}-{}-{}.db",
            std::process::id(),
            crate::now_millis()
        ));
        let _ = std::fs::remove_file(&database);
        (database.clone(), Ctx::embedded(&database).unwrap())
    }

    pub(super) async fn registered_ctx(
        label: &str,
        environments: &[&str],
    ) -> (std::path::PathBuf, Ctx) {
        let (database, mut ctx) = temp_ctx(label);
        crate::ontology::register(&mut ctx).await.unwrap();
        for name in environments {
            plan::env_add(&mut ctx, name, name).await.unwrap();
        }
        (database, ctx)
    }

    fn test_plan(env: &str, created_at: i64, state: PlanState) -> Plan {
        test_upgrade_plan(env, created_at, state, "1.0.0", "2.0.0")
    }

    fn test_upgrade_plan(
        env: &str,
        created_at: i64,
        state: PlanState,
        from: &str,
        to: &str,
    ) -> Plan {
        product_upgrade_plan("api", env, created_at, state, from, to)
    }

    fn product_upgrade_plan(
        product: &str,
        env: &str,
        created_at: i64,
        state: PlanState,
        from: &str,
        to: &str,
    ) -> Plan {
        use crate::plan::{Action, DesiredStateInput, ReleasePin, Step};

        let inputs = vec![DesiredStateInput {
            product: product.into(),

            instance: String::new(),
            channel: "stable".into(),
            channel_id: format!("tenkai:channel:{product}/stable"),
            desired_version: to.into(),
            release_id: format!("tenkai:release:{product}@{to}"),
            release_digest: "target-digest".into(),
            artifact_digest: "target-artifact-digest".into(),
            deployed_version: Some(from.into()),
            providers: Default::default(),
            saved_plan_digest: String::new(),
        }];
        let steps = vec![Step {
            id: String::new(),
            order: 0,
            product: product.into(),
            instance: String::new(),
            action: Action::Upgrade,
            from: Some(from.into()),
            to: to.into(),
            release_id: format!("tenkai:release:{product}@{to}"),
            release_digest: "target-digest".into(),
            artifact_digest: "target-artifact-digest".into(),
            workdir: format!("/srv/{product}"),
            host: None,
            sealed: Vec::new(),
            restore: Some(ReleasePin {
                release_id: format!("tenkai:release:{product}@{from}"),
                digest: "restore-digest".into(),
                artifact_digest: "restore-artifact-digest".into(),
                workdir: format!("/srv/{product}"),
            }),
            rewrap: None,
            issuer: None,
            identity: None,
            restore_identity: None,
            target_changes: Vec::new(),
            reason: String::new(),
            cluster_namespace: None,
            provision: None,
        }];
        sealed_test_plan(env, created_at, state, inputs, steps)
    }

    /// A stored-shape plan of `steps`, its ids derived from its content.
    fn sealed_test_plan(
        env: &str,
        created_at: i64,
        state: PlanState,
        inputs: Vec<crate::plan::DesiredStateInput>,
        mut steps: Vec<crate::plan::Step>,
    ) -> Plan {
        use crate::ontology::plan_id;
        use crate::plan::PLAN_FORMAT_VERSION;
        use sha2::{Digest as _, Sha256};

        let mut normalized = steps.clone();
        for step in &mut normalized {
            step.id.clear();
        }
        let content_id = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&(PLAN_FORMAT_VERSION, env, created_at, &inputs, &normalized))
                    .unwrap()
            )
        );
        let id = plan_id(env, created_at, &content_id);
        for (index, step) in steps.iter_mut().enumerate() {
            step.id = format!("{id}:step:{index}");
        }
        Plan {
            format_version: PLAN_FORMAT_VERSION,
            id,
            content_id,
            environment: env.into(),
            created_at,
            inputs,
            steps,
            state,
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
        }
    }

    /// A plan removing `api` `version`, which nothing subscribes to.
    fn test_removal_plan(env: &str, created_at: i64, version: &str) -> Plan {
        let step = crate::plan::Step {
            id: String::new(),
            order: 0,
            product: "api".into(),
            instance: String::new(),
            action: crate::plan::Action::Remove,
            from: Some(version.into()),
            to: version.into(),
            release_id: format!("tenkai:release:api@{version}"),
            release_digest: "target-digest".into(),
            artifact_digest: "target-artifact-digest".into(),
            workdir: "/srv/api".into(),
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
        sealed_test_plan(env, created_at, PlanState::Computed, Vec::new(), vec![step])
    }

    fn test_empty_plan(env: &str, created_at: i64, state: PlanState) -> Plan {
        use crate::ontology::plan_id;
        use crate::plan::{DesiredStateInput, PLAN_FORMAT_VERSION, Step};
        use sha2::{Digest as _, Sha256};

        let inputs: Vec<DesiredStateInput> = Vec::new();
        let steps: Vec<Step> = Vec::new();
        let content_id = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&(PLAN_FORMAT_VERSION, env, created_at, &inputs, &steps))
                    .unwrap()
            )
        );
        let id = plan_id(env, created_at, &content_id);
        Plan {
            format_version: PLAN_FORMAT_VERSION,
            id,
            content_id,
            environment: env.into(),
            created_at,
            inputs,
            steps,
            state,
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
        }
    }

    #[tokio::test]
    async fn pending_work_selects_oldest_env_plan_only() {
        let database = std::env::temp_dir().join(format!(
            "tenkai-pending-work-{}-{}.db",
            std::process::id(),
            crate::now_millis()
        ));
        let _ = std::fs::remove_file(&database);
        let mut ctx = Ctx::embedded(&database).unwrap();
        let env_a_old = test_plan("env_a", 100, PlanState::Computed);
        let env_a_new = test_plan("env_a", 300, PlanState::Running);
        let env_b = test_plan("env_b", 50, PlanState::Computed);
        for plan in [&env_a_old, &env_a_new, &env_b] {
            plan::store(&mut ctx, plan).await.unwrap();
        }
        for i in 0..30 {
            let noise = test_plan(&format!("other-{i}"), 1_000 + i, PlanState::Computed);
            plan::store(&mut ctx, &noise).await.unwrap();
        }

        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        let selected = reconciler.pending_work("env_a").await.unwrap().unwrap();
        assert_eq!(selected.id, env_a_old.id);
        assert_eq!(selected.environment, "env_a");

        let other = reconciler.pending_work("env_b").await.unwrap().unwrap();
        assert_eq!(other.id, env_b.id);
        assert_ne!(other.id, env_a_old.id);

        assert!(
            reconciler
                .pending_work("env_missing")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            reconciler
                .pending_work("")
                .await
                .unwrap_err()
                .to_string()
                .contains("required")
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn a_failed_runtime_removal_leaves_the_deployment_unknown() {
        let (database, mut ctx) = registered_ctx("runtime-failed-removal", &["env-a"]).await;
        let removal = test_removal_plan("env-a", 100, "1.0.0");
        plan::store(&mut ctx, &removal).await.unwrap();
        let mut environment = crate::environment::environment(&mut ctx, "env-a")
            .await
            .unwrap();
        environment
            .properties
            .insert("deployed.api".into(), removal.steps[0].to.clone());
        ctx.put(environment).await.unwrap();

        crate::runtime_delivery::complete_runtime_work(
            &mut ctx,
            "env-a",
            &RuntimeCompletion {
                plan_id: removal.id.clone(),
                generation: 1,
                succeeded: false,
                detail: "runtime fixture".into(),
                receipts: vec![RuntimeStepReceipt {
                    step_id: removal.steps[0].id.clone(),
                    succeeded: false,
                    detail: "uninstall failed half way".into(),
                    wraps: Vec::new(),
                    provision: None,
                }],
            },
        )
        .await
        .unwrap();

        let environment = crate::environment::environment(&mut ctx, "env-a")
            .await
            .unwrap();
        assert_eq!(environment.properties.get("deployed.api"), None);
        assert_eq!(
            environment
                .properties
                .get("deployment_health.api")
                .map(String::as_str),
            Some("unknown")
        );
        assert_eq!(
            environment.properties.get("failed_target.api"),
            Some(&removal.steps[0].release_id)
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn a_skipped_runtime_removal_keeps_the_deployment() {
        let (database, mut ctx) = registered_ctx("runtime-skipped-removal", &["env-a"]).await;
        let removal = test_removal_plan("env-a", 100, "1.0.0");
        plan::store(&mut ctx, &removal).await.unwrap();
        let mut environment = crate::environment::environment(&mut ctx, "env-a")
            .await
            .unwrap();
        environment
            .properties
            .insert("deployed.api".into(), removal.steps[0].to.clone());
        ctx.put(environment).await.unwrap();

        crate::runtime_delivery::complete_runtime_work(
            &mut ctx,
            "env-a",
            &RuntimeCompletion {
                plan_id: removal.id.clone(),
                generation: 1,
                succeeded: false,
                detail: "runtime fixture".into(),
                receipts: vec![RuntimeStepReceipt {
                    step_id: removal.steps[0].id.clone(),
                    succeeded: false,
                    detail: "not executed after an earlier step failed".into(),
                    wraps: Vec::new(),
                    provision: None,
                }],
            },
        )
        .await
        .unwrap();

        let environment = crate::environment::environment(&mut ctx, "env-a")
            .await
            .unwrap();
        assert_eq!(
            environment.properties.get("deployed.api"),
            Some(&removal.steps[0].to)
        );
        assert_eq!(environment.properties.get("deployment_health.api"), None);
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn runtime_receipts_hold_failed_target_and_clear_only_matching_success() {
        let (database, mut ctx) = registered_ctx("runtime-failed-target", &["env-a"]).await;
        let failed = test_plan("env-a", 100, PlanState::Computed);
        plan::store(&mut ctx, &failed).await.unwrap();
        let completion = |plan: &Plan, succeeded| RuntimeCompletion {
            plan_id: plan.id.clone(),
            generation: 1,
            succeeded,
            detail: "runtime fixture".into(),
            receipts: vec![RuntimeStepReceipt {
                step_id: plan.steps[0].id.clone(),
                succeeded,
                detail: "runtime fixture".into(),
                wraps: Vec::new(),
                provision: None,
            }],
        };
        let before = crate::now_millis();
        crate::runtime_delivery::complete_runtime_work(
            &mut ctx,
            "env-a",
            &completion(&failed, false),
        )
        .await
        .unwrap();
        let environment = crate::environment::environment(&mut ctx, "env-a")
            .await
            .unwrap();
        assert_eq!(
            environment.properties.get("failed_target.api"),
            Some(&failed.steps[0].release_id)
        );
        assert_eq!(
            environment.properties.get("failed_target_plan.api"),
            Some(&failed.id)
        );
        let failed_at = environment.properties["failed_target_at.api"]
            .parse::<i64>()
            .unwrap();
        assert!(before <= failed_at && failed_at <= crate::now_millis());
        assert_eq!(
            plan::load(&mut ctx, &failed.id).await.unwrap().state,
            PlanState::Failed
        );

        for (created_at, target) in [(200, "3.0.0"), (300, "2.0.0")] {
            let retry =
                test_upgrade_plan("env-a", created_at, PlanState::Computed, "1.0.0", target);
            plan::store(&mut ctx, &retry).await.unwrap();
            ctx.put(crate::pb::record::Object {
                id: retry.steps[0].release_id.clone(),
                kind: crate::ontology::KIND_RELEASE.into(),
                name: format!("api@{target}"),
                namespace: crate::ontology::NS.into(),
                properties: std::collections::HashMap::from([
                    ("product".into(), "api".into()),
                    ("version".into(), target.into()),
                ]),
                ..Default::default()
            })
            .await
            .unwrap();
            crate::runtime_delivery::complete_runtime_work(
                &mut ctx,
                "env-a",
                &completion(&retry, true),
            )
            .await
            .unwrap();
            let environment = crate::environment::environment(&mut ctx, "env-a")
                .await
                .unwrap();
            if target == "3.0.0" {
                assert_eq!(
                    environment.properties.get("failed_target.api"),
                    Some(&failed.steps[0].release_id)
                );
            } else {
                assert!(!environment.properties.contains_key("failed_target.api"));
                assert!(
                    !environment
                        .properties
                        .contains_key("failed_target_plan.api")
                );
            }
            assert_eq!(environment.properties["deployed.api"], target);
        }
        let _ = std::fs::remove_file(database);
    }

    #[tokio::test]
    async fn a_runtime_completion_never_overwrites_a_change_made_under_the_lease() {
        let (database, mut ctx) = registered_ctx("completion-lease", &["env-a"]).await;
        let deployed = test_plan("env-a", 100, PlanState::Computed);
        plan::store(&mut ctx, &deployed).await.unwrap();
        ctx.put(crate::pb::record::Object {
            id: deployed.steps[0].release_id.clone(),
            kind: crate::ontology::KIND_RELEASE.into(),
            name: "api@2.0.0".into(),
            namespace: crate::ontology::NS.into(),
            properties: std::collections::HashMap::from([
                ("product".into(), "api".into()),
                ("version".into(), "2.0.0".into()),
            ]),
            ..Default::default()
        })
        .await
        .unwrap();
        let completion = RuntimeCompletion {
            plan_id: deployed.id.clone(),
            generation: 1,
            succeeded: true,
            detail: "runtime fixture".into(),
            receipts: vec![RuntimeStepReceipt {
                step_id: deployed.steps[0].id.clone(),
                succeeded: true,
                detail: "runtime fixture".into(),
                wraps: Vec::new(),
                provision: None,
            }],
        };
        // A configuration change holds the lease while the completion arrives.
        let lease = crate::apply::claim_environment(&mut ctx, "env-a", "secret-set")
            .await
            .unwrap();
        let refused =
            crate::runtime_delivery::complete_runtime_work(&mut ctx, "env-a", &completion)
                .await
                .unwrap_err()
                .to_string();
        assert!(refused.contains("apply in progress"), "{refused}");
        let mut environment = crate::environment::environment(&mut ctx, "env-a")
            .await
            .unwrap();
        environment
            .properties
            .insert("config.changed".into(), "kept".into());
        ctx.guarded_update(
            environment,
            crate::apply::ENVIRONMENT_LEASE_NAMESPACE,
            "env-a",
            &lease.fencing_token,
        )
        .await
        .unwrap();
        crate::apply::release_environment(&mut ctx, &lease)
            .await
            .unwrap();

        // Retried once the lease is free, it applies, and a replay is a no-op.
        for _ in 0..2 {
            crate::runtime_delivery::complete_runtime_work(&mut ctx, "env-a", &completion)
                .await
                .unwrap();
        }
        let environment = crate::environment::environment(&mut ctx, "env-a")
            .await
            .unwrap();
        assert_eq!(environment.properties["config.changed"], "kept");
        assert_eq!(environment.properties["deployed.api"], "2.0.0");
        assert_eq!(
            plan::load(&mut ctx, &deployed.id).await.unwrap().state,
            PlanState::Succeeded
        );
        // The completion released its own lease.
        assert!(
            crate::apply::environment_lease_status(&mut ctx, "env-a")
                .await
                .unwrap()
                .is_none()
        );
        let _ = std::fs::remove_file(database);
    }

    #[tokio::test]
    async fn runtime_noop_reconcile_does_not_persist_empty_plans() {
        let (database, ctx) = registered_ctx("noop-empty-plans", &["env-a"]).await;
        let reconciler = Reconciler::new(ctx.clone(), config())
            .unwrap()
            .with_runtime_environments(["env-a".into()].into());
        for _ in 0..3 {
            // Re-evaluate the quiet environment each time (#1569).
            reconciler.reset_change_scope();
            let report = reconciler.run_once().await.unwrap();
            assert_eq!(report.environments.len(), 1);
            assert_eq!(report.environments[0].status, EnvironmentStatus::Current);
        }
        let mut ctx = ctx;
        assert!(
            plan::list_for_environment(&mut ctx, "env-a", None)
                .await
                .unwrap()
                .is_empty()
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn torn_down_preview_stays_current_on_later_ticks() {
        let (database, mut ctx) = temp_ctx("preview-torn-down-residue");
        crate::ontology::register(&mut ctx).await.unwrap();
        let pin = crate::preview::BranchPin {
            contract: crate::preview::PIN_CONTRACT.into(),
            namespace: "acme".into(),
            branch_id: "types".into(),
            head_revision: "rev-1".into(),
            pin_digest: format!("sha256:{}", "a".repeat(64)),
        };
        crate::preview::provision(
            &mut ctx,
            "review",
            pin,
            crate::now_millis() + 86_400_000,
            "",
            1_000,
        )
        .await
        .unwrap();
        crate::preview::close_branch(&mut ctx, "review", 2_000)
            .await
            .unwrap();

        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        for _ in 0..2 {
            // Re-evaluate the quiet environment each time (#1569).
            reconciler.reset_change_scope();
            let report = reconciler.run_once().await.unwrap();
            assert_eq!(report.environments.len(), 1);
            assert_eq!(report.environments[0].environment, "review");
            assert_eq!(report.environments[0].status, EnvironmentStatus::Current);
            assert_eq!(report.diagnostics().outcome, "ok");
            assert_eq!(report.failures(), 0);
        }
        let mut ctx = ctx;
        assert!(
            plan::list_for_environment(&mut ctx, "review", None)
                .await
                .unwrap()
                .is_empty()
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn controller_noop_reconcile_does_not_persist_empty_plans() {
        let (database, ctx) = registered_ctx("controller-noop-empty", &["env-a"]).await;
        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        for _ in 0..2 {
            // Re-evaluate the quiet environment each time (#1569).
            reconciler.reset_change_scope();
            let report = reconciler.run_once().await.unwrap();
            assert_eq!(report.environments[0].status, EnvironmentStatus::Current);
        }
        let mut ctx = ctx;
        assert!(
            plan::list_for_environment(&mut ctx, "env-a", None)
                .await
                .unwrap()
                .is_empty()
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn pending_work_skips_empty_plans_and_reconcile_retires_them() {
        let (database, mut ctx) = registered_ctx("retire-empty-plans", &["env-a"]).await;
        let empty = test_empty_plan("env-a", 10, PlanState::Computed);
        let work = test_plan("env-a", 20, PlanState::Computed);
        plan::store(&mut ctx, &empty).await.unwrap();
        plan::store(&mut ctx, &work).await.unwrap();

        let reconciler = Reconciler::new(ctx.clone(), config())
            .unwrap()
            .with_runtime_environments(["env-a".into()].into());
        let pending = reconciler.pending_work("env-a").await.unwrap().unwrap();
        assert_eq!(pending.id, work.id);

        let report = reconciler.run_once().await.unwrap();
        assert!(matches!(
            &report.environments[0].status,
            EnvironmentStatus::AwaitingRuntime { plan_id, steps }
                if plan_id == &work.id && *steps == 1
        ));
        let stored_empty = plan::load(&mut ctx, &empty.id).await.unwrap();
        assert_eq!(stored_empty.state, PlanState::Succeeded);
        assert_eq!(
            stored_empty.status_detail,
            "no-op; environment already current"
        );
        let pending = reconciler.pending_work("env-a").await.unwrap().unwrap();
        assert_eq!(pending.id, work.id);
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn controller_select_plan_skips_empty_computed_history() {
        let (database, mut ctx) = registered_ctx("select-plan-has-steps", &["stage"]).await;
        for created_at in 1..=12 {
            let empty = test_empty_plan("stage", created_at, PlanState::Computed);
            plan::store(&mut ctx, &empty).await.unwrap();
        }
        let work = test_plan("stage", 100, PlanState::Computed);
        plan::store(&mut ctx, &work).await.unwrap();

        let mut environment = ctx
            .get(&crate::ontology::env_id("stage"))
            .await
            .unwrap()
            .unwrap();
        environment
            .properties
            .insert("deployed.api".into(), "1.0.0".into());
        ctx.put(environment).await.unwrap();
        ctx.put(crate::pb::record::Object {
            id: "tenkai:channel:api/stable".into(),
            kind: crate::ontology::KIND_CHANNEL.into(),
            name: "api/stable".into(),
            namespace: crate::ontology::NS.into(),
            external_id: String::new(),
            properties: std::collections::HashMap::from([
                ("product".into(), "api".into()),
                ("channel".into(), "stable".into()),
                ("current_version".into(), "2.0.0".into()),
                ("current_release".into(), "tenkai:release:api@2.0.0".into()),
            ]),
            created: crate::now_millis(),
            updated: crate::now_millis(),
        })
        .await
        .unwrap();
        // Plans for a channel need the environment to subscribe to it.
        ctx.link(
            &crate::ontology::env_id("stage"),
            "tenkai:channel:api/stable",
            crate::ontology::REL_SUBSCRIBES,
        )
        .await
        .unwrap();

        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        let report = reconciler.run_once().await.unwrap();
        assert!(
            matches!(
                &report.environments[0].status,
                EnvironmentStatus::AwaitingApproval { plan_id, steps, .. }
                    if plan_id == &work.id && *steps == 1
            ),
            "{:?}",
            report.environments[0].status
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn controller_select_plan_skips_superseded_batches() {
        let (database, mut ctx) = registered_ctx("select-plan-batches", &["stage"]).await;
        for created_at in 1..=12 {
            let stale =
                test_upgrade_plan("stage", created_at, PlanState::Computed, "0.9.0", "1.0.0");
            plan::store(&mut ctx, &stale).await.unwrap();
        }
        let work = test_plan("stage", 100, PlanState::Computed);
        plan::store(&mut ctx, &work).await.unwrap();

        let mut environment = ctx
            .get(&crate::ontology::env_id("stage"))
            .await
            .unwrap()
            .unwrap();
        environment
            .properties
            .insert("deployed.api".into(), "1.0.0".into());
        ctx.put(environment).await.unwrap();
        ctx.put(crate::pb::record::Object {
            id: "tenkai:channel:api/stable".into(),
            kind: crate::ontology::KIND_CHANNEL.into(),
            name: "api/stable".into(),
            namespace: crate::ontology::NS.into(),
            external_id: String::new(),
            properties: std::collections::HashMap::from([
                ("product".into(), "api".into()),
                ("channel".into(), "stable".into()),
                ("current_version".into(), "2.0.0".into()),
                ("current_release".into(), "tenkai:release:api@2.0.0".into()),
            ]),
            created: crate::now_millis(),
            updated: crate::now_millis(),
        })
        .await
        .unwrap();
        // Plans for a channel need the environment to subscribe to it.
        ctx.link(
            &crate::ontology::env_id("stage"),
            "tenkai:channel:api/stable",
            crate::ontology::REL_SUBSCRIBES,
        )
        .await
        .unwrap();

        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        let report = reconciler.run_once().await.unwrap();
        assert!(
            matches!(
                &report.environments[0].status,
                EnvironmentStatus::AwaitingApproval { plan_id, steps, .. }
                    if plan_id == &work.id && *steps == 1
            ),
            "{:?}",
            report.environments[0].status
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn controller_select_plan_fails_closed_on_status_index_poison() {
        let (database, mut ctx) = registered_ctx("select-plan-status-poison", &["stage"]).await;
        let work = test_plan("stage", 100, PlanState::Computed);
        plan::store(&mut ctx, &work).await.unwrap();

        let mut poisoned = ctx.get(&work.id).await.unwrap().unwrap();
        poisoned
            .properties
            .insert("status".into(), "succeeded".into());
        ctx.put(poisoned).await.unwrap();

        let mut environment = ctx
            .get(&crate::ontology::env_id("stage"))
            .await
            .unwrap()
            .unwrap();
        environment
            .properties
            .insert("deployed.api".into(), "1.0.0".into());
        ctx.put(environment).await.unwrap();
        ctx.put(crate::pb::record::Object {
            id: "tenkai:channel:api/stable".into(),
            kind: crate::ontology::KIND_CHANNEL.into(),
            name: "api/stable".into(),
            namespace: crate::ontology::NS.into(),
            external_id: String::new(),
            properties: std::collections::HashMap::from([
                ("product".into(), "api".into()),
                ("channel".into(), "stable".into()),
                ("current_version".into(), "2.0.0".into()),
                ("current_release".into(), "tenkai:release:api@2.0.0".into()),
            ]),
            created: crate::now_millis(),
            updated: crate::now_millis(),
        })
        .await
        .unwrap();
        // Plans for a channel need the environment to subscribe to it.
        ctx.link(
            &crate::ontology::env_id("stage"),
            "tenkai:channel:api/stable",
            crate::ontology::REL_SUBSCRIBES,
        )
        .await
        .unwrap();

        let clock = crate::clock::Clock::manual(crate::now_millis());
        let reconciler = Reconciler::new(ctx.clone().with_clock(clock.clone()), config()).unwrap();
        let report = reconciler.run_once().await.unwrap();
        assert!(
            matches!(
                &report.environments[0].status,
                EnvironmentStatus::Failed { error, .. }
                    if error.contains("status index succeeded does not match payload computed")
            ),
            "{:?}",
            report.environments[0].status
        );
        // The failure backs off on the context's clock, not on real time.
        let retry_at = clock.now_millis() + 100;
        let report = reconciler.run_once().await.unwrap();
        assert_eq!(
            report.environments[0].status,
            EnvironmentStatus::Deferred { retry_at }
        );
        clock.advance(Duration::from_millis(100));
        let report = reconciler.run_once().await.unwrap();
        assert!(matches!(
            report.environments[0].status,
            EnvironmentStatus::Failed { .. }
        ));
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn controller_reconcile_fails_closed_on_environment_index_retarget() {
        let (database, mut ctx) = registered_ctx("reconcile-env-retarget", &["stage"]).await;
        let work = test_plan("stage", 100, PlanState::Computed);
        plan::store(&mut ctx, &work).await.unwrap();
        let mut retargeted = ctx.get(&work.id).await.unwrap().unwrap();
        retargeted
            .properties
            .insert("environment".into(), "other".into());
        ctx.put(retargeted).await.unwrap();

        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        let report = reconciler.run_once().await.unwrap();
        assert!(
            matches!(
                &report.environments[0].status,
                EnvironmentStatus::Failed { error, .. }
                    if error.contains("environment index other does not match payload stage")
            ),
            "{:?}",
            report.environments[0].status
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn controller_reconcile_fails_closed_on_missing_has_steps_for_stepped_plan() {
        let (database, mut ctx) = registered_ctx("reconcile-missing-has-steps", &["stage"]).await;
        let work = test_plan("stage", 100, PlanState::Computed);
        plan::store(&mut ctx, &work).await.unwrap();
        let mut missing = ctx.get(&work.id).await.unwrap().unwrap();
        missing.properties.remove("has_steps");
        ctx.put(missing).await.unwrap();

        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        let report = reconciler.run_once().await.unwrap();
        assert!(
            matches!(
                &report.environments[0].status,
                EnvironmentStatus::Failed { error, .. }
                    if error.contains("no has_steps index")
            ),
            "{:?}",
            report.environments[0].status
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn controller_reconcile_fails_closed_on_has_steps_index_poison() {
        let (database, mut ctx) = registered_ctx("reconcile-has-steps-poison", &["stage"]).await;
        let work = test_plan("stage", 100, PlanState::Computed);
        plan::store(&mut ctx, &work).await.unwrap();

        let mut poisoned = ctx.get(&work.id).await.unwrap().unwrap();
        poisoned
            .properties
            .insert("has_steps".into(), "false".into());
        ctx.put(poisoned).await.unwrap();

        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        let report = reconciler.run_once().await.unwrap();
        assert!(
            matches!(
                &report.environments[0].status,
                EnvironmentStatus::Failed { error, .. }
                    if error.contains("has_steps index false does not match payload steps")
            ),
            "{:?}",
            report.environments[0].status
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn runtime_reconcile_fails_closed_on_status_index_poison() {
        let (database, mut ctx) = registered_ctx("runtime-status-poison", &["stage"]).await;
        let work = test_plan("stage", 100, PlanState::Computed);
        plan::store(&mut ctx, &work).await.unwrap();
        let mut poisoned = ctx.get(&work.id).await.unwrap().unwrap();
        poisoned
            .properties
            .insert("status".into(), "succeeded".into());
        ctx.put(poisoned).await.unwrap();

        let reconciler = Reconciler::new(ctx.clone(), config())
            .unwrap()
            .with_runtime_environments(["stage".into()].into());
        let report = reconciler.run_once().await.unwrap();
        assert!(
            matches!(
                &report.environments[0].status,
                EnvironmentStatus::Failed { error, .. }
                    if error.contains("status index succeeded does not match payload computed")
            ),
            "{:?}",
            report.environments[0].status
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn an_enrolled_environment_is_left_to_its_runtime() {
        let (database, mut ctx) = registered_ctx("runtime-enrolled", &["stage"]).await;
        let work = test_plan("stage", 100, PlanState::Computed);
        plan::store(&mut ctx, &work).await.unwrap();
        let mut poisoned = ctx.get(&work.id).await.unwrap().unwrap();
        poisoned
            .properties
            .insert("status".into(), "succeeded".into());
        ctx.put(poisoned).await.unwrap();
        crate::runtime_credentials::mark_runtime_managed(&mut ctx, "stage")
            .await
            .unwrap();

        // The runtime path's own check fails here: the server path is not taken.
        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        let report = reconciler.run_once().await.unwrap();
        assert!(
            matches!(
                &report.environments[0].status,
                EnvironmentStatus::Failed { error, .. }
                    if error.contains("status index succeeded does not match payload computed")
            ),
            "{:?}",
            report.environments[0].status
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn bounded_tick_excludes_foreign_work_before_reconcile() {
        let (database, ctx) = registered_ctx("bounded-reconcile", &["env-a", "env-b"]).await;

        let reconciler = Reconciler::new(ctx, config()).unwrap();
        let report = reconciler
            .run_once_for(&["env-a".into(), "unknown".into()])
            .await
            .unwrap();

        assert_eq!(report.environments.len(), 1);
        assert_eq!(report.environments[0].environment, "env-a");
        assert_eq!(report.environments[0].status, EnvironmentStatus::Current);
        assert!(
            !serde_json::to_string(&report).unwrap().contains("env-b"),
            "foreign environment must be excluded before reconcile admission"
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn retired_environment_leaves_the_cached_reconcile_frontier() {
        let (database, mut ctx) = registered_ctx("retired-reconcile-frontier", &["stage"]).await;
        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        assert_eq!(reconciler.run_once().await.unwrap().environments.len(), 1);

        crate::environment::retire_environment(&mut ctx, "stage", "service ended", "operator")
            .await
            .unwrap();

        assert!(reconciler.run_once().await.unwrap().environments.is_empty());
        assert!(reconciler.pending_work("stage").await.unwrap().is_none());
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn unbounded_tick_does_not_list_kind_when_membership_is_unchanged() {
        let names: Vec<String> = (0..8).map(|i| format!("env-{i}")).collect();
        let env_refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let (database, ctx) = registered_ctx("tick-env-index", &env_refs).await;
        let reconciler = Reconciler::new(ctx, config()).unwrap();

        let (reports, log) = super::tick_admission::admission_io::capture(|| async {
            let first = reconciler.run_once().await.unwrap();
            let second = reconciler.run_once().await.unwrap();
            (first, second)
        })
        .await;
        let (first, second) = reports;

        assert_eq!(first.environments.len(), 8);
        // Nothing changed, so the quiet environments are not evaluated (#1569).
        assert!(second.environments.is_empty(), "{second:?}");
        assert_eq!(
            first
                .environments
                .iter()
                .map(|row| row.environment.as_str())
                .collect::<Vec<_>>(),
            names.iter().map(String::as_str).collect::<Vec<_>>()
        );
        assert_eq!(log.list_kinds, vec![crate::ontology::KIND_ENVIRONMENT]);
        assert_eq!(log.list_kind_ids, vec![crate::ontology::KIND_ENVIRONMENT]);
        assert!(
            log.gets.is_empty(),
            "unchanged membership must not get environment objects: {:?}",
            log.gets
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn bounded_tick_gets_only_allowed_environment_names() {
        let (database, ctx) =
            registered_ctx("bounded-env-gets", &["env-a", "env-b", "env-c"]).await;
        let reconciler = Reconciler::new(ctx, config()).unwrap();

        let (report, log) = super::tick_admission::admission_io::capture(|| async {
            reconciler
                .run_once_for(&["env-a".into(), "unknown".into()])
                .await
                .unwrap()
        })
        .await;

        assert_eq!(report.environments.len(), 1);
        assert_eq!(report.environments[0].environment, "env-a");
        assert!(
            log.list_kinds.is_empty(),
            "bounded tick listed the fleet: {:?}",
            log.list_kinds
        );
        assert!(
            log.list_kind_ids.is_empty(),
            "bounded tick listed fleet ids: {:?}",
            log.list_kind_ids
        );
        let mut gets = log.gets;
        gets.sort();
        assert_eq!(
            gets,
            vec![
                crate::ontology::env_id("env-a"),
                crate::ontology::env_id("unknown"),
            ]
        );
        assert!(
            !gets.iter().any(|id| id == &crate::ontology::env_id("env-b")
                || id == &crate::ontology::env_id("env-c")),
            "bounded tick must not get unmentioned environments"
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn unbounded_tick_gets_only_environments_that_appeared() {
        let (database, mut ctx) = registered_ctx("tick-env-appear", &["env-a", "env-b"]).await;
        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();

        let (reports, log) = super::tick_admission::admission_io::capture(|| async {
            let first = reconciler.run_once().await.unwrap();
            plan::env_add(&mut ctx, "env-c", "env-c").await.unwrap();
            let second = reconciler.run_once().await.unwrap();
            (first, second)
        })
        .await;
        let (first, second) = reports;

        assert_eq!(
            first
                .environments
                .iter()
                .map(|row| row.environment.as_str())
                .collect::<Vec<_>>(),
            ["env-a", "env-b"]
        );
        assert_eq!(
            second
                .environments
                .iter()
                .map(|row| row.environment.as_str())
                .collect::<Vec<_>>(),
            ["env-c"],
            "only the new environment is due; the others stayed quiet (#1569)"
        );
        assert_eq!(log.list_kinds.len(), 1);
        assert_eq!(log.list_kind_ids.len(), 1);
        assert_eq!(log.gets, vec![crate::ontology::env_id("env-c")]);
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn unbounded_tick_drops_disappeared_environments_without_getting_them() {
        let (database, mut ctx) = registered_ctx("tick-env-disappear", &["env-a", "env-b"]).await;
        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();

        let (reports, log) = super::tick_admission::admission_io::capture(|| async {
            let first = reconciler.run_once().await.unwrap();
            ctx.delete(&crate::ontology::env_id("env-b")).await.unwrap();
            let second = reconciler.run_once().await.unwrap();
            (first, second)
        })
        .await;
        let (first, second) = reports;

        assert_eq!(first.environments.len(), 2);
        // env-a stayed quiet and env-b is gone (#1569).
        assert!(second.environments.is_empty(), "{second:?}");
        assert_eq!(log.list_kinds.len(), 1);
        assert_eq!(log.list_kind_ids.len(), 1);
        assert!(
            log.gets.is_empty(),
            "disappeared environments are dropped from the index without get: {:?}",
            log.gets
        );
        let _ = std::fs::remove_file(&database);
    }

    #[test]
    fn concurrent_ticks_serialize_an_environment() {
        let mut state = SchedulerState::default();
        assert!(matches!(state.begin("prod", 1_000), Admission::Started));
        assert!(matches!(state.begin("prod", 1_000), Admission::Busy));
        assert!(matches!(state.begin("staging", 1_000), Admission::Started));
    }

    #[test]
    fn failures_back_off_independently_and_success_resets() {
        let mut state = SchedulerState::default();
        let config = config();
        assert!(matches!(state.begin("prod", 1_000), Admission::Started));
        state.finish("prod", false, 1_000, &config);
        assert!(matches!(
            state.begin("prod", 1_099),
            Admission::Deferred(1_100)
        ));
        assert!(matches!(state.begin("staging", 1_099), Admission::Started));
        assert!(matches!(state.begin("prod", 1_100), Admission::Started));
        state.finish("prod", true, 1_100, &config);
        assert!(matches!(state.begin("prod", 1_100), Admission::Started));
    }

    #[test]
    fn retry_delay_is_capped() {
        let mut state = SchedulerState::default();
        let config = config();
        for now in [0, 100, 300, 550] {
            assert!(matches!(state.begin("prod", now), Admission::Started));
            state.finish("prod", false, now, &config);
        }
        assert!(matches!(state.begin("prod", 799), Admission::Deferred(800)));
    }

    #[test]
    fn tick_diagnostics_report_ok_without_secrets() {
        let report = TickReport {
            environments: vec![
                EnvironmentResult {
                    environment: "alpha".into(),
                    status: EnvironmentStatus::Current,
                },
                EnvironmentResult {
                    environment: "beta".into(),
                    status: EnvironmentStatus::Applied {
                        plan_id: "plan-1".into(),
                        steps: 1,
                    },
                },
            ],
        };
        let diag = report.diagnostics();
        assert_eq!(diag.outcome, "ok");
        assert_eq!(diag.environments_total, 2);
        assert_eq!(diag.environments_failed, 0);
        let encoded = serde_json::to_string(&diag).unwrap();
        assert!(!encoded.contains("Bearer"));
        assert!(!encoded.contains("secret"));

        let mut cumulative = ReconcileDiagnostics::default();
        cumulative.record_tick(&report);
        assert_eq!(cumulative.ticks_total, 1);
        assert_eq!(cumulative.ticks_failed, 0);
        assert_eq!(cumulative.last_outcome, "ok");
    }

    #[test]
    fn failed_environment_marks_tick_degraded() {
        let report = TickReport {
            environments: vec![EnvironmentResult {
                environment: "prod".into(),
                status: EnvironmentStatus::Failed {
                    error: "boom".into(),
                },
            }],
        };
        assert_eq!(report.diagnostics().outcome, "degraded");
        let mut cumulative = ReconcileDiagnostics::default();
        cumulative.record_tick(&report);
        assert_eq!(cumulative.ticks_failed, 1);
        assert_eq!(cumulative.last_outcome, "degraded");
    }

    async fn put_channel(ctx: &mut Ctx) {
        put_product_channel(ctx, "api").await;
    }

    /// `product/stable` at 2.0.0, subscribed by `stage`.
    pub(super) async fn put_product_channel(ctx: &mut Ctx, product: &str) {
        let channel_id = format!("tenkai:channel:{product}/stable");
        ctx.put(crate::pb::record::Object {
            id: channel_id.clone(),
            kind: crate::ontology::KIND_CHANNEL.into(),
            name: format!("{product}/stable"),
            namespace: crate::ontology::NS.into(),
            external_id: String::new(),
            properties: std::collections::HashMap::from([
                ("product".into(), product.into()),
                ("channel".into(), "stable".into()),
                ("current_version".into(), "2.0.0".into()),
                (
                    "current_release".into(),
                    crate::ontology::release_id(product, "2.0.0"),
                ),
            ]),
            created: crate::now_millis(),
            updated: crate::now_millis(),
        })
        .await
        .unwrap();
        // Plans for a channel need the environment to subscribe to it.
        ctx.link(
            &crate::ontology::env_id("stage"),
            &channel_id,
            crate::ontology::REL_SUBSCRIBES,
        )
        .await
        .unwrap();
    }

    /// Release `api@version` with a recall recorded on it.
    async fn put_recalled_release(ctx: &mut Ctx, version: &str) {
        ctx.put(crate::pb::record::Object {
            id: crate::ontology::release_id("api", version),
            kind: crate::ontology::KIND_RELEASE.into(),
            name: format!("api@{version}"),
            namespace: crate::ontology::NS.into(),
            external_id: String::new(),
            properties: std::collections::HashMap::from([
                ("product".into(), "api".into()),
                ("version".into(), version.into()),
                ("recalled_at".into(), "1".into()),
            ]),
            created: 1,
            updated: 1,
        })
        .await
        .unwrap();
    }

    async fn stage_with_work(label: &str) -> (std::path::PathBuf, Ctx, crate::plan::Plan) {
        let (database, mut ctx) = registered_ctx(label, &["stage"]).await;
        let work = test_plan("stage", 100, PlanState::Computed);
        plan::store(&mut ctx, &work).await.unwrap();
        let mut environment = ctx
            .get(&crate::ontology::env_id("stage"))
            .await
            .unwrap()
            .unwrap();
        environment
            .properties
            .insert("deployed.api".into(), "1.0.0".into());
        ctx.put(environment).await.unwrap();
        put_channel(&mut ctx).await;
        (database, ctx, work)
    }

    #[tokio::test]
    async fn plan_signals_read_target_and_departed_release_metadata() {
        use crate::approval_policy::DeliverySignals;
        let (database, mut ctx) = registered_ctx("delivery-signals", &["stage"]).await;
        for (version, has_migration) in [("1.0.0", "false"), ("2.0.0", "true"), ("3.0.0", "false")]
        {
            ctx.put(crate::pb::record::Object {
                id: format!("tenkai:release:api@{version}"),
                kind: crate::ontology::KIND_RELEASE.into(),
                name: format!("api@{version}"),
                namespace: crate::ontology::NS.into(),
                external_id: String::new(),
                properties: std::collections::HashMap::from([
                    ("product".into(), "api".into()),
                    ("version".into(), version.into()),
                    ("digest".into(), format!("digest-{version}")),
                    ("has_migration".into(), has_migration.into()),
                    ("changes_identity_config".into(), "false".into()),
                ]),
                created: 1,
                updated: 1,
            })
            .await
            .unwrap();
        }
        // 1.0.0 -> 3.0.0 skips past the 2.0.0 migration and still runs it.
        let upgrade = test_upgrade_plan("stage", 100, PlanState::Computed, "1.0.0", "3.0.0");
        assert_eq!(
            crate::approval_policy::delivery_signals_for_plan(&mut ctx, &upgrade)
                .await
                .unwrap(),
            DeliverySignals {
                has_migration: true,
                ..DeliverySignals::default()
            }
        );
        // 3.0.0 -> 1.0.0 skips past the 2.0.0 migration and still reverses it.
        let mut downgrade = test_upgrade_plan("stage", 101, PlanState::Computed, "3.0.0", "1.0.0");
        downgrade.steps[0].action = crate::plan::Action::Downgrade;
        assert_eq!(
            crate::approval_policy::delivery_signals_for_plan(&mut ctx, &downgrade)
                .await
                .unwrap(),
            DeliverySignals {
                reverses_migration: true,
                ..DeliverySignals::default()
            }
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn a_recall_retires_a_queued_plan_that_installs_the_release() {
        let (database, mut ctx, work) = stage_with_work("recall-retire").await;
        put_recalled_release(&mut ctx, "2.0.0").await;

        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        let report = reconciler.run_once().await.unwrap();
        let stored = plan::load(&mut ctx, &work.id).await.unwrap();
        assert_eq!(stored.state, PlanState::Failed, "{:?}", report.environments);
        assert!(
            stored
                .status_detail
                .contains("would install recalled release tenkai:release:api@2.0.0"),
            "{}",
            stored.status_detail
        );
        let _ = std::fs::remove_file(&database);
    }

    /// #1575: a planning pass that read the release before a recall landed
    /// does not carry that read to the write; admission reads it fresh.
    #[tokio::test]
    async fn a_recall_recorded_during_planning_still_refuses_the_write() {
        let (database, mut ctx, work) = stage_with_work("recall-mid-pass").await;
        let release = crate::ontology::release_id("api", "2.0.0");
        let mut operator = ctx.clone();
        let planning = ctx.share_release_reads();
        assert!(ctx.get(&release).await.unwrap().is_none());
        put_recalled_release(&mut operator, "2.0.0").await;
        assert!(
            ctx.get(&release).await.unwrap().is_none(),
            "the pass keeps its first read"
        );
        drop(planning);

        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        let report = reconciler.run_once().await.unwrap();
        let stored = plan::load(&mut ctx, &work.id).await.unwrap();
        assert_eq!(stored.state, PlanState::Failed, "{:?}", report.environments);
        assert!(
            stored
                .status_detail
                .contains("would install recalled release"),
            "{}",
            stored.status_detail
        );
        let _ = std::fs::remove_file(&database);
    }

    /// #1571: a queued roll-off off a recalled release is selected before an
    /// older unrelated plan.
    #[tokio::test]
    async fn a_roll_off_from_a_recalled_release_is_selected_first() {
        // An older web plan is not a roll-off. The fixture's api plan pins
        // 1.0.0 to restore, so the recall retires it.
        let (database, mut ctx, _) = stage_with_work("recall-priority").await;
        // Planned off a recalled release, a roll-off restores nothing.
        let mut roll_off = test_plan("stage", 200, PlanState::Computed);
        roll_off.steps[0].restore = None;
        let roll_off = sealed_test_plan(
            "stage",
            200,
            PlanState::Computed,
            roll_off.inputs,
            roll_off.steps,
        );
        plan::store(&mut ctx, &roll_off).await.unwrap();
        let unrelated =
            product_upgrade_plan("web", "stage", 50, PlanState::Computed, "1.0.0", "2.0.0");
        plan::store(&mut ctx, &unrelated).await.unwrap();
        let mut environment = ctx
            .get(&crate::ontology::env_id("stage"))
            .await
            .unwrap()
            .unwrap();
        environment
            .properties
            .insert("deployed.web".into(), "1.0.0".into());
        ctx.put(environment).await.unwrap();
        put_product_channel(&mut ctx, "web").await;

        let before = environment_lifecycle::select_plan(&mut ctx, "stage", true)
            .await
            .unwrap();
        assert_eq!(before.id, unrelated.id, "oldest plan wins without a recall");
        put_recalled_release(&mut ctx, "1.0.0").await;
        let after = environment_lifecycle::select_plan(&mut ctx, "stage", true)
            .await
            .unwrap();
        assert_eq!(after.id, roll_off.id);
        // The runtime path selects the same plan.
        let runtime = Reconciler::new(ctx.clone(), config())
            .unwrap()
            .pending_work("stage")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(runtime.id, roll_off.id);
        let _ = std::fs::remove_file(&database);
    }

    /// #1571: retiring a full batch of recalled plans does not skip the
    /// admissible plan behind it.
    #[tokio::test]
    async fn retiring_recalled_plans_keeps_the_next_batch_in_view() {
        let (database, mut ctx, _) = stage_with_work("recall-batches").await;
        for created_at in 1..=plan::EXECUTABLE_ADMISSION_BATCH as i64 {
            plan::store(
                &mut ctx,
                &test_plan("stage", created_at, PlanState::Computed),
            )
            .await
            .unwrap();
        }
        let admissible =
            product_upgrade_plan("web", "stage", 200, PlanState::Computed, "1.0.0", "2.0.0");
        plan::store(&mut ctx, &admissible).await.unwrap();
        let mut environment = ctx
            .get(&crate::ontology::env_id("stage"))
            .await
            .unwrap()
            .unwrap();
        environment
            .properties
            .insert("deployed.web".into(), "1.0.0".into());
        ctx.put(environment).await.unwrap();
        put_product_channel(&mut ctx, "web").await;
        put_recalled_release(&mut ctx, "2.0.0").await;

        let selected = environment_lifecycle::select_plan(&mut ctx, "stage", true)
            .await
            .unwrap();
        assert_eq!(selected.id, admissible.id);
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn environment_hold_plans_and_does_not_execute() {
        let (database, mut ctx, work) = stage_with_work("env-hold").await;
        crate::delivery_hold::set(
            &mut ctx,
            &crate::delivery_hold::HoldScope::environment("stage"),
            "freeze",
            "alice",
        )
        .await
        .unwrap();
        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        let report = reconciler.run_once().await.unwrap();
        assert!(
            matches!(
                &report.environments[0].status,
                EnvironmentStatus::Held {
                    plan_id,
                    steps,
                    reason,
                    scope
                } if plan_id == &work.id && *steps == 1 && reason == "freeze" && scope == "environment:stage"
            ),
            "{:?}",
            report.environments[0].status
        );
        assert_eq!(report.failures(), 0);
        assert_eq!(report.successes(), 0);
        assert_eq!(report.diagnostics().environments_held, 1);
        let error = crate::delivery_hold::require_not_held(&mut ctx, &work)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("environment:stage"), "{error}");
        let mut rollback = work.clone();
        rollback.steps[0].action = crate::plan::Action::Rollback;
        crate::delivery_hold::require_not_held(&mut ctx, &rollback)
            .await
            .unwrap();
        let stored = plan::load(&mut ctx, &work.id).await.unwrap();
        assert_eq!(stored.state, PlanState::Computed);
        crate::delivery_hold::clear(
            &mut ctx,
            &crate::delivery_hold::HoldScope::environment("stage"),
            "alice",
        )
        .await
        .unwrap();
        let report = reconciler.run_once().await.unwrap();
        assert!(
            matches!(
                &report.environments[0].status,
                EnvironmentStatus::AwaitingApproval { plan_id, steps, .. }
                    if plan_id == &work.id && *steps == 1
            ),
            "{:?}",
            report.environments[0].status
        );
        let _ = std::fs::remove_file(&database);
    }

    #[tokio::test]
    async fn channel_hold_blocks_subscribed_environment() {
        let (database, mut ctx, work) = stage_with_work("channel-hold").await;
        crate::delivery_hold::set(
            &mut ctx,
            &crate::delivery_hold::HoldScope::channel("api", "stable"),
            "channel-freeze",
            "carol",
        )
        .await
        .unwrap();
        let reconciler = Reconciler::new(ctx.clone(), config()).unwrap();
        let report = reconciler.run_once().await.unwrap();
        assert!(
            matches!(
                &report.environments[0].status,
                EnvironmentStatus::Held {
                    plan_id,
                    steps,
                    reason,
                    scope
                } if plan_id == &work.id
                    && *steps == 1
                    && reason == "channel-freeze"
                    && scope == "channel:api/stable"
            ),
            "{:?}",
            report.environments[0].status
        );
        ctx.link(
            &crate::ontology::env_id("stage"),
            "tenkai:channel:api/stable",
            crate::ontology::REL_SUBSCRIBES,
        )
        .await
        .unwrap();
        let listed = crate::environment::list_environments(&mut ctx)
            .await
            .unwrap();
        assert!(listed[0].delivery_held);
        let stored = plan::load(&mut ctx, &work.id).await.unwrap();
        assert_eq!(stored.state, PlanState::Computed);
        let _ = std::fs::remove_file(&database);
    }
}
