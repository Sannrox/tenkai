use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post, put};
use serde::{Deserialize, Serialize};

use tenkai::management_operations::ManagementOperations;
use tenkai::runtime_delivery::{ReconcilePort, RuntimeDeliveryOperations};
use tenkai::storage::OperationalStore;
use tenkai::tenant_store::TenantOperationalStore;

use super::auth::{import_development_fixture, reset_development_fixture};
use super::config::ServerConfig;
use super::debug_sessions;
use super::debug_stream::{self, DebugRelay};
use super::environment_config::{
    close_preview, configure_approval_policy, configure_bindings, configure_cluster_namespace,
    configure_cluster_namespace_bindings, configure_cluster_namespace_delete,
    configure_constraints, configure_criticality, configure_facts, configure_labels,
    configure_maintenance_window, configure_owner, configure_runner_attestation,
    configure_sealed_secrets, configure_webhooks, environment_label_history,
    list_environment_labels, list_sealed_secrets, provision_preview, register_environment,
};
use super::exports::{create_export, download_export, inspect_export, list_exports};
use super::grant_rules::{create_grant_rule, list_grant_rules, remove_grant_rule};
use super::imports::{
    content_inventory, environment_webhook_deliveries, host_webhook_deliveries, import_bundle,
    import_job, import_jobs, product_webhook_deliveries, staged_imports, trust_posture,
    trust_runway,
};
use super::inspect::{
    auth_session, backup_status, change_events, delivery_report, environment_approval_policy,
    environment_dependencies, environment_history, environment_status, fleet_status, health,
    inspect_advisory_feed, inspect_environment, inspect_plan, inspect_product_criticality,
    inspect_product_owner, inspect_recall, inspect_release, instance_explain, list_channels,
    list_environments, list_exposure_waivers, list_migrations, list_product_webhooks,
    list_recall_ranges, list_releases, observed_runtime, oidc_client, openmetrics, plan_approvals,
    query_exposures, ready, reconcile, take_backup,
};
use super::lifecycle::{
    admit_channel_instance, adopt_environment, apply_plan, approve_plan, canary_designations,
    cancel_apply, cancel_environment_freeze, channel_hold, channel_pace_progress,
    channel_promotion_policy, clear_environment_failure_threshold, clear_exposure_waiver,
    clear_product_criticality, clear_product_owner, clear_product_webhooks, clear_release_label,
    close_recall_range, configure_channel_exposure_grace, configure_channel_pace,
    configure_environment_exposure_grace, designate_canaries, environment_hold,
    exclude_from_recall_range, import_derived_criticality, install_model_evaluation_trust,
    list_release_labels, pause_channel_policy, plan_environment, plan_identity_issuer,
    prepare_identity_issuer, promote_release, publish_release, recall_release,
    reconcile_deployment, record_model_evaluation_evidence, record_recall_range,
    record_software_compatibility_evidence, release_channel_hold, release_environment_hold,
    release_label_history, remove_channel_head, remove_recall_range_exclusion,
    resume_channel_policy, retire_environment, retry_failed_target, rewrap_identity_issuer,
    rewrap_sealed_secrets, rollback_environment, schedule_environment_freeze, set_channel_hold,
    set_channel_recall_rule, set_environment_failure_threshold, set_environment_hold,
    set_exposure_waiver, set_product_criticality, set_product_owner, set_product_webhook,
    set_release_label, software_compatibility_report, start_environment, stop_environment,
    subscribe_environment, unsubscribe_environment, widen_recall, withdraw_plan,
};
use super::package_migration::{
    apply_package_migration, package_migration_status, preview_package_migration,
    resume_package_migration, rollback_package_migration,
};
use super::runtime::{
    create_runtime_enrollment, inspect_runtime_runner, list_environment_recipients,
    list_runtime_runners, revoke_runtime_credential, revoke_runtime_credential_legacy,
    runtime_certificate, runtime_certificates, runtime_complete, runtime_debug_command,
    runtime_debug_session_close, runtime_debug_stream_error, runtime_enroll, runtime_health,
    runtime_heartbeat, runtime_host_records, runtime_inventory, runtime_issuer_candidate,
    runtime_progress, runtime_release, runtime_self_release, runtime_work,
};

pub(super) struct AppState {
    pub(super) config: ServerConfig,
    pub(super) reconciler: Arc<dyn ReconcilePort>,
    pub(super) store: Arc<dyn OperationalStore>,
    pub(super) tenant_store: Option<Arc<dyn TenantOperationalStore>>,
    pub(super) management: Arc<ManagementOperations>,
    pub(super) runtime_delivery: Arc<RuntimeDeliveryOperations>,
    /// Debug session terminal streams connected to this replica (#1558).
    pub(super) debug_relay: DebugRelay,
}

#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub(super) struct ServiceStatus {
    pub(super) status: &'static str,
    /// This server's version (#761).
    pub(super) version: &'static str,
    /// The worst status of the host's certificates (#676), when any are
    /// configured. It never fails readiness; `GET /v1/trust` has details.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(transform = tenkai::schema_contract::omitted_when_none)]
    pub(super) trust: Option<tenkai::trust_posture::TrustStatus>,
    pub(super) profile: String,
    pub(super) capabilities: Vec<String>,
    /// API contract ids this server serves, for client compatibility checks.
    pub(super) contracts: Vec<&'static str>,
    /// `configured` when a grant rule gives fleet management, else `missing`
    /// (#815), for a console's first-run screen. Never names a rule. Absent
    /// while the server is still opening.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(transform = tenkai::schema_contract::omitted_when_none)]
    pub(super) first_administrator: Option<tenkai::oidc_verifier::FirstAdministrator>,
    /// How many stored grant rules this replica withholds (#850): rows it
    /// cannot read or rules that fail its checks, for example written by a
    /// newer release. Never names a rule; `GET /v1/grant-rules` lists them.
    /// Absent when none; it never fails readiness.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(transform = tenkai::schema_contract::omitted_when_none)]
    pub(super) stored_grant_rules_withheld: Option<usize>,
    /// Backup age when backups are configured. `stale` or `missing` degrades
    /// health without failing readiness: the server can still do its work.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(transform = tenkai::schema_contract::omitted_when_none)]
    pub(super) backup: Option<tenkai::backup::BackupHealth>,
    /// Clock skew against the configured time source. `refuse` blocks
    /// approvals, applies and runtime lease claims; readiness stays up.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(transform = tenkai::schema_contract::omitted_when_none)]
    pub(super) clock: Option<tenkai::clock_guard::ClockHealth>,
    /// Writer-lease holders of peer replicas whose installed executors
    /// differ from this one's (ADR 0057). Plans are refused for executors
    /// a peer lacks. Absent when all match; it never fails readiness.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) replica_executors_differ: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub(super) struct ErrorBody {
    pub(super) error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = tenkai::schema_contract::omitted_when_none)]
    pub(super) reason: Option<tenkai::command_result::CommandRefusalReason>,
    /// The selector clause that does not parse, on an `invalid_selector`
    /// refusal of a malformed clause.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = tenkai::schema_contract::omitted_when_none)]
    pub(super) clause: Option<String>,
}

pub fn router(
    config: ServerConfig,
    reconciler: Arc<dyn ReconcilePort>,
    store: Arc<dyn OperationalStore>,
) -> anyhow::Result<Router> {
    config.validate()?;
    let auth = config.build_auth_stack()?;
    let metrics_enabled = config.metrics_enabled;
    let development_fixtures_enabled = config.development_fixtures.is_some();
    let mut runtime_delivery = RuntimeDeliveryOperations::new(
        config.runtime_assignments.clone(),
        reconciler.clone(),
        store.clone(),
    );
    if let Some(ca) = &config.runner_ca {
        runtime_delivery = runtime_delivery.with_runner_ca(ca.clone());
    }
    let runtime_delivery = Arc::new(runtime_delivery);
    let package_migration_trust_roots = match &config.package_migration_trust_roots {
        Some(path) => Some(tenkai::package_migration::load_trust_roots(path)?),
        None => None,
    };
    // Loaded once here, unlike the roots verifiers read per use, so
    // `/v1/trust` shows what is in force beside the file (#811).
    let mut config = config;
    if let Some(roots) = &package_migration_trust_roots {
        config
            .trust_sources
            .loaded_signing
            .push(tenkai::trust_posture::LoadedSigning {
                purpose: "package_migration_approval".into(),
                name: "package migration trust roots in use".into(),
                signers: roots
                    .signers
                    .iter()
                    .map(|signer| tenkai::trust_posture::LoadedSigner {
                        key_id: signer.key_id.clone(),
                        identity: signer.identity.clone(),
                        not_before: signer.not_before,
                        not_after: signer.not_after,
                    })
                    .collect(),
            });
    }
    let management = Arc::new(
        ManagementOperations::new(
            auth,
            config.requirements.tenant_mode,
            reconciler.clone(),
            store.clone(),
            config.tenant_store.clone(),
            package_migration_trust_roots,
            config.release_trust_roots.clone(),
            config.environment_management_assignments.clone(),
        )
        .with_agent_actor_policy(config.agent_actor_policy)
        .with_static_runtime_runners(&config.runtime_assignments)
        .with_runner_certificates_admitted(config.runner_certificates_admitted),
    );
    refresh_trust_status(&config);
    let mut router = Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .route("/v1/auth/oidc", get(oidc_client))
        .route("/v1/auth/me", get(auth_session))
        .route("/v1/reconcile", post(reconcile))
        .route("/v1/fleet/status", get(fleet_status))
        .route("/v1/backups", get(backup_status).post(take_backup))
        .route(
            "/v1/grant-rules",
            get(list_grant_rules)
                .post(create_grant_rule)
                .delete(remove_grant_rule),
        )
        .route("/v1/exports", get(list_exports).post(create_export))
        .route("/v1/exports/{id}", get(inspect_export))
        .route("/v1/exports/{id}/download", get(download_export))
        .route("/v1/imports", get(import_jobs).post(import_bundle))
        .route("/v1/imports/staged", get(staged_imports))
        .route("/v1/imports/{id}", get(import_job))
        .route("/v1/content/inventory", get(content_inventory))
        .route("/v1/trust", get(trust_posture))
        .route("/v1/trust/runway", get(trust_runway))
        .route("/v1/webhooks/deliveries", get(host_webhook_deliveries))
        .route(
            "/v1/environments/{environment}/webhooks/deliveries",
            get(environment_webhook_deliveries),
        )
        .route(
            "/v1/products/{product}/webhooks/deliveries",
            get(product_webhook_deliveries),
        )
        .route("/v1/events", get(change_events))
        .route(
            "/v1/environments",
            get(list_environments).post(register_environment),
        )
        .route("/v1/environments/preview", post(provision_preview))
        .route(
            "/v1/environments/{environment}/close-preview",
            post(close_preview),
        )
        .route(
            "/v1/releases",
            get(list_releases)
                .post(publish_release)
                .layer(DefaultBodyLimit::max(
                    tenkai::management_lifecycle::MAX_REMOTE_PUBLISH_HTTP_BYTES,
                )),
        )
        .route("/v1/exposures", get(query_exposures))
        .route(
            "/v1/exposures/waivers",
            get(list_exposure_waivers).post(set_exposure_waiver),
        )
        .route("/v1/exposures/waivers/clear", post(clear_exposure_waiver))
        .route("/v1/advisory-feed", get(inspect_advisory_feed))
        .route("/v1/criticality/derived", post(import_derived_criticality))
        .route("/v1/channels", get(list_channels))
        .route("/v1/migrations", get(list_migrations))
        .route(
            "/v1/environments/{environment}/compatibility/evidence",
            post(record_software_compatibility_evidence),
        )
        .route(
            "/v1/environments/{environment}/compatibility/{release}",
            get(software_compatibility_report),
        )
        .route("/v1/environments/{environment}", get(inspect_environment))
        .route(
            "/v1/environments/{environment}/status",
            get(environment_status),
        )
        .route(
            "/v1/environments/{environment}/instances/{instance}/explain",
            get(instance_explain),
        )
        .route(
            "/v1/environments/{environment}/dependencies",
            get(environment_dependencies),
        )
        .route(
            "/v1/environments/{environment}/history",
            get(environment_history),
        )
        .route(
            "/v1/environments/{environment}/delivery-report",
            get(delivery_report),
        )
        .route(
            "/v1/environments/{environment}/approval-policy",
            get(environment_approval_policy)
                .put(configure_approval_policy)
                .delete(configure_approval_policy),
        )
        .route(
            "/v1/environments/{environment}/facts",
            put(configure_facts).delete(configure_facts),
        )
        .route(
            "/v1/environments/{environment}/labels/history",
            get(environment_label_history),
        )
        .route(
            "/v1/environments/{environment}/labels",
            get(list_environment_labels)
                .put(configure_labels)
                .delete(configure_labels),
        )
        .route(
            "/v1/environments/{environment}/bindings",
            put(configure_bindings).delete(configure_bindings),
        )
        .route(
            "/v1/environments/{environment}/cluster-namespaces/{name}",
            put(configure_cluster_namespace).delete(configure_cluster_namespace),
        )
        .route(
            "/v1/environments/{environment}/cluster-namespaces/{name}/delete",
            put(configure_cluster_namespace_delete),
        )
        .route(
            "/v1/environments/{environment}/cluster-namespace-bindings",
            put(configure_cluster_namespace_bindings).delete(configure_cluster_namespace_bindings),
        )
        .route(
            "/v1/environments/{environment}/sealed-secrets/rewrap",
            post(rewrap_sealed_secrets),
        )
        .route(
            "/v1/environments/{environment}/identity-issuer/prepare",
            post(prepare_identity_issuer),
        )
        .route(
            "/v1/environments/{environment}/identity-issuer/plan",
            post(plan_identity_issuer),
        )
        .route(
            "/v1/environments/{environment}/identity-issuer/rewrap",
            post(rewrap_identity_issuer),
        )
        .route(
            "/v1/environments/{environment}/sealed-secrets",
            get(list_sealed_secrets)
                .put(configure_sealed_secrets)
                .delete(configure_sealed_secrets),
        )
        .route(
            "/v1/environments/{environment}/runner-attestation",
            put(configure_runner_attestation).delete(configure_runner_attestation),
        )
        .route(
            "/v1/environments/{environment}/criticality",
            put(configure_criticality).delete(configure_criticality),
        )
        .route(
            "/v1/products/{product}/criticality",
            get(inspect_product_criticality)
                .put(set_product_criticality)
                .delete(clear_product_criticality),
        )
        .route(
            "/v1/canaries",
            get(canary_designations).post(designate_canaries),
        )
        .route(
            "/v1/products/{product}/owner",
            get(inspect_product_owner)
                .put(set_product_owner)
                .delete(clear_product_owner),
        )
        .route(
            "/v1/products/{product}/webhooks",
            get(list_product_webhooks)
                .put(set_product_webhook)
                .delete(clear_product_webhooks),
        )
        .route(
            "/v1/environments/{environment}/constraints",
            put(configure_constraints).delete(configure_constraints),
        )
        .route(
            "/v1/environments/{environment}/maintenance-windows/{window}",
            put(configure_maintenance_window).delete(configure_maintenance_window),
        )
        .route(
            "/v1/environments/{environment}/webhooks",
            put(configure_webhooks).delete(configure_webhooks),
        )
        .route(
            "/v1/environments/{environment}/owner",
            put(configure_owner).delete(configure_owner),
        )
        .route(
            "/v1/environments/{environment}/runtime",
            get(observed_runtime),
        )
        .route(
            "/v1/migrations/{name}/preview",
            post(preview_package_migration),
        )
        .route("/v1/migrations/{name}/apply", post(apply_package_migration))
        .route("/v1/migrations/{name}", get(package_migration_status))
        .route(
            "/v1/migrations/{name}/resume",
            post(resume_package_migration),
        )
        .route(
            "/v1/migrations/{name}/rollback",
            post(rollback_package_migration),
        )
        .route("/v1/channels/{channel}/promote", post(promote_release))
        .route(
            "/v1/model-evaluation/trust",
            post(install_model_evaluation_trust),
        )
        .route(
            "/v1/model-evaluation/evidence",
            post(record_model_evaluation_evidence),
        )
        .route(
            "/v1/releases/{release}/recall",
            get(inspect_recall).post(recall_release),
        )
        .route("/v1/releases/{release}/recall/widen", post(widen_recall))
        .route(
            "/v1/releases/{product}/{version}/verification",
            get(inspect_release),
        )
        .route(
            "/v1/releases/{product}/{version}/labels/history",
            get(release_label_history),
        )
        .route(
            "/v1/releases/{product}/{version}/labels",
            get(list_release_labels)
                .put(set_release_label)
                .delete(clear_release_label),
        )
        .route(
            "/v1/products/{product}/recall-ranges",
            get(list_recall_ranges),
        )
        .route(
            "/v1/products/{product}/recall-range",
            post(record_recall_range),
        )
        .route(
            "/v1/products/{product}/recall-range/close",
            post(close_recall_range),
        )
        .route(
            "/v1/products/{product}/recall-range/exclude",
            post(exclude_from_recall_range),
        )
        .route(
            "/v1/products/{product}/recall-range/exclude/remove",
            post(remove_recall_range_exclusion),
        )
        .route(
            "/v1/environments/{environment}/subscriptions",
            post(subscribe_environment),
        )
        .route(
            "/v1/environments/{environment}/subscriptions/{product}",
            delete(unsubscribe_environment),
        )
        .route(
            "/v1/environments/{environment}/deployments/{product}/reconcile",
            post(reconcile_deployment),
        )
        .route(
            "/v1/environments/{environment}/retire",
            post(retire_environment),
        )
        .route(
            "/v1/environments/{environment}/plans",
            post(plan_environment),
        )
        .route("/v1/plans/{plan_id}", get(inspect_plan))
        .route("/v1/plans/{plan_id}/approvals", get(plan_approvals))
        .route("/v1/plans/{plan_id}/approve", post(approve_plan))
        .route("/v1/plans/{plan_id}/apply", post(apply_plan))
        .route("/v1/plans/{plan_id}/withdraw", post(withdraw_plan))
        .route(
            "/v1/environments/{environment}/apply/cancel",
            post(cancel_apply),
        )
        .route(
            "/v1/environments/{environment}/rollback",
            post(rollback_environment),
        )
        .route(
            "/v1/environments/{environment}/stop",
            post(stop_environment),
        )
        .route(
            "/v1/environments/{environment}/start",
            post(start_environment),
        )
        .route(
            "/v1/environments/{environment}/adopt",
            post(adopt_environment),
        )
        .route(
            "/v1/environments/{environment}/hold",
            get(environment_hold).post(set_environment_hold),
        )
        .route(
            "/v1/environments/{environment}/hold/release",
            post(release_environment_hold),
        )
        .route(
            "/v1/environments/{environment}/hold/schedule",
            post(schedule_environment_freeze),
        )
        .route(
            "/v1/environments/{environment}/hold/cancel",
            post(cancel_environment_freeze),
        )
        .route(
            "/v1/environments/{environment}/hold/threshold",
            post(set_environment_failure_threshold),
        )
        .route(
            "/v1/environments/{environment}/hold/threshold/clear",
            post(clear_environment_failure_threshold),
        )
        .route(
            "/v1/environments/{environment}/failed-targets/{product}/retry",
            post(retry_failed_target),
        )
        .route(
            "/v1/environments/{environment}/exposure-grace",
            post(configure_environment_exposure_grace),
        )
        .route(
            "/v1/products/{product}/channels/{channel}/hold",
            get(channel_hold).post(set_channel_hold),
        )
        .route(
            "/v1/products/{product}/channels/{channel}/hold/release",
            post(release_channel_hold),
        )
        .route(
            "/v1/products/{product}/channels/{channel}/remove",
            post(remove_channel_head),
        )
        .route(
            "/v1/products/{product}/channels/{channel}/pace",
            get(channel_pace_progress).post(configure_channel_pace),
        )
        .route(
            "/v1/products/{product}/channels/{channel}/policy",
            get(channel_promotion_policy).put(set_channel_recall_rule),
        )
        .route(
            "/v1/products/{product}/channels/{channel}/policy/pause",
            post(pause_channel_policy),
        )
        .route(
            "/v1/products/{product}/channels/{channel}/policy/resume",
            post(resume_channel_policy),
        )
        .route(
            "/v1/products/{product}/channels/{channel}/admit",
            post(admit_channel_instance),
        )
        .route(
            "/v1/products/{product}/channels/{channel}/exposure-grace",
            post(configure_channel_exposure_grace),
        )
        .route(
            "/v1/runtime/environments/{environment}/work",
            get(runtime_work),
        )
        .route(
            "/v1/runtime/environments/{environment}/complete",
            post(runtime_complete),
        )
        .route(
            "/v1/runtime/environments/{environment}/heartbeat",
            post(runtime_heartbeat),
        )
        .route(
            "/v1/runtime/environments/{environment}/progress",
            post(runtime_progress),
        )
        .route(
            "/v1/runtime/environments/{environment}/inventory",
            post(runtime_inventory),
        )
        .route(
            "/v1/runtime/environments/{environment}/host-records",
            post(runtime_host_records),
        )
        .route(
            "/v1/runtime/environments/{environment}/certificates",
            post(runtime_certificates),
        )
        .route(
            "/v1/runtime/environments/{environment}/health",
            post(runtime_health),
        )
        .route(
            "/v1/runtime/environments/{environment}/debug-sessions/{session}/close",
            post(runtime_debug_session_close),
        )
        .route(
            "/v1/runtime/environments/{environment}/debug-sessions/{session}/stream",
            get(debug_stream::runtime_stream),
        )
        .route(
            "/v1/runtime/environments/{environment}/debug-sessions/{session}/stream-error",
            post(runtime_debug_stream_error),
        )
        .route(
            "/v1/runtime/environments/{environment}/debug-sessions/{session}/commands",
            post(runtime_debug_command),
        )
        .route(
            "/v1/runtime/environments/{environment}/identity-issuer/candidate",
            post(runtime_issuer_candidate),
        )
        .route(
            "/v1/runtime/environments/{environment}/self-release",
            post(runtime_self_release),
        )
        .route(
            "/v1/runtime/environments/{environment}/release",
            post(runtime_release),
        )
        .route(
            "/v1/runtime/environments/{environment}/enroll",
            post(runtime_enroll),
        )
        .route(
            "/v1/runtime/environments/{environment}/certificate",
            post(runtime_certificate),
        )
        .route(
            "/v1/environments/{environment}/runtime-enrollments",
            post(create_runtime_enrollment),
        )
        .route(
            "/v1/runtime-credentials/{credential_id}/revoke",
            post(revoke_runtime_credential_legacy),
        )
        .route("/v1/runners", get(list_runtime_runners))
        .route("/v1/runners/{credential_id}", get(inspect_runtime_runner))
        .route(
            "/v1/environments/{environment}/recipient-keys",
            get(list_environment_recipients),
        )
        .route(
            "/v1/runners/{credential_id}/revoke",
            post(revoke_runtime_credential),
        )
        .route(
            "/v1/debug-sessions",
            get(debug_sessions::list_debug_sessions).post(debug_sessions::open_debug_session),
        )
        .route(
            "/v1/debug-sessions/{session}",
            get(debug_sessions::inspect_debug_session),
        )
        .route(
            "/v1/debug-sessions/{session}/close",
            post(debug_sessions::close_debug_session),
        )
        .route(
            "/v1/debug-sessions/{session}/elevations",
            get(debug_sessions::list_debug_elevations)
                .post(debug_sessions::request_debug_elevation),
        )
        .route(
            "/v1/debug-sessions/{session}/elevations/{elevation}/approvals",
            post(debug_sessions::approve_debug_elevation),
        )
        .route(
            "/v1/debug-sessions/{session}/elevations/{elevation}/revoke",
            post(debug_sessions::revoke_debug_elevation),
        )
        .route(
            "/v1/debug-sessions/{session}/stream",
            get(debug_stream::operator_stream),
        );
    if metrics_enabled {
        router = router.route("/metrics", get(openmetrics));
    }
    if development_fixtures_enabled {
        router = router
            .route(
                "/v1/development/fixtures/import",
                post(import_development_fixture),
            )
            .route(
                "/v1/development/fixtures/{fixture_id}",
                axum::routing::delete(reset_development_fixture),
            );
    }
    Ok(router
        .layer(axum::middleware::from_fn(continue_trace))
        .with_state(Arc::new(AppState {
            tenant_store: config.tenant_store.clone(),
            management,
            config,
            reconciler,
            store,
            runtime_delivery,
            debug_relay: DebugRelay::default(),
        })))
}

/// Run the request inside the caller's trace when it sends a valid
/// `traceparent`, so Tenkai's spans continue it. A missing or malformed value
/// starts a fresh trace; it never refuses the request and is never recorded.
async fn continue_trace(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let parent = request
        .headers()
        .get("traceparent")
        .and_then(|value| value.to_str().ok())
        .and_then(tenkai::telemetry::TraceContext::from_traceparent);
    match parent {
        Some(parent) => tenkai::telemetry::in_trace(parent, next.run(request)).await,
        None => next.run(request).await,
    }
}

/// Keep `config.trust_status` current: computed now, then every minute on a
/// blocking thread, so health probes read a snapshot and never trust files.
fn refresh_trust_status(config: &ServerConfig) {
    if config.trust_sources.is_empty() {
        return;
    }
    let compute = {
        let sources = config.trust_sources.clone();
        move || tenkai::trust_posture::posture(&sources, tenkai::now_millis() / 1_000).snapshot()
    };
    if let Ok(mut status) = config.trust_status.write() {
        *status = Some(compute());
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let snapshot = Arc::downgrade(&config.trust_status);
    runtime.spawn(async move {
        let mut ticks = tokio::time::interval(std::time::Duration::from_secs(60));
        ticks.tick().await;
        loop {
            ticks.tick().await;
            // Stops once the server, and with it the snapshot, is gone.
            let Some(target) = snapshot.upgrade() else {
                return;
            };
            if let Ok(status) = tokio::task::spawn_blocking(compute.clone()).await
                && let Ok(mut current) = target.write()
            {
                *current = Some(status);
            }
        }
    });
}
