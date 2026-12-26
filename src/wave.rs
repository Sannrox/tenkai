//! Multi-environment rollout waves.
//!
//! `run_wave_observe` reports ordered delivery posture and never applies or
//! promotes. Executable waves (`start_or_resume` / `advance`) persist a durable
//! coordinator over existing per-environment plans (ADR 0017). Canary
//! promotion evidence remains the promotion gate; waves do not replace it.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::client::Ctx;
use crate::fleet::{self, FleetEnvironmentRow};
use crate::plan;

mod execution;

pub use execution::{
    ExecutableWaveSpec, WAVE_FORMAT_VERSION, WaveAuthorization, WaveEnvironmentRecord,
    WaveEnvironmentStatus, WaveRecord, WaveStatus, advance, format_wave, load_wave, rollback_wave,
    run_until_blocked, start_or_resume, stop_wave,
};

/// How the wave behaves after an environment fails observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaveFailPolicy {
    /// Stop the wave; remaining environments are skipped.
    StopOnFailure,
    /// Continue through the full cohort.
    Continue,
}

/// Explicit ordered cohort for one wave run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaveSpec {
    pub environments: Vec<String>,
    pub fail_policy: WaveFailPolicy,
}

impl WaveSpec {
    pub fn new(
        environments: impl IntoIterator<Item = String>,
        stop_on_failure: bool,
    ) -> Result<Self> {
        let environments: Vec<String> = environments.into_iter().collect();
        if environments.is_empty() {
            bail!("wave cohort must not be empty");
        }
        let mut seen = std::collections::BTreeSet::new();
        for name in &environments {
            if name.trim().is_empty() {
                bail!("wave cohort environment names must not be empty");
            }
            if !seen.insert(name.clone()) {
                bail!("wave cohort contains duplicate environment {name}");
            }
        }
        Ok(Self {
            environments,
            fail_policy: if stop_on_failure {
                WaveFailPolicy::StopOnFailure
            } else {
                WaveFailPolicy::Continue
            },
        })
    }
}

/// Outcome for one environment in the wave order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaveOutcomeStatus {
    /// Environment is current on all subscribed products and healthy.
    Success,
    /// Deployed versions lag channel heads (not a hard failure unless policy says so).
    Behind,
    /// Health unknown/error or inspection failed.
    Failed,
    /// No subscriptions.
    Empty,
    /// Not processed because an earlier failure stopped the wave.
    Skipped,
    /// Environment is not registered.
    Missing,
}

impl WaveOutcomeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Behind => "behind",
            Self::Failed => "failed",
            Self::Empty => "empty",
            Self::Skipped => "skipped",
            Self::Missing => "missing",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaveEnvironmentOutcome {
    pub environment: String,
    pub order: u32,
    pub status: WaveOutcomeStatus,
    pub detail: String,
    /// When observed, the fleet posture string for the environment.
    pub posture: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaveReport {
    pub outcomes: Vec<WaveEnvironmentOutcome>,
    pub stopped_early: bool,
    pub success_count: usize,
    pub failed_count: usize,
    pub skipped_count: usize,
}

/// Observe an ordered cohort using existing inspect/fleet posture (no apply).
///
/// Failures are `Failed` or `Missing`. With `StopOnFailure`, later environments
/// are `Skipped`. Behind/empty are reported but do not stop the wave.
pub async fn run_wave_observe(ctx: &mut Ctx, spec: &WaveSpec) -> Result<WaveReport> {
    let mut outcomes = Vec::with_capacity(spec.environments.len());
    let mut stopped_early = false;
    let mut failing = false;

    for (index, name) in spec.environments.iter().enumerate() {
        let order = index as u32;
        if failing && matches!(spec.fail_policy, WaveFailPolicy::StopOnFailure) {
            outcomes.push(WaveEnvironmentOutcome {
                environment: name.clone(),
                order,
                status: WaveOutcomeStatus::Skipped,
                detail: "skipped after earlier wave failure".into(),
                posture: None,
            });
            stopped_early = true;
            continue;
        }

        let outcome = match plan::inspect_environment(ctx, name).await {
            Ok(report) => {
                let row = fleet::fleet_status_from_inspects(vec![report]).environments;
                let Some(row) = row.into_iter().next() else {
                    bail!("inspecting {name} yielded no fleet row");
                };
                classify_row(name, order, &row)
            }
            Err(error) => {
                let message = error.to_string();
                if message.contains("not registered") {
                    WaveEnvironmentOutcome {
                        environment: name.clone(),
                        order,
                        status: WaveOutcomeStatus::Missing,
                        detail: message,
                        posture: None,
                    }
                } else {
                    WaveEnvironmentOutcome {
                        environment: name.clone(),
                        order,
                        status: WaveOutcomeStatus::Failed,
                        detail: message,
                        posture: None,
                    }
                }
            }
        };

        if matches!(
            outcome.status,
            WaveOutcomeStatus::Failed | WaveOutcomeStatus::Missing
        ) {
            failing = true;
        }
        outcomes.push(outcome);
    }

    Ok(summarize(outcomes, stopped_early))
}

fn classify_row(name: &str, order: u32, row: &FleetEnvironmentRow) -> WaveEnvironmentOutcome {
    let (status, detail) = match row.posture.as_str() {
        "current" => (
            WaveOutcomeStatus::Success,
            "all subscribed products current and healthy".into(),
        ),
        "behind" => (
            WaveOutcomeStatus::Behind,
            format!(
                "behind={} missing={} (not a hard wave failure)",
                row.products_behind, row.products_missing
            ),
        ),
        "unhealthy" => (
            WaveOutcomeStatus::Failed,
            format!("unhealthy health_summary={}", row.health_summary),
        ),
        "empty" => (WaveOutcomeStatus::Empty, "no channel subscriptions".into()),
        other => (
            WaveOutcomeStatus::Failed,
            format!("unexpected posture {other}"),
        ),
    };
    WaveEnvironmentOutcome {
        environment: name.into(),
        order,
        status,
        detail,
        posture: Some(row.posture.clone()),
    }
}

fn summarize(outcomes: Vec<WaveEnvironmentOutcome>, stopped_early: bool) -> WaveReport {
    let success_count = outcomes
        .iter()
        .filter(|o| matches!(o.status, WaveOutcomeStatus::Success))
        .count();
    let failed_count = outcomes
        .iter()
        .filter(|o| {
            matches!(
                o.status,
                WaveOutcomeStatus::Failed | WaveOutcomeStatus::Missing
            )
        })
        .count();
    let skipped_count = outcomes
        .iter()
        .filter(|o| matches!(o.status, WaveOutcomeStatus::Skipped))
        .count();
    WaveReport {
        outcomes,
        stopped_early,
        success_count,
        failed_count,
        skipped_count,
    }
}

/// Format a human-readable wave report (no secrets).
pub fn format_report(report: &WaveReport) -> String {
    let mut lines = vec![format!(
        "wave outcomes={} success={} failed={} skipped={} stopped_early={}",
        report.outcomes.len(),
        report.success_count,
        report.failed_count,
        report.skipped_count,
        report.stopped_early
    )];
    lines.push(format!(
        "{:<6} {:<16} {:<10} detail",
        "order", "environment", "status"
    ));
    for outcome in &report.outcomes {
        lines.push(format!(
            "{:<6} {:<16} {:<10} {}",
            outcome.order,
            outcome.environment,
            outcome.status.as_str(),
            outcome.detail
        ));
    }
    lines.push(
        "note: waves observe delivery posture; canary promotion evidence remains the channel promotion gate (see canary docs / #7)"
            .into(),
    );
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Ctx;
    use crate::fleet::fleet_status_from_inspects;
    use crate::plan::{EnvironmentInspectReport, EnvironmentSubscriptionView};

    fn report(
        name: &str,
        posture_state: &str,
        health: Option<&str>,
        error: Option<&str>,
    ) -> EnvironmentInspectReport {
        let (deployed, head, state) = match posture_state {
            "current" => (Some("1.0.0"), "1.0.0", "current"),
            "behind" => (Some("1.0.0"), "2.0.0", "behind"),
            "unhealthy" => (Some("1.0.0"), "1.0.0", "unknown"),
            _ => (None, "1.0.0", "missing"),
        };
        EnvironmentInspectReport {
            name: name.into(),
            id: format!("tenkai:env:{name}"),
            description: String::new(),
            subscriptions: if posture_state == "empty" {
                Vec::new()
            } else {
                vec![EnvironmentSubscriptionView {
                    product: "api".into(),

                    instance: "api".into(),
                    channel: "stable".into(),
                    head: head.into(),
                    deployed: deployed.map(str::to_string),
                    health: health.map(str::to_string),
                    error: error.map(str::to_string),
                    overlay_digest: None,
                    applied_overlay: None,
                    state: state.into(),
                    delivery_hold: None,
                    spec_drift: None,
                    recall: None,
                }]
            },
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
        }
    }

    #[test]
    fn stop_on_failure_skips_remaining() {
        let a = report("alpha", "current", Some("healthy"), None);
        let b = report("beta", "unhealthy", Some("unknown"), Some("probe failed"));
        let c = report("gamma", "current", Some("healthy"), None);
        // Simulate classify order without full store.
        let rows: Vec<_> = [a, b, c]
            .into_iter()
            .map(|r| {
                fleet_status_from_inspects(vec![r])
                    .environments
                    .into_iter()
                    .next()
                    .unwrap()
            })
            .collect();
        let mut outcomes = Vec::new();
        let mut failing = false;
        let stop = true;
        for (index, row) in rows.iter().enumerate() {
            if failing && stop {
                outcomes.push(WaveEnvironmentOutcome {
                    environment: row.name.clone(),
                    order: index as u32,
                    status: WaveOutcomeStatus::Skipped,
                    detail: "skipped".into(),
                    posture: None,
                });
                continue;
            }
            let outcome = classify_row(&row.name, index as u32, row);
            if matches!(outcome.status, WaveOutcomeStatus::Failed) {
                failing = true;
            }
            outcomes.push(outcome);
        }
        let report = summarize(outcomes, true);
        assert_eq!(report.outcomes[0].status, WaveOutcomeStatus::Success);
        assert_eq!(report.outcomes[1].status, WaveOutcomeStatus::Failed);
        assert_eq!(report.outcomes[2].status, WaveOutcomeStatus::Skipped);
        assert!(report.stopped_early);
        let text = format_report(&report);
        assert!(!text.contains("Bearer"));
        assert!(text.contains("canary"));
    }

    #[test]
    fn wave_spec_rejects_duplicates_and_empty() {
        assert!(WaveSpec::new(Vec::<String>::new(), true).is_err());
        assert!(WaveSpec::new(["a".into(), "a".into()], true).is_err());
        assert!(WaveSpec::new(["a".into(), "b".into()], true).is_ok());
    }

    #[tokio::test]
    async fn observe_wave_missing_environment() {
        let database = std::env::temp_dir().join(format!(
            "tenkai-wave-{}-{}.db",
            std::process::id(),
            crate::now_millis()
        ));
        let _ = std::fs::remove_file(&database);
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        plan::env_add(&mut ctx, "alpha", "first").await.unwrap();
        let spec = WaveSpec::new(["alpha".into(), "missing".into(), "beta".into()], true).unwrap();
        let report = run_wave_observe(&mut ctx, &spec).await.unwrap();
        assert_eq!(report.outcomes[0].status, WaveOutcomeStatus::Empty);
        assert_eq!(report.outcomes[1].status, WaveOutcomeStatus::Missing);
        assert_eq!(report.outcomes[2].status, WaveOutcomeStatus::Skipped);
        let _ = std::fs::remove_file(&database);
    }

    fn temp_root(name: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "tenkai-wave-{name}-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn write_software_manifest(dir: &std::path::Path, product: &str, version: &str, extra: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("tenkai.toml"),
            format!(
                r#"[product]
name = "{product}"
version = "{version}"

[deploy]
workdir = "."
install = "true"
{extra}
"#
            ),
        )
        .unwrap();
    }

    fn write_eval_manifest(dir: &std::path::Path, product: &str, version: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("suite.json"),
            r#"{"version":1,"suite_id":"wave-suite","cases":["health"]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("tenkai.toml"),
            format!(
                r#"[product]
name = "{product}"
version = "{version}"
kind = "eval_suite"

[eval_suite_product]
document = "suite.json"
"#
            ),
        )
        .unwrap();
    }

    async fn publish_unsigned(ctx: &mut Ctx, manifest: &std::path::Path) {
        crate::catalog::publish(
            ctx,
            manifest,
            &crate::catalog::PublishOptions {
                signature: None,
                trust_roots: None,
                allow_unsigned_development: true,
                provenance: Vec::new(),
                provenance_trust_roots: None,
                change_set_evidence: None,
                family_release: None,
                artifact_registry: None,
                state_dir: None,
            },
        )
        .await
        .unwrap();
    }

    async fn signed_release(
        keys: &std::path::Path,
        manifest: &std::path::Path,
        ctx: &mut Ctx,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let signature = manifest.parent().unwrap().join("release.sig.json");
        let trust = manifest.parent().unwrap().join("release-trust.toml");
        crate::dev_sign::sign_release(keys, manifest, &signature, &trust).unwrap();
        crate::catalog::publish(
            ctx,
            manifest,
            &crate::catalog::PublishOptions {
                signature: Some(signature.clone()),
                trust_roots: Some(trust.clone()),
                allow_unsigned_development: false,
                provenance: Vec::new(),
                provenance_trust_roots: None,
                change_set_evidence: None,
                family_release: None,
                artifact_registry: None,
                state_dir: None,
            },
        )
        .await
        .unwrap();
        (signature, trust)
    }

    async fn sign_current_approvals(
        keys: &std::path::Path,
        db: &std::path::Path,
        approval_dir: &std::path::Path,
        trust: &std::path::Path,
        record: &WaveRecord,
    ) {
        std::fs::create_dir_all(approval_dir).unwrap();
        for environment in &record.environments {
            let Some(plan_id) = &environment.plan_id else {
                continue;
            };
            let envelope = approval_dir.join(format!("{plan_id}.json"));
            if envelope.exists() {
                continue;
            }
            crate::dev_sign::sign_plan_approval(
                keys,
                crate::client::Ctx::embedded(db).unwrap(),
                plan_id,
                &envelope,
                trust,
                3600,
            )
            .await
            .unwrap();
        }
    }

    async fn run_signed_wave(
        ctx: &mut Ctx,
        spec: &ExecutableWaveSpec,
        db: &std::path::Path,
        keys: &std::path::Path,
        approval_dir: &std::path::Path,
        trust: &std::path::Path,
    ) -> WaveRecord {
        let _ = start_or_resume(ctx, spec).await.unwrap();
        loop {
            let current = load_wave(ctx, &spec.name).await.unwrap();
            if matches!(
                current.status,
                WaveStatus::Succeeded
                    | WaveStatus::Failed
                    | WaveStatus::RolledBack
                    | WaveStatus::RecoveryRequired
            ) {
                return current;
            }
            if current.status == WaveStatus::AwaitingApproval
                || current
                    .environments
                    .iter()
                    .any(|environment| environment.plan_id.is_some())
            {
                sign_current_approvals(keys, db, approval_dir, trust, &current).await;
            }
            let next = advance(
                ctx,
                &spec.name,
                WaveAuthorization::Signed {
                    approval_dir,
                    trust_roots: trust,
                },
            )
            .await
            .unwrap();
            if next.status == WaveStatus::AwaitingApproval {
                sign_current_approvals(keys, db, approval_dir, trust, &next).await;
                continue;
            }
            if matches!(
                next.status,
                WaveStatus::Succeeded
                    | WaveStatus::Failed
                    | WaveStatus::RolledBack
                    | WaveStatus::RecoveryRequired
            ) {
                return next;
            }
        }
    }

    /// #1360: a wave admitted by selector keeps the selector and the names it
    /// froze; a later label change or a resume by name rewrites neither.
    #[tokio::test]
    async fn a_wave_records_the_selector_its_cohort_came_from() {
        let root = temp_root("cohort-selector");
        let database = root.join("tenkai.db");
        let keys = root.join("keys");
        crate::dev_sign::init_dev_keys(&keys).unwrap();
        let product = root.join("product");
        write_software_manifest(&product, "ledger", "1.0.0", "");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        signed_release(&keys, &product.join("tenkai.toml"), &mut ctx).await;
        let actor = crate::auth_context::test_management_context("wave-selector");
        crate::catalog::promote(&mut ctx, &actor, "ledger@1.0.0", "stable")
            .await
            .unwrap();
        for env in ["ledger-a", "ledger-b"] {
            plan::env_add(&mut ctx, env, "replica").await.unwrap();
            plan::subscribe(&mut ctx, env, "ledger", "stable")
                .await
                .unwrap();
            crate::labels::set_environment(&mut ctx, env, "tier", "canary", "test", "")
                .await
                .unwrap();
        }

        let (environments, selector) =
            crate::labels::resolve_cohort_recorded(&mut ctx, "tier=canary")
                .await
                .unwrap();
        let spec = ExecutableWaveSpec::new(
            "ledger-roll",
            "ledger",
            "1.0.0",
            "stable",
            environments.clone(),
            true,
        )
        .unwrap()
        .with_selector(selector);
        start_or_resume(&mut ctx, &spec).await.unwrap();
        let expected = crate::delivery_hold::HoldSelector {
            selector: "tier=canary".into(),
            environments: vec!["ledger-a".into(), "ledger-b".into()],
        };
        let record = load_wave(&mut ctx, "ledger-roll").await.unwrap();
        assert_eq!(record.selector.as_ref(), Some(&expected));
        assert!(
            format_wave(&record).contains("cohort selector=tier=canary resolved=ledger-a,ledger-b"),
            "{}",
            format_wave(&record)
        );

        crate::labels::set_environment(&mut ctx, "ledger-b", "tier", "stable", "test", "")
            .await
            .unwrap();
        let by_name = ExecutableWaveSpec::new(
            "ledger-roll",
            "ledger",
            "1.0.0",
            "stable",
            environments,
            true,
        )
        .unwrap();
        let resumed = start_or_resume(&mut ctx, &by_name).await.unwrap();
        assert_eq!(resumed.selector.as_ref(), Some(&expected));
        assert_eq!(resumed.environments.len(), 2);

        let named = ExecutableWaveSpec::new(
            "ledger-named",
            "ledger",
            "1.0.0",
            "stable",
            ["ledger-a".to_string()],
            true,
        )
        .unwrap();
        start_or_resume(&mut ctx, &named).await.unwrap();
        assert_eq!(
            load_wave(&mut ctx, "ledger-named").await.unwrap().selector,
            None
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// #690: a wave runs a plan that changes a serving replica of a topology
    /// only while the declared minimum of the others stay healthy and no
    /// other wave is changing a replica of it; it refuses before executing.
    #[tokio::test]
    async fn a_wave_keeps_a_topology_at_its_minimum_available() {
        let root = temp_root("min-available");
        let database = root.join("tenkai.db");
        let keys = root.join("keys");
        crate::dev_sign::init_dev_keys(&keys).unwrap();
        let product = root.join("product");
        write_software_manifest(
            &product,
            "ledger",
            "1.0.0",
            "\n[topology]\nname = \"ledger-ha\"\nenvironments = [\"ledger-a\", \"ledger-b\", \"ledger-c\"]\nanti_affinity = \"host\"\nmin_available = 2\n",
        );
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let (_, trust) = signed_release(&keys, &product.join("tenkai.toml"), &mut ctx).await;
        let actor = crate::auth_context::test_management_context("wave-min-available");
        crate::catalog::promote(&mut ctx, &actor, "ledger@1.0.0", "stable")
            .await
            .unwrap();
        for (env, host) in [("ledger-a", "h1"), ("ledger-b", "h2"), ("ledger-c", "h3")] {
            plan::env_add(&mut ctx, env, "replica").await.unwrap();
            plan::subscribe(&mut ctx, env, "ledger", "stable")
                .await
                .unwrap();
            crate::environment::set_environment_fact(&mut ctx, env, "host", host)
                .await
                .unwrap();
        }
        let mark = async |ctx: &mut Ctx, env: &str, health: &str| {
            let mut object = crate::environment::environment(ctx, env).await.unwrap();
            object
                .properties
                .insert("deployment_health.ledger".into(), health.into());
            ctx.put(object).await.unwrap();
        };
        for env in ["ledger-a", "ledger-c"] {
            mark(&mut ctx, env, "healthy").await;
        }
        mark(&mut ctx, "ledger-b", "unhealthy").await;

        let spec = ExecutableWaveSpec::new(
            "ledger-roll",
            "ledger",
            "1.0.0",
            "stable",
            [
                "ledger-a".to_string(),
                "ledger-b".to_string(),
                "ledger-c".to_string(),
            ],
            true,
        )
        .unwrap();
        start_or_resume(&mut ctx, &spec).await.unwrap();
        let approvals = root.join("approvals");
        let authorization = WaveAuthorization::Signed {
            approval_dir: &approvals,
            trust_roots: &trust,
        };
        let planned = advance(&mut ctx, "ledger-roll", authorization)
            .await
            .unwrap();
        assert_eq!(planned.status, WaveStatus::AwaitingApproval);
        sign_current_approvals(&keys, &database, &approvals, &trust, &planned).await;

        // ledger-a serves, and only ledger-c of the others is healthy.
        let err = advance(&mut ctx, "ledger-roll", authorization)
            .await
            .unwrap_err();
        assert!(
            err.downcast_ref::<crate::topology::AvailabilityRefused>()
                .is_some_and(|refused| refused.0.contains("not healthy: ledger-b")),
            "{err:#}"
        );
        let record = load_wave(&mut ctx, "ledger-roll").await.unwrap();
        assert_ne!(
            record.environments[0].status,
            WaveEnvironmentStatus::Running
        );

        // Another wave holds the topology: refused until it finishes.
        mark(&mut ctx, "ledger-b", "healthy").await;
        let held = ctx
            .acquire_lease(
                "tenkai/topology-availability",
                "ledger-ha",
                "other-wave",
                60_000,
            )
            .await
            .unwrap();
        let err = advance(&mut ctx, "ledger-roll", authorization)
            .await
            .unwrap_err();
        assert!(
            err.downcast_ref::<crate::topology::AvailabilityRefused>()
                .is_some_and(|refused| refused.0.contains("upgrading another replica")),
            "{err:#}"
        );
        ctx.release_lease(
            "tenkai/topology-availability",
            "ledger-ha",
            &held.fencing_token,
        )
        .await
        .unwrap();

        // A run left in progress on ledger-c, as a crash would leave it,
        // records no outcome: ledger-c is not counted as available.
        let mut interrupted = plan::create(&mut ctx, "ledger-c").await.unwrap();
        interrupted.state = crate::plan::PlanState::Running;
        ctx.put(interrupted.to_object().unwrap()).await.unwrap();
        let err = advance(&mut ctx, "ledger-roll", authorization)
            .await
            .unwrap_err();
        assert!(
            err.downcast_ref::<crate::topology::AvailabilityRefused>()
                .is_some_and(|refused| refused.0.contains("not healthy: ledger-c")),
            "{err:#}"
        );
        interrupted.state = crate::plan::PlanState::Failed;
        ctx.put(interrupted.to_object().unwrap()).await.unwrap();

        let record = advance(&mut ctx, "ledger-roll", authorization)
            .await
            .unwrap();
        assert_ne!(
            record.environments[0].status,
            WaveEnvironmentStatus::AwaitingApproval
        );
        // The run released the topology: another holder can take it.
        ctx.acquire_lease("tenkai/topology-availability", "ledger-ha", "probe", 60_000)
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn a_lost_topology_lease_stops_execution_and_keeps_the_replica_unavailable() {
        let root = temp_root("lost-topology-fence");
        let database = root.join("tenkai.db");
        let keys = root.join("keys");
        crate::dev_sign::init_dev_keys(&keys).unwrap();
        let product = root.join("product");
        write_software_manifest(
            &product,
            "ledger",
            "1.0.0",
            "\n[topology]\nname = \"ledger-ha\"\nenvironments = [\"ledger-a\", \"ledger-b\", \"ledger-c\"]\nanti_affinity = \"host\"\nmin_available = 2\n",
        );
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let (_, trust) = signed_release(&keys, &product.join("tenkai.toml"), &mut ctx).await;
        let actor = crate::auth_context::test_management_context("wave-lost-fence");
        crate::catalog::promote(&mut ctx, &actor, "ledger@1.0.0", "stable")
            .await
            .unwrap();
        for (env, host) in [("ledger-a", "h1"), ("ledger-b", "h2"), ("ledger-c", "h3")] {
            plan::env_add(&mut ctx, env, "replica").await.unwrap();
            plan::subscribe(&mut ctx, env, "ledger", "stable")
                .await
                .unwrap();
            crate::environment::set_environment_fact(&mut ctx, env, "host", host)
                .await
                .unwrap();
            let mut object = crate::environment::environment(&mut ctx, env)
                .await
                .unwrap();
            object
                .properties
                .insert("deployment_health.ledger".into(), "healthy".into());
            ctx.put(object).await.unwrap();
        }
        let spec = ExecutableWaveSpec::new(
            "ledger-roll",
            "ledger",
            "1.0.0",
            "stable",
            [
                "ledger-a".to_string(),
                "ledger-b".to_string(),
                "ledger-c".to_string(),
            ],
            true,
        )
        .unwrap();
        start_or_resume(&mut ctx, &spec).await.unwrap();
        let approvals = root.join("approvals");
        let authorization = WaveAuthorization::Signed {
            approval_dir: &approvals,
            trust_roots: &trust,
        };
        let planned = advance(&mut ctx, "ledger-roll", authorization)
            .await
            .unwrap();
        assert_eq!(planned.status, WaveStatus::AwaitingApproval);
        sign_current_approvals(&keys, &database, &approvals, &trust, &planned).await;
        let plan_id = planned.environments[0].plan_id.clone().unwrap();
        let approval = approvals.join(format!("{plan_id}.json"));
        ctx.held_execution_leases = vec![crate::client::HeldExecutionLease::new(
            "tenkai/topology-availability",
            "ledger-ha",
            "stale",
            60_000,
        )];
        let err = crate::apply::execute_with_options(
            &mut ctx,
            &plan_id,
            crate::apply::ExecutionOptions {
                rollback_hold: true,
                skip_gates: false,
                emergency_reason: None,
                authorization: crate::apply::ExecutionAuthorization::Signed {
                    approval: &approval,
                    trust_roots: &trust,
                    requester: None,
                },
                software_executors: crate::software_executor::SoftwareExecutors::with_default(
                    std::sync::Arc::new(crate::software_executor::FakeSoftwareExecutor::new()),
                ),
                model_runtime_executor: None,
                worker_lifecycle: None,
                artifact_registry: None,
                delivery_adapter: None,
            },
        )
        .await
        .unwrap_err();
        assert!(crate::apply::is_execution_fence_lost(&err), "{err:#}");
        assert!(
            err.to_string().contains("ledger-ha"),
            "lost lease must be named: {err:#}"
        );
        let plan = plan::load(&mut ctx, &plan_id).await.unwrap();
        assert_eq!(plan.state, crate::plan::PlanState::Running);
        ctx.held_execution_leases.clear();
        let other = ExecutableWaveSpec::new(
            "ledger-other",
            "ledger",
            "1.0.0",
            "stable",
            [
                "ledger-b".to_string(),
                "ledger-c".to_string(),
                "ledger-a".to_string(),
            ],
            true,
        )
        .unwrap();
        start_or_resume(&mut ctx, &other).await.unwrap();
        let planned_other = advance(&mut ctx, "ledger-other", authorization)
            .await
            .unwrap();
        sign_current_approvals(&keys, &database, &approvals, &trust, &planned_other).await;
        let err = advance(&mut ctx, "ledger-other", authorization)
            .await
            .unwrap_err();
        assert!(
            err.downcast_ref::<crate::topology::AvailabilityRefused>()
                .is_some_and(|refused| refused.0.contains("not healthy: ledger-a")),
            "{err:#}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// Releases the held topology lease from another store handle while the
    /// step applies, as a takeover by another holder would.
    struct LosesLeaseDuringApply {
        database: std::path::PathBuf,
        fencing_token: String,
    }

    impl crate::software_executor::SoftwareExecutor for LosesLeaseDuringApply {
        fn apply(&self, _: &crate::software_executor::SoftwareApplyRequest) -> anyhow::Result<()> {
            crate::storage::MemoryCatalogGraph::open(&self.database)?.release_namespaced_lease(
                "tenkai/topology-availability",
                "ledger-ha",
                &self.fencing_token,
            )?;
            Ok(())
        }

        fn remove(&self, _: &crate::software_executor::SoftwareApplyRequest) -> anyhow::Result<()> {
            Ok(())
        }

        fn observe(
            &self,
            _: &crate::software_executor::SoftwareApplyRequest,
        ) -> anyhow::Result<crate::software_executor::SoftwareObserveStatus> {
            Ok(crate::software_executor::SoftwareObserveStatus::Unknown)
        }
    }

    #[tokio::test]
    async fn a_replica_whose_upgrade_lost_its_topology_lease_is_not_available() {
        let root = temp_root("lost-topology-during-step");
        let database = root.join("tenkai.db");
        let keys = root.join("keys");
        crate::dev_sign::init_dev_keys(&keys).unwrap();
        let product = root.join("product");
        write_software_manifest(
            &product,
            "ledger",
            "1.0.0",
            "health = \"true\"\n\n[topology]\nname = \"ledger-ha\"\nenvironments = [\"ledger-a\", \"ledger-b\", \"ledger-c\"]\nanti_affinity = \"host\"\nmin_available = 2\n",
        );
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let (_, trust) = signed_release(&keys, &product.join("tenkai.toml"), &mut ctx).await;
        let actor = crate::auth_context::test_management_context("wave-lost-during");
        crate::catalog::promote(&mut ctx, &actor, "ledger@1.0.0", "stable")
            .await
            .unwrap();
        for (env, host) in [("ledger-a", "h1"), ("ledger-b", "h2"), ("ledger-c", "h3")] {
            plan::env_add(&mut ctx, env, "replica").await.unwrap();
            plan::subscribe(&mut ctx, env, "ledger", "stable")
                .await
                .unwrap();
            crate::environment::set_environment_fact(&mut ctx, env, "host", host)
                .await
                .unwrap();
            let mut object = crate::environment::environment(&mut ctx, env)
                .await
                .unwrap();
            object
                .properties
                .insert("deployment_health.ledger".into(), "healthy".into());
            ctx.put(object).await.unwrap();
        }
        let spec = ExecutableWaveSpec::new(
            "ledger-roll",
            "ledger",
            "1.0.0",
            "stable",
            [
                "ledger-a".to_string(),
                "ledger-b".to_string(),
                "ledger-c".to_string(),
            ],
            true,
        )
        .unwrap();
        start_or_resume(&mut ctx, &spec).await.unwrap();
        let approvals = root.join("approvals");
        let authorization = WaveAuthorization::Signed {
            approval_dir: &approvals,
            trust_roots: &trust,
        };
        let planned = advance(&mut ctx, "ledger-roll", authorization)
            .await
            .unwrap();
        assert_eq!(planned.status, WaveStatus::AwaitingApproval);
        sign_current_approvals(&keys, &database, &approvals, &trust, &planned).await;
        let plan_id = planned.environments[0].plan_id.clone().unwrap();
        let approval = approvals.join(format!("{plan_id}.json"));
        let held = ctx
            .acquire_lease("tenkai/topology-availability", "ledger-ha", "wave", 60_000)
            .await
            .unwrap();
        ctx.held_execution_leases = vec![crate::client::HeldExecutionLease::new(
            "tenkai/topology-availability",
            "ledger-ha",
            held.fencing_token.clone(),
            60_000,
        )];
        let err = crate::apply::execute_with_options(
            &mut ctx,
            &plan_id,
            crate::apply::ExecutionOptions {
                rollback_hold: true,
                skip_gates: false,
                emergency_reason: None,
                authorization: crate::apply::ExecutionAuthorization::Signed {
                    approval: &approval,
                    trust_roots: &trust,
                    requester: None,
                },
                // Renewal keeps a live lease through a slow activation, so
                // the lease is taken away while the step runs.
                software_executors: crate::software_executor::SoftwareExecutors::with_default(
                    std::sync::Arc::new(LosesLeaseDuringApply {
                        database: database.clone(),
                        fencing_token: held.fencing_token,
                    }),
                ),
                model_runtime_executor: None,
                worker_lifecycle: None,
                artifact_registry: None,
                delivery_adapter: None,
            },
        )
        .await
        .unwrap_err();
        assert!(crate::apply::is_execution_fence_lost(&err), "{err:#}");
        assert!(
            err.to_string().contains("ledger-ha"),
            "lost lease must be named: {err:#}"
        );
        let plan = plan::load(&mut ctx, &plan_id).await.unwrap();
        assert_eq!(plan.state, crate::plan::PlanState::Running);

        // Recovery fails the interrupted plan. Nobody saw how ledger-a ended,
        // so it does not count towards the minimum when ledger-b is next.
        ctx.held_execution_leases.clear();
        crate::reconciler::Reconciler::new(
            ctx.clone(),
            crate::reconciler::Config {
                initial_backoff: std::time::Duration::from_millis(100),
                max_backoff: std::time::Duration::from_millis(250),
                max_concurrency: 1,
                skip_gates: false,
                unapproved_development_reason: None,
                approval_directory: None,
                approval_trust_roots: None,
                channel_promotion_policies: false,
            },
        )
        .unwrap()
        .run_once_for(&["ledger-a".into()])
        .await
        .unwrap();
        let plan = plan::load(&mut ctx, &plan_id).await.unwrap();
        assert_eq!(plan.state, crate::plan::PlanState::Failed);
        let next = ExecutableWaveSpec::new(
            "ledger-next",
            "ledger",
            "1.0.0",
            "stable",
            ["ledger-b".to_string()],
            true,
        )
        .unwrap();
        start_or_resume(&mut ctx, &next).await.unwrap();
        let planned = advance(&mut ctx, "ledger-next", authorization)
            .await
            .unwrap();
        sign_current_approvals(&keys, &database, &approvals, &trust, &planned).await;
        let err = advance(&mut ctx, "ledger-next", authorization)
            .await
            .unwrap_err();
        assert!(
            err.downcast_ref::<crate::topology::AvailabilityRefused>()
                .is_some_and(|refused| refused.0.contains("not healthy: ledger-a")),
            "{err:#}"
        );

        // ledger-a may still serve, so it is not taken down beside ledger-c.
        let mut object = crate::environment::environment(&mut ctx, "ledger-c")
            .await
            .unwrap();
        object
            .properties
            .insert("deployment_health.ledger".into(), "unhealthy".into());
        ctx.put(object).await.unwrap();
        let err = crate::topology::require_availability(
            &mut ctx,
            "ledger-a",
            "tenkai:release:ledger@1.0.0",
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not healthy: ledger-c"), "{err:#}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn observe_does_not_create_executable_wave_records() {
        let root = temp_root("observe-no-persist");
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        plan::env_add(&mut ctx, "local", "fixture").await.unwrap();
        let spec = WaveSpec::new(["local".into()], true).unwrap();
        let _ = run_wave_observe(&mut ctx, &spec).await.unwrap();
        let waves = ctx.list_kind(crate::ontology::KIND_WAVE).await.unwrap();
        assert!(
            waves.is_empty(),
            "observe-only waves must not persist execution records"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn executable_wave_completes_local_cohort_and_is_idempotent() {
        let root = temp_root("local-success");
        let database = root.join("tenkai.db");
        let product = root.join("product");
        write_eval_manifest(&product, "wave-demo", "1.0.0");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        publish_unsigned(&mut ctx, &product.join("tenkai.toml")).await;
        let actor = crate::auth_context::test_management_context("wave-local");
        crate::catalog::promote(&mut ctx, &actor, "wave-demo@1.0.0", "stable")
            .await
            .unwrap();
        plan::env_add(&mut ctx, "local", "fixture").await.unwrap();
        plan::subscribe(&mut ctx, "local", "wave-demo", "stable")
            .await
            .unwrap();

        let spec = ExecutableWaveSpec::new(
            "rollout-1",
            "wave-demo",
            "1.0.0",
            "stable",
            ["local".to_string()],
            true,
        )
        .unwrap();
        let first = start_or_resume(&mut ctx, &spec).await.unwrap();
        let replay = start_or_resume(&mut ctx, &spec).await.unwrap();
        assert_eq!(first.identity_digest, replay.identity_digest);
        assert_eq!(first.status, WaveStatus::Admitted);

        plan::env_add(&mut ctx, "stage", "unused").await.unwrap();
        let conflict = ExecutableWaveSpec::new(
            "rollout-1",
            "wave-demo",
            "1.0.0",
            "stable",
            ["local".to_string(), "stage".to_string()],
            true,
        )
        .unwrap();
        let err = start_or_resume(&mut ctx, &conflict)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("conflicting identity"), "{err}");

        let executed = advance(
            &mut ctx,
            "rollout-1",
            WaveAuthorization::LocalDevelopment { reason: "wave e2e" },
        )
        .await
        .unwrap();
        assert_eq!(executed.status, WaveStatus::Succeeded);
        assert_eq!(
            executed.environments[0].status,
            WaveEnvironmentStatus::Succeeded
        );
        assert!(executed.environments[0].plan_id.is_some());
        assert_eq!(
            executed.environments[0].gate_result.as_deref(),
            Some("satisfied")
        );
        assert_eq!(
            executed.environments[0].health_result.as_deref(),
            Some("passed_or_not_configured")
        );
        let plan_id = executed.environments[0].plan_id.clone().unwrap();

        let again = advance(
            &mut ctx,
            "rollout-1",
            WaveAuthorization::LocalDevelopment { reason: "wave e2e" },
        )
        .await
        .unwrap();
        assert_eq!(again.status, WaveStatus::Succeeded);
        assert_eq!(
            again.environments[0].plan_id.as_deref(),
            Some(plan_id.as_str())
        );

        let observe = run_wave_observe(&mut ctx, &WaveSpec::new(["local".into()], true).unwrap())
            .await
            .unwrap();
        assert_eq!(observe.outcomes[0].status, WaveOutcomeStatus::Success);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn failed_gate_stop_skips_later_signed_cohort() {
        let root = temp_root("gate-stop");
        let database = root.join("tenkai.db");
        let keys = root.join("keys");
        crate::dev_sign::init_dev_keys(&keys).unwrap();
        let product = root.join("product");
        write_software_manifest(
            &product,
            "gated-demo",
            "1.0.0",
            "[gate]\neval_suite = \"missing-suite\"\n",
        );
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        signed_release(&keys, &product.join("tenkai.toml"), &mut ctx).await;
        let actor = crate::auth_context::test_management_context("wave-gate");
        crate::catalog::promote(&mut ctx, &actor, "gated-demo@1.0.0", "stable")
            .await
            .unwrap();
        plan::env_add(&mut ctx, "canary", "c").await.unwrap();
        plan::env_add(&mut ctx, "stage", "s").await.unwrap();
        plan::subscribe(&mut ctx, "canary", "gated-demo", "stable")
            .await
            .unwrap();
        plan::subscribe(&mut ctx, "stage", "gated-demo", "stable")
            .await
            .unwrap();
        let spec = ExecutableWaveSpec::new(
            "gated-rollout",
            "gated-demo",
            "1.0.0",
            "stable",
            ["canary".to_string(), "stage".to_string()],
            true,
        )
        .unwrap();
        let record = run_signed_wave(
            &mut ctx,
            &spec,
            &database,
            &keys,
            &root.join("approvals"),
            &root.join("approval-trust.toml"),
        )
        .await;
        assert_eq!(record.status, WaveStatus::Failed);
        assert_eq!(
            record.environments[0].status,
            WaveEnvironmentStatus::Blocked
        );
        assert_eq!(
            record.environments[0].gate_result.as_deref(),
            Some("blocked")
        );
        assert_eq!(
            record.environments[1].status,
            WaveEnvironmentStatus::Skipped
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn continue_policy_attempts_later_environment_after_gate_failure() {
        let root = temp_root("gate-continue");
        let database = root.join("tenkai.db");
        let keys = root.join("keys");
        crate::dev_sign::init_dev_keys(&keys).unwrap();
        let product = root.join("product");
        write_software_manifest(
            &product,
            "gated-cont",
            "1.0.0",
            "[gate]\neval_suite = \"missing-suite\"\n",
        );
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        signed_release(&keys, &product.join("tenkai.toml"), &mut ctx).await;
        let actor = crate::auth_context::test_management_context("wave-continue");
        crate::catalog::promote(&mut ctx, &actor, "gated-cont@1.0.0", "stable")
            .await
            .unwrap();
        plan::env_add(&mut ctx, "canary", "c").await.unwrap();
        plan::env_add(&mut ctx, "stage", "s").await.unwrap();
        plan::subscribe(&mut ctx, "canary", "gated-cont", "stable")
            .await
            .unwrap();
        plan::subscribe(&mut ctx, "stage", "gated-cont", "stable")
            .await
            .unwrap();
        let spec = ExecutableWaveSpec::new(
            "continue-rollout",
            "gated-cont",
            "1.0.0",
            "stable",
            ["canary".to_string(), "stage".to_string()],
            false,
        )
        .unwrap();
        let record = run_signed_wave(
            &mut ctx,
            &spec,
            &database,
            &keys,
            &root.join("approvals"),
            &root.join("approval-trust.toml"),
        )
        .await;
        assert_eq!(record.status, WaveStatus::Failed);
        assert_eq!(
            record.environments[0].status,
            WaveEnvironmentStatus::Blocked
        );
        assert_eq!(
            record.environments[1].status,
            WaveEnvironmentStatus::Blocked
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn restart_resumes_without_repeating_completed_mutations() {
        let root = temp_root("restart");
        let database = root.join("tenkai.db");
        let keys = root.join("keys");
        crate::dev_sign::init_dev_keys(&keys).unwrap();
        let product = root.join("product");
        write_eval_manifest(&product, "wave-restart", "1.0.0");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        signed_release(&keys, &product.join("tenkai.toml"), &mut ctx).await;
        let actor = crate::auth_context::test_management_context("wave-restart");
        crate::catalog::promote(&mut ctx, &actor, "wave-restart@1.0.0", "stable")
            .await
            .unwrap();
        plan::env_add(&mut ctx, "canary", "c").await.unwrap();
        plan::env_add(&mut ctx, "stage", "s").await.unwrap();
        plan::subscribe(&mut ctx, "canary", "wave-restart", "stable")
            .await
            .unwrap();
        plan::subscribe(&mut ctx, "stage", "wave-restart", "stable")
            .await
            .unwrap();
        let spec = ExecutableWaveSpec::new(
            "restart-rollout",
            "wave-restart",
            "1.0.0",
            "stable",
            ["canary".to_string(), "stage".to_string()],
            true,
        )
        .unwrap();
        let _ = start_or_resume(&mut ctx, &spec).await.unwrap();
        let approvals = root.join("approvals");
        let trust = root.join("approval-trust.toml");
        let mut first = advance(
            &mut ctx,
            "restart-rollout",
            WaveAuthorization::Signed {
                approval_dir: &approvals,
                trust_roots: &trust,
            },
        )
        .await
        .unwrap();
        while first.status == WaveStatus::AwaitingApproval {
            sign_current_approvals(&keys, &database, &approvals, &trust, &first).await;
            first = advance(
                &mut ctx,
                "restart-rollout",
                WaveAuthorization::Signed {
                    approval_dir: &approvals,
                    trust_roots: &trust,
                },
            )
            .await
            .unwrap();
        }
        assert_eq!(
            first.environments[0].status,
            WaveEnvironmentStatus::Succeeded
        );
        assert_eq!(
            first.environments[1].status,
            WaveEnvironmentStatus::Unstarted
        );
        let first_plan = first.environments[0].plan_id.clone().unwrap();
        let stopped = stop_wave(&mut ctx, "restart-rollout").await.unwrap();
        assert_eq!(stopped.status, WaveStatus::Stopped);
        drop(ctx);

        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let resumed = run_signed_wave(&mut ctx, &spec, &database, &keys, &approvals, &trust).await;
        assert_eq!(
            resumed.status,
            WaveStatus::Succeeded,
            "{:?} {:?}",
            resumed.status,
            resumed.environments
        );
        assert_eq!(
            resumed.environments[0].plan_id.as_deref(),
            Some(first_plan.as_str())
        );
        assert_eq!(
            resumed.environments[1].status,
            WaveEnvironmentStatus::Succeeded
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn stale_head_recall_unauthorized_and_foreign_lease_fail_closed() {
        let root = temp_root("fail-closed");
        let database = root.join("tenkai.db");
        let keys = root.join("keys");
        crate::dev_sign::init_dev_keys(&keys).unwrap();
        let v1 = root.join("v1");
        let v2 = root.join("v2");
        write_eval_manifest(&v1, "wave-pin", "1.0.0");
        write_eval_manifest(&v2, "wave-pin", "2.0.0");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        signed_release(&keys, &v1.join("tenkai.toml"), &mut ctx).await;
        signed_release(&keys, &v2.join("tenkai.toml"), &mut ctx).await;
        let actor = crate::auth_context::test_management_context("wave-pin");
        crate::catalog::promote(&mut ctx, &actor, "wave-pin@1.0.0", "stable")
            .await
            .unwrap();
        plan::env_add(&mut ctx, "stage", "s").await.unwrap();
        plan::subscribe(&mut ctx, "stage", "wave-pin", "stable")
            .await
            .unwrap();
        let spec = ExecutableWaveSpec::new(
            "pin-rollout",
            "wave-pin",
            "1.0.0",
            "stable",
            ["stage".to_string()],
            true,
        )
        .unwrap();
        let admitted = start_or_resume(&mut ctx, &spec).await.unwrap();
        assert_eq!(admitted.status, WaveStatus::Admitted);

        let unauthorized = advance(
            &mut ctx,
            "pin-rollout",
            WaveAuthorization::LocalDevelopment {
                reason: "should fail",
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            unauthorized.contains("restricted to the built-in local environment"),
            "{unauthorized}"
        );

        ctx.acquire_lease(
            "tenkai/environment-execution",
            "stage",
            "foreign-controller",
            60_000,
        )
        .await
        .unwrap();
        let lease_err = advance(
            &mut ctx,
            "pin-rollout",
            WaveAuthorization::LocalDevelopment {
                reason: "still unauthorized",
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            lease_err.contains("apply lease") || lease_err.contains("stale controllers"),
            "{lease_err}"
        );

        crate::catalog::promote(&mut ctx, &actor, "wave-pin@2.0.0", "stable")
            .await
            .unwrap();
        let stale = advance(
            &mut ctx,
            "pin-rollout",
            WaveAuthorization::LocalDevelopment {
                reason: "still unauthorized",
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(stale.contains("stale channel head"), "{stale}");

        crate::catalog::promote(&mut ctx, &actor, "wave-pin@1.0.0", "stable")
            .await
            .unwrap();
        crate::catalog::recall(&mut ctx, &actor, "wave-pin@1.0.0")
            .await
            .unwrap();
        let recalled = advance(
            &mut ctx,
            "pin-rollout",
            WaveAuthorization::LocalDevelopment {
                reason: "still unauthorized",
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(recalled.contains("recalled"), "{recalled}");
        let _ = std::fs::remove_dir_all(root);
    }

    /// A signed two-environment wave of product `pair`: 1.0.0 runs on `a` and
    /// `b`, and wave `pair-two` has put 2.0.0 on `a` only.
    struct HalfRolledOut {
        root: std::path::PathBuf,
        database: std::path::PathBuf,
        keys: std::path::PathBuf,
        approvals: std::path::PathBuf,
        trust: std::path::PathBuf,
        ctx: Ctx,
    }

    impl HalfRolledOut {
        const WAVE: &str = "pair-two";

        async fn new(name: &str) -> Self {
            let root = temp_root(name);
            let database = root.join("tenkai.db");
            let keys = root.join("keys");
            crate::dev_sign::init_dev_keys(&keys).unwrap();
            let mut ctx = Ctx::embedded(&database).unwrap();
            crate::ontology::register(&mut ctx).await.unwrap();
            let mut wave = Self {
                approvals: root.join("approvals"),
                trust: root.join("approval-trust.toml"),
                root,
                database,
                keys,
                ctx,
            };
            for environment in ["a", "b"] {
                plan::env_add(&mut wave.ctx, environment, "pair")
                    .await
                    .unwrap();
            }
            wave.promote("1.0.0").await;
            for environment in ["a", "b"] {
                plan::subscribe(&mut wave.ctx, environment, "pair", "stable")
                    .await
                    .unwrap();
            }
            let first = run_signed_wave(
                &mut wave.ctx,
                &Self::spec("pair-one", "1.0.0"),
                &wave.database,
                &wave.keys,
                &wave.approvals,
                &wave.trust,
            )
            .await;
            assert_eq!(first.status, WaveStatus::Succeeded);
            wave.promote("2.0.0").await;
            start_or_resume(&mut wave.ctx, &Self::spec(Self::WAVE, "2.0.0"))
                .await
                .unwrap();
            wave.advance().await.unwrap();
            wave.sign().await;
            wave.advance().await.unwrap();
            assert_eq!(wave.deployed().await, ["2.0.0", "1.0.0"]);
            wave
        }

        fn spec(name: &str, version: &str) -> ExecutableWaveSpec {
            ExecutableWaveSpec::new(
                name,
                "pair",
                version,
                "stable",
                ["a".to_string(), "b".to_string()],
                true,
            )
            .unwrap()
        }

        async fn promote(&mut self, version: &str) {
            let product = self.root.join(version);
            write_eval_manifest(&product, "pair", version);
            signed_release(&self.keys, &product.join("tenkai.toml"), &mut self.ctx).await;
            let actor = crate::auth_context::test_management_context("pair");
            crate::catalog::promote(&mut self.ctx, &actor, &format!("pair@{version}"), "stable")
                .await
                .unwrap();
        }

        async fn record(&mut self) -> WaveRecord {
            load_wave(&mut self.ctx, Self::WAVE).await.unwrap()
        }

        async fn sign(&mut self) {
            let record = self.record().await;
            sign_current_approvals(
                &self.keys,
                &self.database,
                &self.approvals,
                &self.trust,
                &record,
            )
            .await;
        }

        async fn advance(&mut self) -> anyhow::Result<WaveRecord> {
            let authorization = WaveAuthorization::Signed {
                approval_dir: &self.approvals,
                trust_roots: &self.trust,
            };
            advance(&mut self.ctx, Self::WAVE, authorization).await
        }

        async fn rollback(&mut self) -> anyhow::Result<WaveRecord> {
            let authorization = WaveAuthorization::Signed {
                approval_dir: &self.approvals,
                trust_roots: &self.trust,
            };
            rollback_wave(&mut self.ctx, Self::WAVE, authorization).await
        }

        /// Runs the environment's approved plan without the wave, as a
        /// controller that dies before it records the outcome leaves it.
        async fn execute_unrecorded(&mut self, index: usize) {
            let plan_id = self.record().await.environments[index]
                .plan_id
                .clone()
                .unwrap();
            let approval = self.approvals.join(format!("{plan_id}.json"));
            crate::apply::execute_with_options(
                &mut self.ctx,
                &plan_id,
                crate::apply::ExecutionOptions {
                    rollback_hold: true,
                    skip_gates: false,
                    emergency_reason: None,
                    authorization: crate::apply::ExecutionAuthorization::Signed {
                        approval: &approval,
                        trust_roots: &self.trust,
                        requester: None,
                    },
                    software_executors:
                        crate::software_executor::SoftwareExecutors::try_from_process().unwrap(),
                    model_runtime_executor: None,
                    worker_lifecycle: None,
                    artifact_registry: None,
                    delivery_adapter: None,
                },
            )
            .await
            .unwrap();
        }

        /// Leaves the plan as a controller that stopped, or recovery, would.
        async fn set_plan_state(&mut self, plan_id: &str, state: plan::PlanState) {
            let mut stored = plan::load(&mut self.ctx, plan_id).await.unwrap();
            plan::transition(
                &mut self.ctx,
                &mut stored,
                plan::Transition::new(state, "fixture"),
                plan::Persistence::Standard,
            )
            .await
            .unwrap();
        }

        /// The versions deployed on `a` and `b`.
        async fn deployed(&mut self) -> Vec<String> {
            let mut versions = Vec::new();
            for environment in ["a", "b"] {
                let object = crate::environment::environment(&mut self.ctx, environment)
                    .await
                    .unwrap();
                versions.push(object.properties["deployed.pair"].clone());
            }
            versions
        }
    }

    /// #1759: an interrupted rollback is never turned back into a rollout.
    #[tokio::test]
    async fn only_a_rollback_continues_a_wave_that_is_rolling_back() {
        let mut wave = HalfRolledOut::new("rolling-back").await;
        // Cut off after the rollback was recorded: the bypass is refused for
        // an environment that is not the built-in local one.
        rollback_wave(
            &mut wave.ctx,
            HalfRolledOut::WAVE,
            WaveAuthorization::LocalDevelopment { reason: "cut off" },
        )
        .await
        .unwrap_err();
        let interrupted = wave.record().await;
        assert_eq!(interrupted.status, WaveStatus::RollingBack);
        let resumed = wave.advance().await.unwrap_err();
        assert!(resumed.to_string().contains("wave rollback"), "{resumed:#}");
        let stopped = stop_wave(&mut wave.ctx, HalfRolledOut::WAVE)
            .await
            .unwrap_err();
        assert!(stopped.to_string().contains("wave rollback"), "{stopped:#}");
        assert_eq!(wave.record().await, interrupted);

        // Cut off after the approved rollback ran and before it was recorded.
        let waiting = wave.rollback().await.unwrap();
        assert_eq!(waiting.status, WaveStatus::AwaitingApproval);
        wave.sign().await;
        wave.execute_unrecorded(0).await;
        wave.advance().await.unwrap_err();

        let rolled_back = wave.rollback().await.unwrap();
        assert_eq!(rolled_back.status, WaveStatus::RolledBack);
        assert_eq!(
            rolled_back.environments[0].status,
            WaveEnvironmentStatus::RolledBack
        );
        assert_eq!(wave.deployed().await, ["1.0.0", "1.0.0"]);
        let _ = std::fs::remove_dir_all(&wave.root);
    }

    /// #1760: a rollback covers the environment whose upgrade nobody recorded.
    #[tokio::test]
    async fn a_rollback_covers_an_upgrade_the_wave_never_recorded() {
        let mut wave = HalfRolledOut::new("unrecorded-upgrade").await;
        wave.advance().await.unwrap();
        let plan_id = wave.record().await.environments[1].plan_id.clone().unwrap();
        wave.set_plan_state(&plan_id, plan::PlanState::Running)
            .await;
        let mut object = crate::environment::environment(&mut wave.ctx, "b")
            .await
            .unwrap();
        for (key, value) in [
            ("deployed.pair", "2.0.0"),
            ("deployed_release.pair", "tenkai:release:pair@2.0.0"),
            ("deployed_prev.pair", "1.0.0"),
        ] {
            object.properties.insert(key.into(), value.into());
        }
        wave.ctx.put(object).await.unwrap();

        // Its controller is not known to be gone: a goes back, b is named.
        wave.rollback().await.unwrap();
        wave.sign().await;
        let waiting = wave.rollback().await.unwrap();
        assert_eq!(waiting.status, WaveStatus::RecoveryRequired);
        assert!(waiting.environments[1].detail.contains(&plan_id));
        assert_eq!(wave.deployed().await, ["1.0.0", "2.0.0"]);

        // Recovery failed the plan, and what it recorded still counts.
        wave.set_plan_state(&plan_id, plan::PlanState::Failed).await;
        wave.rollback().await.unwrap();
        wave.sign().await;
        let rolled_back = wave.rollback().await.unwrap();
        assert_eq!(rolled_back.status, WaveStatus::RolledBack);
        assert_eq!(wave.deployed().await, ["1.0.0", "1.0.0"]);
        let _ = std::fs::remove_dir_all(&wave.root);
    }

    /// #1760: a version nobody recorded is not reported as rolled back.
    #[tokio::test]
    async fn a_rollback_waits_for_an_environment_whose_version_is_unknown() {
        let mut wave = HalfRolledOut::new("unknown-version").await;
        wave.advance().await.unwrap();
        let plan_id = wave.record().await.environments[1].plan_id.clone().unwrap();
        wave.set_plan_state(&plan_id, plan::PlanState::Running)
            .await;
        assert!(
            crate::apply::fail_abandoned_plan(&mut wave.ctx, &plan_id, "b", "stopped", &[])
                .await
                .unwrap()
        );
        wave.rollback().await.unwrap();
        wave.sign().await;
        let waiting = wave.rollback().await.unwrap();
        assert_eq!(waiting.status, WaveStatus::RecoveryRequired);
        assert!(waiting.environments[1].detail.contains("env reconcile"));

        crate::environment::reconcile_instance(&mut wave.ctx, "b", "pair", None, Some("1.0.0"))
            .await
            .unwrap();
        let rolled_back = wave.rollback().await.unwrap();
        assert_eq!(rolled_back.status, WaveStatus::RolledBack);
        assert_eq!(wave.deployed().await, ["1.0.0", "1.0.0"]);
        let _ = std::fs::remove_dir_all(&wave.root);
    }

    /// #1762: a wave that waits for recovery goes on once its plan finished.
    #[tokio::test]
    async fn a_wave_in_recovery_continues_once_its_plan_finished() {
        let mut wave = HalfRolledOut::new("recovery-finished").await;
        wave.advance().await.unwrap();
        let before = wave.record().await;
        let plan_id = before.environments[1].plan_id.clone().unwrap();
        wave.set_plan_state(&plan_id, plan::PlanState::Running)
            .await;
        for _ in 0..2 {
            let waiting = wave.advance().await.unwrap();
            assert_eq!(waiting.status, WaveStatus::RecoveryRequired);
            assert!(waiting.environments[1].detail.contains("reconcile"));
        }

        wave.set_plan_state(&plan_id, plan::PlanState::Succeeded)
            .await;
        let finished = wave.advance().await.unwrap();
        assert_eq!(finished.status, WaveStatus::Succeeded);
        assert_eq!(finished.environments[0], before.environments[0]);
        let _ = std::fs::remove_dir_all(&wave.root);
    }

    /// #1762: a run that was cut off counts as failed only once somebody
    /// recorded what it left behind.
    #[tokio::test]
    async fn a_wave_in_recovery_waits_until_its_environment_is_settled() {
        let mut wave = HalfRolledOut::new("recovery-settled").await;
        wave.advance().await.unwrap();
        let plan_id = wave.record().await.environments[1].plan_id.clone().unwrap();
        wave.set_plan_state(&plan_id, plan::PlanState::Running)
            .await;
        wave.advance().await.unwrap();
        assert!(
            crate::apply::fail_abandoned_plan(&mut wave.ctx, &plan_id, "b", "stopped", &[])
                .await
                .unwrap()
        );
        let waiting = wave.advance().await.unwrap();
        assert_eq!(waiting.status, WaveStatus::RecoveryRequired);
        assert!(waiting.environments[1].detail.contains("env reconcile"));

        crate::environment::reconcile_instance(&mut wave.ctx, "b", "pair", None, Some("1.0.0"))
            .await
            .unwrap();
        let failed = wave.advance().await.unwrap();
        assert_eq!(failed.status, WaveStatus::Failed);
        assert_eq!(failed.environments[1].status, WaveEnvironmentStatus::Failed);
        assert_eq!(wave.deployed().await, ["2.0.0", "1.0.0"]);
        let _ = std::fs::remove_dir_all(&wave.root);
    }

    #[tokio::test]
    async fn stop_then_rollback_uses_tenkai_owned_plan() {
        let root = temp_root("rollback");
        let database = root.join("tenkai.db");
        let product = root.join("product");
        write_eval_manifest(&product, "wave-rb", "1.0.0");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        publish_unsigned(&mut ctx, &product.join("tenkai.toml")).await;
        let actor = crate::auth_context::test_management_context("wave-rb");
        crate::catalog::promote(&mut ctx, &actor, "wave-rb@1.0.0", "stable")
            .await
            .unwrap();
        plan::env_add(&mut ctx, "local", "fixture").await.unwrap();
        plan::subscribe(&mut ctx, "local", "wave-rb", "stable")
            .await
            .unwrap();
        let spec = ExecutableWaveSpec::new(
            "rb-rollout",
            "wave-rb",
            "1.0.0",
            "stable",
            ["local".to_string()],
            true,
        )
        .unwrap();
        let _ = start_or_resume(&mut ctx, &spec).await.unwrap();
        let executed = advance(
            &mut ctx,
            "rb-rollout",
            WaveAuthorization::LocalDevelopment {
                reason: "wave rollback e2e",
            },
        )
        .await
        .unwrap();
        assert_eq!(
            executed.status,
            WaveStatus::Succeeded,
            "{:?} {}",
            executed.status,
            executed.environments[0].detail
        );
        let stopped = stop_wave(&mut ctx, "rb-rollout").await.unwrap();
        assert_eq!(
            stopped.status,
            WaveStatus::Succeeded,
            "stop must not rewrite a terminal succeeded wave"
        );
        assert_eq!(
            stopped.environments[0].status,
            WaveEnvironmentStatus::Succeeded
        );

        let rolled = rollback_wave(
            &mut ctx,
            "rb-rollout",
            WaveAuthorization::LocalDevelopment {
                reason: "wave rollback e2e",
            },
        )
        .await;
        // First install has no prior version; rollback_step may fail closed.
        match rolled {
            Ok(record) => {
                assert!(
                    matches!(
                        record.status,
                        WaveStatus::RolledBack | WaveStatus::RecoveryRequired
                    ),
                    "{:?}",
                    record.status
                );
            }
            Err(error) => {
                let message = error.to_string();
                assert!(
                    message.contains("rollback")
                        || message.contains("restore")
                        || message.contains("previous"),
                    "{message}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(root);
    }
}
