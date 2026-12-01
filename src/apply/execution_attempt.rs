//! Authorization, admission, execution, and finalization of one Plan attempt.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Result, bail};

use super::*;

/// The one authorization mode admitted for a Plan execution attempt.
#[derive(Debug, Clone, Copy)]
pub enum ExecutionAuthorization<'a> {
    /// Verify signed approval evidence against the supplied trust roots.
    Signed {
        approval: &'a Path,
        trust_roots: &'a Path,
        requester: Option<&'a str>,
    },
    /// Record an explicit embedded-only development bypass.
    LocalDevelopment { reason: &'a str },
}

/// Policy supplied to one Plan execution attempt.
#[derive(Clone)]
pub struct ExecutionOptions<'a> {
    pub skip_gates: bool,
    pub emergency_reason: Option<&'a str>,
    pub authorization: ExecutionAuthorization<'a>,
    /// Software executors. Each release runs with the one it declares, or the
    /// process default; hosts pass `SoftwareExecutors::try_from_process()?`.
    pub software_executors: crate::software_executor::SoftwareExecutors,
    /// Host-selected model-runtime executor factory. `None` still serves the
    /// in-tree `llama.cpp` and `mlx` host-process engines; other engines fail closed.
    pub model_runtime_executor: Option<Arc<dyn crate::model_runtime::ModelRuntimeExecutorFactory>>,
    /// Host-selected live worker-lifecycle port. Required for worker-pool apply.
    pub worker_lifecycle: Option<Arc<dyn crate::worker_pool::WorkerLifecyclePort>>,
    /// Host-selected OCI artifact registry. Required when a release names artifacts.
    pub artifact_registry: Option<Arc<dyn crate::oci_artifact::ArtifactRegistry>>,
    /// Host-selected external delivery adapter. `None` keeps built-in execution.
    pub delivery_adapter: Option<std::sync::Arc<dyn crate::delivery_bridge::DeliveryAdapter>>,
    /// Hold the environment after a rollback-only plan succeeds. Hosts pass
    /// `true`; an operator opt-out (#1274) passes `false`, so no hold is set.
    pub rollback_hold: bool,
}

impl std::fmt::Debug for ExecutionOptions<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExecutionOptions")
            .field("skip_gates", &self.skip_gates)
            .field("emergency_reason", &self.emergency_reason)
            .field("authorization", &self.authorization)
            .field("software_executors", &self.software_executors)
            .field(
                "model_runtime_executor",
                &self.model_runtime_executor.is_some(),
            )
            .field("worker_lifecycle", &self.worker_lifecycle.is_some())
            .field("artifact_registry", &self.artifact_registry.is_some())
            .field("delivery_adapter", &self.delivery_adapter.is_some())
            .field("rollback_hold", &self.rollback_hold)
            .finish()
    }
}

#[derive(Clone)]
pub(super) struct AttemptExecutionPolicy<'a> {
    pub skip_gates: bool,
    pub emergency_reason: Option<&'a str>,
    pub software_executors: &'a crate::software_executor::SoftwareExecutors,
    pub model_runtime_executor: Option<&'a dyn crate::model_runtime::ModelRuntimeExecutorFactory>,
    pub worker_lifecycle: Option<&'a dyn crate::worker_pool::WorkerLifecyclePort>,
    pub artifact_registry: Option<&'a dyn crate::oci_artifact::ArtifactRegistry>,
    pub artifact_registry_handle: Option<Arc<dyn crate::oci_artifact::ArtifactRegistry>>,
    pub delivery_adapter: Option<std::sync::Arc<dyn crate::delivery_bridge::DeliveryAdapter>>,
    pub approval: Option<(std::path::PathBuf, std::path::PathBuf)>,
    pub requester: Option<String>,
    pub rollback_hold: bool,
}

/// Compatibility entry point retained so downstream crates receive an
/// actionable authorization error instead of a compile failure.
#[deprecated(note = "use execute_with_options with explicit plan approval")]
pub async fn execute(_ctx: &mut Ctx, _plan_id: &str, _skip_gates: bool) -> Result<Vec<Outcome>> {
    bail!(
        "plan execution now requires explicit approval; use execute_with_options with signed approval or a recorded local-development bypass"
    )
}

/// Execute one stored Plan attempt after explicit authorization.
pub async fn execute_with_options(
    ctx: &mut Ctx,
    plan_id: &str,
    options: ExecutionOptions<'_>,
) -> Result<Vec<Outcome>> {
    let mut apply_span = crate::telemetry::start_span(
        "tenkai.apply",
        &crate::telemetry::DeliveryAttributes::new(crate::telemetry::Operation::Apply)
            .plan_id(plan_id),
    );
    // Content collection removes what no deployment keeps; it waits for
    // this apply, and an apply after it verifies the content it uses (#635).
    let _content = crate::content_inventory::ContentLock::shared_from_env().await?;
    // Rollback and health spans of this apply are its children.
    let trace = apply_span.context();
    let attempt = execute_with_options_inner(ctx, plan_id, options, &mut apply_span);
    match crate::telemetry::in_trace(trace, attempt).await {
        Ok(outcomes) => {
            apply_span.succeed();
            crate::telemetry::record_metric(
                crate::telemetry::METRIC_APPLY_OUTCOME,
                1.0,
                &apply_span_attrs(plan_id, "ok"),
            );
            Ok(outcomes)
        }
        Err(error) => {
            apply_span.fail();
            crate::telemetry::record_metric(
                crate::telemetry::METRIC_APPLY_OUTCOME,
                0.0,
                &apply_span_attrs(plan_id, "error"),
            );
            Err(error)
        }
    }
}

fn apply_span_attrs(plan_id: &str, outcome: &str) -> crate::telemetry::DeliveryAttributes {
    let mut attrs = crate::telemetry::DeliveryAttributes::new(crate::telemetry::Operation::Apply)
        .plan_id(plan_id);
    attrs.outcome = Some(outcome.into());
    attrs
}

async fn execute_with_options_inner(
    ctx: &mut Ctx,
    plan_id: &str,
    options: ExecutionOptions<'_>,
    apply_span: &mut crate::telemetry::SpanGuard,
) -> Result<Vec<Outcome>> {
    let emergency_reason = start_admission::validate_emergency_override(options.emergency_reason)?;
    let mut stored_plan = plan::load(ctx, plan_id).await?;
    crate::plan_withdrawal::refuse_withdrawn(&stored_plan)?;
    if !matches!(stored_plan.state, PlanState::Computed | PlanState::Blocked) {
        bail!(
            "plan {} is {}, only computed or blocked plans can be applied",
            stored_plan.id,
            stored_plan.state
        );
    }
    let now = crate::now_millis();
    let approval_evidence = match options.authorization {
        ExecutionAuthorization::Signed {
            approval,
            trust_roots,
            requester,
        } => {
            crate::plan_approval::verify_for_execution_named(
                ctx,
                &stored_plan,
                approval,
                trust_roots,
                now,
                options.skip_gates,
                requester,
            )
            .await?
        }
        ExecutionAuthorization::LocalDevelopment { reason } if ctx.is_embedded() => {
            crate::plan_approval::local_bypass(&stored_plan, reason, now)?
        }
        ExecutionAuthorization::LocalDevelopment { .. } => {
            bail!("unapproved development execution is available only in embedded mode")
        }
    };
    crate::plan_approval::record(ctx, &approval_evidence).await?;
    apply_span.set_plan(&stored_plan);
    // Catalog delivery of this product is the environment runtime. Every
    // in-process apply refuses it so the process executing the plan cannot
    // replace tenkai-server (#1080).
    if stored_plan
        .steps
        .iter()
        .any(|step| step.product == crate::server_self_upgrade::SELF_PRODUCT)
    {
        bail!(
            "{}",
            crate::server_self_upgrade::coordinating_apply_refusal()
        );
    }
    let mut rollback_span = stored_plan
        .steps
        .iter()
        .any(|step| step.action == Action::Rollback)
        .then(|| {
            crate::telemetry::start_span(
                "tenkai.rollback",
                &crate::telemetry::DeliveryAttributes::from_plan(
                    crate::telemetry::Operation::Rollback,
                    &stored_plan,
                ),
            )
        });

    let environment = stored_plan.environment.clone();
    let owner = stored_plan.id.clone();
    let lease = claim_execution_environment(ctx, &environment, &owner).await?;
    apply_span.set_fencing_generation(lease.generation);
    // A host unit an earlier holder of this lease left running is stopped
    // before anything of this plan runs (ADR 0041 section 2).
    if let Ok(host) = options.software_executors.host()
        && let Err(error) = crate::host_executor::step::fence_environment(
            &mut super::execution_lease::ApplyMutationFence { ctx, lease: &lease },
            host,
            &environment,
        )
        .await
    {
        let unlock = release_environment(ctx, &lease).await;
        return match unlock {
            Ok(()) => Err(error),
            Err(unlock) => Err(with_release_failure(error, &unlock, "")),
        };
    }
    if let Err(error) = start_admission::authorize_maintenance(
        ctx,
        &lease,
        &mut stored_plan,
        options.skip_gates,
        emergency_reason,
    )
    .await
    {
        if stored_plan.maintenance_blocked {
            let _ = crate::image_pre_pull::prepare_waiting_plan(
                ctx,
                &lease,
                &mut stored_plan,
                &options.software_executors,
            )
            .await;
        }
        let unlock = release_environment(ctx, &lease).await;
        return match unlock {
            Ok(()) => Err(error),
            Err(unlock) => Err(with_release_failure(error, &unlock, "")),
        };
    }

    let canary_plan = stored_plan.clone();
    let execution_lease = lease.clone();
    let execution_emergency_reason = emergency_reason.map(str::to_string);
    let skip_gates = options.skip_gates;
    let software_executors = options.software_executors;
    let model_runtime_executor = options.model_runtime_executor;
    let worker_lifecycle = options.worker_lifecycle;
    let artifact_registry = options.artifact_registry;
    let delivery_adapter = options.delivery_adapter.clone();
    let rollback_hold = options.rollback_hold;
    let (approval, requester) = match options.authorization {
        ExecutionAuthorization::Signed {
            approval,
            trust_roots,
            requester,
        } => (
            Some((approval.to_path_buf(), trust_roots.to_path_buf())),
            requester.map(str::to_string),
        ),
        ExecutionAuthorization::LocalDevelopment { .. } => (None, None),
    };
    let canary_execution =
        crate::canary::execute_attempt(ctx, &canary_plan, options.skip_gates, move |ctx| {
            Box::pin(async move {
                execute_locked(
                    ctx,
                    stored_plan,
                    AttemptExecutionPolicy {
                        skip_gates,
                        emergency_reason: execution_emergency_reason.as_deref(),
                        software_executors: &software_executors,
                        model_runtime_executor: model_runtime_executor.as_deref(),
                        worker_lifecycle: worker_lifecycle.as_deref(),
                        artifact_registry: artifact_registry.as_deref(),
                        artifact_registry_handle: artifact_registry.clone(),
                        delivery_adapter,
                        approval,
                        requester,
                        rollback_hold,
                    },
                    &execution_lease,
                )
                .await
            })
        })
        .await;
    let result = canary_execution.execution;
    let canary_finalization_error = canary_execution.finalization_error;
    let unlock = release_environment(ctx, &lease).await;
    let released_result = match (result, unlock) {
        (Ok(outcomes), Ok(())) => Ok(outcomes),
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(unlock)) => Err(with_release_failure(
            error,
            &unlock,
            &format!(
                "; after verifying no apply is running, retry `tenkaictl env unlock {environment}` once the lease expires"
            ),
        )),
        // The plan's recorded state already says it applied; the error says
        // so too, so a lease failure never reads as "not applied" (#1338).
        (Ok(_), Err(error)) => Err(error.context(format!(
            "apply of plan {plan_id} completed, but releasing the environment apply lease failed; after verifying no apply is running, retry `tenkaictl env unlock {environment}` once the lease expires"
        ))),
    };
    match (released_result, canary_finalization_error) {
        (Ok(outcomes), None) => {
            if let Some(span) = rollback_span.as_mut() {
                span.succeed();
            }
            Ok(outcomes)
        }
        (Ok(_), Some(error)) => {
            if let Some(span) = rollback_span.as_mut() {
                span.fail();
            }
            Err(error.context(format!(
            "apply completed but canary evidence finalization failed; run `tenkaictl canary repair {plan_id}`"
        )))
        }
        (Err(error), None) => {
            if let Some(span) = rollback_span.as_mut() {
                span.fail();
            }
            Err(error)
        }
        (Err(error), Some(finalization)) => {
            if let Some(span) = rollback_span.as_mut() {
                span.fail();
            }
            Err(error.context(format!(
                "canary evidence finalization also failed: {finalization}"
            )))
        }
    }
}

/// Report a failed lease release after the error that ended the attempt
/// (#982). The attempt's error leads the message, and its chain stays intact
/// so callers still classify it, for example as a lost fence.
pub(super) fn with_release_failure(
    error: anyhow::Error,
    unlock: &anyhow::Error,
    hint: &str,
) -> anyhow::Error {
    let message = format!("{error}; releasing environment apply lease also failed: {unlock}{hint}");
    error.context(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_lease_release_follows_the_step_error_and_keeps_its_chain() {
        let step = anyhow::Error::from(std::io::Error::other("connection refused"))
            .context("software deploy phase=apply product=web@1.0.0: CrashLoopBackOff");
        let unlock = anyhow::anyhow!("embedded lease is not the active fenced holder");
        let error = with_release_failure(step, &unlock, "; retry `tenkaictl env unlock prod`");
        let message = error.to_string();
        assert!(
            message.starts_with("software deploy phase=apply product=web@1.0.0: CrashLoopBackOff;"),
            "{message}"
        );
        assert!(
            message.contains("; releasing environment apply lease also failed: embedded lease"),
            "{message}"
        );
        assert!(
            error.downcast_ref::<std::io::Error>().is_some(),
            "callers still classify the step error: {error:#}"
        );
    }
}
