//! Reconcile one Environment from Plan selection through execution outcome.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{Context as _, Result, bail};

use crate::apply;
use crate::client::Ctx;
use crate::plan::{self, Plan, PlanState};

use super::EnvironmentStatus;

pub(super) struct Policy<'a> {
    pub(super) skip_gates: bool,
    pub(super) unapproved_development_reason: Option<&'a str>,
    pub(super) approval_directory: Option<&'a Path>,
    pub(super) approval_trust_roots: Option<&'a Path>,
}

pub(super) struct Request<'a> {
    pub(super) environment: &'a str,
    pub(super) runtime_managed: bool,
    pub(super) policy: Policy<'a>,
}

/// Advance one Environment through recovery, Plan selection, authorization,
/// and execution while keeping tick scheduling and shared fencing outside.
pub(super) async fn reconcile(ctx: &mut Ctx, request: Request<'_>) -> Result<EnvironmentStatus> {
    if request.runtime_managed {
        return reconcile_runtime_managed(ctx, request.environment).await;
    }
    plan::require_environment_indexes_match_payloads(ctx, request.environment).await?;
    plan::retire_empty_executable_plans(ctx, request.environment).await?;
    crate::delivery_hold::evaluate_failure_threshold(ctx, request.environment, crate::now_millis())
        .await?;
    if recover_or_detect_active_plan(ctx, request.environment).await? {
        return Ok(EnvironmentStatus::Busy);
    }
    if crate::preview::is_terminal_residue(ctx, request.environment, crate::now_millis()).await? {
        return Ok(EnvironmentStatus::Current);
    }

    let approval_required = request.policy.unapproved_development_reason.is_none()
        || request.environment != "local"
        || !ctx.is_embedded();
    let stored = select_plan(ctx, request.environment, approval_required).await?;
    if stored.steps.is_empty() {
        return Ok(EnvironmentStatus::Current);
    }
    if let Some(held) = held(ctx, &stored).await? {
        return Ok(held);
    }
    let environment = request.environment;
    let status = execute(ctx, request, stored, approval_required).await?;
    if matches!(status, EnvironmentStatus::Applied { .. }) {
        let _ = crate::preview::is_terminal_residue(ctx, environment, crate::now_millis()).await?;
    }
    Ok(status)
}

async fn reconcile_runtime_managed(ctx: &mut Ctx, environment: &str) -> Result<EnvironmentStatus> {
    plan::require_environment_indexes_match_payloads(ctx, environment).await?;
    plan::retire_empty_executable_plans(ctx, environment).await?;
    crate::delivery_hold::evaluate_failure_threshold(ctx, environment, crate::now_millis()).await?;
    if let Some(plan) = next_runtime_plan(ctx, environment).await? {
        // A claimed Running plan finishes; only queued work reports the hold.
        if plan.state == PlanState::Computed
            && let Some(held) = held(ctx, &plan).await?
        {
            return Ok(held);
        }
        return Ok(awaiting_runtime(plan));
    }
    if crate::preview::is_terminal_residue(ctx, environment, crate::now_millis()).await? {
        return Ok(EnvironmentStatus::Current);
    }
    let stored = plan::create_for_reconcile(ctx, environment).await?;
    if stored.steps.is_empty() {
        Ok(EnvironmentStatus::Current)
    } else {
        Ok(held(ctx, &stored)
            .await?
            .unwrap_or_else(|| awaiting_runtime(stored)))
    }
}

/// `Held` while a delivery hold pauses `plan`; the plan stays queued.
async fn held(ctx: &mut Ctx, plan: &Plan) -> Result<Option<EnvironmentStatus>> {
    Ok(crate::delivery_hold::active_for_plan(ctx, plan)
        .await?
        .map(|pause| EnvironmentStatus::Held {
            plan_id: plan.id.clone(),
            steps: plan.steps.len(),
            reason: pause.reason(),
            scope: pause.scope_key(),
        }))
}

fn awaiting_runtime(plan: Plan) -> EnvironmentStatus {
    EnvironmentStatus::AwaitingRuntime {
        plan_id: plan.id,
        steps: plan.steps.len(),
    }
}

pub(super) async fn held_candidate(ctx: &mut Ctx, plan: &Plan) -> Result<bool> {
    let Some(environment) = ctx.get(&crate::ontology::env_id(&plan.environment)).await? else {
        return Ok(false);
    };
    Ok(plan.steps.iter().any(|step| {
        environment
            .properties
            .get(&format!("failed_target.{}", step.product))
            == Some(&step.release_id)
            && environment
                .properties
                .get(&format!("failed_target_at.{}", step.product))
                .and_then(|at| at.parse::<i64>().ok())
                .is_none_or(|at| plan.created_at <= at)
    }))
}

pub(super) async fn select_plan(
    ctx: &mut Ctx,
    environment: &str,
    approval_required: bool,
) -> Result<Plan> {
    if !approval_required {
        return plan::create_for_reconcile(ctx, environment).await;
    }
    if let Some(plan) =
        first_admissible_executable(ctx, environment, &[PlanState::Computed], Pick::Any).await?
    {
        return prefer_roll_off(ctx, plan).await;
    }
    if let Some(plan) = first_admissible_executable(
        ctx,
        environment,
        &[PlanState::Blocked],
        Pick::MaintenanceBlocked,
    )
    .await?
    {
        return Ok(plan);
    }
    plan::create_for_reconcile(ctx, environment).await
}

/// Returns the oldest admissible queued plan that moves the environment off a
/// recalled release, or `chosen` when it is one or none exists (#1571). The
/// queue is walked only while a deployed release is recalled. Holds and
/// maintenance windows apply to a roll-off as to any plan.
pub(super) async fn prefer_roll_off(ctx: &mut Ctx, chosen: Plan) -> Result<Plan> {
    let recalled = recalled_instances(ctx, &chosen.environment).await?;
    if recalled.is_empty() || rolls_off(&chosen, &recalled) {
        return Ok(chosen);
    }
    Ok(first_admissible_executable(
        ctx,
        &chosen.environment,
        &[PlanState::Computed],
        Pick::RollOff(&recalled),
    )
    .await?
    .unwrap_or(chosen))
}

/// Instances of `environment` whose deployed release is recalled.
async fn recalled_instances(ctx: &mut Ctx, environment: &str) -> Result<HashSet<String>> {
    let mut recalled = HashSet::new();
    let Some(object) = ctx.get(&crate::ontology::env_id(environment)).await? else {
        return Ok(recalled);
    };
    for (key, version) in &object.properties {
        let Some(instance) = key.strip_prefix("deployed.") else {
            continue;
        };
        let release = object
            .properties
            .get(&format!("deployed_release.{instance}"))
            .cloned()
            .unwrap_or_else(|| crate::ontology::release_id(instance, version));
        if crate::catalog::release_is_recalled(ctx, &release).await? {
            recalled.insert(instance.to_string());
        }
    }
    Ok(recalled)
}

/// True when a step replaces or removes the deployed release of an instance
/// in `recalled`.
fn rolls_off(plan: &Plan, recalled: &HashSet<String>) -> bool {
    plan.steps.iter().any(|step| {
        step.from
            .as_deref()
            .is_some_and(|from| from != step.to || step.action == plan::Action::Remove)
            && recalled.contains(step.instance_name())
    })
}

/// Which queued plans a selection walk may return.
#[derive(Clone, Copy)]
enum Pick<'a> {
    Any,
    /// Only plans a maintenance window blocked.
    MaintenanceBlocked,
    /// Only plans that roll one of these instances off a recalled release.
    RollOff(&'a HashSet<String>),
}

impl Pick<'_> {
    fn admits(self, plan: &Plan) -> bool {
        match self {
            Self::Any => true,
            Self::MaintenanceBlocked => plan.maintenance_blocked,
            Self::RollOff(recalled) => rolls_off(plan, recalled),
        }
    }
}

/// The plan a runtime-managed environment runs next: a running plan, else
/// the oldest queued plan no failed target holds, a roll-off from a recalled
/// release first. Queued plans that would install recalled content are
/// retired on the way (#1571). Tick status and runtime work both use it.
pub(super) async fn next_runtime_plan(ctx: &mut Ctx, environment: &str) -> Result<Option<Plan>> {
    let statuses = [PlanState::Computed, PlanState::Running];
    if let Some(plan) = plan::load_oldest_for_environment(ctx, environment, &statuses).await?
        && runtime_runnable(ctx, &plan).await?
    {
        return runtime_choice(ctx, plan).await.map(Some);
    }
    for plan in plan::load_for_environment(
        ctx,
        environment,
        Some(&statuses),
        false,
        None,
        None,
        Some(true),
    )
    .await?
    {
        if runtime_runnable(ctx, &plan).await? {
            return runtime_choice(ctx, plan).await.map(Some);
        }
    }
    Ok(None)
}

async fn runtime_runnable(ctx: &mut Ctx, plan: &Plan) -> Result<bool> {
    Ok(plan.state == PlanState::Running
        || !(held_candidate(ctx, plan).await? || apply::retire_if_recalled(ctx, plan).await?))
}

/// A running plan finishes first; queued work prefers a roll-off.
async fn runtime_choice(ctx: &mut Ctx, plan: Plan) -> Result<Plan> {
    if plan.state == PlanState::Running {
        return Ok(plan);
    }
    prefer_roll_off(ctx, plan).await
}

async fn first_admissible_executable(
    ctx: &mut Ctx,
    environment: &str,
    statuses: &[PlanState],
    pick: Pick<'_>,
) -> Result<Option<Plan>> {
    if !ctx.is_embedded() {
        // Remote FindByProperty transfers every environment-matching object
        // (ADR 0025). Fetch/filter/sort once, then walk in memory so OFFSET
        // windows do not re-issue the RPC. SQL LIMIT/OFFSET stays embedded-only.
        let candidates = plan::load_for_environment(
            ctx,
            environment,
            Some(statuses),
            false,
            None,
            None,
            Some(true),
        )
        .await?;
        return Ok(first_admissible_in(ctx, candidates, pick).await?.0);
    }
    let mut offset = 0_u32;
    loop {
        let batch = plan::executable_batch_for_environment(
            ctx,
            environment,
            statuses,
            plan::EXECUTABLE_ADMISSION_BATCH,
            offset,
        )
        .await?;
        let batch_len = batch.len();
        if batch_len == 0 {
            return Ok(None);
        }
        let (selected, retired) = first_admissible_in(ctx, batch, pick).await?;
        if selected.is_some() {
            return Ok(selected);
        }
        if batch_len < plan::EXECUTABLE_ADMISSION_BATCH as usize {
            return Ok(None);
        }
        // Retired plans left the state-filtered window; the rows after them
        // moved up by as many.
        offset = offset
            .checked_add(plan::EXECUTABLE_ADMISSION_BATCH - retired)
            .context("executable admission offset overflowed")?;
    }
}

/// The first admissible candidate `pick` allows, and how many candidates
/// were retired as recalled on the way.
async fn first_admissible_in(
    ctx: &mut Ctx,
    candidates: Vec<Plan>,
    pick: Pick<'_>,
) -> Result<(Option<Plan>, u32)> {
    let mut retired = 0;
    for candidate in candidates {
        if held_candidate(ctx, &candidate).await? {
            continue;
        }
        if candidate.steps.is_empty() {
            bail!(
                "plan {} has_steps index selected an executable plan without steps",
                candidate.id
            );
        }
        if !pick.admits(&candidate) {
            continue;
        }
        match apply::classify_candidate(ctx, &candidate).await? {
            apply::CandidateAdmission::Admissible => return Ok((Some(candidate), retired)),
            apply::CandidateAdmission::Recalled(detail) => {
                if apply::retire_recalled(ctx, &candidate, &detail).await? {
                    retired += 1;
                }
            }
            apply::CandidateAdmission::Superseded => {}
        }
    }
    Ok((None, retired))
}

/// `plan` waits for a signature. Under an automatic policy the status says
/// why the policy did not sign it, as environment inspect does.
async fn awaiting_approval(
    ctx: &mut Ctx,
    properties: &HashMap<String, String>,
    plan: &Plan,
    policy: &Policy<'_>,
) -> Result<EnvironmentStatus> {
    let reason = if crate::approval_policy::policy_is_automatic(properties) {
        let execution = crate::approval_policy::ExecutionPolicy {
            skip_gates: policy.skip_gates,
            auto_signing: policy.approval_directory.is_some()
                && policy.approval_trust_roots.is_some(),
            trust_roots: policy.approval_trust_roots.map(Path::to_path_buf),
            approval_directory: policy.approval_directory.map(Path::to_path_buf),
            local_development_reason: None,
        };
        let view = crate::environment::plan_approval_view(ctx, plan, properties, execution).await?;
        view.reason.filter(|_| view.source == "required")
    } else {
        None
    };
    Ok(EnvironmentStatus::AwaitingApproval {
        plan_id: plan.id.clone(),
        steps: plan.steps.len(),
        reason,
    })
}

async fn execute(
    ctx: &mut Ctx,
    request: Request<'_>,
    stored: Plan,
    approval_required: bool,
) -> Result<EnvironmentStatus> {
    let plan_id = stored.id.clone();
    let steps = stored.steps.len();
    if approval_required {
        let env_obj = crate::environment::environment(ctx, request.environment).await?;
        let (Some(directory), Some(roots)) = (
            request.policy.approval_directory,
            request.policy.approval_trust_roots,
        ) else {
            return awaiting_approval(ctx, &env_obj.properties, &stored, &request.policy).await;
        };
        let signals = crate::approval_policy::delivery_signals_for_plan(ctx, &stored).await?;
        let now = crate::now_millis();
        let products: Vec<String> = stored
            .steps
            .iter()
            .map(|step| step.product.clone())
            .collect();
        let criticality =
            crate::criticality_store::effective_for_targets(ctx, request.environment, &products)
                .await?;
        match crate::approval_policy::resolve_auto_envelope(
            &env_obj.properties,
            &stored,
            request.policy.skip_gates,
            signals,
            directory,
            now,
            criticality,
        )? {
            crate::approval_policy::AutoEnvelope::NeedsHuman => {
                return awaiting_approval(ctx, &env_obj.properties, &stored, &request.policy).await;
            }
            crate::approval_policy::AutoEnvelope::Signed(envelope) => {
                return execute_authorized(
                    ctx,
                    request.environment,
                    &plan_id,
                    steps,
                    request.policy.skip_gates,
                    apply::ExecutionAuthorization::Signed {
                        approval: &envelope,
                        trust_roots: roots,
                        requester: None,
                    },
                )
                .await;
            }
        }
    }
    // Fail closed: past this point only a recorded development bypass may
    // execute an unapproved plan.
    let Some(reason) = request.policy.unapproved_development_reason else {
        bail!("plan {plan_id} has neither an approval nor a recorded development bypass");
    };
    execute_authorized(
        ctx,
        request.environment,
        &plan_id,
        steps,
        request.policy.skip_gates,
        apply::ExecutionAuthorization::LocalDevelopment { reason },
    )
    .await
}

async fn execute_authorized(
    ctx: &mut Ctx,
    environment: &str,
    plan_id: &str,
    steps: usize,
    skip_gates: bool,
    authorization: apply::ExecutionAuthorization<'_>,
) -> Result<EnvironmentStatus> {
    let software = crate::software_executor::SoftwareExecutors::try_from_process()?;
    let worker_lifecycle =
        crate::worker_pool::selected_worker_lifecycle()?.map(std::sync::Arc::from);
    let outcomes = apply::execute_with_options(
        ctx,
        plan_id,
        apply::ExecutionOptions {
            rollback_hold: true,
            skip_gates,
            emergency_reason: None,
            authorization,
            software_executors: software,
            model_runtime_executor: crate::model_runtime::selected_model_runtime_executor_factory(),
            worker_lifecycle,
            artifact_registry: crate::oci_artifact::selected_registry()?,
            delivery_adapter: None,
        },
    )
    .await?;
    let mut failed = None;
    for outcome in &outcomes {
        if !outcome.classified_status()?.is_success() {
            failed = Some(outcome);
            break;
        }
    }
    if let Some(failed) = failed {
        bail!(
            "environment {} failed while reconciling {}: {}",
            environment,
            failed.step.product,
            failed.detail
        );
    }
    Ok(EnvironmentStatus::Applied {
        plan_id: plan_id.into(),
        steps,
    })
}

/// Deterministically terminate Plans orphaned by a stopped controller. An
/// active generation-fenced lease proves another process still owns the Environment.
async fn recover_or_detect_active_plan(ctx: &mut Ctx, environment: &str) -> Result<bool> {
    let running = plan::load_for_environment(
        ctx,
        environment,
        Some(&[PlanState::Running]),
        false,
        None,
        None,
        None,
    )
    .await?;
    if running.is_empty() {
        return Ok(false);
    }
    if apply::environment_lease_status(ctx, environment)
        .await?
        .is_some()
    {
        return Ok(true);
    }
    for abandoned in running {
        // The run began in a process that is gone, so its duration is
        // unknown (#803).
        let observation = crate::feedback_observation::FeedbackObservation::capture(
            crate::feedback_observation::Capture {
                id: &format!("tenkai:plan:{}:orphan_recovery", abandoned.id),
                operation: crate::feedback_observation::Operation::OrphanRecovery,
                environment: &abandoned.environment,
                product: "",
                plan_id: &abandoned.id,
                step_id: "",
                action: None,
                release_id: "",
                status: "failed",
                reason: crate::feedback_observation::Reason::Abandoned,
                started_at_ms: None,
                lease_generation: 0,
                observed_at_ms: crate::now_millis(),
                context: crate::feedback_observation::RetryContext {
                    recovery_reason: abandoned.recalled_recovery_reason.clone(),
                    ..Default::default()
                },
            },
        );
        if !apply::fail_abandoned_plan(
            ctx,
            &abandoned.id,
            environment,
            apply::CONTROLLER_STOPPED,
            &[observation],
        )
        .await?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Action, Step};

    /// A plan left running by a controller that stopped is failed on
    /// recovery after a restart, leaving an observation with no duration:
    /// the run began in a process that is gone (#803). What the plan may have
    /// left half changed is no longer healthy; a change it recorded is (#1761).
    #[tokio::test]
    async fn orphan_recovery_after_a_restart_leaves_an_observation() {
        let root = std::env::temp_dir().join(format!("tenkai-orphan-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let database = root.join("state.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        plan::env_add(&mut ctx, "local", "orphan fixture")
            .await
            .unwrap();
        let step = Step {
            id: String::new(),
            order: 0,
            product: "api".into(),
            instance: String::new(),
            action: Action::Install,
            from: None,
            to: "1.0.0".into(),
            release_id: "tenkai:release:api@1.0.0".into(),
            release_digest: "fixture".into(),
            artifact_digest: "fixture".into(),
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
        let recorded = Step {
            product: "web".into(),
            action: Action::Upgrade,
            from: Some("0.9.0".into()),
            release_id: "tenkai:release:web@1.0.0".into(),
            ..step.clone()
        };
        // Out of service for a drill that also stopped: its restore must not
        // record the replica healthy again.
        let drilled = Step {
            order: 1,
            product: "queue".into(),
            action: Action::Upgrade,
            from: Some("0.9.0".into()),
            release_id: "tenkai:release:queue@1.0.0".into(),
            ..step.clone()
        };
        let cut_off = Step {
            order: 2,
            action: Action::Upgrade,
            from: Some("0.9.0".into()),
            ..step
        };
        let mut running =
            plan::create_from_steps(&mut ctx, "local", vec![recorded, drilled, cut_off])
                .await
                .unwrap();
        let mut object = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        for (key, value) in [
            ("deployed.web", "1.0.0"),
            ("deployment_health.web", "healthy"),
            ("deployed.queue", "0.9.0"),
            (
                "deployment_health.queue",
                crate::topology_drill::OUT_OF_SERVICE,
            ),
            ("deployed.api", "0.9.0"),
            ("deployment_health.api", "healthy"),
        ] {
            object.properties.insert(key.into(), value.into());
        }
        ctx.put(object).await.unwrap();
        plan::transition(
            &mut ctx,
            &mut running,
            plan::Transition::new(PlanState::Running, "claimed"),
            plan::Persistence::Standard,
        )
        .await
        .unwrap();
        // An earlier recovery that also stopped blocks nobody.
        ctx.acquire_lease(
            apply::ENVIRONMENT_LEASE_NAMESPACE,
            "local",
            "runtime-completion:recovery:earlier",
            1,
        )
        .await
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        drop(ctx);

        let mut ctx = Ctx::embedded(&database).unwrap();
        assert!(
            !recover_or_detect_active_plan(&mut ctx, "local")
                .await
                .unwrap()
        );
        assert!(
            !recover_or_detect_active_plan(&mut ctx, "local")
                .await
                .unwrap()
        );
        let observations = ctx
            .catalog_port()
            .unwrap()
            .0
            .feedback_observations(None, "local")
            .unwrap();
        assert_eq!(observations.len(), 1, "{observations:?}");
        let recovered = &observations[0];
        assert_eq!(
            (recovered.operation, recovered.reason),
            (
                crate::feedback_observation::Operation::OrphanRecovery,
                crate::feedback_observation::Reason::Abandoned
            )
        );
        assert_eq!(recovered.plan_id, running.id);
        assert_eq!(recovered.duration_ms, None);
        assert_eq!(
            plan::load(&mut ctx, &running.id).await.unwrap().state,
            PlanState::Failed
        );
        let object = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(object.properties["deployment_health.web"], "healthy");
        assert_eq!(object.properties["deployment_health.queue"], "unhealthy");
        assert_eq!(object.properties["deployment_health.api"], "unhealthy");
        assert!(object.properties["deployment_error.api"].contains(&running.id));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn failed_target_hold_precedes_human_and_auto_approval_and_admits_new_retry() {
        for automatic in [false, true] {
            for equal_timestamp in [false, true] {
                let root =
                    std::env::temp_dir().join(format!("tenkai-hold-{}", uuid::Uuid::new_v4()));
                std::fs::create_dir_all(&root).unwrap();
                let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
                crate::ontology::register(&mut ctx).await.unwrap();
                plan::env_add(&mut ctx, "local", "hold fixture")
                    .await
                    .unwrap();
                let step = Step {
                    id: String::new(),
                    order: 0,
                    product: "api".into(),
                    instance: String::new(),
                    action: Action::Install,
                    from: None,
                    to: "1.0.0".into(),
                    release_id: "tenkai:release:api@1.0.0".into(),
                    release_digest: "fixture".into(),
                    artifact_digest: "fixture".into(),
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
                let old = plan::create_from_steps(&mut ctx, "local", vec![step.clone()])
                    .await
                    .unwrap();
                let failed_at = old.created_at + i64::from(!equal_timestamp);
                let mut environment = crate::environment::environment(&mut ctx, "local")
                    .await
                    .unwrap();
                environment
                    .properties
                    .insert("failed_target.api".into(), step.release_id.clone());
                environment
                    .properties
                    .insert("failed_target_at.api".into(), failed_at.to_string());
                ctx.put(environment).await.unwrap();

                let keys = root.join("keys");
                let envelope = root.join("approvals").join(format!("{}.json", old.id));
                let roots = root.join("roots.toml");
                crate::dev_sign::sign_plan_approval_for_digest(
                    &keys,
                    &format!("sha256:{}", old.executable_digest().unwrap()),
                    "local",
                    &envelope,
                    &roots,
                    3600,
                )
                .unwrap();
                if automatic {
                    let policy = root.join("policy.toml");
                    std::fs::write(&policy, format!(
                        "version = 1\nmode = \"auto\"\nttl_ms = 3600000\nauto_signer_key = {:?}\n",
                        keys.join("approval.ed25519").to_str().unwrap(),
                    )).unwrap();
                    let mut environment = crate::environment::environment(&mut ctx, "local")
                        .await
                        .unwrap();
                    environment.properties.insert(
                        crate::approval_policy::PLAN_APPROVAL_POLICY_PROPERTY.into(),
                        policy.to_string_lossy().into_owned(),
                    );
                    std::fs::remove_file(&envelope).unwrap();
                    assert!(matches!(
                        crate::approval_policy::resolve_auto_envelope(
                            &environment.properties,
                            &old,
                            false,
                            crate::approval_policy::DeliverySignals::default(),
                            envelope.parent().unwrap(),
                            crate::now_millis(),
                            None,
                        )
                        .unwrap(),
                        crate::approval_policy::AutoEnvelope::Signed(_)
                    ));
                    ctx.put(environment).await.unwrap();
                    let mut trust = crate::plan_approval::TrustRoots::load(
                        &roots,
                        crate::signature_verification::TrustRootKind::PlanApproval,
                    )
                    .unwrap();
                    trust.signers[0].environments = vec!["local".into()];
                    trust.signers[0].providers = vec!["builtin-auto".into()];
                    std::fs::write(&roots, toml::to_string(&trust).unwrap()).unwrap();
                }
                crate::plan_approval::verify_for_execution(
                    &mut ctx,
                    &old,
                    &envelope,
                    &roots,
                    crate::now_millis(),
                    false,
                )
                .await
                .unwrap();
                assert!(
                    first_admissible_in(&mut ctx, vec![old.clone()], Pick::Any)
                        .await
                        .unwrap()
                        .0
                        .is_none()
                );
                let reconciler = crate::reconciler::Reconciler::new(
                    ctx.clone(),
                    crate::reconciler::Config::default(),
                )
                .unwrap();
                assert!(reconciler.pending_work("local").await.unwrap().is_none());
                assert_eq!(
                    reconcile_runtime_managed(&mut ctx, "local").await.unwrap(),
                    EnvironmentStatus::Current
                );

                // Create the explicit retry after the failure, including on coarse clocks.
                while crate::now_millis() <= failed_at {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                let retry = plan::create_from_steps(&mut ctx, "local", vec![step])
                    .await
                    .unwrap();
                assert!(retry.created_at > failed_at);
                assert_eq!(
                    first_admissible_in(&mut ctx, vec![old, retry.clone()], Pick::Any)
                        .await
                        .unwrap()
                        .0
                        .unwrap()
                        .id,
                    retry.id
                );
                assert_eq!(
                    reconciler.pending_work("local").await.unwrap().unwrap().id,
                    retry.id
                );
                assert!(
                    matches!(reconcile_runtime_managed(&mut ctx, "local").await.unwrap(),
                    EnvironmentStatus::AwaitingRuntime { plan_id, .. } if plan_id == retry.id)
                );
                // The retry is reached past the failed plan; a hold on it
                // reports the hold, not awaiting runtime.
                let hold = crate::delivery_hold::HoldScope::environment("local");
                crate::delivery_hold::set(&mut ctx, &hold, "freeze", "alice")
                    .await
                    .unwrap();
                assert!(
                    matches!(reconcile_runtime_managed(&mut ctx, "local").await.unwrap(),
                    EnvironmentStatus::Held { plan_id, reason, .. }
                        if plan_id == retry.id && reason == "freeze"),
                );
                drop(ctx);
                std::fs::remove_dir_all(root).unwrap();
            }
        }
    }
}
