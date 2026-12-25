//! Ending a plan whose controller stopped while it ran.

use super::{claim_environment_for_completion, is_apply_in_progress, release_environment};
use crate::client::Ctx;
use crate::pb::record::Object;
use crate::plan::{self, Action, Plan, PlanState, Step};
use anyhow::{Context as _, Result};

/// [`fail_abandoned_plan`]'s detail for a plan found with no controller left.
pub(crate) const CONTROLLER_STOPPED: &str =
    "controller stopped after execution began; lease expired before recovery";

/// Fail a plan left running by a controller that is gone, and in the same
/// transaction stop counting the instances it may have been changing as
/// healthy: nobody saw how their change ended (#1761). The write is fenced by
/// the environment lease. `false` means another holder has that lease, so
/// nothing was changed and the caller tries again later.
pub(crate) async fn fail_abandoned_plan(
    ctx: &mut Ctx,
    plan_id: &str,
    environment: &str,
    detail: &str,
    observations: &[crate::feedback_observation::FeedbackObservation],
) -> Result<bool> {
    let purpose = format!("recovery:{plan_id}");
    let lease = match claim_environment_for_completion(ctx, environment, &purpose).await {
        Ok(lease) => lease,
        Err(error) if is_apply_in_progress(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let failed = async {
        // Read under the lease: whoever held it before may have ended the plan.
        let mut abandoned = plan::load(ctx, plan_id).await?;
        if abandoned.state != PlanState::Running {
            return Ok(());
        }
        let mut object = crate::environment::environment(ctx, environment).await?;
        mark_interrupted(&mut object, &abandoned);
        plan::transition(
            ctx,
            &mut abandoned,
            plan::Transition::new(PlanState::Failed, detail),
            plan::Persistence::WithFencedEnvironment {
                environment: object,
                fencing_token: &lease.fencing_token,
                provider_events: &[],
                observations,
            },
        )
        .await
    }
    .await;
    let released = release_environment(ctx, &lease).await;
    failed?;
    released.context("releasing the environment lease")?;
    Ok(true)
}

/// Record `unhealthy` for every instance `plan` may have left half changed, and
/// the plan as the origin of the doubt: the instance may still serve, so a
/// topology keeps guarding it ([`crate::topology::replica_availability`]). A
/// replica out of service for a drill is marked too, or the drill's restore
/// would record it healthy. The planner repairs an unhealthy instance, and
/// success clears both.
fn mark_interrupted(environment: &mut Object, plan: &Plan) {
    for step in &plan.steps {
        let instance = step.instance_name();
        let health = format!("deployment_health.{instance}");
        let recorded = environment.properties.get(&health).map(String::as_str);
        let in_use = matches!(
            recorded,
            Some("healthy" | "unhealthy" | crate::topology_drill::OUT_OF_SERVICE)
        );
        let deployed = environment.properties.get(&format!("deployed.{instance}"));
        if !in_use || !may_be_half_changed(step, deployed) {
            continue;
        }
        environment.properties.insert(health, "unhealthy".into());
        environment.properties.insert(
            format!("deployment_unknown_plan.{instance}"),
            plan.id.clone(),
        );
        environment.properties.insert(
            format!("deployment_error.{instance}"),
            format!(
                "plan {} was cut off before the {} of {instance} was recorded; its state is not known until a later run succeeds",
                plan.id, step.action
            ),
        );
        environment.updated = crate::now_millis();
    }
}

/// Whether `step` changes a running instance and is not known to have ended.
fn may_be_half_changed(step: &Step, deployed: Option<&String>) -> bool {
    let changes_instance = step.rewrap.is_none()
        && step.issuer.is_none()
        && match step.action {
            Action::Install
            | Action::Upgrade
            | Action::Downgrade
            | Action::Rollback
            | Action::Restart
            | Action::Remove
            | Action::Stop
            | Action::Start => true,
            Action::Adopt
            | Action::CreateClusterNamespace
            | Action::UpdateClusterNamespace
            | Action::DeleteClusterNamespace
            | Action::ProvisionPrepare => false,
        };
    // A version change is recorded when it ends. A step at the recorded
    // version leaves no such mark, so it may still have been running; on a
    // host such a step only checks health.
    let ended =
        deployed == Some(&step.to) && (step.host.is_some() || step.from.as_ref() != Some(&step.to));
    changes_instance && !ended
}
