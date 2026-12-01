//! Operator withdrawal of a plan that has not started (#1606).
//!
//! A withdrawn plan is a failed plan whose status detail starts with
//! [`WITHDRAWN_BY`], so stored and wire plan formats do not change. It leaves
//! pending approval like any failed plan, and approve and apply refuse it with
//! [`PlanWithdrawn`]. Both hosts call [`withdraw`]; the management host
//! audits a new withdrawal.

use anyhow::{Result, bail};

use crate::client::Ctx;
use crate::plan::{Plan, PlanState};
use crate::storage::OperationalStore;

/// Status detail prefix of a withdrawn plan:
/// `withdrawn by <actor> at <RFC 3339 time>: <reason>`.
const WITHDRAWN_BY: &str = "withdrawn by ";

/// How long a withdrawal holds the plan's runtime claim. The plan is failed
/// within it, so a runtime never selects it again; a refused withdrawal
/// leaves the claim to lapse.
const RUNTIME_FENCE_MILLIS: i64 = 60_000;

/// Approve or apply named a withdrawn plan. Hosts answer conflict.
#[derive(Debug, thiserror::Error)]
#[error("plan {id} was {detail}; it cannot be approved or applied")]
pub struct PlanWithdrawn {
    id: String,
    detail: String,
}

/// The plan has started, finished, or is held by an apply or a runtime, so it
/// cannot be withdrawn. Hosts answer conflict.
#[derive(Debug, thiserror::Error)]
#[error("plan {id} cannot be withdrawn: {why}")]
pub struct PlanNotWithdrawable {
    id: String,
    why: String,
}

/// Result of [`withdraw`]: the plan as stored, and whether this call
/// withdrew it (false when it was already withdrawn).
#[derive(Debug)]
pub struct Withdrawal {
    pub plan: Plan,
    pub newly_withdrawn: bool,
}

/// Whether `plan` was withdrawn by an operator.
pub fn is_withdrawn(plan: &Plan) -> bool {
    plan.state == PlanState::Failed && plan.status_detail.starts_with(WITHDRAWN_BY)
}

/// Refuse approve or apply of a withdrawn `plan` with [`PlanWithdrawn`].
pub fn refuse_withdrawn(plan: &Plan) -> Result<()> {
    if is_withdrawn(plan) {
        return Err(PlanWithdrawn {
            id: plan.id.clone(),
            detail: plan.status_detail.clone(),
        }
        .into());
    }
    Ok(())
}

/// Withdraw `plan_id` of `environment` on an embedded context, whose own
/// operational store holds the runtime claims. See [`withdraw_with_claims`].
pub async fn withdraw(
    ctx: &mut Ctx,
    environment: &str,
    plan_id: &str,
    actor: &str,
    reason: &str,
) -> Result<Withdrawal> {
    let Some(store) = ctx.operational_store() else {
        bail!("plan withdrawal is unavailable: this host cannot check the plan's runtime claim");
    };
    withdraw_with_claims(ctx, &*store, environment, plan_id, actor, reason).await
}

/// Withdraw `plan_id` of `environment`, recording `actor` and `reason`.
/// `claims` is the store runtime work is claimed in.
///
/// Only a computed or blocked plan is withdrawn. The plan's runtime claim is
/// taken first, so a runtime that already holds it, or stored a completion
/// for it, is never overtaken; then the plan fails under the environment
/// lease, so it never races a start. Withdrawing a withdrawn plan returns it
/// unchanged.
pub async fn withdraw_with_claims(
    ctx: &mut Ctx,
    claims: &dyn OperationalStore,
    environment: &str,
    plan_id: &str,
    actor: &str,
    reason: &str,
) -> Result<Withdrawal> {
    let reason = crate::exports::validate_reason(reason)?;
    if reason.chars().any(char::is_control) {
        bail!("withdraw reason must be one line without control characters");
    }
    let stored = crate::plan::load(ctx, plan_id).await?;
    if stored.environment != environment {
        bail!(
            "withdraw environment {environment} does not match plan {}",
            stored.environment
        );
    }
    if let Some(withdrawal) = queued(stored)? {
        return Ok(withdrawal);
    }
    let owner = format!("withdraw:{}", uuid::Uuid::new_v4());
    let expires_at = crate::now_millis().saturating_add(RUNTIME_FENCE_MILLIS);
    let claim = claims.claim_runtime_plan(environment, plan_id, &owner, expires_at)?;
    if claim.is_none_or(|claim| claim.completion_json.is_some())
        || claims.runtime_progress(plan_id)?.is_some()
    {
        return Err(not_withdrawable(
            plan_id,
            "an environment runtime holds it; cancel the apply instead",
        ));
    }
    let at = chrono::DateTime::from_timestamp_millis(crate::now_millis())
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default();
    let detail = format!("{WITHDRAWN_BY}{actor} at {at}: {reason}");
    match crate::apply::retire_before_start(ctx, environment, plan_id, "withdraw", &detail).await? {
        crate::apply::BeforeStart::Retired(plan) => Ok(Withdrawal {
            plan,
            newly_withdrawn: true,
        }),
        crate::apply::BeforeStart::NotQueued(plan) => queued(plan)?.map_or_else(
            || {
                Err(not_withdrawable(
                    plan_id,
                    "it changed while withdrawing; read it again",
                ))
            },
            Ok,
        ),
        crate::apply::BeforeStart::ApplyInProgress => Err(not_withdrawable(
            plan_id,
            &format!("an apply is running on {environment}; cancel the apply instead"),
        )),
    }
}

/// `Some` when `plan` is already withdrawn, `None` when it is queued, and
/// [`PlanNotWithdrawable`] otherwise.
fn queued(plan: Plan) -> Result<Option<Withdrawal>> {
    if is_withdrawn(&plan) {
        return Ok(Some(Withdrawal {
            plan,
            newly_withdrawn: false,
        }));
    }
    match plan.state {
        PlanState::Computed | PlanState::Blocked => Ok(None),
        PlanState::Running => Err(not_withdrawable(
            &plan.id,
            "it is running; cancel the apply instead",
        )),
        PlanState::Succeeded | PlanState::Failed => Err(not_withdrawable(
            &plan.id,
            &format!("it already {}", plan.state),
        )),
    }
}

fn not_withdrawable(id: &str, why: &str) -> anyhow::Error {
    PlanNotWithdrawable {
        id: id.into(),
        why: why.into(),
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(state: &str, status_detail: &str) -> Plan {
        serde_json::from_value(serde_json::json!({
            "format_version": 1,
            "id": "tenkai:plan:stage:1:c",
            "content_id": "c",
            "environment": "stage",
            "created_at": 1,
            "inputs": [],
            "steps": [],
            "state": state,
            "gates_skipped": null,
            "status_detail": status_detail,
        }))
        .unwrap()
    }

    /// A started or finished plan is refused, a running one pointing to apply
    /// cancel; a queued one proceeds and a withdrawn one is returned as is.
    #[test]
    fn only_a_queued_plan_is_withdrawn() {
        let running = queued(plan("running", "")).unwrap_err();
        assert!(running.is::<PlanNotWithdrawable>());
        assert!(
            running.to_string().contains("cancel the apply"),
            "{running}"
        );
        for state in ["succeeded", "failed"] {
            let error = queued(plan(state, "apply failed")).unwrap_err();
            assert!(error.to_string().contains(state), "{error}");
        }
        for state in ["computed", "blocked"] {
            assert!(queued(plan(state, "")).unwrap().is_none());
        }
        let withdrawn = queued(plan(
            "failed",
            "withdrawn by ops at 2026-12-01T00:00:00Z: dup",
        ))
        .unwrap()
        .unwrap();
        assert!(!withdrawn.newly_withdrawn);
    }
}
