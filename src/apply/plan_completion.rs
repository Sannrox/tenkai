//! Terminal classification and durable completion for one Plan execution.

use super::*;

/// Accumulates Step outcomes and hides their terminal Plan classification.
pub(super) struct ExecutionCompletion {
    outcomes: Vec<Outcome>,
    terminal_state: PlanState,
    detail: String,
}

impl ExecutionCompletion {
    pub(super) fn new() -> Self {
        Self {
            outcomes: Vec::new(),
            terminal_state: PlanState::Succeeded,
            detail: String::new(),
        }
    }

    /// Record one Step result and return the Plan state it alone leads to.
    /// The first Step that does not succeed classifies the Plan.
    pub(super) fn record(&mut self, outcome: Outcome) -> Result<PlanState> {
        let state = outcome.plan_state()?;
        self.end_as(state, &outcome.detail);
        self.outcomes.push(outcome);
        Ok(state)
    }

    fn end_as(&mut self, state: PlanState, detail: &str) {
        if self.terminal_state == PlanState::Succeeded {
            self.terminal_state = state;
            self.detail = detail.into();
        }
    }

    /// Record a Step that must not run because an earlier one failed.
    pub(super) fn skip(&mut self, step: Step, detail: &str) {
        // Nothing ran, so there is no deployment cause to classify.
        self.outcomes.push(Outcome::recorded(
            step,
            StepOutcomeStatus::Failed,
            detail,
            None,
            None,
        ));
    }

    /// Record the error that stops the Plan at `step`, and skip `remaining`.
    pub(super) fn stop(
        &mut self,
        step: Step,
        error: String,
        remaining: impl IntoIterator<Item = Step>,
        skip_detail: &str,
    ) {
        self.outcomes
            .push(Outcome::new(step, StepOutcomeStatus::Failed, error.clone()));
        self.skip_remaining(remaining, skip_detail, &error);
    }

    pub(super) fn all_succeeded(&self) -> bool {
        self.terminal_state == PlanState::Succeeded
            && self.outcomes.iter().all(|outcome| {
                outcome
                    .classified_status()
                    .is_ok_and(StepOutcomeStatus::is_success)
            })
    }

    /// Record remaining steps as skipped, after a cancel or an error.
    pub(super) fn skip_remaining(
        &mut self,
        steps: impl IntoIterator<Item = Step>,
        skip_detail: &str,
        plan_detail: &str,
    ) {
        for step in steps {
            self.skip(step, skip_detail);
        }
        self.end_as(PlanState::Failed, plan_detail);
    }

    /// Persist the terminal state and return the collected Step outcomes.
    pub(super) async fn finish(
        self,
        ctx: &mut Ctx,
        lease: &EnvironmentLease,
        plan: &mut Plan,
        gates_skipped: bool,
    ) -> Result<Vec<Outcome>> {
        transition_confirmed(
            ctx,
            lease,
            plan,
            self.terminal_state,
            gates_skipped,
            self.detail,
            // Each step outcome already left its own observation (#802).
            &[],
        )
        .await?;
        Ok(self.outcomes)
    }
}

/// Record an execution error before returning it to the caller.
///
/// Persistence errors retain precedence because callers cannot safely report a
/// failed Plan transition that may not have become durable.
pub(super) async fn fail(
    ctx: &mut Ctx,
    lease: &EnvironmentLease,
    plan: &mut Plan,
    gates_skipped: bool,
    detail: impl Into<String>,
) -> Result<()> {
    let detail = detail.into();
    // A plan-level failure commits no step outcome; it leaves its own
    // observation (#803). The detail is read for cancellation, never stored.
    let reason = if crate::terminal_outcome::is_cancellation(&detail) {
        crate::feedback_observation::Reason::Cancelled
    } else {
        crate::feedback_observation::Reason::PlanFailed
    };
    let observation = plan_observation(
        lease,
        plan,
        None,
        crate::feedback_observation::Operation::PlanFailed,
        "failed",
        reason,
    );
    transition(
        ctx,
        lease,
        plan,
        PlanState::Failed,
        gates_skipped,
        detail,
        &[observation],
    )
    .await
}

/// The observation of a plan-level block or failure under `lease` (#803).
/// `step` is the step that caused it, when one did (a release gate); a
/// plan-wide block or failure names none. One per plan, operation and lease
/// generation, so a retry of the same transition is idempotent and a later
/// attempt is told apart.
pub(super) fn plan_observation(
    lease: &EnvironmentLease,
    plan: &Plan,
    step: Option<&Step>,
    operation: crate::feedback_observation::Operation,
    status: &str,
    reason: crate::feedback_observation::Reason,
) -> crate::feedback_observation::FeedbackObservation {
    let observed_at_ms = crate::now_millis();
    crate::feedback_observation::FeedbackObservation::capture(
        crate::feedback_observation::Capture {
            id: &format!(
                "tenkai:plan:{}:{}:{}",
                plan.id,
                serde_json::to_value(operation)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .unwrap_or_default(),
                lease.generation
            ),
            operation,
            environment: &plan.environment,
            product: step.map_or("", |step| step.product.as_str()),
            plan_id: &plan.id,
            step_id: step.map_or("", |step| step.id.as_str()),
            action: step.map(|step| step.action),
            release_id: step.map_or("", |step| step.release_id.as_str()),
            status,
            reason,
            started_at_ms: None,
            lease_generation: lease.generation,
            observed_at_ms,
            context: crate::feedback_observation::RetryContext {
                takeover: lease.took_over,
                recovery_reason: plan.recalled_recovery_reason.clone(),
                ..Default::default()
            },
        },
    )
}

pub(super) async fn transition(
    ctx: &mut Ctx,
    lease: &EnvironmentLease,
    plan: &mut Plan,
    state: PlanState,
    gates_skipped: bool,
    detail: impl Into<String>,
    observations: &[crate::feedback_observation::FeedbackObservation],
) -> Result<()> {
    plan::transition(
        ctx,
        plan,
        plan::Transition::execution(state, gates_skipped, detail),
        plan::Persistence::Guarded {
            namespace: ENVIRONMENT_LEASE_NAMESPACE,
            key: &lease.environment,
            fencing_token: &lease.fencing_token,
            confirm_ambiguous: false,
            observations,
        },
    )
    .await
}

/// Confirm an ambiguous write by reading the exact intended terminal state.
pub(super) async fn transition_confirmed(
    ctx: &mut Ctx,
    lease: &EnvironmentLease,
    plan: &mut Plan,
    state: PlanState,
    gates_skipped: bool,
    detail: impl Into<String>,
    observations: &[crate::feedback_observation::FeedbackObservation],
) -> Result<()> {
    plan::transition(
        ctx,
        plan,
        plan::Transition::execution(state, gates_skipped, detail),
        plan::Persistence::Guarded {
            namespace: ENVIRONMENT_LEASE_NAMESPACE,
            key: &lease.environment,
            fencing_token: &lease.fencing_token,
            confirm_ambiguous: true,
            observations,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(status: StepOutcomeStatus, detail: &str) -> Outcome {
        Outcome::new(
            Step {
                id: "step-1".into(),
                order: 0,
                product: "api".into(),
                instance: String::new(),
                action: Action::Install,
                from: None,
                to: "1.0.0".into(),
                release_id: "tenkai:release:api@1.0.0".into(),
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
            },
            status,
            detail,
        )
    }

    #[test]
    fn the_first_step_that_does_not_succeed_classifies_the_plan() {
        for (status, state) in [
            (StepOutcomeStatus::Blocked, PlanState::Blocked),
            (StepOutcomeStatus::Failed, PlanState::Failed),
            (StepOutcomeStatus::RolledBack, PlanState::Failed),
        ] {
            let mut completion = ExecutionCompletion::new();
            for (status, detail) in [
                (StepOutcomeStatus::Succeeded, ""),
                (status, "first"),
                (StepOutcomeStatus::Succeeded, ""),
                (StepOutcomeStatus::Failed, "second"),
            ] {
                completion.record(outcome(status, detail)).unwrap();
            }
            assert_eq!(completion.terminal_state, state);
            assert_eq!(completion.detail, "first");
            assert_eq!(completion.outcomes.len(), 4);
            assert!(!completion.all_succeeded());
        }
    }

    #[test]
    fn an_error_after_a_failure_keeps_every_step_and_the_first_cause() {
        let step = || outcome(StepOutcomeStatus::Succeeded, "").step;
        let mut completion = ExecutionCompletion::new();
        completion
            .record(outcome(StepOutcomeStatus::Failed, "first"))
            .unwrap();

        completion.stop(
            step(),
            "refused".into(),
            [step()],
            &continuation::skip_detail("api", None),
        );

        assert_eq!(completion.detail, "first");
        let skipped: Vec<_> = completion
            .outcomes
            .iter()
            .map(Outcome::is_skipped)
            .collect();
        assert_eq!(skipped, [false, false, true]);
        assert_eq!(completion.outcomes[1].detail, "refused");
    }
}
