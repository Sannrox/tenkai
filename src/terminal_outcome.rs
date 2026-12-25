//! Pure classification of terminal delivery observations.

use std::collections::BTreeMap;

use crate::plan::{Action, Plan};
use crate::providers::TerminalOutcomeState;

/// The detail of a runtime receipt for a step that never ran. A server tells
/// a skipped step from a failed one by this exact text, and replicas of
/// another version may read it, so it cannot name the step that failed.
pub(crate) const RUNTIME_SKIPPED_DETAIL: &str = "not executed after an earlier step failed";
const RUNTIME_FAILED_DETAIL: &str = "environment runtime reported a failed step";
const CANCELLATION_PREFIXES: [&str; 2] = [
    "deployment command interrupted",
    "deployment command terminated",
];

/// Whether a controller detail records a cancelled deployment command.
pub(crate) fn is_cancellation(detail: &str) -> bool {
    CANCELLATION_PREFIXES
        .iter()
        .any(|marker| detail.starts_with(marker))
}

/// Whether a step's detail names an interrupted deployment command anywhere:
/// an executor puts its own context before the marker. A step that only
/// quotes the marker counts too, which stops a plan early and nothing worse.
pub(crate) fn names_interruption(detail: &str) -> bool {
    CANCELLATION_PREFIXES
        .iter()
        .any(|marker| detail.contains(marker))
}

/// The detail of a plan a runtime failed, with the instances it skipped by the
/// instance that failed.
pub(crate) fn runtime_failed_detail(skipped: &BTreeMap<&str, Vec<&str>>) -> String {
    let mut detail = String::from(RUNTIME_FAILED_DETAIL);
    for (failed, skipped) in skipped {
        detail.push_str(&format!(
            "; not executed after {failed} failed: {}",
            skipped.join(", ")
        ));
    }
    detail
}

/// Whether `plan`'s detail is a [`runtime_failed_detail`] that names skipped
/// instances, all of them the plan's own. A runtime wrote it, so any other
/// text may hold executor output and is not shown to operators.
pub(crate) fn names_runtime_skips(plan: &Plan) -> bool {
    let in_plan = |name: &str| plan.steps.iter().any(|step| step.instance_name() == name);
    plan.status_detail
        .strip_prefix(RUNTIME_FAILED_DETAIL)
        .and_then(|clauses| clauses.strip_prefix("; "))
        .is_some_and(|clauses| {
            clauses.split("; ").all(|clause| {
                clause
                    .strip_prefix("not executed after ")
                    .and_then(|clause| clause.split_once(" failed: "))
                    .is_some_and(|(failed, skipped)| {
                        in_plan(failed) && skipped.split(", ").all(in_plan)
                    })
            })
        })
}

/// Classify the terminal evidence proved by one runtime receipt. Runtime
/// receipts do not encode automatic rollback or cancellation semantics.
///
/// `None` means the step was intentionally skipped.
pub(crate) fn classify_runtime(
    action: Action,
    succeeded: bool,
    detail: &str,
) -> Option<TerminalOutcomeState> {
    if detail == RUNTIME_SKIPPED_DETAIL {
        return None;
    }
    Some(match (action, succeeded) {
        (Action::Rollback, true) => TerminalOutcomeState::RollbackSucceeded,
        (_, true) => TerminalOutcomeState::DeploymentSucceeded,
        (Action::Rollback, false) => TerminalOutcomeState::RollbackFailed,
        (_, false) => TerminalOutcomeState::DeploymentFailed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_classification_emits_only_proven_outcomes() {
        assert_eq!(
            classify_runtime(Action::Upgrade, false, "executor failed"),
            Some(TerminalOutcomeState::DeploymentFailed)
        );
        assert_eq!(
            classify_runtime(Action::Rollback, true, "executor completed successfully"),
            Some(TerminalOutcomeState::RollbackSucceeded)
        );
        assert_eq!(
            classify_runtime(Action::Rollback, false, RUNTIME_SKIPPED_DETAIL),
            None
        );
    }
}
