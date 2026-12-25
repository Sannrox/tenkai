//! Which steps of a plan still run after one of them failed (ADR 0068).
//!
//! A failed step stops only what is ordered after it: the steps a contract or
//! a binding links to it, and those linked to a step skipped for that reason.
//! Every other step still runs. Steps whose place in the plan says more than
//! their contracts do, such as host steps, never run after a failure, and
//! nothing runs after one of them failed.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::environment_bindings::EnvironmentBindings;
use crate::manifest::ProductKind;

/// How the detail of every step that never ran starts, after a failure or a
/// cancel.
pub(super) const SKIP_PREFIX: &str = "not executed after ";

/// What links one step to the others of its plan.
struct StepLinks {
    instance: String,
    /// The contracts of the release the step deploys and the one it leaves.
    provides: BTreeSet<String>,
    requires: BTreeSet<String>,
    /// The step runs only while nothing before it failed.
    strict: bool,
    /// Why the contracts are unknown; such a step is strict.
    unreadable: Option<String>,
}

impl StepLinks {
    async fn read(ctx: &mut Ctx, step: &Step) -> Self {
        let mut links = Self {
            instance: step.instance_name().to_string(),
            provides: BTreeSet::new(),
            requires: BTreeSet::new(),
            strict: step.is_strictly_ordered(),
            unreadable: None,
        };
        if !links.strict
            && let Err(error) = links.read_contracts(ctx, step).await
        {
            links.strict = true;
            links.unreadable = Some(format!("{error:#}"));
        }
        links
    }

    async fn read_contracts(&mut self, ctx: &mut Ctx, step: &Step) -> Result<()> {
        let mut releases = BTreeSet::from([step.release_id.clone()]);
        if let Some(from) = &step.from {
            releases.insert(crate::ontology::release_id(&step.product, from));
        }
        for release in releases {
            let manifest = plan::stored_release_manifest(ctx, &release).await?;
            // A route and the model it leads to are ordered by kind alone.
            self.strict |= matches!(
                manifest.product.kind,
                ProductKind::RoutingConfig | ProductKind::ModelRuntime
            );
            for component in manifest
                .compatibility
                .iter()
                .flat_map(|profile| profile.components.values())
            {
                self.provides.extend(component.provides.keys().cloned());
                self.requires.extend(component.requires.keys().cloned());
            }
        }
        Ok(())
    }

    /// Whether `later`, a step the plan runs after this one, needs this one
    /// to have succeeded.
    fn holds_back(&self, later: &Self, bindings: &EnvironmentBindings) -> bool {
        self.strict
            || later.strict
            || self.instance == later.instance
            // A dependent bound to another provider does not need this one.
            || self.provides.intersection(&later.requires).any(|contract| {
                bindings
                    .get(&later.instance, contract)
                    .is_none_or(|provider| provider == self.instance)
            })
            // This dependent did not move, so it may still use a provider
            // its binding already leaves.
            || !self.requires.is_disjoint(&later.provides)
    }
}

/// The steps of one execution that failed, with those skipped because of
/// them.
#[derive(Default)]
pub(super) struct FailedSteps {
    bindings: EnvironmentBindings,
    /// Each step that did not succeed, and why a step it holds back is
    /// skipped.
    steps: Vec<(StepLinks, String)>,
}

impl FailedSteps {
    pub(super) fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Note that `step` ran and failed. The bindings cannot change until the
    /// execution releases its lease.
    pub(super) async fn failed(
        &mut self,
        ctx: &mut Ctx,
        environment: &str,
        step: &Step,
    ) -> Result<()> {
        let environment = crate::environment::environment(ctx, environment).await?;
        self.bindings = EnvironmentBindings::from_properties(&environment.properties);
        let links = StepLinks::read(ctx, step).await;
        let detail = skip_detail(&links.instance, links.unreadable.as_deref());
        self.steps.push((links, detail));
        Ok(())
    }

    /// Why `step` must not run, or `None` when nothing that failed holds it
    /// back.
    pub(super) async fn skip(&mut self, ctx: &mut Ctx, step: &Step) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let links = StepLinks::read(ctx, step).await;
        let (_, detail) = self
            .steps
            .iter()
            .find(|(earlier, _)| earlier.holds_back(&links, &self.bindings))?;
        let detail = detail.clone();
        let shown = match &links.unreadable {
            Some(error) => format!("{detail}; {}", unreadable(&links.instance, error)),
            None => detail.clone(),
        };
        self.steps.push((links, detail));
        Some(shown)
    }
}

/// For each of `steps`, the earlier ones that hold it back when they do not
/// succeed, by step id. An environment runtime has no contracts to read, so
/// it is handed this with the plan.
pub(crate) async fn step_needs(
    ctx: &mut Ctx,
    environment: &str,
    steps: &[Step],
) -> Result<BTreeMap<String, Vec<String>>> {
    let environment = crate::environment::environment(ctx, environment).await?;
    let bindings = EnvironmentBindings::from_properties(&environment.properties);
    let mut earlier: Vec<(&str, StepLinks)> = Vec::with_capacity(steps.len());
    let mut needs = BTreeMap::new();
    for step in steps {
        let links = StepLinks::read(ctx, step).await;
        if let Some(error) = &links.unreadable {
            eprintln!("step {}: {}", step.id, unreadable(&links.instance, error));
        }
        let needed = earlier
            .iter()
            .filter(|(_, before)| before.holds_back(&links, &bindings))
            .map(|(id, _)| (*id).to_string())
            .collect();
        needs.insert(step.id.clone(), needed);
        earlier.push((&step.id, links));
    }
    Ok(needs)
}

/// Why a step held back by the failure of instance `failed` did not run.
pub(super) fn skip_detail(failed: &str, error: Option<&str>) -> String {
    let detail = format!("{SKIP_PREFIX}{failed} failed");
    match error {
        Some(error) => format!("{detail}; {}", unreadable(failed, error)),
        None => detail,
    }
}

fn unreadable(instance: &str, error: &str) -> String {
    format!("the dependencies of {instance} could not be read: {error}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links(instance: &str, provides: &[&str], requires: &[&str]) -> StepLinks {
        let set = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        StepLinks {
            instance: instance.into(),
            provides: set(provides),
            requires: set(requires),
            strict: false,
            unreadable: None,
        }
    }

    #[test]
    fn only_linked_or_strict_steps_are_held_back() {
        let store = links("store", &["database"], &[]);
        let app = links("app", &[], &["database"]);
        let other = links("other", &["queue"], &["mail"]);
        let mut host = links("cluster", &[], &[]);
        host.strict = true;
        let unbound = EnvironmentBindings::default();

        assert!(store.holds_back(&app, &unbound));
        // A provider coming down after its dependent waits for it.
        assert!(app.holds_back(&store, &unbound));
        assert!(!store.holds_back(&other, &unbound));
        assert!(!other.holds_back(&store, &unbound));
        assert!(host.holds_back(&other, &unbound));
        assert!(other.holds_back(&host, &unbound));
        // A second step of one instance, such as its restart.
        assert!(other.holds_back(&links("other", &[], &[]), &unbound));

        let mut bound = EnvironmentBindings::default();
        bound.insert("app", "database", "replica");
        assert!(!store.holds_back(&app, &bound));
        assert!(links("replica", &["database"], &[]).holds_back(&app, &bound));
    }
}
