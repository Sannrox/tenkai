//! The deployed releases a plan reaches before one of its steps runs.
//!
//! A provider and the releases that depend on it may be installed by one plan,
//! so a dependent is checked against the environment as the steps before it
//! leave it, not as the plan found it. Only checks made before those steps run
//! use this; a step the server applies itself reads what is really deployed.

use std::collections::BTreeMap;

use super::{Action, Step};
use crate::pb::record::Object;

/// Changes to an environment's `deployed.*` properties, by instance.
#[derive(Debug, Default)]
pub(crate) struct PlannedDeployments {
    /// Version and release id, or `None` once removed.
    by_instance: BTreeMap<String, Option<(String, String)>>,
}

impl PlannedDeployments {
    /// What `earlier` leaves deployed when every one of those steps succeeds.
    pub(crate) fn after(earlier: &[Step]) -> Self {
        let mut planned = Self::default();
        for step in earlier.iter().filter(|step| step.records_deployment()) {
            if step.action == Action::Remove {
                planned
                    .by_instance
                    .insert(step.instance_name().to_string(), None);
            } else {
                planned.deploy(step.instance_name(), &step.to, &step.release_id);
            }
        }
        planned
    }

    pub(crate) fn deploy(&mut self, instance: &str, version: &str, release_id: &str) {
        self.by_instance.insert(
            instance.to_string(),
            Some((version.to_string(), release_id.to_string())),
        );
    }

    pub(crate) fn deploys(&self, instance: &str) -> bool {
        matches!(self.by_instance.get(instance), Some(Some(_)))
    }

    /// Show `environment` as these deployments leave it. The result is only
    /// read; it is never stored.
    pub(crate) fn apply_to(&self, environment: &mut Object) {
        for (instance, planned) in &self.by_instance {
            let version_key = format!("deployed.{instance}");
            let release_key = format!("deployed_release.{instance}");
            match planned {
                Some((version, release)) => {
                    environment.properties.insert(version_key, version.clone());
                    environment.properties.insert(release_key, release.clone());
                }
                None => {
                    environment.properties.remove(&version_key);
                    environment.properties.remove(&release_key);
                }
            }
        }
    }
}
