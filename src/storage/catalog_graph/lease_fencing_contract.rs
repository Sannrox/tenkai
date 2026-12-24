//! Lease fencing contract (#1657), shared by the memory, SQLite, and Postgres
//! catalog tests: a write fenced by an older lease never replaces state
//! written under a newer one. Each caller generates the histories, because
//! the generator is a dev-dependency.

use crate::pb::record::{Lease, Object};
use crate::storage::{CatalogGraph, StoreError};

const NAMESPACE: &str = "tenkai/conformance";
const TTL_MS: i64 = 3_600_000;

/// One step of a generated history. `Write` and `Release` pick any lease
/// issued so far, by index modulo their number, so stale tokens are common.
#[derive(Debug, Clone, Copy)]
pub enum LeaseOp {
    Claim,
    Release(usize),
    Write(usize),
}

impl LeaseOp {
    /// The steps to draw a history from, uniformly: writes are three times as
    /// likely as claims or releases. Simplest first, for shrinking.
    pub fn choices() -> Vec<Self> {
        let picks = 0..8;
        let mut choices = vec![Self::Claim; picks.len()];
        choices.extend(picks.clone().map(Self::Release));
        for _ in 0..3 {
            choices.extend(picks.clone().map(Self::Write));
        }
        choices
    }
}

/// Run `history` on `graph` and compare every answer with the model, on a
/// lease and an object of its own. The error names the first difference.
pub fn check_lease_fencing(
    graph: &dyn CatalogGraph,
    tenant: Option<&str>,
    history: &[LeaseOp],
) -> Result<(), String> {
    let key = uuid::Uuid::new_v4().to_string();
    let mut object = Object {
        id: format!("tenkai:conformance:{key}"),
        kind: "tenkai.conformance".into(),
        name: "unwritten".into(),
        ..Object::default()
    };
    graph
        .create(tenant, object.clone())
        .map_err(|error| format!("create: {error}"))?;

    // The model: every lease issued, which one is active, and the name the
    // last accepted write gave the object.
    let mut issued: Vec<Lease> = Vec::new();
    let mut active: Option<usize> = None;
    let mut stored = object.name.clone();
    for (step, op) in history.iter().enumerate() {
        match *op {
            LeaseOp::Claim => {
                let claimed = graph.acquire_lease(tenant, NAMESPACE, &key, "owner", TTL_MS);
                match (active, claimed) {
                    (None, Ok(lease)) => {
                        if let Some(last) = issued.last()
                            && lease.generation <= last.generation
                        {
                            return Err(format!(
                                "step {step}: generation {} follows {}",
                                lease.generation, last.generation
                            ));
                        }
                        active = Some(issued.len());
                        issued.push(lease);
                    }
                    (Some(_), Err(error))
                        if error
                            .downcast_ref::<StoreError>()
                            .is_some_and(StoreError::is_already_exists) => {}
                    (_, claimed) => {
                        return Err(format!(
                            "step {step}: claim with active lease {active:?} gave {claimed:?}"
                        ));
                    }
                }
            }
            LeaseOp::Release(pick) if !issued.is_empty() => {
                let index = pick % issued.len();
                let token = &issued[index].fencing_token;
                let released = graph.release_lease(tenant, NAMESPACE, &key, token);
                if released.is_ok() != (active == Some(index)) {
                    return Err(format!(
                        "step {step}: release of lease {index} with active lease {active:?} gave {released:?}"
                    ));
                }
                if released.is_ok() {
                    active = None;
                }
            }
            LeaseOp::Write(pick) if !issued.is_empty() => {
                let index = pick % issued.len();
                let token = &issued[index].fencing_token;
                object.name = format!("written-at-{step}");
                let written =
                    graph.guarded_put(tenant, object.clone(), NAMESPACE, &key, token, false);
                if written.is_ok() != (active == Some(index)) {
                    return Err(format!(
                        "step {step}: write under lease {index} with active lease {active:?} gave {written:?}"
                    ));
                }
                if written.is_ok() {
                    stored.clone_from(&object.name);
                }
            }
            LeaseOp::Release(_) | LeaseOp::Write(_) => {}
        }
        let held = graph
            .get(tenant, &object.id)
            .map_err(|error| format!("step {step}: get: {error}"))?
            .map(|object| object.name);
        if held.as_ref() != Some(&stored) {
            return Err(format!(
                "step {step}: the store holds {held:?}, not {stored:?}"
            ));
        }
    }
    Ok(())
}
