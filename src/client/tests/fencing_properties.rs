//! Generated lease histories against the embedded store: a write fenced by
//! an older environment lease never replaces state written under a newer one.

use proptest::prelude::*;

use crate::apply::{ENVIRONMENT_LEASE_NAMESPACE, EnvironmentLease};
use crate::client::Ctx;

const ENVIRONMENT: &str = "fenced";

/// One step of a generated history. `Write` and `Release` pick any lease
/// issued so far, by index modulo the history, so stale tokens are common.
#[derive(Debug, Clone)]
enum Op {
    Claim,
    Release(usize),
    Write(usize),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        1 => Just(Op::Claim),
        1 => (0..8usize).prop_map(Op::Release),
        3 => (0..8usize).prop_map(Op::Write),
    ]
}

/// What the store must hold: the last accepted write and the generation of
/// the lease it was written under.
#[derive(Default)]
struct Model {
    issued: Vec<EnvironmentLease>,
    active: Option<usize>,
    stored: Option<(String, u64)>,
}

async fn run(history: Vec<Op>) -> Result<(), TestCaseError> {
    let path = std::env::temp_dir().join(format!(
        "tenkai-fencing-property-{}-{}.db",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let mut ctx = Ctx::embedded(&path).map_err(fail)?;
    crate::ontology::register(&mut ctx).await.map_err(fail)?;
    crate::plan::env_add(&mut ctx, ENVIRONMENT, "fencing property")
        .await
        .map_err(fail)?;
    let mut model = Model::default();
    for (step, op) in history.into_iter().enumerate() {
        match op {
            Op::Claim => {
                let claimed = crate::apply::claim_environment(
                    &mut ctx,
                    ENVIRONMENT,
                    &format!("owner-{step}"),
                )
                .await;
                match (model.active, claimed) {
                    (None, Ok(lease)) => {
                        if let Some(last) = model.issued.last() {
                            prop_assert!(lease.generation > last.generation);
                        }
                        model.issued.push(lease);
                        model.active = Some(model.issued.len() - 1);
                    }
                    (Some(_), Err(_)) => {}
                    (active, outcome) => {
                        return Err(TestCaseError::fail(format!(
                            "claim with active lease {active:?} gave {:?}",
                            outcome.map(|lease| lease.generation)
                        )));
                    }
                }
            }
            Op::Release(pick) if !model.issued.is_empty() => {
                let index = pick % model.issued.len();
                let released =
                    crate::apply::release_environment(&mut ctx, &model.issued[index]).await;
                if model.active == Some(index) {
                    released.map_err(fail)?;
                    model.active = None;
                }
            }
            Op::Write(pick) if !model.issued.is_empty() => {
                let index = pick % model.issued.len();
                let lease = &model.issued[index];
                let value = format!("written-at-{step}");
                let mut environment = crate::environment::environment(&mut ctx, ENVIRONMENT)
                    .await
                    .map_err(fail)?;
                environment
                    .properties
                    .insert("property.value".into(), value.clone());
                let written = ctx
                    .guarded_update(
                        environment,
                        ENVIRONMENT_LEASE_NAMESPACE,
                        ENVIRONMENT,
                        &lease.fencing_token,
                    )
                    .await;
                let current = model.active == Some(index);
                prop_assert_eq!(
                    written.is_ok(),
                    current,
                    "write under generation {} (active {:?})",
                    lease.generation,
                    model.active.map(|active| model.issued[active].generation)
                );
                if current {
                    if let Some((_, stored)) = &model.stored {
                        prop_assert!(lease.generation >= *stored);
                    }
                    model.stored = Some((value, lease.generation));
                }
            }
            Op::Release(_) | Op::Write(_) => {}
        }
        let environment = crate::environment::environment(&mut ctx, ENVIRONMENT)
            .await
            .map_err(fail)?;
        prop_assert_eq!(
            environment.properties.get("property.value"),
            model.stored.as_ref().map(|(value, _)| value)
        );
    }
    let _ = std::fs::remove_file(path);
    Ok(())
}

fn fail(error: impl std::fmt::Display) -> TestCaseError {
    TestCaseError::fail(error.to_string())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn an_older_lease_never_replaces_a_newer_write(history in prop::collection::vec(op(), 1..24)) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(fail)?
            .block_on(run(history))?;
    }
}
