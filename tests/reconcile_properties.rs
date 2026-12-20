//! Generated catalogs and change histories driven through the reconcile tick
//! (ADR 0063) on the embedded store, with the in-process fake executor.
//!
//! For every generated case:
//! - each change converges within [`CONVERGENCE_TICKS`] ticks, to the
//!   channel heads of the subscribed products;
//! - a full tick after convergence changes no state and runs no step.
//!
//! A separate binary so `TENKAI_SOFTWARE_EXECUTOR=fake` does not leak into
//! the shared unit-test binary. A failure prints the minimized history and
//! the `cc` seed line proptest saves in `tests/reconcile_properties.proptest-regressions`.

use std::collections::BTreeMap;
use std::path::Path;

use proptest::prelude::*;
use tenkai::apply::{EnvironmentLeaseInspect, inspect_environment_lease};
use tenkai::auth_context::{
    AuthenticatedRequestContext, AuthenticatedRequestContextBuilder, PrincipalIdentity,
    PrincipalKind,
};
use tenkai::catalog::PublishOptions;
use tenkai::client::Ctx;
use tenkai::environment::StatusRow;
use tenkai::plan::Plan;
use tenkai::reconciler::{Config, EnvironmentStatus, Reconciler};

/// Ticks a change may take to converge: one plans and applies it, the next
/// sees the environment current.
const CONVERGENCE_TICKS: usize = 2;

/// Only `local` on an embedded store applies without an approval file, so
/// the generated environment is `local`.
const ENVIRONMENT: &str = "local";
const CHANNEL: &str = "stable";

/// A generated catalog: per product, how many versions are published.
/// Every product starts with its first version at the head of `stable`.
#[derive(Debug, Clone)]
struct Scenario {
    versions: Vec<usize>,
    changes: Vec<Change>,
}

/// An operator change between ticks. Indexes wrap modulo the catalog.
#[derive(Debug, Clone)]
enum Change {
    Subscribe(usize),
    Promote { product: usize, version: usize },
}

fn scenario() -> impl Strategy<Value = Scenario> {
    let change = prop_oneof![
        (0..3usize).prop_map(Change::Subscribe),
        (0..3usize, 0..3usize).prop_map(|(product, version)| Change::Promote { product, version }),
    ];
    (
        prop::collection::vec(1..=3usize, 1..=3),
        prop::collection::vec(change, 1..=6),
    )
        .prop_map(|(versions, changes)| Scenario { versions, changes })
}

fn product(index: usize) -> String {
    format!("prop-{index}")
}

fn version(index: usize) -> String {
    format!("1.0.{index}")
}

/// Everything a tick could change for the environment: catalog writes,
/// plans, deployed status, and the apply lease generation.
#[derive(Debug, PartialEq)]
struct Snapshot {
    write_log_head: Option<i64>,
    plans: Vec<Plan>,
    status: Vec<StatusRow>,
    lease: EnvironmentLeaseInspect,
}

async fn snapshot(ctx: &mut Ctx) -> anyhow::Result<Snapshot> {
    Ok(Snapshot {
        write_log_head: ctx.latest_write().await?,
        plans: tenkai::plan::list_for_environment(ctx, ENVIRONMENT, None).await?,
        status: tenkai::environment::status(ctx, ENVIRONMENT).await?,
        lease: inspect_environment_lease(ctx, ENVIRONMENT).await?,
    })
}

fn write_manifest(root: &Path, product: &str, version: &str) -> anyhow::Result<std::path::PathBuf> {
    let dir = root.join(product).join(version);
    std::fs::create_dir_all(&dir)?;
    let manifest = dir.join("tenkai.toml");
    std::fs::write(
        &manifest,
        format!(
            "[product]\nname = \"{product}\"\nversion = \"{version}\"\nkind = \"software\"\n\n\
             [deploy]\nworkdir = \".\"\ninstall = \"true\"\nuninstall = \"true\"\n"
        ),
    )?;
    Ok(manifest)
}

fn actor() -> anyhow::Result<AuthenticatedRequestContext> {
    Ok(AuthenticatedRequestContextBuilder::new(
        "reconcile-properties",
        PrincipalIdentity {
            id: "management".into(),
            kind: PrincipalKind::Management,
        },
        "test-auth",
    )
    .build()?)
}

fn config() -> Config {
    Config {
        initial_backoff: std::time::Duration::from_millis(10),
        max_backoff: std::time::Duration::from_millis(20),
        max_concurrency: 1,
        skip_gates: false,
        unapproved_development_reason: Some("reconcile properties".into()),
        approval_directory: None,
        approval_trust_roots: None,
        channel_promotion_policies: true,
    }
}

/// Tick until a pass reports nothing but `Current`, and return how many
/// ticks that took. Any status other than `Applied` on the way fails.
async fn converge(reconciler: &Reconciler) -> Result<usize, TestCaseError> {
    for tick in 1..=CONVERGENCE_TICKS + 1 {
        let report = reconciler.run_once().await.map_err(fail)?;
        let mut current = true;
        for result in &report.environments {
            match &result.status {
                EnvironmentStatus::Current => {}
                EnvironmentStatus::Applied { .. } => current = false,
                other => {
                    return Err(TestCaseError::fail(format!(
                        "tick {tick} left {} {other:?}",
                        result.environment
                    )));
                }
            }
        }
        if current {
            return Ok(tick);
        }
    }
    Err(TestCaseError::fail(format!(
        "not converged within {CONVERGENCE_TICKS} ticks"
    )))
}

async fn check(scenario: Scenario) -> Result<(), TestCaseError> {
    let root = std::env::temp_dir().join(format!(
        "tenkai-reconcile-property-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&root).map_err(fail)?;
    let actor = actor().map_err(fail)?;
    let mut ctx = Ctx::embedded(root.join("tenkai.db")).map_err(fail)?;
    tenkai::ontology::register(&mut ctx).await.map_err(fail)?;
    let options = PublishOptions {
        allow_unsigned_development: true,
        ..Default::default()
    };
    for (index, count) in scenario.versions.iter().enumerate() {
        let name = product(index);
        for version_index in 0..*count {
            let manifest = write_manifest(&root, &name, &version(version_index)).map_err(fail)?;
            tenkai::catalog::publish(&mut ctx, &manifest, &options)
                .await
                .map_err(fail)?;
        }
        tenkai::catalog::promote(&mut ctx, &actor, &format!("{name}@{}", version(0)), CHANNEL)
            .await
            .map_err(fail)?;
    }
    tenkai::plan::env_add(&mut ctx, ENVIRONMENT, "reconcile properties")
        .await
        .map_err(fail)?;

    let reconciler = Reconciler::new(ctx.clone(), config()).map_err(fail)?;
    // Channel head per product, and which products `local` subscribes to.
    let mut heads: BTreeMap<String, String> = (0..scenario.versions.len())
        .map(|index| (product(index), version(0)))
        .collect();
    let mut subscribed: BTreeMap<String, ()> = BTreeMap::new();
    converge(&reconciler).await?;

    for change in &scenario.changes {
        match *change {
            Change::Subscribe(pick) => {
                let name = product(pick % scenario.versions.len());
                if subscribed.insert(name.clone(), ()).is_none() {
                    tenkai::plan::subscribe(&mut ctx, ENVIRONMENT, &name, CHANNEL)
                        .await
                        .map_err(fail)?;
                }
            }
            Change::Promote {
                product: pick,
                version: target,
            } => {
                let index = pick % scenario.versions.len();
                let name = product(index);
                let target = version(target % scenario.versions[index]);
                tenkai::catalog::promote(&mut ctx, &actor, &format!("{name}@{target}"), CHANNEL)
                    .await
                    .map_err(fail)?;
                heads.insert(name, target);
            }
        }
        converge(&reconciler).await?;

        // Converged to the model: every subscribed product runs its head.
        let deployed: BTreeMap<String, Option<String>> =
            tenkai::environment::status(&mut ctx, ENVIRONMENT)
                .await
                .map_err(fail)?
                .into_iter()
                .map(|row| (row.product, row.deployed))
                .collect();
        let expected: BTreeMap<String, Option<String>> = subscribed
            .keys()
            .map(|name| (name.clone(), heads.get(name).cloned()))
            .collect();
        prop_assert_eq!(&deployed, &expected, "after {:?}", change);

        // Idempotence: a full tick over a converged store is a no-op.
        let before = snapshot(&mut ctx).await.map_err(fail)?;
        reconciler.reset_change_scope();
        let report = reconciler.run_once().await.map_err(fail)?;
        prop_assert!(
            !report.environments.is_empty()
                && report
                    .environments
                    .iter()
                    .all(|result| result.status == EnvironmentStatus::Current),
            "full tick after {:?}: {:?}",
            change,
            report.environments
        );
        let after = snapshot(&mut ctx).await.map_err(fail)?;
        prop_assert_eq!(before, after, "full tick after {:?} changed state", change);
    }
    let _ = std::fs::remove_dir_all(root);
    Ok(())
}

fn fail(error: impl std::fmt::Display) -> TestCaseError {
    TestCaseError::fail(error.to_string())
}

/// Debug builds poll the whole apply path on one stack, past the 2 MiB
/// test-thread default; each case runs on an 8 MiB thread, as the offline
/// fleet drill does.
fn on_large_stack(scenario: Scenario) -> Result<(), TestCaseError> {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(fail)?
                .block_on(check(scenario))
        })
        .map_err(fail)?
        .join()
        .map_err(|_| TestCaseError::fail("case thread panicked"))?
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        ..ProptestConfig::default()
    })]

    #[test]
    fn reconcile_converges_and_a_converged_tick_is_a_no_op(scenario in scenario()) {
        // SAFETY: this binary holds only this test, and every case sets the
        // same value before any reconcile tick reads it.
        unsafe { std::env::set_var("TENKAI_SOFTWARE_EXECUTOR", "fake") };
        on_large_stack(scenario)?;
    }
}
