//! Host steps through apply (ADR 0041 §2), against an applier that verifies
//! and records exactly as the root side does, without systemd or root.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result};

use crate::client::Ctx;
use crate::host_apply::state::{
    AppliedState, AppliedStateRecord, HostApplyOutcome, HostApplyRefused, REFUSED_FILE,
    REFUSED_SCHEMA, RESULT_FILE, instance_dir, record_path,
};
use crate::host_apply::{
    ARTIFACTS_DIR, HostAction, HostApplyRequest, HostApprovalPolicy, HostTrust, REQUEST_FILE,
};
use crate::host_executor::{HostExecutor, HostUnits, UnitFuture};
use crate::plan::{Action, HostStep, Plan};
use crate::software_executor::SoftwareExecutors;

use super::{ExecutionAuthorization, ExecutionOptions, Outcome, StepOutcomeStatus};

type Hook = Box<dyn FnOnce() -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// Plays the root side: verifies the spooled request with the applier's
/// checks, admits it against the applied-state record, "runs" the command,
/// and records the result. A recorded instance never runs again.
struct Applier {
    root: PathBuf,
    spool: PathBuf,
    state: PathBuf,
    /// Host actions whose command fails.
    fail: Mutex<BTreeSet<HostAction>>,
    /// Runs once a command starts; the command then waits for a stop.
    hang: Mutex<Option<Hook>>,
    /// The next command's applier dies once it started it: the started
    /// record stays without a result, as after a crash or reboot.
    crash: std::sync::atomic::AtomicBool,
    stopped: tokio::sync::Notify,
    /// Every start, and every command that ran, as `action product@version`.
    starts: Mutex<Vec<String>>,
    runs: Mutex<Vec<String>>,
    /// Instances whose unit is running.
    running: Mutex<BTreeSet<String>>,
}

impl Applier {
    /// Root-owned trust in the real applier: the dev release key, and the
    /// dev approver as the host approval policy's only signer.
    fn trust(&self) -> Result<HostTrust> {
        let approvers = crate::plan_approval::TrustRoots::load(
            &self.root.join("approvers.toml"),
            crate::signature_verification::TrustRootKind::PlanApproval,
        )?;
        Ok(HostTrust {
            release_roots: crate::release_signing::TrustRoots::load(
                &self.root.join("release-trust.toml"),
                crate::signature_verification::TrustRootKind::Release,
            )?,
            policy: HostApprovalPolicy {
                version: 1,
                max_approval_ttl_ms: None,
                signers: approvers.signers,
                quorum: Vec::new(),
            },
        })
    }

    fn write(path: &Path, value: &impl serde::Serialize) -> Result<()> {
        std::fs::create_dir_all(path.parent().context("record has a parent")?)?;
        std::fs::write(path, serde_json::to_vec(value)?)?;
        Ok(())
    }

    async fn run(&self, instance: &str) -> Result<()> {
        let result_path = instance_dir(&self.state, instance).join(RESULT_FILE);
        if result_path.exists() {
            return Ok(());
        }
        let now = crate::now_millis();
        // Recovery before intake, as the applier's store does: a start of
        // this instance without a result settles as interrupted.
        let started_path =
            instance_dir(&self.state, instance).join(crate::host_apply::state::STARTED_FILE);
        if let Ok(bytes) = std::fs::read(&started_path) {
            let started: crate::host_apply::state::HostApplyStarted =
                serde_json::from_slice(&bytes)?;
            let path = record_path(&self.state, &started.environment, &started.product);
            let record: AppliedStateRecord = serde_json::from_slice(&std::fs::read(&path)?)?;
            let result = started.result(
                HostApplyOutcome::Interrupted,
                None,
                "started but never finished",
                now,
            );
            Self::write(&path, &record.complete(&started, &result))?;
            Self::write(&result_path, &result)?;
            return Ok(());
        }
        let spooled = self.spool.join(instance);
        let request = HostApplyRequest::parse(&std::fs::read(spooled.join(REQUEST_FILE))?)?;
        let admitted = (|| {
            let verified =
                crate::host_apply::verify_request(&request, instance, &self.trust()?, now)?;
            verified.verify_artifacts(&spooled.join(ARTIFACTS_DIR))?;
            let path = record_path(&self.state, &verified.environment, &verified.product);
            let record: AppliedStateRecord = match std::fs::read(&path) {
                Ok(bytes) => serde_json::from_slice(&bytes)?,
                Err(_) => AppliedStateRecord::empty(&verified.environment, &verified.product),
            };
            let (started, next) = record.admit(&verified, None, now)?;
            Self::write(&path, &next)?;
            anyhow::Ok((verified, path, started, next))
        })();
        let (verified, path, started, next) = match admitted {
            Ok(admitted) => admitted,
            Err(error) => {
                Self::write(
                    &instance_dir(&self.state, instance).join(REFUSED_FILE),
                    &HostApplyRefused {
                        schema: REFUSED_SCHEMA.into(),
                        instance: instance.into(),
                        reason: format!("{error:#}"),
                        refused_at: now,
                    },
                )?;
                anyhow::bail!("refused: {error:#}");
            }
        };
        self.runs.lock().unwrap().push(format!(
            "{} {}@{}",
            verified.action, verified.product, verified.release.version
        ));
        if self.crash.swap(false, std::sync::atomic::Ordering::SeqCst) {
            Self::write(&started_path, &started)?;
            anyhow::bail!("the applier died");
        }
        let hang = self.hang.lock().unwrap().take();
        let outcome = if let Some(hook) = hang {
            hook().await;
            self.stopped.notified().await;
            HostApplyOutcome::Stopped
        } else if self.fail.lock().unwrap().contains(&verified.action) {
            HostApplyOutcome::Failed
        } else {
            HostApplyOutcome::Succeeded
        };
        let result = started.result(outcome, None, "emulated", crate::now_millis());
        Self::write(&path, &next.complete(&started, &result))?;
        Self::write(&result_path, &result)?;
        Ok(())
    }
}

/// [`HostUnits`] over the emulated applier, as `systemctl` would drive it.
struct Units(Arc<Applier>);

impl HostUnits for Units {
    fn start<'a>(&'a self, instance: &'a str) -> UnitFuture<'a> {
        Box::pin(async move {
            let request = HostApplyRequest::parse(&std::fs::read(
                self.0.spool.join(instance).join(REQUEST_FILE),
            )?)?;
            let step = request
                .plan
                .steps
                .iter()
                .find(|step| step.id == request.step_id)
                .context("spooled step")?;
            self.0
                .starts
                .lock()
                .unwrap()
                .push(format!("{} {}@{}", request.action, step.product, step.to));
            self.0.running.lock().unwrap().insert(instance.to_string());
            let ran = self.0.run(instance).await;
            self.0.running.lock().unwrap().remove(instance);
            ran
        })
    }

    fn stop(&self, _instance: &str) -> Result<()> {
        self.0.stopped.notify_one();
        Ok(())
    }

    fn running(&self) -> UnitFuture<'_, Vec<String>> {
        Box::pin(async { Ok(self.0.running.lock().unwrap().iter().cloned().collect()) })
    }
}

struct Host {
    root: PathBuf,
    ctx: Ctx,
    applier: Arc<Applier>,
    executors: SoftwareExecutors,
}

impl Host {
    async fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "tenkai-host-step-{name}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let spool = root.join("spool");
        std::fs::create_dir_all(&spool).unwrap();
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        crate::plan::env_add(&mut ctx, "edge", "host releases")
            .await
            .unwrap();
        let applier = Arc::new(Applier {
            root: root.clone(),
            spool: spool.clone(),
            state: root.join("state"),
            fail: Mutex::default(),
            hang: Mutex::default(),
            crash: Default::default(),
            stopped: tokio::sync::Notify::new(),
            starts: Mutex::default(),
            runs: Mutex::default(),
            running: Mutex::default(),
        });
        let executor = HostExecutor::new(
            spool,
            applier.state.clone(),
            Arc::new(Units(applier.clone())),
        );
        let executors = SoftwareExecutors::default().with_host(Arc::new(executor));
        Self {
            root,
            ctx,
            applier,
            executors,
        }
    }

    /// Sign, publish, and promote `cluster@version`, subscribed by `edge`.
    async fn release(&mut self, version: &str, health: bool) {
        self.release_with(version, health, "").await;
    }

    /// [`Self::release`] with `extra` manifest sections appended.
    async fn release_with(&mut self, version: &str, health: bool, extra: &str) {
        let dir = self.root.join(format!("cluster-{version}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("install.sh"), "echo install\n").unwrap();
        let health = if health { "health = \"true\"\n" } else { "" };
        let manifest = dir.join("tenkai.toml");
        std::fs::write(
            &manifest,
            format!(
                "[product]\nname = \"cluster\"\nversion = \"{version}\"\n\n[deploy]\nexecutor = \"host\"\ninstall = \"sh install.sh\"\nuninstall = \"true\"\n{health}inputs = [\"install.sh\"]\n{extra}"
            ),
        )
        .unwrap();
        let signature = dir.join("signature.json");
        let roots = self.root.join("release-trust.toml");
        crate::dev_sign::sign_release(&self.root.join("keys"), &manifest, &signature, &roots)
            .unwrap();
        crate::catalog::publish(
            &mut self.ctx,
            &manifest,
            &crate::catalog::PublishOptions {
                signature: Some(signature),
                trust_roots: Some(roots),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("host-step");
        crate::catalog::promote(
            &mut self.ctx,
            &actor,
            &format!("cluster@{version}"),
            "stable",
        )
        .await
        .unwrap();
        crate::plan::subscribe(&mut self.ctx, "edge", "cluster", "stable")
            .await
            .unwrap();
    }

    async fn plan(&mut self) -> Plan {
        crate::plan::create_with(&mut self.ctx, "edge", &self.executors)
            .await
            .unwrap()
    }

    /// Approve `plan` with the dev approver and apply it.
    async fn apply(&mut self, plan: &Plan) -> Result<Vec<Outcome>> {
        let approval = self.root.join(format!("approval-{}.json", plan.created_at));
        let approvers = self.root.join("approvers.toml");
        crate::dev_sign::sign_plan_approval_for_digest(
            &self.root.join("keys"),
            &format!("sha256:{}", plan.executable_digest().unwrap()),
            "edge",
            &approval,
            &approvers,
            3600,
        )
        .unwrap();
        super::execute_with_options(
            &mut self.ctx,
            &plan.id,
            ExecutionOptions {
                rollback_hold: true,
                skip_gates: false,
                emergency_reason: None,
                authorization: ExecutionAuthorization::Signed {
                    approval: &approval,
                    trust_roots: &approvers,
                    requester: None,
                },
                software_executors: self.executors.clone(),
                model_runtime_executor: None,
                worker_lifecycle: None,
                artifact_registry: None,
                delivery_adapter: None,
            },
        )
        .await
    }

    async fn deployed(&mut self) -> Option<String> {
        crate::environment::environment(&mut self.ctx, "edge")
            .await
            .unwrap()
            .properties
            .get("deployed.cluster")
            .cloned()
    }

    fn record(&self) -> AppliedStateRecord {
        serde_json::from_slice(
            &std::fs::read(record_path(&self.applier.state, "edge", "cluster")).unwrap(),
        )
        .unwrap()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// One host step through the shared driver under the server's lease, as
/// apply runs it.
async fn run_host_step(
    ctx: &mut Ctx,
    lease: &super::EnvironmentLease,
    host: &HostExecutor,
    request: &HostApplyRequest,
    release: &super::ReleaseContent,
) -> Result<crate::host_executor::step::HostStepEnd> {
    let inputs = release.manifest.immutable_inputs();
    crate::host_executor::step::run(
        &mut super::execution_lease::ApplyMutationFence { ctx, lease },
        host,
        request,
        &crate::host_executor::step::SpooledRelease {
            environment: &release.environment,
            product: &release.product,
            release_digest: &release.manifest_digest,
            root: &release.content_root,
            inputs: &inputs,
            artifact_digest: &release.artifact_digest,
            dependency_document: None,
            sealed: None,
        },
    )
    .await
}

fn statuses(outcomes: &[Outcome]) -> Vec<StepOutcomeStatus> {
    outcomes
        .iter()
        .map(|outcome| outcome.classified_status().unwrap())
        .collect()
}

#[tokio::test]
async fn install_and_health_run_through_the_applier_at_the_planned_generations() {
    let mut host = Host::new("install").await;
    host.release("1.0.0", true).await;

    let plan = host.plan().await;

    let bindings: Vec<_> = plan
        .steps
        .iter()
        .map(|step| {
            (
                step.action,
                step.from.clone(),
                step.host,
                step.restore.is_some(),
            )
        })
        .collect();
    assert_eq!(
        bindings,
        [
            (
                Action::Install,
                None,
                Some(HostStep {
                    action: HostAction::Install,
                    expected_generation: 0
                }),
                false
            ),
            (
                Action::Restart,
                Some("1.0.0".into()),
                Some(HostStep {
                    action: HostAction::Health,
                    expected_generation: 1
                }),
                false
            ),
        ]
    );

    let outcomes = host.apply(&plan).await.unwrap();

    assert_eq!(
        statuses(&outcomes),
        [StepOutcomeStatus::Succeeded, StepOutcomeStatus::Succeeded],
        "{outcomes:?}"
    );
    assert_eq!(
        *host.applier.runs.lock().unwrap(),
        ["install cluster@1.0.0", "health cluster@1.0.0"]
    );
    assert_eq!(host.deployed().await.as_deref(), Some("1.0.0"));
    assert_eq!(host.record().generation, 1);
    // The spool holds nothing once the steps ended.
    assert_eq!(std::fs::read_dir(&host.applier.spool).unwrap().count(), 0);
    assert!(host.plan().await.steps.is_empty(), "converged");

    // The next plan starts from what the applier recorded.
    host.release("1.1.0", false).await;
    let upgrade = host.plan().await;
    assert_eq!(upgrade.steps.len(), 1);
    assert_eq!(upgrade.steps[0].action, Action::Upgrade);
    assert_eq!(upgrade.steps[0].from.as_deref(), Some("1.0.0"));
    assert_eq!(
        upgrade.steps[0].host,
        Some(HostStep {
            action: HostAction::Install,
            expected_generation: 1
        })
    );
}

/// Manifest sections that make `cluster` an OS image release.
const OS_IMAGE: &str = "confirm = \"true\"\n\n[os_image]\ndigest = \"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\nboot_deadline_seconds = 900\n";

/// An `[os_image]` release plans stage, reboot, verify and confirm, never
/// install, bound to the generations of the host-wide image record (ADR
/// 0051 §2), and a declared health check follows the confirm.
#[tokio::test]
async fn an_os_image_release_plans_its_four_steps_at_the_image_record_generations() {
    let mut host = Host::new("os-image").await;
    let bindings = |plan: &Plan| {
        plan.steps
            .iter()
            .map(|step| {
                let host = step.host.unwrap();
                (
                    step.action,
                    step.from.clone(),
                    host.action,
                    host.expected_generation,
                )
            })
            .collect::<Vec<_>>()
    };
    host.release_with("2.0.0", true, OS_IMAGE).await;
    assert_eq!(
        bindings(&host.plan().await),
        [
            (Action::Install, None, HostAction::Stage, 0),
            (Action::Install, None, HostAction::Reboot, 1),
            (Action::Install, None, HostAction::Verify, 2),
            (Action::Install, None, HostAction::Confirm, 2),
            (Action::Restart, Some("2.0.0".into()), HostAction::Health, 3),
        ]
    );

    // The image record, not a product record, says what the host boots.
    let image_record = |product: &str| AppliedStateRecord {
        generation: 3,
        state: AppliedState::Applied {
            release: crate::host_apply::HostRelease {
                version: "1.5.0".into(),
                manifest_digest: "a".repeat(64),
            },
        },
        ..AppliedStateRecord::empty("edge", product)
    };
    let path = crate::host_apply::os_image::os_image_record_path(&host.applier.state);
    Applier::write(&path, &image_record("cluster")).unwrap();
    host.release_with("2.1.0", false, OS_IMAGE).await;
    let from = Some("1.5.0".to_string());
    let plan = host.plan().await;
    assert_eq!(
        bindings(&plan),
        [
            (Action::Upgrade, from.clone(), HostAction::Stage, 3),
            (Action::Upgrade, from.clone(), HostAction::Reboot, 4),
            (Action::Upgrade, from.clone(), HostAction::Verify, 5),
            (Action::Upgrade, from, HostAction::Confirm, 5),
        ]
    );

    // One host updates one image release; another's record is refused.
    Applier::write(&path, &image_record("other-os")).unwrap();
    let error = crate::plan::create_with(&mut host.ctx, "edge", &host.executors)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("belongs to other-os in edge"),
        "{error:#}"
    );

    // Its image steps come bound to the image record; only this process cannot
    // run them. A step bound to a plain install is refused.
    let mut steps = plan.steps;
    let record = AppliedStateRecord::empty("edge", "cluster");
    crate::host_records::admit(&mut host.ctx, "edge", &[record])
        .await
        .unwrap();
    for expected in ["not installed on this process", "already bound"] {
        let refused = crate::plan::create_from_steps(&mut host.ctx, "edge", steps.clone())
            .await
            .unwrap_err();
        assert!(format!("{refused:#}").contains(expected), "{refused:#}");
        steps[0].host.as_mut().unwrap().action = HostAction::Install;
    }
}

#[tokio::test]
async fn host_steps_run_before_the_releases_that_need_what_they_install() {
    let mut host = Host::new("order").await;
    // `api` sorts before `cluster` and stands for a release that runs in a
    // cluster the host release installs.
    let dir = host.root.join("api-1.0.0");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("tenkai.toml"),
        "[product]\nname = \"api\"\nversion = \"1.0.0\"\n\n[deploy]\ninstall = \"true\"\n",
    )
    .unwrap();
    let roots = host.root.join("release-trust.toml");
    crate::dev_sign::sign_release(
        &host.root.join("keys"),
        &dir.join("tenkai.toml"),
        &dir.join("signature.json"),
        &roots,
    )
    .unwrap();
    crate::catalog::publish(
        &mut host.ctx,
        &dir.join("tenkai.toml"),
        &crate::catalog::PublishOptions {
            signature: Some(dir.join("signature.json")),
            trust_roots: Some(roots),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let actor = crate::auth_context::test_management_context("host-step");
    crate::catalog::promote(&mut host.ctx, &actor, "api@1.0.0", "stable")
        .await
        .unwrap();
    crate::plan::subscribe(&mut host.ctx, "edge", "api", "stable")
        .await
        .unwrap();
    host.release("1.0.0", true).await;

    let plan = host.plan().await;

    let order: Vec<_> = plan
        .steps
        .iter()
        .map(|step| (step.product.as_str(), step.host.map(|host| host.action)))
        .collect();
    assert_eq!(
        order,
        [
            ("cluster", Some(HostAction::Install)),
            ("cluster", Some(HostAction::Health)),
            ("api", None)
        ]
    );
}

#[tokio::test]
async fn a_failed_host_install_stays_failed_and_nothing_is_restored() {
    let mut host = Host::new("failed").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    host.apply(&plan).await.unwrap();
    host.release("2.0.0", false).await;
    host.applier
        .fail
        .lock()
        .unwrap()
        .insert(HostAction::Install);

    let plan = host.plan().await;
    let outcomes = host.apply(&plan).await.unwrap();

    assert_eq!(
        statuses(&outcomes),
        [StepOutcomeStatus::Failed],
        "{outcomes:?}"
    );
    assert!(
        outcomes[0].detail.contains("run an approved rollback plan"),
        "{outcomes:?}"
    );
    // No cleanup of 2.0.0 and no restore of 1.0.0: only the one install ran.
    assert_eq!(
        *host.applier.runs.lock().unwrap(),
        ["install cluster@1.0.0", "install cluster@2.0.0"]
    );
    assert!(matches!(host.record().state, AppliedState::Dirty { .. }));
    // The server no longer knows which release is live ...
    assert_eq!(host.deployed().await, None);

    // ... but the applier's record does, so an approved plan can move on
    // from the dirty record at its current generation.
    host.applier.fail.lock().unwrap().clear();
    let retry = host.plan().await;
    assert_eq!(retry.steps.len(), 1);
    assert_eq!(retry.steps[0].from.as_deref(), Some("1.0.0"));
    assert_eq!(
        retry.steps[0].host,
        Some(HostStep {
            action: HostAction::Install,
            expected_generation: 2
        })
    );
    let outcomes = host.apply(&retry).await.unwrap();
    assert_eq!(
        statuses(&outcomes),
        [StepOutcomeStatus::Succeeded],
        "{outcomes:?}"
    );
    assert_eq!(host.deployed().await.as_deref(), Some("2.0.0"));
    assert!(host.plan().await.steps.is_empty(), "converged");
}

#[tokio::test]
async fn a_failed_health_step_is_planned_again_on_its_own() {
    let mut host = Host::new("health").await;
    host.release("1.0.0", true).await;
    host.applier.fail.lock().unwrap().insert(HostAction::Health);
    let plan = host.plan().await;

    let outcomes = host.apply(&plan).await.unwrap();

    assert_eq!(
        statuses(&outcomes),
        [StepOutcomeStatus::Succeeded, StepOutcomeStatus::Failed],
        "{outcomes:?}"
    );
    assert_eq!(host.deployed().await, None);
    // The release is applied; only its health step is outstanding.
    host.applier.fail.lock().unwrap().clear();
    let health = host.plan().await;
    let bindings: Vec<_> = health
        .steps
        .iter()
        .map(|step| (step.action, step.from.clone(), step.host))
        .collect();
    assert_eq!(
        bindings,
        [(
            Action::Restart,
            Some("1.0.0".into()),
            Some(HostStep {
                action: HostAction::Health,
                expected_generation: 1
            })
        )]
    );
    let outcomes = host.apply(&health).await.unwrap();
    assert_eq!(
        statuses(&outcomes),
        [StepOutcomeStatus::Succeeded],
        "{outcomes:?}"
    );
    assert_eq!(host.deployed().await.as_deref(), Some("1.0.0"));
    assert!(host.plan().await.steps.is_empty(), "converged");
    assert_eq!(
        *host.applier.runs.lock().unwrap(),
        [
            "install cluster@1.0.0",
            "health cluster@1.0.0",
            "health cluster@1.0.0"
        ]
    );
}

#[tokio::test]
async fn a_host_release_never_replaces_one_deployed_with_another_executor() {
    let mut host = Host::new("executor").await;
    // 0.9.0 ran on the shell executor.
    let dir = host.root.join("cluster-0.9.0");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("tenkai.toml"),
        "[product]\nname = \"cluster\"\nversion = \"0.9.0\"\n\n[deploy]\ninstall = \"true\"\n",
    )
    .unwrap();
    crate::catalog::publish(
        &mut host.ctx,
        &dir.join("tenkai.toml"),
        &crate::catalog::PublishOptions {
            allow_unsigned_development: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    crate::environment::reconcile_deployment(&mut host.ctx, "edge", "cluster", Some("0.9.0"))
        .await
        .unwrap();
    host.release("1.0.0", false).await;

    let error = crate::plan::create_with(&mut host.ctx, "edge", &host.executors)
        .await
        .unwrap_err()
        .to_string();

    assert!(
        error.contains("installed with the shell executor") && error.contains("resolves to host"),
        "{error}"
    );
}

#[tokio::test]
async fn an_applied_release_the_server_never_recorded_asks_to_be_reconciled() {
    let mut host = Host::new("bookkeeping").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    host.apply(&plan).await.unwrap();
    // As if the server crashed after the applier finished.
    crate::environment::reconcile_deployment(&mut host.ctx, "edge", "cluster", None)
        .await
        .unwrap();

    let error = crate::plan::create_with(&mut host.ctx, "edge", &host.executors)
        .await
        .unwrap_err()
        .to_string();

    assert!(
        error.contains("tenkaictl env reconcile edge cluster --deployed 1.0.0"),
        "{error}"
    );
    crate::environment::reconcile_deployment(&mut host.ctx, "edge", "cluster", Some("1.0.0"))
        .await
        .unwrap();
    assert!(host.plan().await.steps.is_empty(), "converged");
}

#[tokio::test]
async fn an_slo_gate_on_a_host_release_is_refused_before_anything_runs() {
    let mut host = Host::new("slo").await;
    host.release_with(
        "1.0.0",
        false,
        "\n[gate]\nbake_window_seconds = 0\non_fail = \"halt\"\n\n[[gate.slo]]\nname = \"error_rate\"\nquery = \"error_rate\"\nthreshold = 0.01\n",
    )
    .await;
    let plan = host.plan().await;

    let error = host.apply(&plan).await.unwrap_err();

    assert!(error.to_string().contains("SLO health gates"), "{error:#}");
    assert!(host.applier.starts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_refusal_fails_the_step_with_the_appliers_reason() {
    let mut host = Host::new("refused").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    // Another host step moved the record on since the plan was made.
    let mut record = AppliedStateRecord::empty("edge", "cluster");
    record.generation = 4;
    Applier::write(
        &record_path(&host.applier.state, "edge", "cluster"),
        &record,
    )
    .unwrap();

    let outcomes = host.apply(&plan).await.unwrap();

    assert_eq!(
        statuses(&outcomes),
        [StepOutcomeStatus::Failed],
        "{outcomes:?}"
    );
    assert!(
        outcomes[0].detail.contains("did not run")
            && outcomes[0].detail.contains("refused")
            && outcomes[0].detail.contains(
                "expects generation 0 of cluster in edge, but the record is at generation 4"
            ),
        "{outcomes:?}"
    );
    assert!(host.applier.runs.lock().unwrap().is_empty());
    // Nothing ran, so nothing became unknown: the next plan can be made.
    host.plan().await;
}

#[tokio::test(start_paused = true)]
async fn losing_the_lease_stops_the_unit_and_a_retry_never_runs_it_again() {
    let mut host = Host::new("lease").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    let database = host.root.join("tenkai.db");
    let lease = super::claim_environment(&mut host.ctx, "edge", &plan.id)
        .await
        .unwrap();
    let token = lease.fencing_token.clone();
    // While the command runs, another controller's cleanup ends this lease.
    *host.applier.hang.lock().unwrap() = Some(Box::new(move || {
        Box::pin(async move {
            let mut other = Ctx::embedded(database).unwrap();
            other
                .release_lease(super::ENVIRONMENT_LEASE_NAMESPACE, "edge", &token)
                .await
                .unwrap();
        })
    }));
    let release = super::release_content::admit(
        &mut host.ctx,
        &crate::plan::ReleasePin {
            release_id: plan.steps[0].release_id.clone(),
            digest: plan.steps[0].release_digest.clone(),
            artifact_digest: plan.steps[0].artifact_digest.clone(),
            workdir: plan.steps[0].workdir.clone(),
        },
        "edge",
        &plan.steps[0],
        false,
    )
    .await
    .unwrap();
    let approvals = {
        let path = host.root.join("approval.json");
        crate::dev_sign::sign_plan_approval_for_digest(
            &host.root.join("keys"),
            &format!("sha256:{}", plan.executable_digest().unwrap()),
            "edge",
            &path,
            &host.root.join("approvers.toml"),
            3600,
        )
        .unwrap();
        crate::plan_approval::load_envelopes(&path).unwrap()
    };
    let signature = crate::catalog::signature_envelope(&mut host.ctx, &plan.steps[0].release_id)
        .await
        .unwrap();
    let request = super::step_lifecycle::host_request(
        &plan,
        &plan.steps[0],
        plan.steps[0].host.unwrap(),
        &release,
        signature,
        &approvals,
    )
    .unwrap();
    let executor = host.executors.host().unwrap().clone();

    let error = run_host_step(&mut host.ctx, &lease, &executor, &request, &release)
        .await
        .unwrap_err();

    assert!(
        format!("{error:#}").contains("is not the active fenced holder"),
        "{error:#}"
    );
    let instance = request.instance().unwrap();
    let result: crate::host_apply::state::HostApplyResult = serde_json::from_slice(
        &std::fs::read(instance_dir(&host.applier.state, &instance).join(RESULT_FILE)).unwrap(),
    )
    .unwrap();
    assert_eq!(result.outcome, HostApplyOutcome::Stopped);

    // A retry of the same step addresses the same instance and gets its
    // recorded result: nothing is spooled, started, or run again.
    super::unlock_environment(&mut host.ctx, "edge")
        .await
        .unwrap();
    let lease = super::claim_environment(&mut host.ctx, "edge", &plan.id)
        .await
        .unwrap();
    let retried = run_host_step(&mut host.ctx, &lease, &executor, &request, &release)
        .await
        .unwrap();
    assert_eq!(
        retried,
        crate::host_executor::step::HostStepEnd::Recorded(result)
    );
    assert_eq!(
        *host.applier.starts.lock().unwrap(),
        ["install cluster@1.0.0"]
    );
    assert_eq!(
        *host.applier.runs.lock().unwrap(),
        ["install cluster@1.0.0"]
    );
}

#[tokio::test]
async fn a_unit_left_running_by_an_earlier_holder_is_stopped_before_the_next_apply() {
    let mut host = Host::new("fence").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    // An earlier holder spooled and started the install, then died: its
    // unit keeps running without anyone refreshing the lease.
    *host.applier.hang.lock().unwrap() = Some(Box::new(|| Box::pin(async {})));
    let executor = host.executors.host().unwrap().clone();
    let release = super::release_content::admit(
        &mut host.ctx,
        &crate::plan::ReleasePin {
            release_id: plan.steps[0].release_id.clone(),
            digest: plan.steps[0].release_digest.clone(),
            artifact_digest: plan.steps[0].artifact_digest.clone(),
            workdir: plan.steps[0].workdir.clone(),
        },
        "edge",
        &plan.steps[0],
        false,
    )
    .await
    .unwrap();
    let approvals = {
        let path = host.root.join("approval.json");
        crate::dev_sign::sign_plan_approval_for_digest(
            &host.root.join("keys"),
            &format!("sha256:{}", plan.executable_digest().unwrap()),
            "edge",
            &path,
            &host.root.join("approvers.toml"),
            3600,
        )
        .unwrap();
        crate::plan_approval::load_envelopes(&path).unwrap()
    };
    let signature = crate::catalog::signature_envelope(&mut host.ctx, &plan.steps[0].release_id)
        .await
        .unwrap();
    let request = super::step_lifecycle::host_request(
        &plan,
        &plan.steps[0],
        plan.steps[0].host.unwrap(),
        &release,
        signature,
        &approvals,
    )
    .unwrap();
    executor
        .spool(
            &request,
            &release.content_root,
            &release.manifest.immutable_inputs(),
            &release.artifact_digest,
        )
        .unwrap();
    let instance = request.instance().unwrap();
    let orphan = {
        let executor = executor.clone();
        let instance = instance.clone();
        tokio::spawn(async move { executor.units().start(&instance).await })
    };
    while !host.applier.running.lock().unwrap().contains(&instance) {
        tokio::task::yield_now().await;
    }
    // Units of other environments are left alone.
    assert!(
        executor
            .stop_environment_units("other")
            .await
            .unwrap()
            .is_empty()
    );
    let lease = super::claim_environment(&mut host.ctx, "edge", "next-holder")
        .await
        .unwrap();

    crate::host_executor::step::fence_environment(
        &mut super::execution_lease::ApplyMutationFence {
            ctx: &mut host.ctx,
            lease: &lease,
        },
        &executor,
        "edge",
    )
    .await
    .unwrap();

    orphan.await.unwrap().unwrap();
    assert!(host.applier.running.lock().unwrap().is_empty());
    let result: crate::host_apply::state::HostApplyResult = serde_json::from_slice(
        &std::fs::read(instance_dir(&host.applier.state, &instance).join(RESULT_FILE)).unwrap(),
    )
    .unwrap();
    assert_eq!(result.outcome, HostApplyOutcome::Stopped);
}

#[tokio::test]
async fn an_unsubscribed_host_release_is_uninstalled_by_an_approved_plan() {
    let mut host = Host::new("uninstall").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    host.apply(&plan).await.unwrap();
    // Without a host executor nothing could plan the uninstall.
    let error = crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "cluster",
        Some("1.0.0"),
        &SoftwareExecutors::default(),
        |_| Ok(()),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("host executor is not available"), "{error}");

    crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "cluster",
        Some("1.0.0"),
        &host.executors,
        |_| Ok(()),
    )
    .await
    .unwrap();
    let remove = host.plan().await;

    let bindings: Vec<_> = remove
        .steps
        .iter()
        .map(|step| (step.action, step.from.clone(), step.to.clone(), step.host))
        .collect();
    assert_eq!(
        bindings,
        [(
            Action::Remove,
            Some("1.0.0".into()),
            "1.0.0".into(),
            Some(HostStep {
                action: HostAction::Uninstall,
                expected_generation: 1
            })
        )]
    );
    // A failed uninstall stays failed; the next plan tries it again.
    host.applier
        .fail
        .lock()
        .unwrap()
        .insert(HostAction::Uninstall);
    let outcomes = host.apply(&remove).await.unwrap();
    assert_eq!(
        statuses(&outcomes),
        [StepOutcomeStatus::Failed],
        "{outcomes:?}"
    );
    host.applier.fail.lock().unwrap().clear();
    let retry = host.plan().await;
    assert_eq!(
        retry.steps[0].host,
        Some(HostStep {
            action: HostAction::Uninstall,
            expected_generation: 2
        })
    );

    let outcomes = host.apply(&retry).await.unwrap();

    assert_eq!(
        statuses(&outcomes),
        [StepOutcomeStatus::Succeeded],
        "{outcomes:?}"
    );
    assert_eq!(host.record().state, AppliedState::Empty);
    assert_eq!(host.deployed().await, None);
    let environment = crate::environment::environment(&mut host.ctx, "edge")
        .await
        .unwrap();
    assert_eq!(
        environment
            .properties
            .get("deployed_prev.cluster")
            .map(String::as_str),
        Some("1.0.0")
    );
    assert!(host.plan().await.steps.is_empty(), "removed");
    assert_eq!(
        *host.applier.runs.lock().unwrap(),
        [
            "install cluster@1.0.0",
            "uninstall cluster@1.0.0",
            "uninstall cluster@1.0.0"
        ]
    );
}

#[tokio::test]
async fn a_shell_release_without_an_uninstall_command_is_not_unsubscribed() {
    let mut host = Host::new("unsubscribe").await;
    let dir = host.root.join("api-1.0.0");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("tenkai.toml"),
        "[product]\nname = \"api\"\nversion = \"1.0.0\"\n\n[deploy]\ninstall = \"true\"\n",
    )
    .unwrap();
    crate::catalog::publish(
        &mut host.ctx,
        &dir.join("tenkai.toml"),
        &crate::catalog::PublishOptions {
            allow_unsigned_development: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let actor = crate::auth_context::test_management_context("host-step");
    crate::catalog::promote(&mut host.ctx, &actor, "api@1.0.0", "stable")
        .await
        .unwrap();
    crate::plan::subscribe(&mut host.ctx, "edge", "api", "stable")
        .await
        .unwrap();
    crate::environment::reconcile_deployment(&mut host.ctx, "edge", "api", Some("1.0.0"))
        .await
        .unwrap();

    let error = crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "api",
        Some("1.0.0"),
        &host.executors,
        |_| Ok(()),
    )
    .await
    .unwrap_err()
    .to_string();

    assert!(error.contains("declares no deploy.uninstall"), "{error}");
    // A product with nothing deployed simply leaves the desired state.
    crate::environment::reconcile_deployment(&mut host.ctx, "edge", "api", None)
        .await
        .unwrap();
    let message = crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "api",
        None,
        &host.executors,
        |_| Ok(()),
    )
    .await
    .unwrap();
    assert_eq!(message, "edge unsubscribed from api");
}

#[tokio::test]
async fn a_removal_is_stale_once_the_product_is_subscribed_again() {
    let mut host = Host::new("resubscribe").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    host.apply(&plan).await.unwrap();
    crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "cluster",
        Some("1.0.0"),
        &host.executors,
        |_| Ok(()),
    )
    .await
    .unwrap();
    let remove = host.plan().await;
    crate::plan::subscribe(&mut host.ctx, "edge", "cluster", "stable")
        .await
        .unwrap();

    let error = host.apply(&remove).await.unwrap_err().to_string();

    assert!(error.contains("subscribes to it again"), "{error}");
    assert_eq!(
        *host.applier.runs.lock().unwrap(),
        ["install cluster@1.0.0"]
    );
}

#[tokio::test]
async fn a_recalled_host_release_can_still_be_removed() {
    let mut host = Host::new("recalled").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    host.apply(&plan).await.unwrap();
    let actor = crate::auth_context::test_management_context("host-step");
    crate::catalog::recall(&mut host.ctx, &actor, "cluster@1.0.0")
        .await
        .unwrap();
    crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "cluster",
        Some("1.0.0"),
        &host.executors,
        |_| Ok(()),
    )
    .await
    .unwrap();

    let remove = host.plan().await;
    let outcomes = host.apply(&remove).await.unwrap();

    assert_eq!(
        statuses(&outcomes),
        [StepOutcomeStatus::Succeeded],
        "{outcomes:?}"
    );
    assert_eq!(host.record().state, AppliedState::Empty);
}

#[tokio::test]
async fn a_plan_is_stale_once_its_product_is_unsubscribed() {
    let mut host = Host::new("unsubscribed").await;
    host.release("1.0.0", false).await;
    let install = host.plan().await;
    crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "cluster",
        None,
        &host.executors,
        |_| Ok(()),
    )
    .await
    .unwrap();

    let error = host.apply(&install).await.unwrap_err().to_string();

    assert!(error.contains("no longer subscribes to it"), "{error}");
    assert!(host.applier.runs.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unsubscribing_waits_for_no_apply_to_run() {
    let mut host = Host::new("unsubscribe-lease").await;
    host.release("1.0.0", false).await;
    let lease = super::claim_environment(&mut host.ctx, "edge", "running-apply")
        .await
        .unwrap();

    let error = crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "cluster",
        None,
        &host.executors,
        |_| Ok(()),
    )
    .await
    .unwrap_err()
    .to_string();

    assert!(error.contains("apply in progress"), "{error}");
    super::release_environment(&mut host.ctx, &lease)
        .await
        .unwrap();
    // A stale generation is refused inside the lease and changes nothing.
    assert!(
        crate::environment::unsubscribe(
            &mut host.ctx,
            "edge",
            "cluster",
            None,
            &host.executors,
            |_| { anyhow::bail!("stale fencing generation") }
        )
        .await
        .is_err()
    );
    assert!(
        crate::environment::subscribes(&mut host.ctx, "edge", "cluster")
            .await
            .unwrap()
    );
    crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "cluster",
        None,
        &host.executors,
        |_| Ok(()),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_deployed_host_release_without_a_record_is_not_reported_removed() {
    let mut host = Host::new("record-missing").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    host.apply(&plan).await.unwrap();
    crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "cluster",
        Some("1.0.0"),
        &host.executors,
        |_| Ok(()),
    )
    .await
    .unwrap();
    std::fs::remove_file(record_path(&host.applier.state, "edge", "cluster")).unwrap();

    let error = crate::plan::create_with(&mut host.ctx, "edge", &host.executors)
        .await
        .unwrap_err()
        .to_string();

    assert!(
        error.contains("tenkaictl env reconcile edge cluster"),
        "{error}"
    );
}

#[tokio::test]
async fn a_record_of_a_product_this_server_never_delivered_is_left_alone() {
    let mut host = Host::new("foreign-record").await;
    let mut record = AppliedStateRecord::empty("edge", "other");
    record.generation = 1;
    record.state = AppliedState::Applied {
        release: crate::host_apply::HostRelease {
            version: "9.9.9".into(),
            manifest_digest: "d".into(),
        },
    };
    Applier::write(&record_path(&host.applier.state, "edge", "other"), &record).unwrap();

    assert!(host.plan().await.steps.is_empty());
}

#[tokio::test]
async fn an_unknown_host_deployment_without_a_record_is_not_reported_removed() {
    let mut host = Host::new("unknown-missing").await;
    host.release("1.0.0", false).await;
    host.applier
        .fail
        .lock()
        .unwrap()
        .insert(HostAction::Install);
    let plan = host.plan().await;
    host.apply(&plan).await.unwrap();
    assert_eq!(host.deployed().await, None);
    crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "cluster",
        Some("1.0.0"),
        &host.executors,
        |_| Ok(()),
    )
    .await
    .unwrap();
    std::fs::remove_file(record_path(&host.applier.state, "edge", "cluster")).unwrap();

    let error = crate::plan::create_with(&mut host.ctx, "edge", &host.executors)
        .await
        .unwrap_err()
        .to_string();

    assert!(
        error.contains("records it as unknown") && error.contains("tenkaictl env reconcile"),
        "{error}"
    );
}

#[tokio::test]
async fn an_install_whose_outcome_was_never_recorded_can_still_be_removed() {
    let mut host = Host::new("unrecorded").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    host.apply(&plan).await.unwrap();
    // As if the server crashed before recording the first install.
    let mut environment = crate::environment::environment(&mut host.ctx, "edge")
        .await
        .unwrap();
    environment
        .properties
        .retain(|key, _| !key.ends_with(".cluster"));
    host.ctx.put(environment).await.unwrap();
    crate::environment::unsubscribe(
        &mut host.ctx,
        "edge",
        "cluster",
        None,
        &host.executors,
        |_| Ok(()),
    )
    .await
    .unwrap();

    let remove = host.plan().await;

    assert_eq!(remove.steps.len(), 1);
    assert_eq!(remove.steps[0].action, Action::Remove);
}

/// The admitted release and the approved request of `plan`'s first step.
async fn first_step_request(
    host: &mut Host,
    plan: &Plan,
) -> (super::ReleaseContent, HostApplyRequest) {
    let step = &plan.steps[0];
    let release = super::release_content::admit(
        &mut host.ctx,
        &crate::plan::ReleasePin {
            release_id: step.release_id.clone(),
            digest: step.release_digest.clone(),
            artifact_digest: step.artifact_digest.clone(),
            workdir: step.workdir.clone(),
        },
        "edge",
        step,
        false,
    )
    .await
    .unwrap();
    let path = host.root.join("approval.json");
    crate::dev_sign::sign_plan_approval_for_digest(
        &host.root.join("keys"),
        &format!("sha256:{}", plan.executable_digest().unwrap()),
        "edge",
        &path,
        &host.root.join("approvers.toml"),
        3600,
    )
    .unwrap();
    let approvals = crate::plan_approval::load_envelopes(&path).unwrap();
    let signature = crate::catalog::signature_envelope(&mut host.ctx, &step.release_id)
        .await
        .unwrap();
    let request = super::step_lifecycle::host_request(
        plan,
        step,
        step.host.unwrap(),
        &release,
        signature,
        &approvals,
    )
    .unwrap();
    (release, request)
}

/// A crash after the applier started a step (the runtime or the applier
/// died, or the host rebooted) leaves a start without a result. A retry of
/// the step, as a runtime runs it under a later claim, addresses the same
/// instance, which settles as interrupted: it is never run again.
#[tokio::test]
async fn a_step_whose_applier_died_resolves_interrupted_and_never_runs_again() {
    let mut host = Host::new("crash").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    let (release, request) = first_step_request(&mut host, &plan).await;
    let executor = host.executors.host().unwrap().clone();
    host.applier
        .crash
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let lease = super::claim_environment(&mut host.ctx, "edge", &plan.id)
        .await
        .unwrap();
    let crashed = run_host_step(&mut host.ctx, &lease, &executor, &request, &release)
        .await
        .unwrap();
    assert!(
        matches!(&crashed, crate::host_executor::step::HostStepEnd::Unknown(detail) if detail.contains("recorded no result")),
        "{crashed:?}"
    );

    let retried = run_host_step(&mut host.ctx, &lease, &executor, &request, &release)
        .await
        .unwrap();
    let crate::host_executor::step::HostStepEnd::Recorded(result) = retried else {
        panic!("{retried:?}");
    };
    assert_eq!(result.outcome, HostApplyOutcome::Interrupted);
    assert_eq!(
        *host.applier.runs.lock().unwrap(),
        ["install cluster@1.0.0"]
    );
    // The record is dirty at the generation the start advanced to, so the
    // next plan starts from it.
    assert_eq!(host.record().generation, 1);
    assert!(matches!(host.record().state, AppliedState::Dirty { .. }));
}

/// The applier only installs and uninstalls: a stop, or a step that already
/// names the applier's record, must not turn into an install.
#[tokio::test]
async fn a_host_release_is_never_stopped_restarted_or_bound_twice() {
    let mut host = Host::new("stop").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    host.apply(&plan).await.unwrap();
    let record = host.record();
    crate::host_records::admit(&mut host.ctx, "edge", &[record])
        .await
        .unwrap();
    let refused = crate::plan::create_from_steps(&mut host.ctx, "edge", plan.steps)
        .await
        .unwrap_err();
    assert!(
        format!("{refused:#}").contains("already bound"),
        "{refused:#}"
    );
    let stop = crate::plan::stop_step(&mut host.ctx, "edge", "cluster", "maintenance")
        .await
        .unwrap();
    let refused = crate::plan::create_from_steps(&mut host.ctx, "edge", vec![stop])
        .await
        .unwrap_err();
    assert!(
        format!("{refused:#}").contains("cannot be stopped"),
        "{refused:#}"
    );
    let restart = crate::plan::restart_step(&mut host.ctx, "edge", "cluster")
        .await
        .unwrap();
    let refused = crate::plan::create_from_steps(&mut host.ctx, "edge", vec![restart])
        .await
        .unwrap_err();
    assert!(
        format!("{refused:#}").contains("never restarted"),
        "{refused:#}"
    );
}

/// A host instance's sealed values can be re-wrapped (ADR 0045 §5): the
/// re-wrap step is not a restart for the applier, so host binding leaves it
/// alone.
#[tokio::test]
async fn a_host_instance_with_sealed_values_gets_a_rewrap_plan() {
    let mut host = Host::new("rewrap").await;
    host.release("1.0.0", false).await;
    let plan = host.plan().await;
    host.apply(&plan).await.unwrap();
    let mut env_obj = crate::environment::environment(&mut host.ctx, "edge")
        .await
        .unwrap();
    env_obj.properties.insert(
        "sealed.cluster".into(),
        serde_json::json!({
            "db/password": {
                "sealed": {"format_version": 1, "ciphertext": "AA==", "wraps": []},
                "digest": "sha256:value",
                "set_by": "operator",
                "set_at": 1,
            }
        })
        .to_string(),
    );
    host.ctx.put(env_obj).await.unwrap();

    let recipient = format!("sha256:{}", "b".repeat(64));
    let (steps, undeployed) =
        crate::plan::rewrap_steps(&mut host.ctx, "edge", &recipient, &Default::default())
            .await
            .unwrap();
    assert!(undeployed.is_empty());
    let rewrap = crate::plan::create_from_steps(&mut host.ctx, "edge", steps)
        .await
        .unwrap();
    let [step] = rewrap.steps.as_slice() else {
        panic!("one re-wrap step");
    };
    assert_eq!(step.host, None);
    assert_eq!(
        step.rewrap
            .as_ref()
            .map(|rewrap| rewrap.fingerprint.as_str()),
        Some(recipient.as_str())
    );
    assert_eq!(step.sealed.len(), 1);

    // Its package needs nothing a deployment needs: with the release's
    // content gone from disk it still carries the sealed values.
    let _ = std::fs::remove_dir_all(&step.workdir);
    let package = super::runtime_release(&mut host.ctx, &rewrap, step, false)
        .await
        .unwrap();
    assert_eq!(package.sealed.len(), 1);
    assert!(package.entries.is_empty() && package.manifest.is_empty());
    assert!(
        super::runtime_release(&mut host.ctx, &rewrap, step, true)
            .await
            .is_err(),
        "a re-wrap step has no restore pin"
    );
}

#[tokio::test]
async fn a_host_cluster_is_removed_after_the_releases_in_it() {
    let mut host = Host::new("teardown").await;
    host.release("1.0.0", false).await;
    let dir = host.root.join("zone-1.0.0");
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = dir.join("tenkai.toml");
    std::fs::write(
        &manifest,
        "[product]\nname = \"zone\"\nversion = \"1.0.0\"\n\n[deploy]\ninstall = \"true\"\nuninstall = \"true\"\n",
    )
    .unwrap();
    let signature = dir.join("signature.json");
    let roots = host.root.join("release-trust.toml");
    crate::dev_sign::sign_release(&host.root.join("keys"), &manifest, &signature, &roots).unwrap();
    crate::catalog::publish(
        &mut host.ctx,
        &manifest,
        &crate::catalog::PublishOptions {
            signature: Some(signature),
            trust_roots: Some(roots),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let actor = crate::auth_context::test_management_context("host-step");
    crate::catalog::promote(&mut host.ctx, &actor, "zone@1.0.0", "stable")
        .await
        .unwrap();
    crate::plan::subscribe(&mut host.ctx, "edge", "zone", "stable")
        .await
        .unwrap();
    let install = host.plan().await;
    host.apply(&install).await.unwrap();
    for product in ["cluster", "zone"] {
        crate::environment::unsubscribe(
            &mut host.ctx,
            "edge",
            product,
            Some("1.0.0"),
            &host.executors,
            |_| Ok(()),
        )
        .await
        .unwrap();
    }

    let remove = host.plan().await;

    // Name order alone would put the cluster first.

    let order: Vec<_> = remove
        .steps
        .iter()
        .map(|step| (step.action, step.product.as_str()))
        .collect();
    assert_eq!(
        order,
        [(Action::Remove, "zone"), (Action::Remove, "cluster")]
    );
}
