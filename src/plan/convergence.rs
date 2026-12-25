//! Desired-vs-deployed snapshot, model/routing rollout order, immutable plan
//! materialization, and rollback step construction.

use super::*;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

struct PendingChange {
    product: String,
    instance: String,
    action: Action,
    from: Option<String>,
    to: String,
    release: ReleasePin,
    restore: Option<ReleasePin>,
    kind: crate::manifest::ProductKind,
}

impl PendingChange {
    fn instance_name(&self) -> &str {
        if self.instance.is_empty() {
            &self.product
        } else {
            &self.instance
        }
    }
}

fn refuse_second_one_instance(
    env: &str,
    product_instances: &BTreeMap<String, Vec<(String, crate::manifest::DeployInstances)>>,
) -> Result<()> {
    for (product, rows) in product_instances {
        if rows.len() < 2 {
            continue;
        }
        if rows.iter().all(|(_, mode)| mode.allows_several()) {
            continue;
        }
        bail!(
            "environment {env} already has instance {} of product {product}; a second instance {} needs [deploy] instances = \"many\" on the release",
            rows[0].0,
            rows[1].0
        );
    }
    Ok(())
}

/// Refusal to plan `instance` while its deployment state is unknown. Rollback
/// is a way out only when a previous version is recorded.
fn unknown_deployment(
    env_obj: &crate::pb::record::Object,
    env: &str,
    instance: &str,
) -> anyhow::Error {
    let property = |key: &str| {
        env_obj
            .properties
            .get(&format!("{key}.{instance}"))
            .filter(|value| !value.is_empty())
    };
    let detail = property("deployment_error").map_or(
        "deployment state requires manual reconciliation",
        String::as_str,
    );
    let next = if property("deployed_prev").is_some() {
        "reconcile it or use rollback"
    } else {
        "reconcile it"
    };
    anyhow::anyhow!(
        "deployment state for {instance} in {env} is unknown: {detail}; {next} before creating a new plan"
    )
}

/// Two products that declare one component cannot both be deployed, so a plan
/// that installs both would stop halfway. Instances of one product share
/// theirs. Admission compares a release with the deployed ones only.
fn refuse_shared_components(
    env: &str,
    pending: &[PendingChange],
    target_profiles: &BTreeMap<String, crate::software_compatibility::CompatibilityProfile>,
) -> Result<()> {
    let mut owners: BTreeMap<&str, &str> = BTreeMap::new();
    for entry in pending {
        if entry.action == Action::Remove {
            continue;
        }
        let Some(profile) = target_profiles.get(entry.instance_name()) else {
            continue;
        };
        for component in profile.components.keys() {
            let owner = *owners.entry(component).or_insert(&entry.product);
            if owner != entry.product {
                bail!(
                    "products {owner} and {} both declare component {component}, so they cannot both be deployed in {env}",
                    entry.product
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn classify_change(current: &str, desired: &str) -> Action {
    match (
        semver::Version::parse(current),
        semver::Version::parse(desired),
    ) {
        (Ok(current), Ok(target)) if target < current => Action::Downgrade,
        _ => Action::Upgrade,
    }
}

async fn pin_release(ctx: &mut Ctx, id: &str, environment: &str) -> Result<ReleasePin> {
    use crate::catalog::CatalogReader as _;

    let descriptor = crate::catalog::EmbeddedCatalog::new(ctx)
        .lookup_release(id, environment)
        .await?;
    Ok(release_pin(descriptor))
}

async fn pin_release_for_recovery(
    ctx: &mut Ctx,
    id: &str,
    environment: &str,
) -> Result<ReleasePin> {
    let snapshot = crate::catalog::load_recoverable_snapshot(ctx, id, environment).await?;
    Ok(release_pin(snapshot.descriptor))
}

fn release_pin(descriptor: crate::catalog::ReleaseDescriptor) -> ReleasePin {
    ReleasePin {
        release_id: descriptor.release_id,
        digest: descriptor.manifest_digest,
        artifact_digest: descriptor.artifact_digest,
        workdir: descriptor.content_path,
    }
}

#[derive(Clone, Copy)]
struct ConvergencePolicy {
    observe_live: bool,
}

impl ConvergencePolicy {
    fn catalog_only() -> Self {
        Self {
            observe_live: false,
        }
    }

    fn reconcile() -> Self {
        Self { observe_live: true }
    }
}

async fn release_is_recalled(ctx: &mut Ctx, release_id: &str) -> Result<bool> {
    crate::catalog::release_is_recalled(ctx, release_id).await
}

fn failed_target_is_held(
    properties: &std::collections::HashMap<String, String>,
    instance: &str,
    release: &str,
) -> bool {
    properties
        .get(&format!("failed_target.{instance}"))
        .is_some_and(|failed_target| failed_target == release)
}

fn product_of_release_id(id: &str) -> Option<&str> {
    split_release_id(id).map(|(product, _)| product)
}

/// The product and version a catalog release id names.
pub(crate) fn split_release_id(id: &str) -> Option<(&str, &str)> {
    id.strip_prefix("tenkai:release:")
        .and_then(|spec| spec.split_once('@'))
}

/// Refuse a plan removal of `release` that nothing could carry out
/// (ADR 0049 §1): a release that is not a software product, or a `shell`
/// release without `deploy.uninstall`. Unsubscribing and planning both ask.
pub(crate) fn require_removable(
    executors: &crate::software_executor::SoftwareExecutors,
    release: &str,
    manifest: &crate::manifest::Manifest,
) -> Result<()> {
    use crate::software_executor::SoftwareExecutorKind;
    if manifest.product.kind.policy().target() != crate::product_kind::ProductTarget::Software {
        bail!("{release} is not a software release; a plan removes only software releases");
    }
    let shell = match manifest.deploy.executor {
        Some(SoftwareExecutorKind::Shell) => true,
        // The process default executor, when one is configured.
        None => matches!(executors.resolve(None), Ok(None)),
        Some(_) => false,
    };
    if shell
        && manifest
            .deploy
            .uninstall
            .as_deref()
            .is_none_or(|command| command.trim().is_empty())
    {
        bail!(
            "{release} runs on the shell executor and declares no deploy.uninstall, so nothing can remove it"
        );
    }
    Ok(())
}

fn deployed_release_id(
    properties: &std::collections::HashMap<String, String>,
    instance: &str,
    version: &str,
) -> String {
    properties
        .get(&format!("deployed_release.{instance}"))
        .cloned()
        .unwrap_or_else(|| release_id(instance, version))
}

fn product_for_instance(
    properties: &std::collections::HashMap<String, String>,
    instance: &str,
) -> String {
    properties
        .get(&format!("deployed_release.{instance}"))
        .and_then(|id| product_of_release_id(id).map(str::to_string))
        .unwrap_or_else(|| instance.to_string())
}

/// The stored manifest of a catalog release.
pub(crate) async fn stored_release_manifest(
    ctx: &mut Ctx,
    release: &str,
) -> Result<crate::manifest::Manifest> {
    let object = ctx
        .get(release)
        .await?
        .with_context(|| format!("release {release} not found"))?;
    let raw = object
        .properties
        .get("manifest")
        .with_context(|| format!("release {release} has no stored manifest"))?;
    crate::manifest::parse_raw(raw).with_context(|| format!("parsing stored manifest of {release}"))
}

/// How far ahead planning looks for a window long enough for a reboot:
/// two weeks covers every weekly window at least twice.
const BOOT_WINDOW_HORIZON_MS: i64 = 14 * 24 * 60 * 60 * 1000;

/// Refuse an OS image `reboot` step that no maintenance window of `env` and
/// its product can hold (ADR 0051 §5): the boot deadline must elapse inside
/// one unbroken window, or a host that never returns is judged outside it.
async fn require_boot_fits_window(
    ctx: &mut Ctx,
    env: &str,
    step: &Step,
    boot_deadline_seconds: u64,
) -> Result<()> {
    let env_windows = crate::maintenance::list(ctx, env).await?;
    let product_windows = crate::maintenance::list_product(ctx, &step.product).await?;
    if env_windows.is_empty() && product_windows.is_empty() {
        return Ok(());
    }
    let now = crate::now_millis();
    let longest = crate::maintenance::longest_open_intersect_ms(
        &env_windows,
        &product_windows,
        now,
        now.saturating_add(BOOT_WINDOW_HORIZON_MS),
    )?;
    let needed = i64::try_from(boot_deadline_seconds)
        .unwrap_or(i64::MAX)
        .saturating_mul(1000);
    if longest < needed {
        bail!(
            "the reboot of {} {} needs an unbroken maintenance window of {boot_deadline_seconds}s, its boot deadline, and the longest window of environment {env} and product {} in the next two weeks is {}s; lengthen the window or release the image with a shorter boot deadline",
            step.product,
            step.to,
            step.product,
            longest / 1000
        );
    }
    Ok(())
}

/// The stored manifest of `release`, or `None` when the release is missing or
/// its manifest does not parse; apply admission refuses such a release.
pub(crate) async fn readable_manifest(
    ctx: &mut Ctx,
    release: &str,
) -> Result<Option<crate::manifest::Manifest>> {
    Ok(ctx.get(release).await?.and_then(|object| {
        object
            .properties
            .get("manifest")
            .and_then(|raw| crate::manifest::parse_raw(raw).ok())
    }))
}

/// Refuse a plan with a step whose release declares an executor that a
/// process which may run it lacks (ADR 0057). Releases without a declared
/// executor run on each process's default, which apply checks.
async fn refuse_unsupported_executors(
    ctx: &mut Ctx,
    executors: &crate::software_executor::SoftwareExecutors,
    env: &str,
    steps: &[Step],
) -> Result<()> {
    let mut declared = Vec::new();
    for step in steps.iter().filter(|step| step.deploys_release()) {
        if let Some(kind) = readable_manifest(ctx, &step.release_id)
            .await?
            .and_then(|manifest| manifest.deploy.executor)
            && !declared
                .iter()
                .any(|(release, _)| release == &step.release_id)
        {
            declared.push((step.release_id.clone(), kind));
        }
    }
    crate::execution_capabilities::refuse_unsupported(ctx, env, executors, &declared).await
}

/// Refuse a plan with a step whose model release needs an engine that a
/// process which may run it lacks. A process that recorded no engines
/// leaves the check to apply.
async fn refuse_unsupported_engines(
    ctx: &mut Ctx,
    executors: &crate::software_executor::SoftwareExecutors,
    env: &str,
    steps: &[Step],
) -> Result<()> {
    let mut declared = Vec::new();
    for step in steps.iter().filter(|step| step.deploys_release()) {
        let Some(manifest) = readable_manifest(ctx, &step.release_id).await? else {
            continue;
        };
        if manifest.product.kind != crate::manifest::ProductKind::ModelRuntime {
            continue;
        }
        let Some(engine) = manifest
            .runtime
            .as_ref()
            .map(|runtime| runtime.engine.clone())
        else {
            continue;
        };
        if !declared
            .iter()
            .any(|(release, _)| release == &step.release_id)
        {
            declared.push((step.release_id.clone(), engine));
        }
    }
    crate::execution_capabilities::refuse_unsupported_engines(ctx, env, executors, &declared).await
}

/// The workload certificate grant (ADR 0046 §3) a step deploying `release`
/// to `instance` carries, if the release declares `[deploy.identity]`. Every
/// step that runs the release carries it, so each run re-issues and keeps
/// handing the certificate to the release; a host health step only checks
/// what its install wrote and carries none.
pub(crate) async fn step_identity(
    ctx: &mut Ctx,
    env_obj: &crate::pb::record::Object,
    env: &str,
    release: &str,
    instance: &str,
    peers: &crate::workload_identity::Peers,
) -> Result<Option<crate::workload_identity::IdentityGrant>> {
    let Some(section) = readable_manifest(ctx, release)
        .await?
        .and_then(|manifest| manifest.deploy.identity)
    else {
        return Ok(None);
    };
    let issuer = crate::identity_issuer::current(env_obj)?.with_context(|| {
        format!(
            "{release} asks for a workload certificate, and {env} has no identity issuer; create one with identity-issuer prepare and plan"
        )
    })?;
    ensure!(
        !issuer.sealed_key.wraps.is_empty(),
        "{release} asks for a workload certificate, and no runtime of {env} holds the identity issuer key; rotate in a new issuer"
    );
    let mut grant = crate::workload_identity::grant(&section, env, instance, &issuer)?;
    grant.peers = peers.clone();
    Ok(Some(grant))
}

/// The peers `instance` may accept once `release` runs on it, with every
/// other instance as `deployed` has it (ADR 0046 §5). The release's own
/// requirements decide its servers, so a rollback or a restore gets the
/// peers of the release it puts back. It keeps every caller the instance
/// last admitted: only a convergence plan withdraws one, once that caller
/// has moved.
async fn release_peers(
    ctx: &mut Ctx,
    env: &str,
    env_obj: &crate::pb::record::Object,
    mut deployed: BTreeMap<String, crate::dependency_document::DeployedRelease>,
    instance: &str,
    release: &str,
) -> Result<crate::workload_identity::Peers> {
    let profile = crate::dependency_document::stored_profile_by_id(ctx, release).await?;
    match (profile, split_release_id(release)) {
        (Some(profile), Some((product, version))) => {
            deployed.insert(
                instance.to_string(),
                crate::dependency_document::DeployedRelease::of(product, version, profile),
            );
        }
        _ => {
            deployed.remove(instance);
        }
    }
    let bindings =
        crate::environment_bindings::EnvironmentBindings::from_properties(&env_obj.properties);
    let mut peers = peer_graph(ctx, env, &deployed, &bindings)
        .await?
        .remove(instance)
        .unwrap_or_default();
    let applied = crate::dependency_document::applied_peers(env_obj, instance);
    for (contract, callers) in applied.clients {
        peers.clients.entry(contract).or_default().extend(callers);
    }
    Ok(peers)
}

/// Refuse a plan in which a step's grant names a provider with a workload
/// certificate that does not admit it for that contract yet: neither an
/// earlier step of this plan nor the provider's applied grant names the
/// caller (ADR 0046 §5). It covers every plan kind, so a rollback, restart
/// or migration never moves a caller onto a provider that would refuse it,
/// nor does a convergence plan when the provider gets no step of its own.
async fn refuse_unadmitted_callers(ctx: &mut Ctx, env: &str, steps: &[Step]) -> Result<()> {
    let env_obj = crate::environment::environment(ctx, env).await?;
    let prefix = crate::workload_identity::uri(env, "");
    // A restore runs at its step's place too, so its grant is checked the
    // same way.
    let mut grants = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        for grant in [&step.identity, &step.restore_identity]
            .into_iter()
            .flatten()
        {
            grants.push((index, step, grant));
        }
    }
    for (index, step, grant) in grants {
        let instance = step.instance_name();
        let caller = crate::workload_identity::uri(env, instance);
        for (contract, server) in &grant.peers.servers {
            let Some(provider) = server.strip_prefix(&prefix) else {
                continue;
            };
            let earlier = steps[..index].iter().rev().find(|earlier| {
                earlier.instance_name() == provider && earlier.delivers_dependencies()
            });
            let admitting = match earlier {
                Some(earlier) => earlier.identity.as_ref().map(|grant| grant.peers.clone()),
                None => {
                    let Some(version) = env_obj.properties.get(&format!("deployed.{provider}"))
                    else {
                        continue;
                    };
                    let release = deployed_release_id(&env_obj.properties, provider, version);
                    let certified = readable_manifest(ctx, &release)
                        .await?
                        .is_some_and(|manifest| manifest.deploy.identity.is_some());
                    certified.then(|| crate::dependency_document::applied_peers(&env_obj, provider))
                }
            };
            let Some(admitting) = admitting else {
                continue;
            };
            if !admitting
                .clients
                .get(contract)
                .is_some_and(|callers| callers.contains(&caller))
            {
                bail!(
                    "{instance} needs {provider} to admit it for {contract}, and {provider} does not yet; deploy {provider} with this binding first"
                );
            }
        }
    }
    Ok(())
}

/// [`release_peers`] against the deployed set as it stands, for a step that
/// changes no other instance: a rollback, a restart or a package migration
/// pin, and their restores.
pub(crate) async fn current_peers(
    ctx: &mut Ctx,
    env: &str,
    env_obj: &crate::pb::record::Object,
    instance: &str,
    release: &str,
) -> Result<crate::workload_identity::Peers> {
    let deployed = crate::dependency_document::deployed_set(ctx, env_obj).await?;
    release_peers(ctx, env, env_obj, deployed, instance, release).await
}

/// The executor the stored manifest of `release` declares.
pub(crate) async fn stored_release_executor(
    ctx: &mut Ctx,
    release: &str,
) -> Result<Option<crate::software_executor::SoftwareExecutorKind>> {
    Ok(stored_release_manifest(ctx, release).await?.deploy.executor)
}

/// Refuse a step whose target release resolves to a different executor than
/// the installed release of the same product (ADR 0041), when the plan is
/// made. Apply admission checks again and refuses releases that are missing,
/// so a step naming one is left to it. Install, restart, stop, and start
/// steps have nothing to compare.
async fn require_same_executor(
    ctx: &mut Ctx,
    executors: &crate::software_executor::SoftwareExecutors,
    step: &Step,
) -> Result<()> {
    let Some(installed) = step.from.as_deref() else {
        return Ok(());
    };
    if matches!(
        step.action,
        Action::Restart | Action::Stop | Action::Start | Action::Adopt
    ) {
        return Ok(());
    }
    let installed = release_id(&step.product, installed);
    for release in [step.release_id.as_str(), installed.as_str()] {
        if ctx.get(release).await?.is_none() {
            return Ok(());
        }
    }
    executors.require_same_executor(
        &step.product,
        stored_release_executor(ctx, &installed).await?,
        stored_release_executor(ctx, &step.release_id).await?,
    )
}

/// The removal of `release` from `instance` of `env` when a plan step its
/// own executor runs removes it (ADR 0049). `None` for a host release, which
/// is removed from the applier's record, and for a release a plan does not
/// remove: one that is missing, unreadable, or not a software product.
async fn removal_of(
    ctx: &mut Ctx,
    env: &str,
    instance: &str,
    release: &str,
    deployed: bool,
) -> Result<Option<PendingChange>> {
    let Some(manifest) = readable_manifest(ctx, release).await? else {
        return Ok(None);
    };
    if manifest.deploy.executor == Some(crate::software_executor::SoftwareExecutorKind::Host)
        || manifest.product.kind.policy().target() != crate::product_kind::ProductTarget::Software
    {
        return Ok(None);
    }
    let Some((product, version)) = split_release_id(release) else {
        return Ok(None);
    };
    // A recalled release can still be removed, as a host release can.
    let target = pin_release_for_recovery(ctx, release, env).await?;
    Ok(Some(PendingChange {
        product: product.to_string(),
        instance: instance.to_string(),
        action: Action::Remove,
        // A retried removal starts from nothing recorded deployed; admission
        // holds it to the recorded failed target instead.
        from: deployed.then(|| version.to_string()),
        to: version.to_string(),
        release: target,
        restore: None,
        kind: manifest.product.kind,
    }))
}

/// Whether the failure recorded as `failed_target.{instance}` is this
/// instance's. A runtime completion of an older server keyed it by product,
/// so a named instance's failure could sit under the product's name: the
/// recorded plan's failing step says whose it is. Without that plan the key
/// is taken as recorded.
async fn failed_on_instance(
    ctx: &mut Ctx,
    env_obj: &crate::pb::record::Object,
    instance: &str,
    release: &str,
) -> Result<bool> {
    let Some(plan_id) = env_obj
        .properties
        .get(&format!("failed_target_plan.{instance}"))
    else {
        return Ok(true);
    };
    if ctx.get(plan_id).await?.is_none() {
        return Ok(true);
    }
    let plan = crate::plan::load(ctx, plan_id).await?;
    let mut steps = plan
        .steps
        .iter()
        .filter(|step| step.release_id == release)
        .peekable();
    Ok(steps.peek().is_none() || steps.any(|step| step.instance_name() == instance))
}

/// Bind each step of a `host` release to the root-side applier's record for
/// its product (ADR 0041 section 2). The step installs its target from the
/// release the record holds, at the record's generation; both are part of
/// the plan, so its digest and approvals cover them. It gets no restore pin:
/// a failed host step is never restored automatically. A release that
/// declares `[os_image]` takes `stage`, `reboot`, `verify` and `confirm` in
/// place of the install, bound to the host-wide OS image record (ADR 0051).
/// When the release declares `deploy.health`, an approved `health` step
/// follows at the generation the install or confirm leaves. Steps of other
/// releases are unchanged.
async fn bind_host_steps(
    ctx: &mut Ctx,
    executors: &crate::software_executor::SoftwareExecutors,
    env: &str,
    steps: Vec<Step>,
) -> Result<Vec<Step>> {
    let mut bound = Vec::with_capacity(steps.len());
    // Read once the first host step needs them.
    let mut records = None;
    for mut step in steps {
        // A re-wrap step runs no applier: it only re-wraps sealed values
        // (ADR 0045 §5), whatever executor deployed the instance. An issuer
        // step names no release.
        if !step.deploys_release() {
            bound.push(step);
            continue;
        }
        // A release that is missing or unreadable is left to apply
        // admission, which refuses it.
        let Some(manifest) = readable_manifest(ctx, &step.release_id).await? else {
            bound.push(step);
            continue;
        };
        if manifest.deploy.executor != Some(crate::software_executor::SoftwareExecutorKind::Host) {
            // Its own executor removes it, on the server or the runtime
            // (ADR 0049 §1).
            if step.action == Action::Remove {
                require_removable(executors, &step.release_id, &manifest)?;
            }
            bound.push(step);
            continue;
        }
        require_host_product(ctx, executors, env, &step.product).await?;
        let records = match &mut records {
            Some(records) => records,
            None => {
                records.insert(crate::host_records::HostRecords::of(ctx, executors, env).await?)
            }
        };
        // Local records run on this process's applier. Reported records are
        // a runtime's; that host admits when it applies.
        if matches!(records, crate::host_records::HostRecords::Local(_)) {
            executors.admit_host_plans()?;
        }
        let record = host_record(records, env, &step.product, &manifest)?;
        match step.host {
            // An applied release's outstanding health step, at the record's
            // generation.
            Some(HostStep {
                action: HostAction::Health,
                ..
            }) => {
                // It checks the certificate its install wrote.
                step.identity = None;
                step.restore_identity = None;
                step.host = Some(HostStep {
                    action: HostAction::Health,
                    expected_generation: record.generation,
                });
                bound.push(step);
                continue;
            }
            // An OS image update's steps come bound to the generations of
            // the host-wide image record (ADR 0051 §2), which the applier
            // checks; only a release that declares `[os_image]` takes them.
            Some(HostStep { action, .. })
                if action.updates_os_image() && manifest.os_image.is_some() =>
            {
                if action == HostAction::Reboot
                    && let Some(os_image) = &manifest.os_image
                {
                    require_boot_fits_window(ctx, env, &step, os_image.boot_deadline_seconds)
                        .await?;
                }
                step.restore = None;
                step.restore_identity = None;
                bound.push(step);
                continue;
            }
            Some(_) => bail!("step for host release {} is already bound", step.release_id),
            None if step.action == Action::Restart => bail!(
                "host release {} is never restarted; plan a new install instead",
                step.release_id
            ),
            None if matches!(step.action, Action::Stop | Action::Start | Action::Adopt) => bail!(
                "host release {} cannot be stopped, started, or adopted; plan a removal instead",
                step.release_id
            ),
            // Uninstall acts on the release the record holds, which the
            // planner pinned; its `from` is the release itself.
            None if step.action == Action::Remove => {
                step.from = Some(step.to.clone());
                step.restore = None;
                step.restore_identity = None;
                step.host = Some(HostStep {
                    action: HostAction::Uninstall,
                    expected_generation: record.generation,
                });
                bound.push(step);
                continue;
            }
            None => {}
        }
        let from = host_source(&record, step.from.as_deref());
        if step.action != Action::Rollback {
            step.action = match from.as_deref() {
                None => Action::Install,
                Some(current) => classify_change(current, &step.to),
            };
        }
        step.from = from;
        // A failed host step is never restored.
        step.restore = None;
        step.restore_identity = None;
        let generation = |advanced: u64| {
            record
                .generation
                .checked_add(advanced)
                .context("host applied-state generation overflow")
        };
        // An OS image release updates through stage, reboot, verify and
        // confirm against the host-wide image record (ADR 0051 §2). Stage,
        // reboot and confirm each advance its generation when they start;
        // verify runs at the one reboot left.
        let applied = if let Some(os_image) = &manifest.os_image {
            for (action, advanced) in [
                (HostAction::Stage, 0),
                (HostAction::Reboot, 1),
                (HostAction::Verify, 2),
                (HostAction::Confirm, 2),
            ] {
                let mut image = step.clone();
                image.host = Some(HostStep {
                    action,
                    expected_generation: generation(advanced)?,
                });
                if action == HostAction::Reboot {
                    require_boot_fits_window(ctx, env, &image, os_image.boot_deadline_seconds)
                        .await?;
                }
                bound.push(image);
            }
            3
        } else {
            step.host = Some(HostStep {
                action: HostAction::Install,
                expected_generation: record.generation,
            });
            bound.push(step.clone());
            1
        };
        if declares_health(&manifest) {
            let installed = generation(applied)?;
            // The health step of a rollback is part of that rollback, so it
            // keeps the rollback's admission, recalled recovery included.
            if step.action != Action::Rollback {
                step.action = Action::Restart;
            }
            step.from = Some(step.to.clone());
            // The health step checks the certificate its install wrote.
            step.identity = None;
            step.host = Some(HostStep {
                action: HostAction::Health,
                expected_generation: installed,
            });
            bound.push(step);
        }
    }
    Ok(bound)
}

/// The applier's record a host release's steps are planned against: the
/// host-wide OS image record for an `[os_image]` release (ADR 0051 §2), its
/// product's record otherwise.
fn host_record(
    records: &crate::host_records::HostRecords,
    env: &str,
    product: &str,
    manifest: &crate::manifest::Manifest,
) -> Result<crate::host_apply::state::AppliedStateRecord> {
    if manifest.os_image.is_some() {
        records.os_image_state(env, product)
    } else {
        records.applied_state(env, product)
    }
}

/// Whether a release declares a `deploy.health` command.
fn declares_health(manifest: &crate::manifest::Manifest) -> bool {
    manifest
        .deploy
        .health
        .as_deref()
        .is_some_and(|command| !command.trim().is_empty())
}

/// How far the applier's record has taken a host product toward `desired`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostProgress {
    /// `desired` is applied, and its health step succeeded since if it
    /// declares one.
    Converged,
    /// `desired` is applied, but its health step failed or never ran.
    NeedsHealth,
    /// Anything else, a dirty record included.
    NeedsInstall,
}

fn host_progress(
    record: &crate::host_apply::state::AppliedStateRecord,
    desired: &str,
    health: bool,
) -> HostProgress {
    use crate::host_apply::state::AppliedState;
    let AppliedState::Applied { release } = &record.state else {
        return HostProgress::NeedsInstall;
    };
    if release.version != desired {
        return HostProgress::NeedsInstall;
    }
    // The last step the applier started for this product is a health step
    // of this very release, and it succeeded.
    let healthy = matches!(
        (&record.last_started, &record.last_result),
        (Some(started), Some(result))
            if started.action == HostAction::Health
                && &started.release == release
                && result.instance == started.instance
                && result.outcome.succeeded()
    );
    if health && !healthy {
        HostProgress::NeedsHealth
    } else {
        HostProgress::Converged
    }
}

/// Refuse to install a host release over a product the server records as
/// deployed with another executor; moving executors is a remove and an
/// install (ADR 0041 section 1). The applier's record, empty for a product
/// it never touched, cannot tell.
pub(crate) async fn require_host_product(
    ctx: &mut Ctx,
    executors: &crate::software_executor::SoftwareExecutors,
    env: &str,
    product: &str,
) -> Result<()> {
    let environment = crate::environment::environment(ctx, env).await?;
    let Some(deployed) = environment.properties.get(&format!("deployed.{product}")) else {
        return Ok(());
    };
    let Some(installed) = readable_manifest(ctx, &release_id(product, deployed)).await? else {
        return Ok(());
    };
    executors.require_same_executor(
        product,
        installed.deploy.executor,
        Some(crate::software_executor::SoftwareExecutorKind::Host),
    )
}

/// The version a host step starts from: what the applier's record holds.
/// For a `dirty` record either side may be the source; the one the server
/// recorded as deployed wins, else the side the interrupted step came from.
fn host_source(
    record: &crate::host_apply::state::AppliedStateRecord,
    deployed: Option<&str>,
) -> Option<String> {
    use crate::host_apply::state::AppliedState;
    match &record.state {
        AppliedState::Empty => None,
        AppliedState::Applied { release } => Some(release.version.clone()),
        AppliedState::Dirty { from, to } => {
            let sides = [from.as_ref(), to.as_ref()];
            sides
                .iter()
                .flatten()
                .find(|release| Some(release.version.as_str()) == deployed)
                .or(sides.iter().flatten().next())
                .map(|release| release.version.clone())
        }
    }
}

/// The adapter reconcile observes a deployed release with: the one its own
/// executor resolves to. The shell path and the unnamed test default observe
/// nothing, as before, and host releases get no periodic observation (ADR 0041
/// section 2).
fn observe_executor(
    executors: &crate::software_executor::SoftwareExecutors,
    manifest: &crate::manifest::Manifest,
) -> Result<Option<std::sync::Arc<dyn crate::software_executor::SoftwareExecutor>>> {
    let declared = manifest.deploy.executor;
    match executors.effective_kind(declared) {
        None | Some(crate::software_executor::SoftwareExecutorKind::Host) => Ok(None),
        Some(_) => executors.resolve(declared),
    }
}

async fn compute_snapshot(
    ctx: &mut Ctx,
    env: &str,
    executors: &crate::software_executor::SoftwareExecutors,
    recalled_upgrade_reason: Option<&str>,
) -> Result<(
    Vec<DesiredStateInput>,
    Vec<Step>,
    Vec<crate::plan::RecalledUpgradeAdmission>,
)> {
    compute_snapshot_with_policy(
        ctx,
        env,
        ConvergencePolicy::catalog_only(),
        executors,
        recalled_upgrade_reason,
    )
    .await
}

async fn compute_snapshot_with_policy(
    ctx: &mut Ctx,
    env: &str,
    policy: ConvergencePolicy,
    executors: &crate::software_executor::SoftwareExecutors,
    recalled_upgrade_reason: Option<&str>,
) -> Result<(
    Vec<DesiredStateInput>,
    Vec<Step>,
    Vec<crate::plan::RecalledUpgradeAdmission>,
)> {
    // One planning computation reads each release record once (#1575).
    let _release_reads = ctx.share_release_reads();
    let mut env_obj = crate::environment::active_environment(ctx, env).await?;
    crate::preview::admit_plan(&env_obj, crate::now_millis())?;
    let tearing_down = crate::preview::inspect_from_object(&env_obj)?
        .is_some_and(|preview| preview.status == crate::preview::STATUS_CLOSING);
    let cluster_config =
        crate::software_executor::cluster_config_path_from_properties(&env_obj.properties)?;
    let list_docker = crate::software_executor::secret_dir_from_properties(&env_obj.properties)?
        .is_some()
        || matches!(
            executors.effective_kind(None),
            Some(
                crate::software_executor::SoftwareExecutorKind::Docker
                    | crate::software_executor::SoftwareExecutorKind::AppleContainer
            )
        );
    let (live_workloads, stamp_live) =
        list_live_workloads(executors, env, cluster_config.as_deref(), list_docker);
    if stamp_live {
        crate::environment::stamp_unmanaged_workloads(&mut env_obj, &live_workloads);
    }
    let live_names: BTreeSet<String> = live_workloads.iter().map(|w| w.name.clone()).collect();
    // A closing preview keeps its deployed pins until Remove succeeds; skip
    // desired-state so the unsubscribed-deployed path plans those removals.
    let subscriptions = if tearing_down {
        Vec::new()
    } else {
        crate::environment::list_subscriptions(ctx, &env_obj).await?
    };

    let mut instances = std::collections::HashSet::new();
    for sub in &subscriptions {
        if !instances.insert(sub.instance.clone()) {
            bail!(
                "environment {env} has duplicate instance {}; subscribe again after concurrent updates settle",
                sub.instance
            );
        }
    }

    let mut inputs = Vec::new();
    let mut pending = Vec::new();
    // Host products whose release is applied but whose health step has not
    // succeeded since: they get that health step alone.
    let mut host_health_only = std::collections::HashSet::new();
    // Products whose release runs on the host executor.
    let mut host_products = std::collections::HashSet::new();
    let mut held_model = false;
    let mut held_routing = false;
    let mut spec_drift_keys = BTreeSet::new();
    let mut hold_sets = BTreeMap::new();
    let mut hold_clears = BTreeSet::new();
    // Instances already at their target whose contract gained a second
    // provider. They refuse an explicit plan only when it has a step for them,
    // so they cannot block a change to another product.
    let mut ambiguous = BTreeMap::new();
    let mut product_instances: BTreeMap<String, Vec<(String, crate::manifest::DeployInstances)>> =
        BTreeMap::new();
    let mut recalled_upgrade = Vec::new();
    // The environment's bindings, and the provider in this plan each waiting
    // release was admitted with.
    let mut providers_in_plan =
        crate::environment_bindings::EnvironmentBindings::from_properties(&env_obj.properties);
    // A release whose provider is not deployed waits for the rest of the plan
    // and is checked again against what the plan will have deployed. The
    // number is how many changes the last check knew of: once every waiting
    // release was checked against all of them, no provider is coming.
    let mut waiting: VecDeque<(crate::environment::Subscription, Option<usize>)> =
        subscriptions.into_iter().map(|sub| (sub, None)).collect();
    while let Some((sub, checked)) = waiting.pop_front() {
        let settled = checked == Some(pending.len());
        if settled && waiting.iter().any(|(_, other)| *other != checked) {
            waiting.push_back((sub, checked));
            continue;
        }
        let product = sub.product.clone();
        let instance = sub.instance.clone();
        let ch = sub.channel.clone();
        let channel = ch.properties.get("channel").cloned().unwrap_or_default();
        let channel_version = ch
            .properties
            .get("current_version")
            .cloned()
            .unwrap_or_default();
        let channel_release = ch
            .properties
            .get("current_release")
            .cloned()
            .unwrap_or_default();
        if channel_version.is_empty() || channel_release.is_empty() {
            continue; // channel exists but nothing promoted yet
        }
        let selected = release_selection::select(
            ctx,
            &env_obj,
            env,
            release_selection::ChannelHead {
                product: &product,
                version: &channel_version,
                release_id: &channel_release,
            },
        )
        .await?;
        let desired = selected.version;
        let release = selected.release_id;
        let deploy = readable_manifest(ctx, &release)
            .await?
            .map(|manifest| manifest.deploy);
        if checked.is_none() {
            product_instances.entry(product.clone()).or_default().push((
                instance.clone(),
                deploy
                    .as_ref()
                    .map(|deploy| deploy.instances)
                    .unwrap_or_default(),
            ));
        }
        let mut admitted_recalled = false;
        if let Some(version) = env_obj
            .properties
            .get(&format!("deployed.{instance}"))
            .filter(|value| !value.is_empty())
        {
            let current_id = release_id(&product, version);
            if release_is_recalled(ctx, &current_id).await?
                && !crate::catalog::recall_removal_covers(ctx, &current_id, env).await?
            {
                continue;
            }
        }
        if release_is_recalled(ctx, &release).await? {
            if policy.observe_live {
                bail!(
                    "channel head {release} is recalled; promote another release before converging {product} in {env}"
                );
            }
            let Some(reason) = recalled_upgrade_reason else {
                bail!(
                    "channel head {release} is recalled; promote another release before converging {product} in {env}"
                );
            };
            let current = env_obj
                .properties
                .get(&format!("deployed.{instance}"))
                .cloned()
                .filter(|value| !value.is_empty());
            let Some(current) = current else {
                bail!(
                    "{}: no current pin of {instance} in {env} to compare with recalled {release}",
                    crate::exposure::NOT_UPGRADE_GATE
                );
            };
            if classify_change(&current, &desired) != Action::Upgrade {
                bail!(
                    "{}: converging {instance} in {env} onto recalled {release} is not an upgrade",
                    crate::exposure::NOT_UPGRADE_GATE
                );
            }
            let current_id = release_id(&product, &current);
            recalled_upgrade.push(
                crate::exposure::admit_recalled_upgrade(
                    ctx,
                    env,
                    &product,
                    &current_id,
                    &release,
                    reason,
                )
                .await?,
            );
            admitted_recalled = true;
        }
        let target = if admitted_recalled {
            pin_release_for_recovery(ctx, &release, env).await?
        } else {
            pin_release(ctx, &release, env).await?
        };
        let planned = if checked.is_some() {
            let on_host = deploy.is_some_and(|deploy| {
                deploy.executor == Some(crate::software_executor::SoftwareExecutorKind::Host)
            });
            planned_providers(ctx, env, &pending, &host_products, on_host).await?
        } else {
            PlannedDeployments::default()
        };
        let eval = crate::software_compatibility::report_eval_after(
            ctx, env, &release, &instance, &planned,
        )
        .await?;
        // Contracts a provider of this plan meets, with that provider.
        let met_in_plan: Vec<(String, String)> = eval
            .iter()
            .filter(|eval| eval.outcome.failures.is_empty())
            .flat_map(|eval| &eval.outcome.satisfied_by)
            .filter_map(|(contract, release)| {
                let (provider, _) = release.rsplit_once('@')?;
                planned
                    .deploys(provider)
                    .then(|| (contract.clone(), provider.to_string()))
            })
            .collect();
        let mut blocked = eval.filter(|eval| !eval.outcome.failures.is_empty());
        // A downgrade runs before its provider's step, so it cannot wait.
        let downgrades = env_obj
            .properties
            .get(&format!("deployed.{instance}"))
            .is_some_and(|current| classify_change(current, &desired) == Action::Downgrade);
        // Another waiting release may turn out to offer the same contract,
        // which makes it ambiguous, so the choice waits for that release.
        let mut waits = !downgrades && blocked.as_ref().is_some_and(|eval| eval.lacks_provider());
        if !settled && !met_in_plan.is_empty() {
            for (other, _) in &waiting {
                let head = other.channel.properties.get("current_release");
                if let Some(head) = head.filter(|head| !head.is_empty())
                    && let Some(profile) =
                        crate::dependency_document::stored_profile_by_id(ctx, head).await?
                {
                    let (offers, _) = profile_provides_requires(&profile);
                    waits |= met_in_plan
                        .iter()
                        .any(|(contract, _)| offers.contains_key(contract));
                }
            }
        }
        if !settled && waits {
            // Checked again from the start, recall admission included.
            if admitted_recalled {
                recalled_upgrade.pop();
            }
            let known = if checked.is_some() { pending.len() } else { 0 };
            waiting.push_back((sub, Some(known)));
            continue;
        }
        // Whatever else in the plan offers the contract, this dependent runs
        // after the provider that met it.
        for (contract, provider) in &met_in_plan {
            providers_in_plan.insert(&instance, contract, provider);
        }
        if policy.observe_live {
            // What blocks it only beside a provider of this plan must not
            // stop that provider: it waits as if the provider were absent.
            if checked.is_some()
                && blocked
                    .as_ref()
                    .is_some_and(|eval| !eval.only_own_contracts())
            {
                blocked = crate::software_compatibility::report_eval(ctx, env, &release, &instance)
                    .await?
                    .filter(|eval| !eval.outcome.failures.is_empty());
            }
            match admit_reconcile_dependency(ctx, &release, blocked).await? {
                DependencyAdmission::Hold {
                    release_id,
                    contracts,
                    candidates,
                } => {
                    hold_sets.insert(
                        instance.clone(),
                        crate::environment::DependencyHoldWrite {
                            release_id,
                            contracts,
                            candidates,
                        },
                    );
                    held_model |= selected.kind == crate::manifest::ProductKind::ModelRuntime;
                    held_routing |= selected.kind == crate::manifest::ProductKind::RoutingConfig;
                    continue;
                }
                DependencyAdmission::Proceed => {
                    if crate::environment::dependency_hold(&env_obj.properties, &instance).is_some()
                    {
                        hold_clears.insert(instance.clone());
                    }
                }
            }
        } else if let Some(eval) = blocked {
            let blocked = crate::software_compatibility::CompatibilityBlocked::new(&release, eval);
            let at_target = env_obj
                .properties
                .get(&format!("deployed.{instance}"))
                .is_some_and(|version| *version == desired);
            if !(at_target && blocked.only_ambiguous_contracts()) {
                return Err(blocked.into());
            }
            ambiguous.insert(instance.clone(), blocked);
        }
        crate::topology::require_placement(ctx, env, &release).await?;
        // The root-side applier's record, not the server's view, says what a
        // host release has applied (ADR 0041 section 2), read here or
        // reported by the environment's runtime (ADR 0048 section 2).
        let host_record = match readable_manifest(ctx, &release).await? {
            Some(manifest)
                if manifest.deploy.executor
                    == Some(crate::software_executor::SoftwareExecutorKind::Host) =>
            {
                Some((
                    host_record(
                        &crate::host_records::HostRecords::of(ctx, executors, env).await?,
                        env,
                        &product,
                        &manifest,
                    )?,
                    declares_health(&manifest),
                ))
            }
            _ => None,
        };
        if crate::environment::instance_is_stopped(&env_obj.properties, &instance) {
            // Keep the subscription and deployed pin; channel upgrades wait
            // until the instance is started (#1067).
            continue;
        }
        if host_record.is_none()
            && env_obj
                .properties
                .get(&format!("deployment_health.{instance}"))
                .is_some_and(|health| health == "unknown")
        {
            return Err(unknown_deployment(&env_obj, env, &instance));
        }
        if policy.observe_live && failed_target_is_held(&env_obj.properties, &instance, &release) {
            held_model |= selected.kind == crate::manifest::ProductKind::ModelRuntime;
            held_routing |= selected.kind == crate::manifest::ProductKind::RoutingConfig;
            continue;
        }
        let deployed = env_obj
            .properties
            .get(&format!("deployed.{instance}"))
            .cloned();
        let kind = selected.kind;
        if kind == crate::manifest::ProductKind::WorkshopModule {
            crate::workshop_module::admit_plan(ctx, env, &env_obj, &release).await?;
        }
        inputs.push(DesiredStateInput {
            product: product.clone(),
            instance: if instance == product {
                String::new()
            } else {
                instance.clone()
            },
            channel,
            channel_id: ch.id,
            desired_version: desired.clone(),
            release_id: release.clone(),
            release_digest: target.digest.clone(),
            artifact_digest: target.artifact_digest.clone(),
            deployed_version: deployed.clone(),
            providers: crate::environment_bindings::EnvironmentBindings::from_properties(
                &env_obj.properties,
            )
            .for_dependent(&instance),
            saved_plan_digest: String::new(),
        });
        if let Some((record, health)) = &host_record {
            host_products.insert(product.clone());
            match host_progress(record, &desired, *health) {
                HostProgress::Converged => {
                    // The applier finished, but the server never recorded
                    // it (a crash or failed bookkeeping after the step).
                    // Nothing observes host releases, so say how to settle it.
                    let unknown = env_obj
                        .properties
                        .get(&format!("deployment_health.{instance}"))
                        .is_some_and(|health| health == "unknown");
                    if unknown || deployed.as_deref() != Some(desired.as_str()) {
                        bail!(
                            "the host applier records {product} {desired} applied in {env} at generation {}, but this server records {}; once no apply runs, record it with `tenkaictl env reconcile {env} {product} --deployed {desired}`",
                            record.generation,
                            if unknown {
                                "it as unknown".to_string()
                            } else {
                                deployed.as_deref().unwrap_or("nothing").to_string()
                            }
                        );
                    }
                }
                HostProgress::NeedsHealth => {
                    host_health_only.insert(product.clone());
                    pending.push(PendingChange {
                        product,
                        instance,
                        action: Action::Restart,
                        from: Some(desired.clone()),
                        to: desired,
                        release: target,
                        restore: None,
                        kind,
                    });
                }
                HostProgress::NeedsInstall => pending.push(PendingChange {
                    product,
                    instance,
                    action: Action::Install,
                    from: deployed,
                    to: desired,
                    release: target,
                    restore: None,
                    kind,
                }),
            }
            continue;
        }
        match deployed {
            Some(v) if v == desired => {
                let mut restart = !policy.observe_live
                    && failed_target_is_held(&env_obj.properties, &instance, &release);
                // Reconcile observes each release with its own executor, and
                // never restarts a host release on its own (ADR 0041).
                let live = if policy.observe_live {
                    Some(stored_release_manifest(ctx, &release).await?)
                } else {
                    None
                };
                let host = live.as_ref().is_some_and(|manifest| {
                    manifest.deploy.executor
                        == Some(crate::software_executor::SoftwareExecutorKind::Host)
                });
                if let Some(manifest) = live.as_ref()
                    && let Some(executor) = observe_executor(executors, manifest)?
                {
                    let request = crate::software_executor::request_from_parts(
                        product.clone(),
                        desired.clone(),
                        env,
                        &target.workdir,
                        release.clone(),
                    );
                    let (overlays, selection) = crate::environment::product_config(
                        &env_obj,
                        &product,
                        manifest.config.as_ref(),
                    )
                    .unwrap_or_default();
                    let mut request = crate::software_executor::with_overlays(request, overlays);
                    request.config_digest = selection;
                    request.instance = if instance == product {
                        String::new()
                    } else {
                        instance.clone()
                    };
                    request.config_digest = crate::sealed_secret::instance_config_digest(
                        &env_obj,
                        &request.config_digest,
                        if instance.is_empty() {
                            &product
                        } else {
                            &instance
                        },
                    );
                    crate::cluster_namespace::stamp_request(&mut request, &env_obj)?;
                    request.cluster_config_path =
                        crate::software_executor::cluster_config_path_from_properties(
                            &env_obj.properties,
                        )?;
                    request.secret_dir_path =
                        crate::software_executor::secret_dir_from_properties(&env_obj.properties)?;
                    match executor.observe(&request)? {
                        crate::software_executor::SoftwareObserveStatus::Absent
                        | crate::software_executor::SoftwareObserveStatus::Mismatched => {
                            restart = true;
                        }
                        crate::software_executor::SoftwareObserveStatus::Present
                        | crate::software_executor::SoftwareObserveStatus::Unknown => {}
                    }
                    // Spec drift is report-only: never Restart, never a Plan,
                    // never fail the snapshot. Observation errors stay unknown.
                    let drift = executor
                        .observe_spec_drift(&request)
                        .unwrap_or_else(|_| crate::spec_drift::SpecDriftView::unknown());
                    if let Some(key) = crate::environment::stamp_spec_drift(
                        &mut env_obj,
                        &product,
                        if instance == product {
                            ""
                        } else {
                            instance.as_str()
                        },
                        &drift,
                    ) {
                        spec_drift_keys.insert(key);
                    }
                }
                let applied_key = if instance.is_empty() {
                    &product
                } else {
                    &instance
                };
                let schema = crate::environment::digest_schema(ctx, &env_obj, &release).await?;
                let config_digest = crate::sealed_secret::instance_config_digest(
                    &env_obj,
                    &crate::environment::overlay_digest_for(&env_obj, &product, schema.as_ref()),
                    applied_key,
                );
                let applied = env_obj
                    .properties
                    .get(&format!("applied_config.{applied_key}"))
                    .cloned()
                    .unwrap_or_default();
                if config_digest != applied {
                    restart = true;
                }
                if env_obj
                    .properties
                    .get(&format!("deployment_health.{instance}"))
                    .is_some_and(|health| health == "unhealthy")
                {
                    restart = true;
                }
                if restart && !host {
                    pending.push(PendingChange {
                        product,
                        instance,
                        action: Action::Restart,
                        from: Some(v),
                        to: desired,
                        release: target,
                        restore: None,
                        kind,
                    });
                }
            }
            Some(v) => {
                let current_id = release_id(&product, &v);
                let action = classify_change(&v, &desired);
                let restore = if release_is_recalled(ctx, &current_id).await? {
                    None
                } else {
                    Some(pin_release(ctx, &current_id, env).await?)
                };
                pending.push(PendingChange {
                    product,
                    instance,
                    action,
                    from: Some(v),
                    to: desired,
                    release: target,
                    restore,
                    kind,
                });
            }
            None if live_names.contains(&instance) => {}
            None => pending.push(PendingChange {
                product,
                instance,
                action: Action::Install,
                from: None,
                to: desired,
                release: target,
                restore: None,
                kind,
            }),
        }
    }
    // A host product the environment no longer subscribes to is removed
    // like any other change: by an approved host uninstall step, from what
    // the applier's record holds (ADR 0041 section 2).
    // Host products to consider for removal: every one the applier keeps a
    // record of, and every one the server records as deployed from a host
    // release, so a missing or unreadable record refuses the plan instead
    // of passing for "nothing to remove".
    let mut removable = std::collections::BTreeSet::new();
    let unknown = |instance: &str| {
        env_obj
            .properties
            .get(&format!("deployment_health.{instance}"))
            .is_some_and(|health| health == "unknown")
    };
    // A software product of any other executor the environment no longer
    // subscribes to is removed by an approved step its own executor runs
    // (ADR 0049): the deployed release, or the target of a failed step when
    // nothing is deployed.
    for (key, version) in &env_obj.properties {
        let Some(instance) = key.strip_prefix("deployed.") else {
            continue;
        };
        if instances.contains(instance) {
            continue;
        }
        let release = deployed_release_id(&env_obj.properties, instance, version);
        if let Some(change) = Box::pin(removal_of(ctx, env, instance, &release, true)).await? {
            pending.push(change);
        }
    }
    for (key, release) in &env_obj.properties {
        let Some(instance) = key.strip_prefix("failed_target.") else {
            continue;
        };
        // Whatever its health: a failed install whose cleanup failed or
        // never ran may have left the release behind, and removing one that
        // is gone already finds nothing to do.
        if instances.contains(instance)
            || env_obj
                .properties
                .contains_key(&format!("deployed.{instance}"))
            || !Box::pin(failed_on_instance(ctx, &env_obj, instance, release)).await?
        {
            continue;
        }
        if let Some(change) = Box::pin(removal_of(ctx, env, instance, release, false)).await? {
            pending.push(change);
        }
    }
    for (key, value) in &env_obj.properties {
        // The deployed release, or the target of a failed step that left
        // the deployment unknown. Property suffixes are instance names.
        let (instance, release) = if let Some(instance) = key.strip_prefix("deployed.") {
            (
                instance,
                deployed_release_id(&env_obj.properties, instance, value),
            )
        } else if let Some(instance) = key.strip_prefix("failed_target.")
            && unknown(instance)
        {
            (instance, value.clone())
        } else {
            continue;
        };
        if !instances.contains(instance)
            && readable_manifest(ctx, &release)
                .await?
                .is_some_and(|manifest| {
                    manifest.deploy.executor
                        == Some(crate::software_executor::SoftwareExecutorKind::Host)
                })
        {
            removable.insert(instance.to_string());
        }
    }
    match crate::host_records::HostRecords::of(ctx, executors, env).await {
        Ok(host) => {
            // Only products this server delivered to the environment: its
            // deployment history names them, or the step that last started
            // for them is one of its plans (a first install whose outcome
            // was never recorded). A record of a product it never managed
            // here is not its to remove.
            for record in host.applied_states(env)? {
                // An OS image is never uninstalled: the host always boots
                // one. Only a newer image release replaces it.
                if crate::host_records::is_os_image_record(&record) {
                    continue;
                }
                let recorded = ["deployed", "deployed_prev", "deployment_health"]
                    .iter()
                    .any(|key| {
                        env_obj
                            .properties
                            .contains_key(&format!("{key}.{}", record.product))
                    });
                let planned = match &record.last_started {
                    Some(started) => ctx.get(&started.plan_id).await?.is_some(),
                    None => false,
                };
                if (recorded || planned) && !instances.contains(&record.product) {
                    removable.insert(record.product);
                }
            }
            for instance in removable {
                let product = product_for_instance(&env_obj.properties, &instance);
                let record = host.applied_state(env, &product)?;
                let deployed = env_obj
                    .properties
                    .get(&format!("deployed.{instance}"))
                    .cloned();
                let Some(version) = host_source(&record, deployed.as_deref()) else {
                    let server = match deployed {
                        Some(deployed) => Some(deployed),
                        None if unknown(&instance) => Some("it as unknown".to_string()),
                        None => None,
                    };
                    if let Some(server) = server {
                        bail!(
                            "the host applier records nothing applied for {instance} in {env} at generation {}, but this server records {server}; once no apply runs, record it with `tenkaictl env reconcile {env} {product}`",
                            record.generation
                        );
                    }
                    continue;
                };
                // A recalled release can still be removed: removal deploys
                // nothing, and its signature and integrity are still checked.
                let target =
                    pin_release_for_recovery(ctx, &release_id(&product, &version), env).await?;
                // Sorted as a host release: it comes down after the releases
                // that may run in its cluster.
                host_products.insert(product.clone());
                pending.push(PendingChange {
                    product,
                    instance,
                    action: Action::Remove,
                    from: Some(version.clone()),
                    to: version,
                    release: target,
                    restore: None,
                    kind: crate::manifest::ProductKind::Software,
                });
            }
        }
        // Without the applier's records nothing here can remove a host
        // release that is deployed but no longer subscribed.
        Err(error) => {
            if let Some(product) = removable.first() {
                bail!("{product} is a host release to remove from {env}: {error:#}");
            }
        }
    }
    refuse_second_one_instance(env, &product_instances)?;
    inputs.sort_by(|a, b| a.product.cmp(&b.product));
    if held_model {
        pending.retain(|entry| entry.kind != crate::manifest::ProductKind::RoutingConfig);
    }
    if held_routing {
        pending.retain(|entry| {
            entry.kind != crate::manifest::ProductKind::ModelRuntime
                || !matches!(entry.action, Action::Downgrade | Action::Rollback)
        });
    }
    let mut pending = if crate::upgrade_pace::any_configured(ctx).await? {
        let now_ms = crate::now_millis();
        let mut paced = Vec::with_capacity(pending.len());
        for entry in pending {
            // Recall removals are Action::Remove and stay unpaced. An upgrade
            // onto a replacement head still uses the channel pace.
            if entry.action == Action::Upgrade
                && crate::upgrade_pace::holds_upgrade(
                    ctx,
                    env,
                    &entry.product,
                    entry.instance_name(),
                    &entry.release.release_id,
                    now_ms,
                )
                .await?
                .is_some()
            {
                continue;
            }
            paced.push(entry);
        }
        paced
    } else {
        pending
    };
    let mut target_profiles = BTreeMap::new();
    for entry in &pending {
        if matches!(entry.action, Action::Remove) {
            continue;
        }
        let instance = entry.instance_name();
        if target_profiles.contains_key(instance) {
            continue;
        }
        if let Some(manifest) = readable_manifest(ctx, &entry.release.release_id).await?
            && let Some(profile) = manifest.compatibility
        {
            target_profiles.insert(instance.to_string(), profile);
        }
    }
    refuse_shared_components(env, &pending, &target_profiles)?;
    let mut installed_profiles = BTreeMap::new();
    for (key, value) in &env_obj.properties {
        let Some(instance) = key.strip_prefix("deployed.") else {
            continue;
        };
        if installed_profiles.contains_key(instance) {
            continue;
        }
        if let Some(manifest) = readable_manifest(
            ctx,
            &deployed_release_id(&env_obj.properties, instance, value),
        )
        .await?
            && let Some(profile) = manifest.compatibility
        {
            installed_profiles.insert(instance.to_string(), profile);
        }
    }
    // A removal retried after its step left the deployment unknown has no
    // deployed release; its target's profile keeps its edges, so its
    // providers still come down after it.
    for entry in &pending {
        if entry.action != Action::Remove || installed_profiles.contains_key(entry.instance_name())
        {
            continue;
        }
        if let Some(manifest) = readable_manifest(ctx, &entry.release.release_id).await?
            && let Some(profile) = manifest.compatibility
        {
            installed_profiles.insert(entry.instance_name().to_string(), profile);
        }
    }
    let bindings =
        crate::environment_bindings::EnvironmentBindings::from_properties(&env_obj.properties);
    let (remaining_deployed, peers) = schedule_dependency_rerenders(
        ctx,
        env,
        &mut pending,
        &installed_profiles,
        &target_profiles,
        &env_obj,
        &host_products,
    )
    .await?;
    for entry in &pending {
        if let Some(blocked) = ambiguous.remove(entry.instance_name()) {
            return Err(blocked.into());
        }
    }
    // Only a provider whose step carries a workload certificate admits
    // callers; the others need no admission order.
    let mut certified = BTreeSet::new();
    for entry in &pending {
        if readable_manifest(ctx, &entry.release.release_id)
            .await?
            .is_some_and(|manifest| manifest.deploy.identity.is_some())
        {
            certified.insert(entry.instance_name().to_string());
        }
    }
    let pending_actions = pending
        .iter()
        .map(|entry| (entry.instance_name(), entry.action))
        .collect::<Vec<_>>();
    let contract_order = contract_plan_order_bound(
        &pending_actions,
        &target_profiles,
        &installed_profiles,
        &bindings,
        &providers_in_plan,
        |provider, dependent| {
            let caller = crate::workload_identity::uri(env, dependent);
            let applied = crate::dependency_document::applied_peers(&env_obj, provider);
            certified.contains(provider)
                && peers.get(provider).is_some_and(|granted| {
                    granted.clients.iter().any(|(contract, callers)| {
                        callers.contains(&caller)
                            && !applied
                                .clients
                                .get(contract)
                                .is_some_and(|admitted| admitted.contains(&caller))
                    })
                })
        },
        |provider, dependent, contract| {
            crate::dependency_document::applied_peers(&env_obj, provider)
                .clients
                .get(contract)
                .is_some_and(|callers| {
                    callers.contains(&crate::workload_identity::uri(env, dependent))
                })
        },
    )?;
    // Enforce model_runtime ↔ routing_config rollout order (see docs). The
    // runtime agent's own release always runs last: switching restarts the
    // agent, so nothing may follow it in the plan (#685). Host releases run
    // first: a plan stops at its first failed step, and releases in a cluster
    // a host release installs fail closed until it exists (ADR 0041 section
    // 4), so a host step sorted after them would never run. Contract edges
    // (ADR 0043 §3) order providers before dependents, and reverse that for
    // remove/downgrade/rollback; independent releases keep name order.
    let reverse_providers: BTreeSet<&str> = pending
        .iter()
        .filter(|entry| reverse_contract_action(entry.action))
        .map(|entry| entry.instance_name())
        .collect();
    let rerender_after_reverse: BTreeSet<&str> = contract_order
        .installed_edges
        .iter()
        .filter(|(provider, dependent, _)| {
            reverse_providers.contains(provider.as_str())
                && pending.iter().any(|entry| {
                    entry.instance_name() == dependent.as_str() && entry.action == Action::Restart
                })
        })
        .map(|(_, dependent, _)| dependent.as_str())
        .collect();
    pending.sort_by(|a, b| {
        let agent = |product: &str| product == crate::runtime_self_upgrade::SELF_PRODUCT;
        // Host releases come up first and go down last: a host removal
        // follows the removals of releases that may run in its cluster.
        let host_late = |entry: &PendingChange| {
            host_products.contains(&entry.product) == (entry.action == Action::Remove)
        };
        // Removals run after in-cluster work so a host cluster can come
        // down last. A remaining dependent's re-render after losing a
        // provider must follow that reverse step (ADR 0043 §6).
        let band = |product: &str, action: Action| -> u8 {
            if action == Action::Restart && rerender_after_reverse.contains(product) {
                2
            } else if action == Action::Remove {
                1
            } else {
                0
            }
        };
        let contract = |product: &str| {
            contract_order
                .ranks
                .get(product)
                .copied()
                .unwrap_or(u32::MAX)
        };
        agent(&a.product)
            .cmp(&agent(&b.product))
            .then_with(|| band(a.instance_name(), a.action).cmp(&band(b.instance_name(), b.action)))
            .then_with(|| host_late(a).cmp(&host_late(b)))
            .then_with(|| {
                model_routing_rollout_rank(a.kind, a.action)
                    .cmp(&model_routing_rollout_rank(b.kind, b.action))
            })
            .then_with(|| contract(a.instance_name()).cmp(&contract(b.instance_name())))
            .then_with(|| a.product.cmp(&b.product))
            .then_with(|| a.instance.cmp(&b.instance))
    });
    validate_model_routing_rollout_order(
        &pending
            .iter()
            .map(|entry| (entry.kind, entry.action))
            .collect::<Vec<_>>(),
    )?;
    refuse_inverted_contract_order(
        &pending
            .iter()
            .map(|entry| (entry.instance_name(), entry.action))
            .collect::<Vec<_>>(),
        &contract_order.target_edges,
        &contract_order.installed_edges,
        &contract_order.overlay_edges,
        &contract_order.admits_first,
    )?;
    // A removal issues nothing; every other step grants its target's
    // certificate and its restore release's. A restore runs when its step
    // fails, after the steps before it and before those after it, so its
    // peers come from that state.
    let mut reached = crate::dependency_document::deployed_set(ctx, &env_obj).await?;
    let mut identities = Vec::with_capacity(pending.len());
    for entry in &pending {
        let instance = entry.instance_name();
        identities.push(if entry.action == Action::Remove {
            (None, None)
        } else {
            let peers = peers.get(instance).cloned().unwrap_or_default();
            let restore = match &entry.restore {
                Some(pin) => {
                    let restore_peers = release_peers(
                        ctx,
                        env,
                        &env_obj,
                        reached.clone(),
                        instance,
                        &pin.release_id,
                    )
                    .await?;
                    step_identity(
                        ctx,
                        &env_obj,
                        env,
                        &pin.release_id,
                        instance,
                        &restore_peers,
                    )
                    .await?
                }
                None => None,
            };
            (
                step_identity(
                    ctx,
                    &env_obj,
                    env,
                    &entry.release.release_id,
                    instance,
                    &peers,
                )
                .await?,
                restore,
            )
        });
        match remaining_deployed.get(instance) {
            Some(release) if entry.action != Action::Remove => {
                reached.insert(instance.to_string(), release.clone());
            }
            _ => {
                reached.remove(instance);
            }
        }
    }
    let steps = pending
        .into_iter()
        .zip(identities)
        .enumerate()
        .map(|index_entry| {
            let (index, (entry, (identity, restore_identity))) = index_entry;
            // Any step that runs the instance writes its sealed values first.
            let sealed = if entry.action == Action::Remove {
                Vec::new()
            } else {
                crate::sealed_secret::step_bindings(&env_obj, entry.instance_name())?
            };
            Ok(Step {
                id: format!("{}:step:{index}", env_id(env)),
                // Binding sets the generation from the applier's record.
                host: host_health_only
                    .contains(&entry.product)
                    .then_some(HostStep {
                        action: HostAction::Health,
                        expected_generation: 0,
                    }),
                sealed,
                order: index as u32,
                instance: if entry.instance == entry.product {
                    String::new()
                } else {
                    entry.instance
                },
                product: entry.product,
                action: entry.action,
                from: entry.from,
                to: entry.to,
                release_id: entry.release.release_id,
                release_digest: entry.release.digest,
                artifact_digest: entry.release.artifact_digest,
                workdir: entry.release.workdir,
                restore: entry.restore,
                rewrap: None,
                issuer: None,
                identity,
                restore_identity,
                target_changes: Vec::new(),
                reason: String::new(),
                cluster_namespace: None,
                provision: None,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    crate::environment::persist_dependency_holds(ctx, env, &hold_sets, &hold_clears).await?;
    persist_spec_drift(ctx, env, &env_obj, &spec_drift_keys).await?;
    if stamp_live {
        persist_unmanaged_workloads(ctx, env, &env_obj).await?;
    }
    let steps = with_cluster_namespace_steps(env, &env_obj, steps)?;
    let (inputs, steps) = attach_provision(ctx, env, &env_obj, inputs, steps).await?;
    Ok((inputs, steps, recalled_upgrade))
}

async fn attach_provision(
    ctx: &mut Ctx,
    env: &str,
    env_obj: &crate::pb::record::Object,
    mut inputs: Vec<DesiredStateInput>,
    mut steps: Vec<Step>,
) -> Result<(Vec<DesiredStateInput>, Vec<Step>)> {
    let mut recipients = None;
    for step in &mut steps {
        if step.cluster_namespace.is_some() || step.rewrap.is_some() || step.issuer.is_some() {
            continue;
        }
        let Some(manifest) = readable_manifest(ctx, &step.release_id).await? else {
            continue;
        };
        if manifest.deploy.executor
            != Some(crate::software_executor::SoftwareExecutorKind::Provision)
        {
            continue;
        }
        let section = manifest.provision.as_ref().with_context(|| {
            format!(
                "release {} declares the provision executor without [provision]",
                step.release_id
            )
        })?;
        if recipients.is_none() {
            recipients = Some(crate::provision::plan_recipients(ctx, env).await?);
        }
        let instance = step.instance_name().to_string();
        let input = inputs
            .iter_mut()
            .find(|input| input.instance_name() == instance);
        crate::provision::bind_step(
            step,
            input,
            section,
            env_obj,
            recipients.clone().unwrap_or_default(),
        )?;
    }
    Ok((inputs, steps))
}

/// Create and update cluster-namespace steps run before product steps; deletes after.
fn with_cluster_namespace_steps(
    env: &str,
    env_obj: &crate::pb::record::Object,
    steps: Vec<Step>,
) -> Result<Vec<Step>> {
    let ns_steps = crate::cluster_namespace::plan_steps(env_obj)?;
    if ns_steps.is_empty() {
        return Ok(steps);
    }
    let env_id = env_id(env);
    let to_step = |index: usize, ns: crate::cluster_namespace::ClusterNamespaceStep| {
        let action = match ns.action {
            crate::cluster_namespace::ClusterNamespaceAction::Create => {
                Action::CreateClusterNamespace
            }
            crate::cluster_namespace::ClusterNamespaceAction::Update => {
                Action::UpdateClusterNamespace
            }
            crate::cluster_namespace::ClusterNamespaceAction::Delete => {
                Action::DeleteClusterNamespace
            }
        };
        Step {
            id: format!(
                "{env_id}:cluster-namespace:{}:{}",
                ns.name,
                ns.action.as_str()
            ),
            order: index as u32,
            product: String::new(),
            instance: String::new(),
            action,
            from: None,
            to: String::new(),
            release_id: String::new(),
            release_digest: String::new(),
            artifact_digest: String::new(),
            workdir: String::new(),
            restore: None,
            host: None,
            sealed: Vec::new(),
            rewrap: None,
            issuer: None,
            identity: None,
            restore_identity: None,
            target_changes: Vec::new(),
            reason: String::new(),
            cluster_namespace: Some(ns),
            provision: None,
        }
    };
    let mut prefix = Vec::new();
    let mut suffix = Vec::new();
    for ns in ns_steps {
        if ns.action == crate::cluster_namespace::ClusterNamespaceAction::Delete {
            suffix.push(ns);
        } else {
            prefix.push(ns);
        }
    }
    let mut out = Vec::with_capacity(prefix.len() + steps.len() + suffix.len());
    for ns in prefix {
        out.push(to_step(out.len(), ns));
    }
    for mut step in steps {
        step.order = out.len() as u32;
        out.push(step);
    }
    for ns in suffix {
        out.push(to_step(out.len(), ns));
    }
    Ok(out)
}

async fn attach_target_changes(
    ctx: &mut Ctx,
    env: &str,
    env_obj: &crate::pb::record::Object,
    executors: &crate::software_executor::SoftwareExecutors,
    steps: &mut [Step],
) -> Result<()> {
    for step in steps.iter_mut() {
        if !step.deploys_release() || step.action == Action::Remove {
            continue;
        }
        let Some(manifest) = readable_manifest(ctx, &step.release_id).await? else {
            continue;
        };
        // Catalog-only planning must not require the apply-time adapter: a
        // missing or uninstalled executor leaves the step without a snapshot.
        let Some(executor) = observe_executor(executors, &manifest).ok().flatten() else {
            continue;
        };
        let request = crate::software_executor::request_from_parts(
            step.product.clone(),
            step.to.clone(),
            env.to_string(),
            &step.workdir,
            step.release_id.clone(),
        );
        let (overlays, selection) =
            crate::environment::product_config(env_obj, &step.product, manifest.config.as_ref())
                .unwrap_or_default();
        let mut request = crate::software_executor::with_overlays(request, overlays);
        request.config_digest = selection;
        request.instance = step.instance.clone();
        request.config_digest = crate::sealed_secret::instance_config_digest(
            env_obj,
            &request.config_digest,
            step.instance_name(),
        );
        crate::cluster_namespace::stamp_request(&mut request, env_obj)?;
        request.cluster_config_path =
            crate::software_executor::cluster_config_path_from_properties(&env_obj.properties)?;
        request.secret_dir_path =
            crate::software_executor::secret_dir_from_properties(&env_obj.properties)?;
        step.target_changes = executor.render_target_changes(&request)?;
        if step.action == Action::Adopt {
            refuse_adopt_diffs(&step.release_id, &step.target_changes)?;
        }
    }
    Ok(())
}

fn refuse_adopt_diffs(release_id: &str, changes: &[crate::spec_drift::TargetChange]) -> Result<()> {
    let diffs: Vec<String> = changes
        .iter()
        .filter(|change| !change.fields.is_empty())
        .flat_map(|change| {
            change.fields.iter().map(|field| {
                let named = format!("{}/{} {}", change.kind, change.name, field.field);
                // A refused plan is not stored, so say here which volume
                // differs. Volumes hold only names and sources, no values.
                match (&field.from, &field.to) {
                    (Some(live), Some(release)) if field.field == "volumes" => {
                        format!("{named}: live {live}, release {release}")
                    }
                    _ => named,
                }
            })
        })
        .collect();
    if diffs.is_empty() {
        return Ok(());
    }
    bail!(
        "adopt refused: live differs from {release_id} ({})",
        diffs.join(", ")
    )
}

fn list_live_workloads(
    executors: &crate::software_executor::SoftwareExecutors,
    env: &str,
    cluster_config: Option<&std::path::Path>,
    list_docker: bool,
) -> (Vec<crate::software_executor::LiveWorkload>, bool) {
    let adapters = executors.listing_adapters(cluster_config, list_docker);
    if adapters.is_empty() {
        return (Vec::new(), false);
    }
    let mut listed = Vec::new();
    let mut any_ok = false;
    for adapter in adapters {
        if let Ok(workloads) = adapter.list_live_workloads(env, cluster_config) {
            any_ok = true;
            listed.extend(workloads);
        }
    }
    if !any_ok {
        return (Vec::new(), false);
    }
    listed.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.name.cmp(&right.name))
    });
    listed.dedup();
    (listed, true)
}

async fn persist_unmanaged_workloads(
    ctx: &mut Ctx,
    env: &str,
    observed: &crate::pb::record::Object,
) -> Result<()> {
    let Some(value) = observed.properties.get("unmanaged_workloads") else {
        return Ok(());
    };
    let mut current = crate::environment::active_environment(ctx, env).await?;
    if current.properties.get("unmanaged_workloads") == Some(value) {
        return Ok(());
    }
    current
        .properties
        .insert("unmanaged_workloads".into(), value.clone());
    current.updated = crate::now_millis();
    ctx.put(current).await?;
    Ok(())
}

async fn persist_spec_drift(
    ctx: &mut Ctx,
    env: &str,
    observed: &crate::pb::record::Object,
    keys: &BTreeSet<String>,
) -> Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let mut current = crate::environment::active_environment(ctx, env).await?;
    let mut changed = false;
    for key in keys {
        let property = format!("spec_drift.{key}");
        if let Some(value) = observed.properties.get(&property)
            && current.properties.get(&property) != Some(value)
        {
            current.properties.insert(property, value.clone());
            changed = true;
        }
    }
    if changed {
        current.updated = crate::now_millis();
        ctx.put(current).await?;
    }
    Ok(())
}

enum DependencyAdmission {
    Hold {
        release_id: String,
        contracts: Vec<(String, String)>,
        candidates: std::collections::BTreeMap<String, Vec<String>>,
    },
    Proceed,
}

/// The providers in `pending` a waiting release may count on, because their
/// step runs before its own: installs and upgrades this plan really makes. A
/// paced upgrade is not made yet, the runtime agent's release always runs
/// last, and a host release runs before every release that is not one.
async fn planned_providers(
    ctx: &mut Ctx,
    env: &str,
    pending: &[PendingChange],
    host_products: &std::collections::HashSet<String>,
    dependent_on_host: bool,
) -> Result<PlannedDeployments> {
    let paced = crate::upgrade_pace::any_configured(ctx).await?;
    let mut planned = PlannedDeployments::default();
    for entry in pending {
        if !matches!(entry.action, Action::Install | Action::Upgrade)
            || entry.product == crate::runtime_self_upgrade::SELF_PRODUCT
            || (dependent_on_host && !host_products.contains(&entry.product))
            || (paced
                && entry.action == Action::Upgrade
                && crate::upgrade_pace::holds_upgrade(
                    ctx,
                    env,
                    &entry.product,
                    entry.instance_name(),
                    &entry.release.release_id,
                    crate::now_millis(),
                )
                .await?
                .is_some())
        {
            continue;
        }
        planned.deploy(entry.instance_name(), &entry.to, &entry.release.release_id);
    }
    Ok(planned)
}

/// Reconcile waits for an unmet required contract instead of failing the tick.
/// `blocked` is the evaluation that refused `release`, if one did.
async fn admit_reconcile_dependency(
    ctx: &mut Ctx,
    release: &str,
    blocked: Option<crate::software_compatibility::CompatibilityEval>,
) -> Result<DependencyAdmission> {
    let Some(eval) = blocked else {
        return Ok(DependencyAdmission::Proceed);
    };
    let profile = stored_release_manifest(ctx, release).await?.compatibility;
    let Some(profile) = profile else {
        return Err(crate::software_compatibility::CompatibilityBlocked::new(release, eval).into());
    };
    let Some(unmet) = crate::software_compatibility::holdable_unmet_requirements(
        &eval.outcome,
        &eval.candidate_unmet,
        &profile,
    ) else {
        return Err(crate::software_compatibility::CompatibilityBlocked::new(release, eval).into());
    };
    let mut candidates = std::collections::BTreeMap::new();
    for failure in &eval.outcome.failures {
        if let crate::software_compatibility::CompatibilityFailure::AmbiguousContract {
            contract,
            candidates: names,
            dependent: None,
        } = failure
        {
            candidates.insert(contract.clone(), names.clone());
        }
    }
    Ok(DependencyAdmission::Hold {
        release_id: release.to_string(),
        contracts: unmet,
        candidates,
    })
}

/// Deterministic step ranking for coordinated model_runtime + routing_config
/// rollouts without merging the product kinds.
///
/// Forward (install/upgrade): model_runtime first, then routing_config.
/// Reverse (downgrade/rollback): routing_config first (drain traffic), then
/// model_runtime (retire generation). Other products keep a neutral rank and
/// sort by product name among themselves.
pub(super) fn model_routing_rollout_rank(kind: crate::manifest::ProductKind, action: Action) -> u8 {
    use crate::product_kind::RolloutDirection;
    let direction = match action {
        Action::Install | Action::Upgrade | Action::Restart | Action::Start | Action::Adopt => {
            RolloutDirection::Forward
        }
        Action::Downgrade | Action::Rollback | Action::Remove | Action::Stop => {
            RolloutDirection::Reverse
        }
        Action::CreateClusterNamespace
        | Action::UpdateClusterNamespace
        | Action::DeleteClusterNamespace
        | Action::ProvisionPrepare => RolloutDirection::Forward,
    };
    kind.policy().rollout_rank(direction)
}

/// Reject unsafe model/routing step order (routing switch before model ready,
/// or model retire while routes still target it).
pub(super) fn validate_model_routing_rollout_order(
    steps: &[(crate::manifest::ProductKind, Action)],
) -> Result<()> {
    use crate::manifest::ProductKind;
    let mut last_forward_model = None;
    let mut last_forward_routing = None;
    let mut last_reverse_routing = None;
    let mut last_reverse_model = None;
    for (index, (kind, action)) in steps.iter().enumerate() {
        match (kind, action) {
            (ProductKind::ModelRuntime, Action::Install | Action::Upgrade) => {
                last_forward_model = Some(index);
            }
            (ProductKind::RoutingConfig, Action::Install | Action::Upgrade) => {
                last_forward_routing = Some(index);
            }
            (ProductKind::RoutingConfig, Action::Downgrade | Action::Rollback) => {
                last_reverse_routing = Some(index);
            }
            (ProductKind::ModelRuntime, Action::Downgrade | Action::Rollback) => {
                last_reverse_model = Some(index);
            }
            _ => {}
        }
    }
    let has_forward = last_forward_model.is_some() || last_forward_routing.is_some();
    let has_reverse = last_reverse_model.is_some() || last_reverse_routing.is_some();
    let has_model = last_forward_model.is_some() || last_reverse_model.is_some();
    let has_routing = last_forward_routing.is_some() || last_reverse_routing.is_some();
    // Rank bands collide across directions, so mixed model/routing directions
    // can sort by product name into an unsafe retire-before-drain order.
    if has_forward && has_reverse && has_model && has_routing {
        bail!(
            "unsafe mixed model/routing rollout directions; split forward and reverse changes into separate plans"
        );
    }
    if let (Some(model_i), Some(routing_i)) = (last_forward_model, last_forward_routing)
        && model_i > routing_i
    {
        bail!(
            "unsafe rollout order: routing_config step at {routing_i} precedes model_runtime step at {model_i}; install/verify model before switching routes"
        );
    }
    if let (Some(routing_i), Some(model_i)) = (last_reverse_routing, last_reverse_model)
        && routing_i > model_i
    {
        bail!(
            "unsafe rollback order: model_runtime step at {model_i} precedes routing_config step at {routing_i}; switch routes away before retiring the model"
        );
    }
    Ok(())
}

/// Provider product, dependent product, and the contract that links them.
type ContractEdge = (String, String, String);

fn profile_provides_requires(
    profile: &crate::software_compatibility::CompatibilityProfile,
) -> (BTreeMap<String, String>, BTreeSet<String>) {
    let mut provides = BTreeMap::new();
    let mut requires = BTreeSet::new();
    for component in profile.components.values() {
        for (contract, version) in &component.provides {
            provides.insert(contract.clone(), version.clone());
        }
        for contract in component.requires.keys() {
            requires.insert(contract.clone());
        }
    }
    (provides, requires)
}

/// Unique provider in `profiles` for each required contract of another profile.
///
/// Several providers of one contract are not a unique edge unless a binding
/// selects one of them. A binding to `observed` is not a plan step.
fn cross_release_contract_edges(
    profiles: &BTreeMap<String, crate::software_compatibility::CompatibilityProfile>,
    bindings: &crate::environment_bindings::EnvironmentBindings,
) -> Vec<ContractEdge> {
    let mut providers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut requires: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (product, profile) in profiles {
        let (provided, required) = profile_provides_requires(profile);
        for contract in provided.keys() {
            providers
                .entry(contract.clone())
                .or_default()
                .insert(product.clone());
        }
        requires.insert(product.clone(), required);
    }
    let mut edges = Vec::new();
    for (dependent, contracts) in &requires {
        for contract in contracts {
            let Some(offered) = providers.get(contract) else {
                continue;
            };
            let provider = if let Some(bound) = bindings.get(dependent, contract) {
                if bound == crate::environment_bindings::OBSERVED_INSTANCE
                    || !offered.contains(bound)
                {
                    continue;
                }
                bound
            } else if offered.len() == 1 {
                let Some(provider) = offered.iter().next() else {
                    continue;
                };
                provider.as_str()
            } else {
                continue;
            };
            if provider == dependent {
                continue;
            }
            edges.push((provider.to_string(), dependent.clone(), contract.clone()));
        }
    }
    edges
}

/// Target profile replaces installed for the same product; unchanged products stay.
/// Remove, or a pending product missing from `target` that is not a same-version
/// Restart, drops the installed profile. Restart keeps the remaining dependent
/// so arrival and leave re-render edges stay on the overlay.
fn overlay_profiles(
    installed: &BTreeMap<String, crate::software_compatibility::CompatibilityProfile>,
    target: &BTreeMap<String, crate::software_compatibility::CompatibilityProfile>,
    pending: &[(&str, Action)],
) -> BTreeMap<String, crate::software_compatibility::CompatibilityProfile> {
    let removed: BTreeSet<&str> = pending
        .iter()
        .filter(|(_, action)| matches!(action, Action::Remove))
        .map(|(product, _)| *product)
        .collect();
    let mut profiles = installed.clone();
    for (product, action) in pending {
        if removed.contains(product)
            || (!target.contains_key(*product) && *action != Action::Restart)
        {
            profiles.remove(*product);
        }
    }
    for (product, profile) in target {
        if removed.contains(product.as_str()) {
            continue;
        }
        profiles.insert(product.clone(), profile.clone());
    }
    profiles
}

fn refuse_cross_release_cycle(edges: &[ContractEdge]) -> Result<()> {
    let mut outgoing: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    let mut nodes = BTreeSet::new();
    for (provider, dependent, contract) in edges {
        nodes.insert(provider.as_str());
        nodes.insert(dependent.as_str());
        outgoing
            .entry(provider.as_str())
            .or_default()
            .push((dependent.as_str(), contract.as_str()));
    }
    let mut visiting = Vec::new();
    let mut visiting_set = BTreeMap::new();
    let mut done = BTreeSet::new();
    for node in nodes {
        visit_plan_contract_edge(node, &outgoing, &mut visiting, &mut visiting_set, &mut done)?;
    }
    Ok(())
}

fn visit_plan_contract_edge<'a>(
    node: &'a str,
    outgoing: &BTreeMap<&'a str, Vec<(&'a str, &'a str)>>,
    visiting: &mut Vec<(&'a str, &'a str)>,
    visiting_set: &mut BTreeMap<&'a str, usize>,
    done: &mut BTreeSet<&'a str>,
) -> Result<()> {
    if done.contains(node) {
        return Ok(());
    }
    if let Some(&index) = visiting_set.get(node) {
        let mut cycle: Vec<&str> = visiting[index..].iter().map(|(name, _)| *name).collect();
        cycle.push(node);
        let contracts: Vec<&str> = visiting[index..]
            .iter()
            .map(|(_, contract)| *contract)
            .collect();
        bail!(
            "plan requirement cycle: {} (contracts: {})",
            cycle.join(" -> "),
            contracts.join(", ")
        );
    }
    visiting_set.insert(node, visiting.len());
    if let Some(next) = outgoing.get(node) {
        for &(dependent, contract) in next {
            visiting.push((node, contract));
            visit_plan_contract_edge(dependent, outgoing, visiting, visiting_set, done)?;
            visiting.pop();
        }
    }
    visiting_set.remove(node);
    done.insert(node);
    Ok(())
}

fn reverse_contract_action(action: Action) -> bool {
    matches!(
        action,
        Action::Remove | Action::Downgrade | Action::Rollback
    )
}

/// Name-ordered topological ranks among `members`. `precede` is (before, after).
fn name_ordered_ranks(members: &BTreeSet<&str>, precede: &[(&str, &str)]) -> BTreeMap<String, u32> {
    let mut incoming: BTreeMap<&str, u32> = members.iter().map(|product| (*product, 0)).collect();
    let mut outgoing: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (from, to) in precede {
        if !members.contains(from) || !members.contains(to) {
            continue;
        }
        if outgoing.entry(*from).or_default().insert(*to) {
            *incoming.entry(*to).or_default() += 1;
        }
    }
    let mut ready: BTreeSet<&str> = incoming
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(product, _)| *product)
        .collect();
    let mut ranks = BTreeMap::new();
    let mut order = 0u32;
    while let Some(next) = ready.pop_first() {
        ranks.insert(next.to_string(), order);
        order += 1;
        if let Some(successors) = outgoing.get(next) {
            for to in successors {
                if let Some(count) = incoming.get_mut(to) {
                    *count -= 1;
                    if *count == 0 {
                        ready.insert(*to);
                    }
                }
            }
        }
    }
    ranks
}

fn refuse_mixed_direction_edges(pending: &[(&str, Action)], edges: &[ContractEdge]) -> Result<()> {
    let actions: BTreeMap<&str, Action> = pending.iter().copied().collect();
    for (provider, dependent, contract) in edges {
        let Some(&provider_action) = actions.get(provider.as_str()) else {
            continue;
        };
        let Some(&dependent_action) = actions.get(dependent.as_str()) else {
            continue;
        };
        if provider_action == Action::Restart || dependent_action == Action::Restart {
            continue;
        }
        if reverse_contract_action(provider_action) != reverse_contract_action(dependent_action) {
            bail!(
                "plan requirement {contract} links {provider} ({provider_action}) and {dependent} ({dependent_action}) in opposite directions; split them into separate plans"
            );
        }
    }
    Ok(())
}

#[derive(Debug)]
struct ContractPlanOrder {
    ranks: BTreeMap<String, u32>,
    target_edges: Vec<ContractEdge>,
    installed_edges: Vec<ContractEdge>,
    overlay_edges: Vec<ContractEdge>,
    /// (provider, dependent) pairs where the provider admits the dependent
    /// for the first time, so it runs first whatever the actions.
    admits_first: BTreeSet<(String, String)>,
}

type PendingEntry = PendingChange;

/// Digest-bound contract versions `instance`'s deployed release observed.
async fn observed_for(
    ctx: &mut Ctx,
    env: &str,
    env_obj: &crate::pb::record::Object,
    instance: &str,
) -> Result<BTreeMap<String, String>> {
    match crate::dependency_document::instance_release_digest(ctx, env_obj, instance).await? {
        Some(digest) => {
            crate::software_compatibility::observed_contract_versions(ctx, env, &digest).await
        }
        None => Ok(BTreeMap::new()),
    }
}

/// The peers each instance of `deployed` may accept (ADR 0046 §5), from the
/// dependency documents its bindings give. Each document uses the contract
/// versions its own release observed, as delivery renders it. An instance
/// whose document cannot be made has no edges; its plan fails elsewhere.
async fn peer_graph(
    ctx: &mut Ctx,
    env: &str,
    deployed: &BTreeMap<String, crate::dependency_document::DeployedRelease>,
    bindings: &crate::environment_bindings::EnvironmentBindings,
) -> Result<BTreeMap<String, crate::workload_identity::Peers>> {
    let mut documents = BTreeMap::new();
    for (instance, release) in deployed {
        let product = if release.product.is_empty() {
            instance
        } else {
            &release.product
        };
        let id = release_id(product, &release.version);
        let observed = match crate::dependency_document::stored_release_digest(ctx, &id).await? {
            Some(digest) => {
                crate::software_compatibility::observed_contract_versions(ctx, env, &digest).await?
            }
            None => BTreeMap::new(),
        };
        if let Ok(Some(document)) = crate::dependency_document::document_for_bound(
            instance,
            &release.profile,
            deployed,
            bindings,
            &observed,
        ) {
            documents.insert(instance.clone(), document);
        }
    }
    Ok(crate::dependency_document::peer_graph(env, &documents))
}

/// Same-version Restart of remaining dependents whose providers change (ADR
/// 0043 §6), and of instances with a workload certificate whose peers change
/// (ADR 0046 §5). Returns the deployed set once the plan applied, and the
/// peers of every instance in it.
async fn schedule_dependency_rerenders(
    ctx: &mut Ctx,
    env: &str,
    pending: &mut Vec<PendingEntry>,
    installed_profiles: &BTreeMap<String, crate::software_compatibility::CompatibilityProfile>,
    target_profiles: &BTreeMap<String, crate::software_compatibility::CompatibilityProfile>,
    env_obj: &crate::pb::record::Object,
    host_products: &std::collections::HashSet<String>,
) -> Result<(
    BTreeMap<String, crate::dependency_document::DeployedRelease>,
    BTreeMap<String, crate::workload_identity::Peers>,
)> {
    let bindings =
        crate::environment_bindings::EnvironmentBindings::from_properties(&env_obj.properties);
    let pending_actions: Vec<(&str, Action)> = pending
        .iter()
        .map(|entry| (entry.instance_name(), entry.action))
        .collect();
    let remaining = overlay_profiles(installed_profiles, target_profiles, &pending_actions);
    let mut remaining_versions = BTreeMap::new();
    for (key, version) in &env_obj.properties {
        if let Some(instance) = key.strip_prefix("deployed.") {
            remaining_versions.insert(instance.to_string(), version.clone());
        }
    }
    for entry in pending.iter() {
        if matches!(entry.action, Action::Remove) {
            remaining_versions.remove(entry.instance_name());
        } else {
            remaining_versions.insert(entry.instance_name().to_string(), entry.to.clone());
        }
    }
    let mut current_deployed = BTreeMap::new();
    let mut remaining_deployed = BTreeMap::new();
    for (instance, profile) in installed_profiles {
        if let Some(version) = env_obj.properties.get(&format!("deployed.{instance}")) {
            current_deployed.insert(
                instance.clone(),
                crate::dependency_document::DeployedRelease {
                    product: product_for_instance(&env_obj.properties, instance),
                    version: version.clone(),
                    profile: profile.clone(),
                },
            );
        }
    }
    // A new named instance has no deployed record yet; its pending change
    // names its catalog product.
    let pending_products: BTreeMap<&str, &str> = pending
        .iter()
        .map(|entry| (entry.instance_name(), entry.product.as_str()))
        .collect();
    for (instance, profile) in &remaining {
        if let Some(version) = remaining_versions.get(instance) {
            remaining_deployed.insert(
                instance.clone(),
                crate::dependency_document::DeployedRelease {
                    product: match pending_products.get(instance.as_str()) {
                        Some(product) => (*product).to_string(),
                        None => product_for_instance(&env_obj.properties, instance),
                    },
                    version: version.clone(),
                    profile: profile.clone(),
                },
            );
        }
    }
    let mut current_peers = peer_graph(ctx, env, &current_deployed, &bindings).await?;
    let mut remaining_peers = peer_graph(ctx, env, &remaining_deployed, &bindings).await?;
    let pending_instances: BTreeSet<String> = pending
        .iter()
        .map(|entry| entry.instance_name().to_string())
        .collect();
    let mut extra = Vec::new();
    // The second pass runs only when a provider keeps a caller that steps in
    // this plan; it drops restarts that retention made unnecessary.
    for retaining in [false, true] {
        if retaining {
            let stepping: BTreeSet<&str> = pending_instances
                .iter()
                .map(String::as_str)
                .chain(
                    extra
                        .iter()
                        .map(|change: &PendingChange| change.instance.as_str()),
                )
                .collect();
            let kept = retain_unmoved_callers(env, env_obj, &stepping, &mut remaining_peers);
            retain_unmoved_callers(env, env_obj, &stepping, &mut current_peers);
            if !kept {
                break;
            }
            extra.clear();
        }
        for (instance, profile) in installed_profiles {
            let product = product_for_instance(&env_obj.properties, instance);
            if pending_instances.contains(instance) || host_products.contains(&product) {
                continue;
            }
            let Some(version) = env_obj.properties.get(&format!("deployed.{instance}")) else {
                continue;
            };
            let observed = observed_for(ctx, env, env_obj, instance).await?;
            let release = deployed_release_id(&env_obj.properties, instance, version);
            let Some(manifest) = readable_manifest(ctx, &release).await? else {
                continue;
            };
            // Only an instance with a certificate has peers in its document.
            let peers = |graph: &'_ BTreeMap<String, crate::workload_identity::Peers>| {
                manifest
                    .deploy
                    .identity
                    .as_ref()
                    .map(|_| graph.get(instance).cloned().unwrap_or_default())
            };
            // Ambiguous current must not share a plan with Restart: apply
            // preflight still sees both providers. After the extra provider is
            // gone, a later plan Restarts because applied != unique remaining.
            let current = match crate::dependency_document::document_for_bound(
                instance,
                profile,
                &current_deployed,
                &bindings,
                &observed,
            ) {
                Ok(document) => crate::dependency_document::DependencyDocument::with_peers(
                    document,
                    peers(&current_peers).as_ref(),
                ),
                Err(_) => continue,
            };
            let result = match remaining.get(instance) {
                Some(remaining_profile) => {
                    match crate::dependency_document::document_for_bound(
                        instance,
                        remaining_profile,
                        &remaining_deployed,
                        &bindings,
                        &observed,
                    ) {
                        Ok(document) => crate::dependency_document::DependencyDocument::with_peers(
                            document,
                            peers(&remaining_peers).as_ref(),
                        ),
                        Err(_) => continue,
                    }
                }
                None => None,
            };
            let result_digest = match &result {
                Some(document) => document.digest()?,
                None => String::new(),
            };
            let applied = crate::dependency_document::applied_digest(env_obj, instance);
            let changed =
                current != result || (!result_digest.is_empty() && result_digest != applied);
            if !changed {
                continue;
            }
            if manifest.deploy.executor
                == Some(crate::software_executor::SoftwareExecutorKind::Host)
            {
                continue;
            }
            let target = pin_release(ctx, &release, env).await?;
            extra.push(PendingChange {
                instance: instance.clone(),
                product,
                action: Action::Restart,
                from: Some(version.clone()),
                to: version.clone(),
                release: target,
                restore: None,
                kind: manifest.product.kind,
            });
        }
    }
    pending.extend(extra);
    Ok((remaining_deployed, remaining_peers))
}

/// Keep in each provider's grant the callers it last admitted that have not
/// moved off it yet, so a caller rebound or removed keeps its access until it
/// has moved; a later plan withdraws them (ADR 0046 §5). A caller has not
/// moved while it runs a step in this plan (`stepping`), or while its own
/// applied grant still names the provider: a host instance, which is never
/// re-rendered for a binding change, or a dependent held on an ambiguous
/// provider. Returns whether any caller was kept.
fn retain_unmoved_callers(
    env: &str,
    env_obj: &crate::pb::record::Object,
    stepping: &BTreeSet<&str>,
    graph: &mut BTreeMap<String, crate::workload_identity::Peers>,
) -> bool {
    let uri = |instance: &str| crate::workload_identity::uri(env, instance);
    let stepping: BTreeSet<String> = stepping.iter().map(|instance| uri(instance)).collect();
    let applied: BTreeMap<String, crate::workload_identity::Peers> = env_obj
        .properties
        .keys()
        .filter_map(|key| key.strip_prefix(crate::dependency_document::APPLIED_PEERS_PREFIX))
        .map(|instance| {
            (
                uri(instance),
                crate::dependency_document::applied_peers(env_obj, instance),
            )
        })
        .collect();
    let mut kept = false;
    let prefix = uri("");
    for (provider, grant) in &applied {
        let Some(instance) = provider.strip_prefix(&prefix) else {
            continue;
        };
        let unmoved = |contract: &String, caller: &String| {
            stepping.contains(caller)
                || applied
                    .get(caller)
                    .and_then(|peers| peers.servers.get(contract))
                    .is_some_and(|server| server == provider)
        };
        for (contract, callers) in &grant.clients {
            for caller in callers.iter().filter(|caller| unmoved(contract, caller)) {
                kept |= graph
                    .entry(instance.to_string())
                    .or_default()
                    .clients
                    .entry(contract.clone())
                    .or_default()
                    .insert(caller.clone());
            }
        }
    }
    kept
}

#[cfg(test)]
fn contract_plan_order(
    pending: &[(&str, Action)],
    target_profiles: &BTreeMap<String, crate::software_compatibility::CompatibilityProfile>,
    installed_profiles: &BTreeMap<String, crate::software_compatibility::CompatibilityProfile>,
) -> Result<ContractPlanOrder> {
    let bindings = crate::environment_bindings::EnvironmentBindings::default();
    let installed = cross_release_contract_edges(installed_profiles, &bindings);
    contract_plan_order_bound(
        pending,
        target_profiles,
        installed_profiles,
        &bindings,
        &bindings,
        |provider, dependent| {
            !installed
                .iter()
                .any(|(p, d, _)| p == provider && d == dependent)
        },
        |_, _, _| false,
    )
}

/// Rank `pending` by its contract edges. `new_grant(provider, dependent)`
/// says whether the provider's grant in this plan admits the dependent for
/// the first time; such a provider restarts before the dependent deploys.
/// `admits(provider, dependent, contract)` says whether the provider already
/// admits the dependent for that contract. `target_bindings` select providers
/// among the plan's target releases.
fn contract_plan_order_bound(
    pending: &[(&str, Action)],
    target_profiles: &BTreeMap<String, crate::software_compatibility::CompatibilityProfile>,
    installed_profiles: &BTreeMap<String, crate::software_compatibility::CompatibilityProfile>,
    bindings: &crate::environment_bindings::EnvironmentBindings,
    target_bindings: &crate::environment_bindings::EnvironmentBindings,
    new_grant: impl Fn(&str, &str) -> bool,
    admits: impl Fn(&str, &str, &str) -> bool,
) -> Result<ContractPlanOrder> {
    let target_edges = cross_release_contract_edges(target_profiles, target_bindings);
    let installed_edges = cross_release_contract_edges(installed_profiles, bindings);
    let remaining = overlay_profiles(installed_profiles, target_profiles, pending);
    crate::software_compatibility::refuse_unsatisfied_dependents(
        &remaining,
        installed_profiles,
        bindings,
    )?;
    let overlay_edges = cross_release_contract_edges(&remaining, bindings);
    refuse_cross_release_cycle(&overlay_edges)?;
    refuse_mixed_direction_edges(pending, &overlay_edges)?;
    refuse_mixed_direction_edges(pending, &installed_edges)?;
    let actions: BTreeMap<&str, Action> = pending.iter().copied().collect();
    let members: BTreeSet<&str> = actions.keys().copied().collect();
    // Whatever its action, a provider step that admits a caller for the
    // first time runs before that caller's step. A plan that also needs the
    // reverse order is refused as inverted.
    let grants_new_caller = |provider: &str, provider_action, dependent: &str, dependent_action| {
        provider_action != Action::Remove
            && dependent_action != Action::Remove
            && new_grant(provider, dependent)
    };
    let mut precede = Vec::new();
    let mut admits_first = BTreeSet::new();
    for (provider, dependent, _) in &overlay_edges {
        let Some(&provider_action) = actions.get(provider.as_str()) else {
            continue;
        };
        let Some(&dependent_action) = actions.get(dependent.as_str()) else {
            continue;
        };
        // A restarted dependent follows its provider, as does a caller its
        // provider admits for the first time.
        let restarted = dependent_action == Action::Restart || provider_action == Action::Restart;
        let admits = grants_new_caller(provider, provider_action, dependent, dependent_action);
        if admits {
            admits_first.insert((provider.clone(), dependent.clone()));
        }
        if admits
            || (restarted
                && !reverse_contract_action(provider_action)
                && !reverse_contract_action(dependent_action))
        {
            precede.push((provider.as_str(), dependent.as_str()));
        }
    }
    for (provider, dependent, _) in &target_edges {
        let Some(&provider_action) = actions.get(provider.as_str()) else {
            continue;
        };
        let Some(&dependent_action) = actions.get(dependent.as_str()) else {
            continue;
        };
        if reverse_contract_action(provider_action) || reverse_contract_action(dependent_action) {
            continue;
        }
        precede.push((provider.as_str(), dependent.as_str()));
    }
    for (provider, dependent, contract) in &installed_edges {
        let Some(&provider_action) = actions.get(provider.as_str()) else {
            continue;
        };
        let Some(&dependent_action) = actions.get(dependent.as_str()) else {
            continue;
        };
        if grants_new_caller(provider, provider_action, dependent, dependent_action) {
            // Ordered provider first above. When the running dependent still
            // uses this provider, and both go back a version, the dependent
            // must also go first: no order satisfies both.
            if reverse_contract_action(provider_action)
                && reverse_contract_action(dependent_action)
                && admits(provider, dependent, contract)
            {
                bail!(
                    "{provider} must admit {dependent} for a new contract before {dependent} downgrades, and {dependent} must downgrade before {provider} drops {contract}; downgrade through an intermediate release"
                );
            }
            continue;
        }
        if provider_action == Action::Restart || dependent_action == Action::Restart {
            if reverse_contract_action(provider_action) && dependent_action == Action::Restart {
                precede.push((provider.as_str(), dependent.as_str()));
            } else if provider_action == Action::Restart
                && reverse_contract_action(dependent_action)
            {
                precede.push((dependent.as_str(), provider.as_str()));
            } else if dependent_action == Action::Restart
                && !reverse_contract_action(provider_action)
            {
                precede.push((provider.as_str(), dependent.as_str()));
            }
            continue;
        }
        if !reverse_contract_action(provider_action) || !reverse_contract_action(dependent_action) {
            continue;
        }
        precede.push((dependent.as_str(), provider.as_str()));
    }
    Ok(ContractPlanOrder {
        ranks: name_ordered_ranks(&members, &precede),
        target_edges,
        installed_edges,
        overlay_edges,
        admits_first,
    })
}

/// Refuse when the sorted plan puts a dependent before its provider (or the
/// reverse on remove/downgrade/rollback). Host, agent, and removal keys can
/// otherwise override contract ranks.
fn refuse_inverted_contract_order(
    ordered: &[(&str, Action)],
    target_edges: &[ContractEdge],
    installed_edges: &[ContractEdge],
    overlay_edges: &[ContractEdge],
    admits_first: &BTreeSet<(String, String)>,
) -> Result<()> {
    let index: BTreeMap<&str, usize> = ordered
        .iter()
        .enumerate()
        .map(|(i, (product, _))| (*product, i))
        .collect();
    let actions: BTreeMap<&str, Action> = ordered.iter().copied().collect();
    for (edges, reverse) in [(target_edges, false), (installed_edges, true)] {
        for (provider, dependent, contract) in edges {
            let Some(&provider_index) = index.get(provider.as_str()) else {
                continue;
            };
            let Some(&dependent_index) = index.get(dependent.as_str()) else {
                continue;
            };
            let Some(&provider_action) = actions.get(provider.as_str()) else {
                continue;
            };
            let Some(&dependent_action) = actions.get(dependent.as_str()) else {
                continue;
            };
            if reverse_contract_action(provider_action) != reverse
                || reverse_contract_action(dependent_action) != reverse
            {
                continue;
            }
            // A provider admitting a new caller runs first instead.
            let admits = admits_first.contains(&(provider.clone(), dependent.clone()));
            if reverse && !admits && dependent_index > provider_index {
                bail!(
                    "plan requirement {contract} is inverted: {dependent} must precede {provider} when removing or downgrading"
                );
            }
            if !reverse && provider_index > dependent_index {
                bail!(
                    "plan requirement {contract} is inverted: {provider} must precede {dependent} in this plan"
                );
            }
        }
    }
    for (provider, dependent) in admits_first {
        if let (Some(provider_index), Some(dependent_index)) =
            (index.get(provider.as_str()), index.get(dependent.as_str()))
            && provider_index > dependent_index
        {
            bail!("{provider} must admit {dependent} before {dependent} runs in this plan");
        }
    }
    for (provider, dependent, contract) in target_edges
        .iter()
        .chain(installed_edges.iter())
        .chain(overlay_edges.iter())
    {
        let Some(&provider_index) = index.get(provider.as_str()) else {
            continue;
        };
        let Some(&dependent_index) = index.get(dependent.as_str()) else {
            continue;
        };
        let Some(&dependent_action) = actions.get(dependent.as_str()) else {
            continue;
        };
        if dependent_action == Action::Restart && provider_index > dependent_index {
            bail!(
                "plan requirement {contract} is inverted: {provider} must precede {dependent} re-render in this plan"
            );
        }
    }
    Ok(())
}

/// Compute the steps that converge the environment on its subscribed channels.
pub(super) async fn compute(ctx: &mut Ctx, env: &str) -> Result<Vec<Step>> {
    let executors = crate::software_executor::SoftwareExecutors::try_from_process()?;
    Ok(compute_snapshot(ctx, env, &executors, None).await?.1)
}

/// Compute and persist an immutable executable plan before any step is run.
/// Host steps read the applier's records through `executors`.
pub(super) async fn create(
    ctx: &mut Ctx,
    env: &str,
    executors: &crate::software_executor::SoftwareExecutors,
    recalled_upgrade_reason: Option<&str>,
) -> Result<Plan> {
    let (inputs, steps, recalled_upgrade) =
        compute_snapshot(ctx, env, executors, recalled_upgrade_reason).await?;
    create_with_content(
        ctx,
        executors,
        env,
        inputs,
        steps,
        None,
        "embedded",
        recalled_upgrade,
    )
    .await
}

/// Persist a catalog-only plan only when it includes `product` at `release`.
///
/// Failed-target retry uses this so a moved channel head cannot store a plan
/// for a different release.
pub(super) async fn create_for_held_target(
    ctx: &mut Ctx,
    env: &str,
    product: &str,
    release: &str,
) -> Result<Plan> {
    let executors = crate::software_executor::SoftwareExecutors::try_from_process()?;
    let (inputs, steps, _) = compute_snapshot(ctx, env, &executors, None).await?;
    if !steps
        .iter()
        .any(|step| step.product == product && step.release_id == release)
    {
        bail!("explicit retry did not include held failed target {product} ({release})");
    }
    create_with_content(
        ctx,
        &executors,
        env,
        inputs,
        steps,
        None,
        "embedded",
        Vec::new(),
    )
    .await
}

/// Reconcile planning may emit Restart steps from live observe/health evidence.
///
/// Zero-step output is ephemeral: it is not stored, has no priors annotation,
/// and is not served to a runtime agent. Operator `create` still persists
/// empty Computed plans so durable callers can reload the returned id.
pub(super) async fn create_for_reconcile(ctx: &mut Ctx, env: &str) -> Result<Plan> {
    let executors = crate::software_executor::SoftwareExecutors::try_from_process()?;
    let (inputs, mut steps, _) =
        compute_snapshot_with_policy(ctx, env, ConvergencePolicy::reconcile(), &executors, None)
            .await?;
    if steps.is_empty() {
        return assemble_plan(env, inputs, &mut steps, None, None, Vec::new());
    }
    create_with_content(
        ctx,
        &executors,
        env,
        inputs,
        steps,
        None,
        "reconciler",
        Vec::new(),
    )
    .await
}

/// Persist a reconcile-policy plan, even with zero steps. Held failed targets
/// stay held, unlike operator `create`, which retries them.
pub(super) async fn create_holding_failed_targets(ctx: &mut Ctx, env: &str) -> Result<Plan> {
    let executors = crate::software_executor::SoftwareExecutors::try_from_process()?;
    let (inputs, steps, _) =
        compute_snapshot_with_policy(ctx, env, ConvergencePolicy::reconcile(), &executors, None)
            .await?;
    create_with_content(
        ctx,
        &executors,
        env,
        inputs,
        steps,
        None,
        "reconciler",
        Vec::new(),
    )
    .await
}

/// Persist an explicitly constructed operation, such as a rollback, as a plan.
pub(super) async fn create_from_steps(ctx: &mut Ctx, env: &str, steps: Vec<Step>) -> Result<Plan> {
    admit_preview_environment(ctx, env, &steps).await?;
    let executors = crate::software_executor::SoftwareExecutors::try_from_process()?;
    create_with_content(
        ctx,
        &executors,
        env,
        Vec::new(),
        steps,
        None,
        "embedded",
        Vec::new(),
    )
    .await
}

pub(super) async fn create_from_steps_with_recovery(
    ctx: &mut Ctx,
    env: &str,
    steps: Vec<Step>,
    reason: String,
) -> Result<Plan> {
    admit_preview_environment(ctx, env, &steps).await?;
    let executors = crate::software_executor::SoftwareExecutors::try_from_process()?;
    create_with_content(
        ctx,
        &executors,
        env,
        Vec::new(),
        steps,
        Some(reason),
        "embedded",
        Vec::new(),
    )
    .await
}

async fn admit_preview_environment(ctx: &mut Ctx, env: &str, steps: &[Step]) -> Result<()> {
    let env_obj = crate::environment::active_environment(ctx, env).await?;
    crate::preview::admit_executable_plan(&env_obj, crate::now_millis(), steps)
}

fn assemble_plan(
    env: &str,
    inputs: Vec<DesiredStateInput>,
    steps: &mut [Step],
    recalled_recovery_reason: Option<String>,
    approval_brief: Option<crate::plan::ApprovalBrief>,
    recalled_upgrade: Vec<crate::plan::RecalledUpgradeAdmission>,
) -> Result<Plan> {
    let created_at = crate::now_millis();
    for (order, step) in steps.iter_mut().enumerate() {
        step.order = order as u32;
    }
    let content_id = content_address(
        env,
        created_at,
        &inputs,
        steps,
        recalled_recovery_reason.as_deref(),
        approval_brief.as_ref(),
        &recalled_upgrade,
    )?;
    let id = plan_id(env, created_at, &content_id);
    for (order, step) in steps.iter_mut().enumerate() {
        step.id = format!("{id}:step:{order}");
    }
    Ok(Plan {
        format_version: PLAN_FORMAT_VERSION,
        id,
        content_id,
        environment: env.to_string(),
        created_at,
        inputs,
        steps: steps.to_vec(),
        state: PlanState::Computed,
        gates_skipped: None,
        status_detail: String::new(),
        maintenance_blocked: false,
        prior_warnings: Vec::new(),
        recalled_recovery_reason,
        recalled_upgrade,
        credential_runway: None,
        artifact_availability: Vec::new(),
        config_presets: Vec::new(),
        approval_brief,
    })
}

async fn admit_step_overlay_schema(ctx: &mut Ctx, env: &str, step: &Step) -> Result<()> {
    let schema = crate::environment::release_config_schema(ctx, &step.release_id).await?;
    let env_obj = crate::environment::environment(ctx, env).await?;
    let overlays =
        crate::environment::effective_overlays(&env_obj, &step.product, schema.as_ref())?;
    match schema {
        Some(schema) => crate::environment::admit_product_overlays(&schema, &overlays),
        None => Ok(()),
    }
}

/// Preset sources and conflicts for each product a plan's steps deploy
/// (#1095), comparing the candidate release with the one running.
async fn config_presets(
    ctx: &mut Ctx,
    env_obj: &crate::pb::record::Object,
    steps: &[Step],
) -> Result<Vec<crate::environment::ConfigPresetView>> {
    let mut views: Vec<crate::environment::ConfigPresetView> = Vec::new();
    for step in steps.iter().filter(|step| step.deploys_release()) {
        if views.iter().any(|view| view.product == step.product)
            || crate::environment::product_preset(env_obj, &step.product).is_none()
        {
            continue;
        }
        let Some(candidate) =
            crate::environment::release_config_schema(ctx, &step.release_id).await?
        else {
            continue;
        };
        let installed = match env_obj
            .properties
            .get(&format!("deployed_release.{}", step.instance_name()))
        {
            // Advice only: an unreadable running release omits the comparison.
            Some(release) if *release != step.release_id => {
                crate::environment::release_config_schema(ctx, release)
                    .await
                    .ok()
                    .flatten()
            }
            _ => None,
        };
        views.extend(crate::environment::preset_view(
            env_obj,
            &step.product,
            installed.as_ref(),
            &candidate,
        )?);
    }
    Ok(views)
}

#[expect(
    clippy::too_many_arguments,
    reason = "every argument is a separate input, and a struct would only rename them"
)]
async fn create_with_content(
    ctx: &mut Ctx,
    executors: &crate::software_executor::SoftwareExecutors,
    env: &str,
    inputs: Vec<DesiredStateInput>,
    steps: Vec<Step>,
    recalled_recovery_reason: Option<String>,
    default_proposer: &str,
    recalled_upgrade: Vec<crate::plan::RecalledUpgradeAdmission>,
) -> Result<Plan> {
    // Planning checks share release reads; apply admission reads fresh (#1575).
    let _release_reads = ctx.share_release_reads();
    let mut steps = bind_host_steps(ctx, executors, env, steps).await?;
    refuse_unsupported_executors(ctx, executors, env, &steps).await?;
    refuse_unsupported_engines(ctx, executors, env, &steps).await?;
    // Identity issuer, re-wrap, and cluster-namespace steps name no release.
    for step in steps.iter().filter(|step| step.deploys_release()) {
        require_same_executor(ctx, executors, step).await?;
        admit_step_overlay_schema(ctx, env, step).await?;
    }
    refuse_unadmitted_callers(ctx, env, &steps).await?;
    let env_obj = crate::environment::active_environment(ctx, env).await?;
    attach_target_changes(ctx, env, &env_obj, executors, &mut steps).await?;
    let registry = crate::oci_artifact::selected_registry()?;
    let artifact_availability =
        super::artifact_availability::check(ctx, &env_obj.properties, &steps, registry.as_deref())
            .await?;
    let approval_brief = Some(
        crate::plan::compute_approval_brief(ctx, env, &env_obj, &steps, default_proposer).await,
    );
    let mut plan = assemble_plan(
        env,
        inputs,
        &mut steps,
        recalled_recovery_reason,
        approval_brief,
        recalled_upgrade,
    )?;
    plan.artifact_availability = artifact_availability;
    plan.config_presets = config_presets(ctx, &env_obj, &steps).await?;
    // Optional advisory priors (default off). Never hard-block or change steps.
    if let Ok(inspect) = inspect_environment(ctx, env).await {
        let _ = crate::plan_priors::annotate_plan_with_priors(
            &mut plan,
            &inspect,
            &crate::plan_priors::PriorConfig::from_env(),
        );
        plan.credential_runway =
            crate::trust_posture::environment_runway(ctx, inspect.maintenance.as_ref());
    }
    plan.prior_warnings
        .extend(unopenable_sealed_warnings(ctx, env, &plan.steps).await?);
    store(ctx, &plan).await?;
    Ok(plan)
}

/// A warning for every sealed value a step writes that no recipient can
/// open any more (ADR 0045 §5): its step fails until it is set again.
async fn unopenable_sealed_warnings(
    ctx: &mut Ctx,
    env: &str,
    steps: &[Step],
) -> Result<Vec<String>> {
    if steps.iter().all(|step| step.sealed.is_empty()) {
        return Ok(Vec::new());
    }
    let env_obj = crate::environment::environment(ctx, env).await?;
    let mut warnings = Vec::new();
    for step in steps.iter().filter(|step| !step.sealed.is_empty()) {
        let instance = step.instance_name();
        for name in crate::sealed_secret::unopenable(&env_obj, instance)? {
            warnings.push(format!(
                "sealed {instance} {name} has no recipient key that can open it; set it again"
            ));
        }
    }
    Ok(warnings)
}

/// A rollback step to the previously deployed version of one product.
pub(super) async fn rollback_step(ctx: &mut Ctx, env: &str, product: &str) -> Result<Step> {
    rollback_step_with_recovery(ctx, env, product, None).await
}

pub(super) async fn rollback_step_with_recovery(
    ctx: &mut Ctx,
    env: &str,
    product: &str,
    recovery: Option<&str>,
) -> Result<Step> {
    validate_identifier("product", product)?;
    if let Some(reason) = recovery {
        let trimmed = reason.trim();
        if trimmed.is_empty() {
            bail!("recalled recovery requires a non-empty --recovery-reason");
        }
        if trimmed.chars().any(|c| c.is_control()) {
            bail!("recovery reason must not contain control characters");
        }
    }
    let env_obj = crate::environment::environment(ctx, env).await?;
    let instance = product;
    let product = product_for_instance(&env_obj.properties, instance);
    let current = env_obj
        .properties
        .get(&format!("deployed.{instance}"))
        .cloned();
    let Some(prev) = env_obj
        .properties
        .get(&format!("deployed_prev.{instance}"))
        .cloned()
        .filter(|v| !v.is_empty())
    else {
        bail!("no previous version of {instance} recorded in {env} — nothing to roll back to");
    };
    let prev_id = release_id(&product, &prev);
    let prev_recalled = release_is_recalled(ctx, &prev_id).await?;
    if prev_recalled && recovery.is_none() {
        bail!(
            "cannot roll back onto recalled release {prev_id}; pass --allow-recalled-recovery --recovery-reason"
        );
    }
    let target = if prev_recalled {
        pin_release_for_recovery(ctx, &prev_id, env).await?
    } else {
        pin_release(ctx, &prev_id, env).await?
    };
    let mut remaining = BTreeMap::new();
    for (key, value) in &env_obj.properties {
        let Some(name) = key.strip_prefix("deployed.") else {
            continue;
        };
        if name == instance {
            continue;
        }
        if let Some(manifest) =
            readable_manifest(ctx, &deployed_release_id(&env_obj.properties, name, value)).await?
            && let Some(profile) = manifest.compatibility
        {
            remaining.insert(name.to_string(), profile);
        }
    }
    let mut previous = remaining.clone();
    if let Some(version) = current.as_deref()
        && let Some(manifest) = readable_manifest(ctx, &release_id(&product, version)).await?
        && let Some(profile) = manifest.compatibility
    {
        previous.insert(instance.to_string(), profile);
    }
    if let Some(manifest) = readable_manifest(ctx, &prev_id).await?
        && let Some(profile) = manifest.compatibility
    {
        remaining.insert(instance.to_string(), profile);
    }
    let bindings =
        crate::environment_bindings::EnvironmentBindings::from_properties(&env_obj.properties);
    crate::software_compatibility::refuse_unsatisfied_dependents(&remaining, &previous, &bindings)?;
    crate::software_compatibility::require_release(ctx, env, &prev_id, instance).await?;
    let restore = match current.as_deref() {
        Some(version) => {
            let current_id = release_id(&product, version);
            if release_is_recalled(ctx, &current_id).await? {
                if recovery.is_some() {
                    Some(pin_release_for_recovery(ctx, &current_id, env).await?)
                } else {
                    None
                }
            } else {
                Some(pin_release(ctx, &current_id, env).await?)
            }
        }
        None => None,
    };
    let step_instance = if instance == product.as_str() {
        String::new()
    } else {
        instance.to_string()
    };
    let peers = current_peers(ctx, env, &env_obj, instance, &target.release_id).await?;
    let identity = step_identity(ctx, &env_obj, env, &target.release_id, instance, &peers).await?;
    let restore_identity = match &restore {
        Some(pin) => {
            let peers = current_peers(ctx, env, &env_obj, instance, &pin.release_id).await?;
            step_identity(ctx, &env_obj, env, &pin.release_id, instance, &peers).await?
        }
        None => None,
    };
    Ok(Step {
        id: format!("{}:rollback:{instance}", env_id(env)),
        order: 0,
        release_id: target.release_id,
        release_digest: target.digest,
        artifact_digest: target.artifact_digest,
        workdir: target.workdir,
        host: None,
        sealed: crate::sealed_secret::step_bindings(&env_obj, instance)?,
        restore,
        product,
        instance: step_instance,
        action: Action::Rollback,
        from: current,
        to: prev,
        rewrap: None,
        issuer: None,
        identity,
        restore_identity,
        target_changes: Vec::new(),
        reason: String::new(),
        cluster_namespace: None,
        provision: None,
    })
}

struct SameVersionPin<'a> {
    env: &'a str,
    env_obj: &'a crate::pb::record::Object,
    instance: &'a str,
    product: String,
    current: String,
    action: Action,
    reason: String,
    refuse_recalled: bool,
}

/// Pin the currently deployed release as a same-version step.
async fn pin_same_version_step(ctx: &mut Ctx, pin: SameVersionPin<'_>) -> Result<Step> {
    let SameVersionPin {
        env,
        env_obj,
        instance,
        product,
        current,
        action,
        reason,
        refuse_recalled,
    } = pin;
    let current_id = release_id(&product, &current);
    if refuse_recalled && release_is_recalled(ctx, &current_id).await? {
        bail!("cannot {action} recalled release {current_id}");
    }
    let target = pin_release(ctx, &current_id, env).await?;
    crate::software_compatibility::require_release(ctx, env, &current_id, instance).await?;
    let step_instance = if instance == product.as_str() {
        String::new()
    } else {
        instance.to_string()
    };
    let peers = current_peers(ctx, env, env_obj, instance, &target.release_id).await?;
    let identity = step_identity(ctx, env_obj, env, &target.release_id, instance, &peers).await?;
    Ok(Step {
        id: format!("{}:{action}:{instance}", env_id(env)),
        order: 0,
        release_id: target.release_id,
        release_digest: target.digest,
        artifact_digest: target.artifact_digest,
        workdir: target.workdir,
        host: None,
        sealed: crate::sealed_secret::step_bindings(env_obj, instance)?,
        restore: None,
        product,
        instance: step_instance,
        action,
        from: Some(current.clone()),
        to: current,
        rewrap: None,
        issuer: None,
        identity,
        restore_identity: None,
        target_changes: Vec::new(),
        reason,
        cluster_namespace: None,
        provision: None,
    })
}

fn deployed_version(
    properties: &std::collections::HashMap<String, String>,
    env: &str,
    instance: &str,
    action: Action,
) -> Result<String> {
    properties
        .get(&format!("deployed.{instance}"))
        .cloned()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no deployed version of {instance} recorded in {env} — nothing to {action}"
            )
        })
}

/// A same-version restart of the currently deployed release.
pub(super) async fn restart_step(ctx: &mut Ctx, env: &str, product: &str) -> Result<Step> {
    validate_identifier("product", product)?;
    let env_obj = crate::environment::environment(ctx, env).await?;
    let instance = product;
    let product = product_for_instance(&env_obj.properties, instance);
    let current = deployed_version(&env_obj.properties, env, instance, Action::Restart)?;
    pin_same_version_step(
        ctx,
        SameVersionPin {
            env,
            env_obj: &env_obj,
            instance,
            product,
            current,
            action: Action::Restart,
            reason: String::new(),
            refuse_recalled: true,
        },
    )
    .await
}

fn validate_stop_reason(reason: &str) -> Result<()> {
    let reason = reason.trim();
    anyhow::ensure!(!reason.is_empty(), "stop reason must not be empty");
    anyhow::ensure!(
        reason.len() <= crate::criticality::MAX_REASON_BYTES,
        "stop reason exceeds {} bytes",
        crate::criticality::MAX_REASON_BYTES
    );
    Ok(())
}

/// A stop of the currently deployed release that keeps the subscription.
pub(super) async fn stop_step(
    ctx: &mut Ctx,
    env: &str,
    product: &str,
    reason: &str,
) -> Result<Step> {
    validate_identifier("product", product)?;
    validate_stop_reason(reason)?;
    let env_obj = crate::environment::environment(ctx, env).await?;
    let instance = product;
    let product = product_for_instance(&env_obj.properties, instance);
    if crate::environment::instance_is_stopped(&env_obj.properties, instance) {
        bail!("{instance} in {env} is already stopped");
    }
    let current = deployed_version(&env_obj.properties, env, instance, Action::Stop)?;
    if env_obj
        .properties
        .get(&format!("deployment_health.{instance}"))
        .is_some_and(|health| health == "unknown")
    {
        return Err(unknown_deployment(&env_obj, env, instance));
    }
    pin_same_version_step(
        ctx,
        SameVersionPin {
            env,
            env_obj: &env_obj,
            instance,
            product,
            current,
            action: Action::Stop,
            reason: reason.trim().to_string(),
            refuse_recalled: false,
        },
    )
    .await
}

/// A start of a stopped instance onto its recorded release.
pub(super) async fn start_step(ctx: &mut Ctx, env: &str, product: &str) -> Result<Step> {
    validate_identifier("product", product)?;
    let env_obj = crate::environment::environment(ctx, env).await?;
    let instance = product;
    let product = product_for_instance(&env_obj.properties, instance);
    if !crate::environment::instance_is_stopped(&env_obj.properties, instance) {
        bail!("{instance} in {env} is not stopped");
    }
    let current = deployed_version(&env_obj.properties, env, instance, Action::Start)?;
    pin_same_version_step(
        ctx,
        SameVersionPin {
            env,
            env_obj: &env_obj,
            instance,
            product,
            current,
            action: Action::Start,
            reason: String::new(),
            refuse_recalled: true,
        },
    )
    .await
}

/// Record a matching live workload as deployed without mutating the target.
pub(super) async fn adopt_step(
    ctx: &mut Ctx,
    env: &str,
    release: &str,
    instance: Option<&str>,
    executors: &crate::software_executor::SoftwareExecutors,
) -> Result<Step> {
    let (product, version) = parse_adopt_release(release)?;
    validate_identifier("product", product)?;
    let env_obj = crate::environment::environment(ctx, env).await?;
    let subscribed = crate::environment::list_subscriptions(ctx, &env_obj)
        .await?
        .into_iter()
        .map(|sub| (sub.instance, sub.product))
        .collect();
    let Some((instance, product)) =
        crate::environment::resolve_instance(env, &subscribed, product, instance)?
    else {
        bail!("{} is not subscribed in {env}", instance.unwrap_or(product));
    };
    let product = product.to_string();
    if let Some(current) = env_obj.properties.get(&format!("deployed.{instance}"))
        && !current.is_empty()
    {
        if current == version {
            bail!("{instance} in {env} is already recorded as deployed at {version}");
        }
        bail!("{instance} in {env} is already recorded as deployed at {current}");
    }
    let current_id = release_id(&product, version);
    if release_is_recalled(ctx, &current_id).await? {
        bail!("cannot adopt recalled release {current_id}");
    }
    let target = pin_release(ctx, &current_id, env).await?;
    crate::software_compatibility::require_release(ctx, env, &current_id, instance).await?;
    let step_instance = if instance == product.as_str() {
        String::new()
    } else {
        instance.to_string()
    };
    let peers = current_peers(ctx, env, &env_obj, instance, &target.release_id).await?;
    let identity = step_identity(ctx, &env_obj, env, &target.release_id, instance, &peers).await?;
    let mut step = Step {
        id: format!("{}:adopt:{instance}", env_id(env)),
        order: 0,
        release_id: target.release_id,
        release_digest: target.digest,
        artifact_digest: target.artifact_digest,
        workdir: target.workdir,
        host: None,
        sealed: crate::sealed_secret::step_bindings(&env_obj, instance)?,
        restore: None,
        product,
        instance: step_instance,
        action: Action::Adopt,
        from: None,
        to: version.to_string(),
        rewrap: None,
        issuer: None,
        identity,
        restore_identity: None,
        target_changes: Vec::new(),
        reason: String::new(),
        cluster_namespace: None,
        provision: None,
    };
    attach_target_changes(
        ctx,
        env,
        &env_obj,
        executors,
        std::slice::from_mut(&mut step),
    )
    .await?;
    Ok(step)
}

fn parse_adopt_release(release: &str) -> Result<(&str, &str)> {
    if let Some((product, version)) = split_release_id(release) {
        return Ok((product, version));
    }
    release
        .split_once('@')
        .filter(|(product, version)| !product.is_empty() && !version.is_empty())
        .ok_or_else(|| anyhow::anyhow!("adopt requires product@version"))
}

/// One re-wrap step per instance of `env` with sealed values (ADR 0045 §5):
/// the runtime that claims it opens the instance's values, as the step's
/// bindings name them, and wraps each data key for `fingerprint`. The step
/// pins the deployed release, as a restart does, but deploys nothing, so a
/// recalled release does not block it. Instances with sealed values and no
/// deployed release are returned by name instead: their values are
/// re-wrapped once one is installed.
pub(super) async fn rewrap_steps(
    ctx: &mut Ctx,
    env: &str,
    fingerprint: &str,
    recovered: &std::collections::BTreeMap<String, Vec<crate::sealed_secret::RecipientWrap>>,
) -> Result<(Vec<Step>, Vec<String>)> {
    let fingerprint = crate::sealing_key::normalize_fingerprint(fingerprint)?;
    let env_obj = crate::environment::environment(ctx, env).await?;
    let mut instances: Vec<String> = env_obj
        .properties
        .keys()
        .filter_map(|key| key.strip_prefix("sealed.").map(str::to_owned))
        .collect();
    instances.sort_unstable();
    let mut steps = Vec::new();
    let mut undeployed = Vec::new();
    for instance in instances {
        let sealed = crate::sealed_secret::step_bindings(&env_obj, &instance)?;
        if sealed.is_empty() {
            continue;
        }
        let Some(current) = env_obj
            .properties
            .get(&format!("deployed.{instance}"))
            .cloned()
            .filter(|value| !value.is_empty())
        else {
            undeployed.push(instance);
            continue;
        };
        let recovered: Vec<_> = recovered
            .get(&instance)
            .into_iter()
            .flatten()
            .filter(|wrap| {
                sealed.iter().any(|binding| {
                    binding.secret == wrap.secret
                        && binding.key == wrap.key
                        && binding.digest == wrap.digest
                })
            })
            .cloned()
            .collect();
        let product = product_for_instance(&env_obj.properties, &instance);
        let target = pin_release_for_recovery(
            ctx,
            &deployed_release_id(&env_obj.properties, &instance, &current),
            env,
        )
        .await?;
        steps.push(Step {
            id: format!("{}:rewrap:{instance}", env_id(env)),
            order: steps.len() as u32,
            release_id: target.release_id,
            release_digest: target.digest,
            artifact_digest: target.artifact_digest,
            workdir: target.workdir,
            host: None,
            sealed,
            restore: None,
            instance: if instance == product {
                String::new()
            } else {
                instance.clone()
            },
            product,
            action: Action::Restart,
            from: Some(current.clone()),
            to: current,
            issuer: None,
            identity: None,
            restore_identity: None,
            rewrap: Some(crate::plan::RewrapStep {
                fingerprint: fingerprint.clone(),
                recovered,
            }),
            target_changes: Vec::new(),
            reason: String::new(),
            cluster_namespace: None,
            provision: None,
        });
    }
    Ok((steps, undeployed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconcile_observes_with_the_release_executor_and_never_a_host_release() {
        use crate::software_executor::{
            FakeSoftwareExecutor, SoftwareExecutor, SoftwareExecutorKind as Kind, SoftwareExecutors,
        };
        let manifest = |executor: &str| {
            crate::manifest::parse_raw(&format!(
                "[product]\nname = \"api\"\nversion = \"1.0.0\"\n\n[deploy]\ninstall = \"true\"\n{executor}\n"
            ))
            .unwrap()
        };
        let in_process: std::sync::Arc<dyn SoftwareExecutor> =
            std::sync::Arc::new(FakeSoftwareExecutor::new());
        let executors = SoftwareExecutors::default()
            .with_adapter(Kind::KubernetesInProcess, in_process.clone())
            .with_adapter(Kind::Host, std::sync::Arc::new(FakeSoftwareExecutor::new()));
        let observed =
            observe_executor(&executors, &manifest("executor = \"kubernetes-inprocess\""))
                .unwrap()
                .unwrap();
        assert!(std::sync::Arc::ptr_eq(&observed, &in_process));
        // The shell default and a host release are never observed.
        for executor in ["", "executor = \"host\""] {
            assert!(
                observe_executor(&executors, &manifest(executor))
                    .unwrap()
                    .is_none(),
                "{executor}"
            );
        }
        // Nor is an unnamed test default, as before.
        let fake_default =
            SoftwareExecutors::with_default(std::sync::Arc::new(FakeSoftwareExecutor::new()));
        assert!(
            observe_executor(&fake_default, &manifest(""))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn semantic_version_direction_is_recorded() {
        assert_eq!(classify_change("1.0.0", "1.0.0"), Action::Upgrade);
        assert_eq!(classify_change("2.0.0", "1.9.0"), Action::Downgrade);
        assert_eq!(classify_change("1.9.0", "2.0.0"), Action::Upgrade);
    }

    #[test]
    fn model_routing_forward_order_requires_model_before_routing() {
        use crate::manifest::ProductKind;
        validate_model_routing_rollout_order(&[
            (ProductKind::ModelRuntime, Action::Install),
            (ProductKind::RoutingConfig, Action::Upgrade),
        ])
        .unwrap();
        let err = validate_model_routing_rollout_order(&[
            (ProductKind::RoutingConfig, Action::Upgrade),
            (ProductKind::ModelRuntime, Action::Install),
        ])
        .unwrap_err()
        .to_string();
        assert!(err.contains("unsafe rollout order"), "{err}");
    }

    #[test]
    fn model_routing_rollback_order_requires_routing_before_model() {
        use crate::manifest::ProductKind;
        validate_model_routing_rollout_order(&[
            (ProductKind::RoutingConfig, Action::Rollback),
            (ProductKind::ModelRuntime, Action::Downgrade),
        ])
        .unwrap();
        let err = validate_model_routing_rollout_order(&[
            (ProductKind::ModelRuntime, Action::Downgrade),
            (ProductKind::RoutingConfig, Action::Rollback),
        ])
        .unwrap_err()
        .to_string();
        assert!(err.contains("unsafe rollback order"), "{err}");
    }

    #[test]
    fn model_routing_rejects_mixed_forward_and_reverse_directions() {
        use crate::manifest::ProductKind;
        let err = validate_model_routing_rollout_order(&[
            (ProductKind::ModelRuntime, Action::Downgrade),
            (ProductKind::RoutingConfig, Action::Upgrade),
        ])
        .unwrap_err()
        .to_string();
        assert!(err.contains("mixed model/routing"), "{err}");
    }

    fn test_profile_optional(
        requires: &[(&str, &str)],
    ) -> crate::software_compatibility::CompatibilityProfile {
        use crate::software_compatibility::{
            CompatibilityProfile, ComponentPin, ComponentRequirement, ContractRequirement,
        };
        CompatibilityProfile {
            version: 2,
            components: BTreeMap::from([(
                "main".into(),
                ComponentRequirement {
                    pin: ComponentPin::Revision("a".repeat(40)),
                    requires: requires
                        .iter()
                        .map(|(contract, minimum)| {
                            (
                                (*contract).into(),
                                ContractRequirement::Detailed {
                                    minimum: (*minimum).into(),
                                    optional: true,
                                },
                            )
                        })
                        .collect(),
                    provides: BTreeMap::new(),
                },
            )]),
            capabilities: Vec::new(),
            facts: BTreeMap::new(),
            schema: None,
            max_evidence_age_ms: 60_000,
        }
    }

    fn test_profile(
        requires: &[(&str, &str)],
        provides: &[(&str, &str)],
    ) -> crate::software_compatibility::CompatibilityProfile {
        use crate::software_compatibility::{
            CompatibilityProfile, ComponentPin, ComponentRequirement, ContractRequirement,
        };
        CompatibilityProfile {
            version: 2,
            components: BTreeMap::from([(
                "main".into(),
                ComponentRequirement {
                    pin: ComponentPin::Revision("a".repeat(40)),
                    requires: requires
                        .iter()
                        .map(|(contract, minimum)| {
                            (
                                (*contract).into(),
                                ContractRequirement::Minimum((*minimum).into()),
                            )
                        })
                        .collect(),
                    provides: provides
                        .iter()
                        .map(|(contract, version)| ((*contract).into(), (*version).into()))
                        .collect(),
                },
            )]),
            capabilities: Vec::new(),
            facts: BTreeMap::new(),
            schema: None,
            max_evidence_age_ms: 60_000,
        }
    }

    #[test]
    fn contract_order_puts_provider_before_dependent_instead_of_name_order() {
        let profiles = BTreeMap::from([
            ("app".into(), test_profile(&[("database", "1.0.0")], &[])),
            ("db".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let ranks = contract_plan_order(
            &[("app", Action::Install), ("db", Action::Install)],
            &profiles,
            &profiles,
        )
        .unwrap()
        .ranks;
        assert!(ranks["db"] < ranks["app"], "{ranks:?}");
    }

    #[test]
    fn contract_order_honors_a_binding_when_several_providers_exist() {
        let profiles = BTreeMap::from([
            ("app".into(), test_profile(&[("database", "1.0.0")], &[])),
            ("db-a".into(), test_profile(&[], &[("database", "1.0.0")])),
            ("db-b".into(), test_profile(&[], &[("database", "1.1.0")])),
        ]);
        let pending = &[
            ("app", Action::Restart),
            ("db-a", Action::Upgrade),
            ("db-b", Action::Install),
        ];
        let unbound = contract_plan_order(pending, &profiles, &profiles)
            .unwrap()
            .ranks;
        assert!(
            unbound["app"] < unbound["db-a"],
            "unbound several providers keep name order: {unbound:?}"
        );
        let mut bindings = crate::environment_bindings::EnvironmentBindings::default();
        bindings.insert("app", "database", "db-a");
        let bound = contract_plan_order_bound(
            pending,
            &profiles,
            &profiles,
            &bindings,
            &bindings,
            |_, _| false,
            |_, _, _| false,
        )
        .unwrap()
        .ranks;
        assert!(
            bound["db-a"] < bound["app"],
            "bound provider precedes its dependent: {bound:?}"
        );
    }

    #[test]
    fn a_provider_restarted_for_a_new_caller_precedes_its_install() {
        let installed = BTreeMap::from([(
            "database".into(),
            test_profile(&[], &[("database", "1.0.0")]),
        )]);
        let target = BTreeMap::from([("app".into(), test_profile(&[("database", "1.0.0")], &[]))]);
        let ranks = contract_plan_order(
            &[("app", Action::Install), ("database", Action::Restart)],
            &target,
            &installed,
        )
        .unwrap()
        .ranks;
        assert!(ranks["database"] < ranks["app"], "{ranks:?}");
    }

    #[test]
    fn a_provider_restarted_for_a_new_caller_precedes_its_downgrade() {
        let installed = BTreeMap::from([
            ("app".into(), test_profile(&[], &[])),
            (
                "database".into(),
                test_profile(&[], &[("database", "1.0.0")]),
            ),
        ]);
        let target = BTreeMap::from([("app".into(), test_profile(&[("database", "1.0.0")], &[]))]);
        let ranks = contract_plan_order(
            &[("app", Action::Downgrade), ("database", Action::Restart)],
            &target,
            &installed,
        )
        .unwrap()
        .ranks;
        assert!(ranks["database"] < ranks["app"], "{ranks:?}");
    }

    #[test]
    fn a_rebound_provider_admits_a_downgrading_caller_first() {
        let profiles = BTreeMap::from([
            ("app".into(), test_profile(&[("database", "1.0.0")], &[])),
            ("db-a".into(), test_profile(&[], &[("database", "1.0.0")])),
            ("db-b".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let mut bindings = crate::environment_bindings::EnvironmentBindings::default();
        bindings.insert("app", "database", "db-b");
        let ranks = contract_plan_order_bound(
            &[("app", Action::Downgrade), ("db-b", Action::Restart)],
            &profiles,
            &profiles,
            &bindings,
            &bindings,
            |provider, dependent| provider == "db-b" && dependent == "app",
            |_, _, _| false,
        )
        .unwrap()
        .ranks;
        assert!(ranks["db-b"] < ranks["app"], "{ranks:?}");
    }

    #[test]
    fn a_downgrading_provider_admits_a_new_caller_first() {
        let installed = BTreeMap::from([
            ("app".into(), test_profile(&[], &[])),
            (
                "database".into(),
                test_profile(&[], &[("database", "1.0.0")]),
            ),
        ]);
        let target = BTreeMap::from([
            ("app".into(), test_profile(&[("database", "1.0.0")], &[])),
            (
                "database".into(),
                test_profile(&[], &[("database", "1.0.0")]),
            ),
        ]);
        let ranks = contract_plan_order_bound(
            &[("app", Action::Downgrade), ("database", Action::Downgrade)],
            &target,
            &installed,
            &crate::environment_bindings::EnvironmentBindings::default(),
            &crate::environment_bindings::EnvironmentBindings::default(),
            |provider, dependent| provider == "database" && dependent == "app",
            |_, _, _| false,
        )
        .unwrap()
        .ranks;
        assert!(ranks["database"] < ranks["app"], "{ranks:?}");
    }

    #[test]
    fn a_rebound_caller_and_provider_downgrading_together_pass_validation() {
        let profiles = BTreeMap::from([
            ("app".into(), test_profile(&[("database", "1.0.0")], &[])),
            ("db-a".into(), test_profile(&[], &[("database", "1.0.0")])),
            ("db-b".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let mut bindings = crate::environment_bindings::EnvironmentBindings::default();
        bindings.insert("app", "database", "db-b");
        let pending = [("app", Action::Downgrade), ("db-b", Action::Downgrade)];
        let order = contract_plan_order_bound(
            &pending,
            &profiles,
            &profiles,
            &bindings,
            &bindings,
            |provider, dependent| provider == "db-b" && dependent == "app",
            |_, _, _| false,
        )
        .unwrap();
        assert!(
            order.ranks["db-b"] < order.ranks["app"],
            "{:?}",
            order.ranks
        );
        refuse_inverted_contract_order(
            &[("db-b", Action::Downgrade), ("app", Action::Downgrade)],
            &order.target_edges,
            &order.installed_edges,
            &order.overlay_edges,
            &order.admits_first,
        )
        .unwrap();
    }

    #[test]
    fn admitting_a_new_contract_while_both_downgrade_is_refused() {
        let installed = BTreeMap::from([
            ("app".into(), test_profile(&[("database", "2.0.0")], &[])),
            ("db".into(), test_profile(&[], &[("database", "2.0.0")])),
        ]);
        let target = BTreeMap::from([
            (
                "app".into(),
                test_profile(&[("database", "1.0.0"), ("queue", "1.0.0")], &[]),
            ),
            (
                "db".into(),
                test_profile(&[], &[("database", "1.0.0"), ("queue", "1.0.0")]),
            ),
        ]);
        let err = contract_plan_order_bound(
            &[("app", Action::Downgrade), ("db", Action::Downgrade)],
            &target,
            &installed,
            &crate::environment_bindings::EnvironmentBindings::default(),
            &crate::environment_bindings::EnvironmentBindings::default(),
            |provider, dependent| provider == "db" && dependent == "app",
            |_, _, contract| contract == "database",
        )
        .map(|_| ())
        .expect_err("refused")
        .to_string();
        assert!(err.contains("intermediate release"), "{err}");
    }

    #[test]
    fn contract_order_keeps_name_order_without_edges() {
        let profiles = BTreeMap::from([
            ("beta".into(), test_profile(&[], &[])),
            ("alpha".into(), test_profile(&[], &[])),
        ]);
        let ranks = contract_plan_order(
            &[("beta", Action::Install), ("alpha", Action::Install)],
            &profiles,
            &profiles,
        )
        .unwrap()
        .ranks;
        assert!(ranks["alpha"] < ranks["beta"], "{ranks:?}");
    }

    #[test]
    fn contract_order_removes_dependent_before_provider() {
        let profiles = BTreeMap::from([
            ("app".into(), test_profile(&[("database", "1.0.0")], &[])),
            ("db".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let ranks = contract_plan_order(
            &[("app", Action::Remove), ("db", Action::Remove)],
            &profiles,
            &profiles,
        )
        .unwrap()
        .ranks;
        assert!(ranks["app"] < ranks["db"], "{ranks:?}");
    }

    #[test]
    fn contract_order_refuses_a_cross_release_cycle() {
        let profiles = BTreeMap::from([
            (
                "app".into(),
                test_profile(&[("database", "1.0.0")], &[("api", "1.0.0")]),
            ),
            (
                "db".into(),
                test_profile(&[("api", "1.0.0")], &[("database", "1.0.0")]),
            ),
        ]);
        let err = contract_plan_order(
            &[("app", Action::Install), ("db", Action::Install)],
            &profiles,
            &profiles,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("plan requirement cycle"), "{err}");
        assert!(err.contains("app"), "{err}");
        assert!(err.contains("db"), "{err}");
        assert!(err.contains("database") || err.contains("api"), "{err}");
    }

    #[test]
    fn contract_order_refuses_mixed_upgrade_and_remove() {
        let profiles = BTreeMap::from([
            ("app".into(), test_profile(&[("database", "1.0.0")], &[])),
            ("db".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let err = contract_plan_order(
            &[("app", Action::Remove), ("db", Action::Upgrade)],
            &profiles,
            &profiles,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("opposite directions"), "{err}");
        assert!(err.contains("database"), "{err}");
    }

    #[test]
    fn contract_order_refuses_mixed_direction_from_installed_edge() {
        let target = BTreeMap::from([
            ("z-app".into(), test_profile(&[], &[])),
            ("a-db".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let installed = BTreeMap::from([
            ("z-app".into(), test_profile(&[("database", "1.0.0")], &[])),
            ("a-db".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let err = contract_plan_order(
            &[("z-app", Action::Downgrade), ("a-db", Action::Upgrade)],
            &target,
            &installed,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("opposite directions"), "{err}");
        assert!(err.contains("database"), "{err}");
    }

    #[test]
    fn contract_order_keeps_name_order_across_forward_and_reverse_without_edges() {
        let profiles = BTreeMap::new();
        let ranks = contract_plan_order(
            &[
                ("a", Action::Upgrade),
                ("b", Action::Upgrade),
                ("z", Action::Downgrade),
            ],
            &profiles,
            &profiles,
        )
        .unwrap()
        .ranks;
        assert!(
            ranks["a"] < ranks["b"] && ranks["b"] < ranks["z"],
            "{ranks:?}"
        );
    }

    #[test]
    fn contract_order_detects_cycle_through_an_unchanged_release() {
        let profiles = BTreeMap::from([
            (
                "app".into(),
                test_profile(&[("database", "1.0.0")], &[("api", "1.0.0")]),
            ),
            (
                "db".into(),
                test_profile(&[("api", "1.0.0")], &[("database", "1.0.0")]),
            ),
        ]);
        let err = contract_plan_order(&[("app", Action::Upgrade)], &profiles, &profiles)
            .unwrap_err()
            .to_string();
        assert!(err.contains("plan requirement cycle"), "{err}");
        assert!(err.contains("app") && err.contains("db"), "{err}");
    }

    #[test]
    fn contract_order_detects_cycle_across_target_and_installed_profiles() {
        let target = BTreeMap::from([(
            "app".into(),
            test_profile(&[("database", "1.0.0")], &[("api", "1.0.0")]),
        )]);
        let installed = BTreeMap::from([(
            "db".into(),
            test_profile(&[("api", "1.0.0")], &[("database", "1.0.0")]),
        )]);
        let err = contract_plan_order(&[("app", Action::Upgrade)], &target, &installed)
            .unwrap_err()
            .to_string();
        assert!(err.contains("plan requirement cycle"), "{err}");
        assert!(err.contains("app") && err.contains("db"), "{err}");
    }

    #[test]
    fn contract_order_allows_upgrade_that_breaks_an_installed_cycle() {
        let target = BTreeMap::from([
            (
                "a".into(),
                test_profile(&[("database", "1.0.0")], &[("api", "1.0.0")]),
            ),
            ("b".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let installed = BTreeMap::from([
            ("a".into(), test_profile(&[], &[("api", "1.0.0")])),
            (
                "b".into(),
                test_profile(&[("api", "1.0.0")], &[("database", "1.0.0")]),
            ),
        ]);
        let ranks = contract_plan_order(
            &[("a", Action::Upgrade), ("b", Action::Upgrade)],
            &target,
            &installed,
        )
        .unwrap()
        .ranks;
        assert!(ranks["b"] < ranks["a"], "{ranks:?}");
    }

    #[test]
    fn contract_order_drops_installed_profile_when_target_has_none() {
        let target = BTreeMap::new();
        let installed = BTreeMap::from([
            (
                "a".into(),
                test_profile(&[("database", "1.0.0")], &[("api", "1.0.0")]),
            ),
            ("b".into(), test_profile(&[], &[])),
        ]);
        let ranks = contract_plan_order(&[("a", Action::Upgrade)], &target, &installed)
            .unwrap()
            .ranks;
        assert!(ranks.contains_key("a"), "{ranks:?}");
    }

    #[test]
    fn contract_order_refuses_remove_that_unsatisfies_a_remaining_dependent() {
        let target = BTreeMap::from([(
            "a".into(),
            test_profile(&[("database", "1.0.0")], &[("api", "1.0.0")]),
        )]);
        let installed = BTreeMap::from([
            (
                "a".into(),
                test_profile(&[("database", "1.0.0")], &[("api", "1.0.0")]),
            ),
            (
                "b".into(),
                test_profile(&[("api", "1.0.0")], &[("database", "1.0.0")]),
            ),
        ]);
        let err = contract_plan_order(&[("a", Action::Remove)], &target, &installed)
            .unwrap_err()
            .to_string();
        assert!(err.contains("installed dependent b"), "{err}");
        assert!(err.contains("api"), "{err}");
    }

    #[test]
    fn contract_order_refuses_upgrade_that_drops_a_required_contract() {
        let target = BTreeMap::from([("db".into(), test_profile(&[], &[]))]);
        let installed = BTreeMap::from([
            ("app".into(), test_profile(&[("database", "1.0.0")], &[])),
            ("db".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let err = contract_plan_order(&[("db", Action::Upgrade)], &target, &installed)
            .unwrap_err()
            .to_string();
        assert!(err.contains("installed dependent app"), "{err}");
        assert!(err.contains("database"), "{err}");
    }

    #[test]
    fn contract_order_allows_rerender_restart_with_optional_provider_remove() {
        let installed = BTreeMap::from([
            (
                "app".into(),
                test_profile_optional(&[("database", "1.0.0")]),
            ),
            ("db".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let ranks = contract_plan_order(
            &[("db", Action::Remove), ("app", Action::Restart)],
            &BTreeMap::new(),
            &installed,
        )
        .unwrap()
        .ranks;
        assert!(ranks["db"] < ranks["app"], "{ranks:?}");
    }

    #[test]
    fn contract_order_orders_provider_install_before_dependent_rerender() {
        let target = BTreeMap::from([("db".into(), test_profile(&[], &[("database", "1.0.0")]))]);
        let installed = BTreeMap::from([(
            "app".into(),
            test_profile_optional(&[("database", "1.0.0")]),
        )]);
        let ranks = contract_plan_order(
            &[("db", Action::Install), ("app", Action::Restart)],
            &target,
            &installed,
        )
        .unwrap()
        .ranks;
        assert!(ranks["db"] < ranks["app"], "{ranks:?}");
    }

    #[test]
    fn contract_order_allows_remove_when_another_provider_still_satisfies() {
        let installed = BTreeMap::from([
            ("app".into(), test_profile(&[("database", "1.0.0")], &[])),
            ("db".into(), test_profile(&[], &[("database", "1.0.0")])),
            ("db2".into(), test_profile(&[], &[("database", "1.1.0")])),
        ]);
        let ranks = contract_plan_order(&[("db", Action::Remove)], &BTreeMap::new(), &installed)
            .unwrap()
            .ranks;
        assert!(ranks.contains_key("db"), "{ranks:?}");
    }

    #[test]
    fn contract_order_reverse_uses_installed_edges_when_target_drops_them() {
        let target = BTreeMap::from([
            ("z-app".into(), test_profile(&[], &[])),
            ("a-db".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let installed = BTreeMap::from([
            ("z-app".into(), test_profile(&[("database", "1.0.0")], &[])),
            ("a-db".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let ranks = contract_plan_order(
            &[("z-app", Action::Downgrade), ("a-db", Action::Downgrade)],
            &target,
            &installed,
        )
        .unwrap()
        .ranks;
        assert!(ranks["z-app"] < ranks["a-db"], "{ranks:?}");
    }

    #[test]
    fn model_and_routing_rank_by_direction() {
        use crate::manifest::ProductKind::{ModelRuntime, RoutingConfig};
        let rank = model_routing_rollout_rank;
        assert!(rank(ModelRuntime, Action::Upgrade) < rank(RoutingConfig, Action::Upgrade));
        assert!(rank(RoutingConfig, Action::Remove) < rank(ModelRuntime, Action::Remove));
    }

    #[test]
    fn only_a_restart_keeps_the_profile_a_target_lacks() {
        let installed = BTreeMap::from([("app".to_string(), test_profile(&[], &[]))]);
        let kept = |action| overlay_profiles(&installed, &BTreeMap::new(), &[("app", action)]);
        assert_eq!(kept(Action::Restart).len(), 1);
        assert_eq!(kept(Action::Upgrade).len(), 0);
        assert_eq!(kept(Action::Remove).len(), 0);
    }

    /// One side forward and one side reverse has no required order here.
    #[test]
    fn mixed_directions_are_not_an_inverted_order() {
        let edges = vec![("db".to_string(), "app".to_string(), "database".to_string())];
        for (first, second) in [
            (Action::Remove, Action::Upgrade),
            (Action::Upgrade, Action::Remove),
        ] {
            for ordered in [
                [("app", first), ("db", second)],
                [("db", first), ("app", second)],
            ] {
                refuse_inverted_contract_order(&ordered, &edges, &edges, &[], &BTreeSet::new())
                    .unwrap();
            }
        }
    }

    /// The running dependent used the provider; its target no longer does.
    #[test]
    fn a_restart_beside_a_step_back_follows_the_installed_contract() {
        let installed = |app: &str, db: &str| {
            BTreeMap::from([
                (app.into(), test_profile(&[("database", "1.0.0")], &[])),
                (db.into(), test_profile(&[], &[("database", "1.0.0")])),
            ])
        };
        let ranks = |app: (&str, Action), db: (&str, Action)| {
            let target = BTreeMap::from([
                (app.0.into(), test_profile(&[], &[])),
                (db.0.into(), test_profile(&[], &[("database", "1.0.0")])),
            ]);
            contract_plan_order(&[app, db], &target, &installed(app.0, db.0))
                .unwrap()
                .ranks
        };
        let back = ranks(("z-app", Action::Downgrade), ("a-db", Action::Restart));
        assert!(back["z-app"] < back["a-db"], "{back:?}");
        let lost = ranks(("a-app", Action::Restart), ("z-db", Action::Downgrade));
        assert!(lost["z-db"] < lost["a-app"], "{lost:?}");
        let forward = ranks(("a-app", Action::Restart), ("z-db", Action::Upgrade));
        assert!(forward["z-db"] < forward["a-app"], "{forward:?}");
        // Neither side goes back, so name order stays.
        let name = ranks(("z-app", Action::Upgrade), ("a-db", Action::Restart));
        assert!(name["a-db"] < name["z-app"], "{name:?}");

        // The same holds while the target still has the contract.
        let both = installed("z-app", "a-db");
        let pending = [("z-app", Action::Downgrade), ("a-db", Action::Restart)];
        let back = contract_plan_order(&pending, &both, &both).unwrap().ranks;
        assert!(back["z-app"] < back["a-db"], "{back:?}");
    }

    #[test]
    fn a_restarted_provider_precedes_a_dependent_it_already_admits() {
        let target = BTreeMap::from([(
            "app".to_string(),
            test_profile(&[("database", "1.0.0")], &[]),
        )]);
        let installed = BTreeMap::from([(
            "db".to_string(),
            test_profile(&[], &[("database", "1.0.0")]),
        )]);
        let ranks = contract_plan_order_bound(
            &[("app", Action::Install), ("db", Action::Restart)],
            &target,
            &installed,
            &crate::environment_bindings::EnvironmentBindings::default(),
            &crate::environment_bindings::EnvironmentBindings::default(),
            |_, _| false,
            |_, _, _| true,
        )
        .unwrap()
        .ranks;
        assert!(ranks["db"] < ranks["app"], "{ranks:?}");
    }

    #[test]
    fn a_caller_never_runs_before_the_provider_that_admits_it() {
        let admits = BTreeSet::from([("db".to_string(), "app".to_string())]);
        let check = |ordered: &[(&str, Action)]| {
            refuse_inverted_contract_order(ordered, &[], &[], &[], &admits)
        };
        check(&[("db", Action::Upgrade), ("app", Action::Install)]).unwrap();
        let err = check(&[("app", Action::Install), ("db", Action::Upgrade)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("db must admit app"), "{err}");
    }

    #[test]
    fn adopt_needs_a_product_and_a_version() {
        assert_eq!(parse_adopt_release("api@1.0.0").unwrap(), ("api", "1.0.0"));
        for release in ["api", "api@", "@1.0.0"] {
            let error = parse_adopt_release(release).unwrap_err().to_string();
            assert!(error.contains("requires product@version"), "{error}");
        }
    }

    /// An embedded planner with an environment `local`.
    async fn planner() -> (std::path::PathBuf, Ctx) {
        let root = std::env::temp_dir().join(format!("tenkai-planner-{}", uuid::Uuid::new_v4()));
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        (root, ctx)
    }

    /// Publish `product`@`version` with `rest` after its `[product]` fields.
    async fn publish_release(
        ctx: &mut Ctx,
        root: &std::path::Path,
        product: &str,
        version: &str,
        rest: &str,
    ) {
        let dir = root.join(format!("{product}-{version}"));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join("tenkai.toml");
        std::fs::write(
            &manifest,
            format!("[product]\nname = \"{product}\"\nversion = \"{version}\"\n{rest}"),
        )
        .unwrap();
        let options = crate::catalog::PublishOptions {
            allow_unsigned_development: true,
            ..Default::default()
        };
        crate::catalog::publish(ctx, &manifest, &options)
            .await
            .unwrap();
    }

    async fn set_property(ctx: &mut Ctx, name: &str, value: &str) {
        let mut env = crate::environment::environment(ctx, "local").await.unwrap();
        env.properties.insert(name.into(), value.into());
        ctx.put(env).await.unwrap();
    }

    const SHELL: &str = "[deploy]\ninstall = \"true\"\n";

    /// Record `api`@1.0.0 as deployed to the instance `api` and to `blue`.
    async fn deployed_twice(ctx: &mut Ctx, root: &std::path::Path) {
        publish_release(ctx, root, "api", "1.0.0", SHELL).await;
        for instance in ["api", "blue"] {
            set_property(ctx, &format!("deployed.{instance}"), "1.0.0").await;
            let release = release_id("api", "1.0.0");
            set_property(ctx, &format!("deployed_release.{instance}"), &release).await;
        }
    }

    #[tokio::test]
    async fn a_step_names_its_instance_only_when_it_is_not_the_product() {
        let (root, mut ctx) = planner().await;
        deployed_twice(&mut ctx, &root).await;
        for (instance, named) in [("api", ""), ("blue", "blue")] {
            let step = restart_step(&mut ctx, "local", instance).await.unwrap();
            assert_eq!(
                (step.product.as_str(), step.instance.as_str()),
                ("api", named)
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_rollback_names_its_instance_only_when_it_is_not_the_product() {
        let (root, mut ctx) = planner().await;
        deployed_twice(&mut ctx, &root).await;
        publish_release(&mut ctx, &root, "api", "0.9.0", SHELL).await;
        for (instance, named) in [("api", ""), ("blue", "blue")] {
            set_property(&mut ctx, &format!("deployed_prev.{instance}"), "0.9.0").await;
            let step = rollback_step(&mut ctx, "local", instance).await.unwrap();
            assert_eq!(
                (step.product.as_str(), step.instance.as_str()),
                ("api", named)
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn an_adoption_names_its_instance_only_when_it_is_not_the_product() {
        use crate::software_executor::{
            FakeSoftwareExecutor, SoftwareExecutorKind, SoftwareExecutors,
        };
        let (root, mut ctx) = planner().await;
        let deploy = "[deploy]\ninstall = \"true\"\nexecutor = \"kubernetes-inprocess\"\ninstances = \"many\"\n";
        publish_release(&mut ctx, &root, "api", "1.0.0", deploy).await;
        follow(&mut ctx, "api", "1.0.0").await;
        crate::environment::subscribe_instance(&mut ctx, "local", "api", "stable", Some("blue"))
            .await
            .unwrap();
        let object = serde_json::json!({"replicas": 1});
        let fake = FakeSoftwareExecutor::new();
        fake.set_object("Deployment", "api", object.clone(), Some(object));
        let executors = SoftwareExecutors::default().with_adapter(
            SoftwareExecutorKind::KubernetesInProcess,
            std::sync::Arc::new(fake),
        );
        for (instance, named) in [("api", ""), ("blue", "blue")] {
            let step = adopt_step(&mut ctx, "local", "api@1.0.0", Some(instance), &executors)
                .await
                .unwrap();
            assert_eq!(step.instance, named);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_deployed_instance_is_not_adopted_and_observed_nothing_without_evidence() {
        let (root, mut ctx) = planner().await;
        deployed_twice(&mut ctx, &root).await;
        let actor = crate::auth_context::test_management_context("adopt");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let executors = crate::software_executor::SoftwareExecutors::default();
        for adopted in ["api@1.0.0", "api@1.1.0"] {
            let error = adopt_step(&mut ctx, "local", adopted, None, &executors)
                .await
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("already recorded as deployed at 1.0.0"),
                "{error}"
            );
        }

        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let observed = observed_for(&mut ctx, "local", &env, "api").await.unwrap();
        assert_eq!(observed, BTreeMap::new());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_rollback_that_breaks_a_running_dependent_is_refused() {
        let (root, mut ctx) = planner().await;
        for (product, version, contract) in [
            ("db", "1.0.0", "provides]\ndatabase = \"1.0.0\""),
            ("db", "2.0.0", "provides]\ndatabase = \"2.0.0\""),
            ("app", "1.0.0", "requires]\ndatabase = \"2.0.0\""),
        ] {
            let pin = "a".repeat(40);
            let rest = format!(
                "{SHELL}[compatibility]\nversion = 1\nmax_evidence_age_ms = 60000\n[compatibility.components.main.pin]\nkind = \"revision\"\nvalue = \"{pin}\"\n[compatibility.components.main.{contract}\n"
            );
            publish_release(&mut ctx, &root, product, version, &rest).await;
        }
        set_property(&mut ctx, "deployed.app", "1.0.0").await;
        set_property(&mut ctx, "deployed.db", "2.0.0").await;
        set_property(&mut ctx, "deployed_prev.db", "1.0.0").await;
        let error = rollback_step(&mut ctx, "local", "db")
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("installed dependent app"), "{error}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn sealed_values_are_rewrapped_or_reported_as_unopenable() {
        let (root, mut ctx) = planner().await;
        deployed_twice(&mut ctx, &root).await;
        for instance in ["api", "blue"] {
            // No wrap is left, so no recipient can open the value.
            let records = serde_json::json!({"db/password": {
                "sealed": {"format_version": 1, "ciphertext": "AA==", "wraps": []},
                "digest": "sha256:value", "set_by": "operator", "set_at": 1,
            }});
            set_property(
                &mut ctx,
                &format!("sealed.{instance}"),
                &records.to_string(),
            )
            .await;
        }

        let step = restart_step(&mut ctx, "local", "blue").await.unwrap();
        assert_eq!(
            unopenable_sealed_warnings(&mut ctx, "local", &[step])
                .await
                .unwrap(),
            ["sealed blue db/password has no recipient key that can open it; set it again"]
        );

        let wrap = |key: &str, digest: &str| {
            serde_json::from_value::<crate::sealed_secret::RecipientWrap>(serde_json::json!({
                "secret": "db", "key": key, "digest": digest,
                "wrap": {"fingerprint": "f", "encapsulated_key": "", "wrapped_key": ""},
            }))
            .unwrap()
        };
        let current = wrap("password", "sha256:value");
        let recovered = BTreeMap::from([(
            "blue".to_string(),
            vec![
                wrap("password", "sha256:older"),
                wrap("other", "sha256:value"),
                current.clone(),
            ],
        )]);
        let recipient = format!("sha256:{}", "b".repeat(64));
        let (steps, undeployed) = rewrap_steps(&mut ctx, "local", &recipient, &recovered)
            .await
            .unwrap();
        assert!(undeployed.is_empty(), "{undeployed:?}");
        let found: Vec<_> = steps
            .iter()
            .map(|step| {
                let rewrap = step.rewrap.as_ref().unwrap();
                (step.instance.as_str(), rewrap.recovered.as_slice())
            })
            .collect();
        assert_eq!(found, [("", &[][..]), ("blue", &[current][..])]);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_reboot_needs_a_window_as_long_as_its_boot_deadline() {
        use chrono::Datelike as _;
        let (root, mut ctx) = planner().await;
        deployed_twice(&mut ctx, &root).await;
        let step = restart_step(&mut ctx, "local", "api").await.unwrap();
        require_boot_fits_window(&mut ctx, "local", &step, 7_200)
            .await
            .unwrap();
        // The only window opens for an hour, days from now.
        let day = (chrono::Utc::now() + chrono::Duration::days(4))
            .weekday()
            .number_from_monday();
        let window =
            crate::maintenance::Window::new("weekly", "UTC", vec![day], "12:00", 60).unwrap();
        crate::maintenance::set(&mut ctx, "local", window)
            .await
            .unwrap();
        require_boot_fits_window(&mut ctx, "local", &step, 3_600)
            .await
            .unwrap();
        let error = require_boot_fits_window(&mut ctx, "local", &step, 3_601)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("is 3600s"), "{error}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn every_release_of_a_plan_needs_an_installed_executor_and_engine() {
        use crate::software_executor::{
            FakeSoftwareExecutor, SoftwareExecutorKind as Kind, SoftwareExecutors,
        };
        let (root, mut ctx) = planner().await;
        deployed_twice(&mut ctx, &root).await;
        let template = restart_step(&mut ctx, "local", "api").await.unwrap();
        let step = |product: &str| Step {
            release_id: release_id(product, "1.0.0"),
            product: product.into(),
            action: Action::Install,
            ..template.clone()
        };
        let executors = SoftwareExecutors::default().with_adapter(
            Kind::Docker,
            std::sync::Arc::new(FakeSoftwareExecutor::new()),
        );
        for (product, executor) in [("web", "docker"), ("job", "kubernetes-inprocess")] {
            let rest = format!("{SHELL}executor = \"{executor}\"\n");
            publish_release(&mut ctx, &root, product, "1.0.0", &rest).await;
        }
        refuse_unsupported_executors(&mut ctx, &executors, "local", &[step("web"), step("web")])
            .await
            .unwrap();
        let error = refuse_unsupported_executors(
            &mut ctx,
            &executors,
            "local",
            &[step("web"), step("job")],
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("job@1.0.0"), "{error}");

        for (product, engine) in [("small", "llama.cpp"), ("large", "warp-drive")] {
            let dir = root.join(product);
            std::fs::create_dir_all(&dir).unwrap();
            write_model_runtime_manifest(&dir, "1.0.0", 1, "q4");
            let raw = std::fs::read_to_string(dir.join("tenkai.toml")).unwrap();
            let raw = raw
                .replace("qwen-coder", product)
                .replace("engine = \"llama.cpp\"", &format!("engine = \"{engine}\""));
            let rest = raw.split_once("version = \"1.0.0\"\n").unwrap().1;
            publish_release(&mut ctx, &root, product, "1.0.0", rest).await;
        }
        let error = refuse_unsupported_engines(
            &mut ctx,
            &executors,
            "local",
            &[step("small"), step("large")],
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("large@1.0.0"), "{error}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_product_keeps_its_executor_across_an_upgrade() {
        use crate::software_executor::SoftwareExecutors;
        let (root, mut ctx) = planner().await;
        deployed_twice(&mut ctx, &root).await;
        let docker = format!("{SHELL}executor = \"docker\"\n");
        publish_release(&mut ctx, &root, "api", "2.0.0", &docker).await;
        publish_release(&mut ctx, &root, "api", "3.0.0", SHELL).await;
        let restart = restart_step(&mut ctx, "local", "api").await.unwrap();
        let upgrade = |version: &str| Step {
            release_id: release_id("api", version),
            action: Action::Upgrade,
            to: version.into(),
            ..restart.clone()
        };
        let executors = SoftwareExecutors::default();
        for step in [&restart, &upgrade("3.0.0")] {
            require_same_executor(&mut ctx, &executors, step)
                .await
                .unwrap();
        }
        let error = require_same_executor(&mut ctx, &executors, &upgrade("2.0.0"))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("a product keeps one executor"), "{error}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_plan_shows_the_preset_of_each_product_once() {
        let (root, mut ctx) = planner().await;
        let preset = format!(
            "{SHELL}[config.overlay.replicas]\ntype = \"integer\"\n[config.presets.large]\nreplicas = \"5\"\n"
        );
        for product in ["api", "web", "plain"] {
            publish_release(&mut ctx, &root, product, "1.0.0", &preset).await;
            set_property(&mut ctx, &format!("deployed.{product}"), "1.0.0").await;
        }
        for product in ["api", "web"] {
            set_property(&mut ctx, &format!("preset.{product}"), "large").await;
        }
        let mut steps = Vec::new();
        for product in ["api", "api", "plain", "web"] {
            steps.push(restart_step(&mut ctx, "local", product).await.unwrap());
        }
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let views = config_presets(&mut ctx, &env, &steps).await.unwrap();
        let products: Vec<_> = views.iter().map(|view| view.product.as_str()).collect();
        assert_eq!(products, ["api", "web"]);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Point `stable` at `product`@`version` and subscribe `local` to it.
    async fn follow(ctx: &mut Ctx, product: &str, version: &str) {
        let actor = crate::auth_context::test_management_context("follow");
        crate::catalog::promote(ctx, &actor, &format!("{product}@{version}"), "stable")
            .await
            .unwrap();
        subscribe(ctx, "local", product, "stable").await.unwrap();
    }

    fn step_order(plan: &Plan) -> Vec<(&str, Action)> {
        plan.steps
            .iter()
            .map(|step| (step.instance_name(), step.action))
            .collect()
    }

    #[tokio::test]
    async fn the_runtime_agent_goes_last_and_a_restart_keeps_its_place() {
        let (root, mut ctx) = planner().await;
        let agent = crate::runtime_self_upgrade::SELF_PRODUCT;
        for product in ["api", "web", agent] {
            publish_release(&mut ctx, &root, product, "1.0.0", SHELL).await;
            follow(&mut ctx, product, "1.0.0").await;
        }
        let removable = format!("{SHELL}uninstall = \"true\"\n");
        publish_release(&mut ctx, &root, "old", "1.0.0", &removable).await;
        for product in ["api", "old"] {
            crate::environment::reconcile_deployment(&mut ctx, "local", product, Some("1.0.0"))
                .await
                .unwrap();
        }
        set_environment_overlay(&mut ctx, "local", "api", "region", "eu")
            .await
            .unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(
            step_order(&plan),
            [
                ("api", Action::Restart),
                ("web", Action::Install),
                ("old", Action::Remove),
                (agent, Action::Install),
            ]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_dependent_restarts_after_it_lost_an_optional_provider() {
        let (root, mut ctx) = planner().await;
        for (product, contract) in [
            (
                "app",
                "requires]\ndatabase = { minimum = \"1.0.0\", optional = true }",
            ),
            ("db", "provides]\ndatabase = \"1.0.0\""),
        ] {
            let pin = "a".repeat(40);
            let rest = format!(
                "{SHELL}uninstall = \"true\"\n[compatibility]\nversion = 2\nmax_evidence_age_ms = 60000\n[compatibility.components.{product}.pin]\nkind = \"revision\"\nvalue = \"{pin}\"\n[compatibility.components.{product}.{contract}\n"
            );
            publish_release(&mut ctx, &root, product, "1.0.0", &rest).await;
            let raw = format!("[product]\nname = \"{product}\"\nversion = \"1.0.0\"\n{rest}");
            let database = BTreeMap::from([("database".into(), "1.0.0".into())]);
            let (requires, provides) = if product == "app" {
                (database, BTreeMap::new())
            } else {
                (BTreeMap::new(), database)
            };
            let digest = crate::manifest::digest(&raw);
            let evidence =
                compat_evidence(digest, product, &pin, requires, provides, BTreeMap::new());
            crate::software_compatibility::record_evidence(&mut ctx, "local", evidence)
                .await
                .unwrap();
            crate::environment::reconcile_deployment(&mut ctx, "local", product, Some("1.0.0"))
                .await
                .unwrap();
        }
        follow(&mut ctx, "app", "1.0.0").await;
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(
            step_order(&plan),
            [("db", Action::Remove), ("app", Action::Restart)]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_pace_holds_only_upgrades_on_its_own_channel() {
        let (root, mut ctx) = planner().await;
        for product in ["api", "lib", "web"] {
            for version in ["1.0.0", "1.1.0"] {
                publish_release(&mut ctx, &root, product, version, SHELL).await;
            }
            follow(&mut ctx, product, "1.0.0").await;
        }
        for product in ["api", "lib"] {
            crate::environment::reconcile_deployment(&mut ctx, "local", product, Some("1.0.0"))
                .await
                .unwrap();
        }
        for product in ["api", "web"] {
            crate::upgrade_pace::configure(&mut ctx, product, "stable", Some(10_800_000))
                .await
                .unwrap();
        }
        let actor = crate::auth_context::test_management_context("pace");
        for product in ["api", "lib", "web"] {
            crate::catalog::promote(&mut ctx, &actor, &format!("{product}@1.1.0"), "stable")
                .await
                .unwrap();
        }
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(
            step_order(&plan),
            [("lib", Action::Upgrade), ("web", Action::Install)]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn observed_drift_is_stored_and_an_unknown_instance_is_not_stopped() {
        let (root, mut ctx) = planner().await;
        deployed_twice(&mut ctx, &root).await;
        let mut observed = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        observed
            .properties
            .insert("spec_drift.api".into(), "seen".into());
        persist_spec_drift(
            &mut ctx,
            "local",
            &observed,
            &BTreeSet::from(["api".into()]),
        )
        .await
        .unwrap();
        let stored = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(stored.properties["spec_drift.api"], "seen");

        for (health, stoppable) in [("healthy", true), ("unknown", false)] {
            set_property(&mut ctx, "deployment_health.api", health).await;
            let step = stop_step(&mut ctx, "local", "api", "maintenance").await;
            assert_eq!(step.is_ok(), stoppable, "{health}: {step:?}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_restore_accepts_the_provider_an_earlier_step_installed() {
        let (root, mut ctx) = planner().await;
        let pin = "a".repeat(40);
        let database = BTreeMap::from([("database".to_string(), "1.0.0".to_string())]);
        for (product, contract) in [
            (
                "app",
                "requires]\ndatabase = { minimum = \"1.0.0\", optional = true }",
            ),
            ("db", "provides]\ndatabase = \"1.0.0\""),
        ] {
            for version in ["1.0.0", "1.1.0"] {
                let rest = format!(
                    "{SHELL}[deploy.identity]\ncertificate = \"both\"\nreload = \"restart\"\n[compatibility]\nversion = 2\nmax_evidence_age_ms = 60000\n[compatibility.components.{product}.pin]\nkind = \"revision\"\nvalue = \"{pin}\"\n[compatibility.components.{product}.{contract}\n"
                );
                publish_release(&mut ctx, &root, product, version, &rest).await;
                let raw =
                    format!("[product]\nname = \"{product}\"\nversion = \"{version}\"\n{rest}");
                let (requires, provides) = if product == "app" {
                    (database.clone(), BTreeMap::new())
                } else {
                    (BTreeMap::new(), database.clone())
                };
                let digest = crate::manifest::digest(&raw);
                let evidence =
                    compat_evidence(digest, product, &pin, requires, provides, BTreeMap::new());
                crate::software_compatibility::record_evidence(&mut ctx, "local", evidence)
                    .await
                    .unwrap();
            }
        }
        let sealing = root.join("sealing");
        std::fs::create_dir_all(&sealing).unwrap();
        let key = crate::sealing_key::SealingKey::open_or_generate(&sealing).unwrap();
        let now = crate::now_millis() / 1000;
        let issuer = crate::identity_issuer::generate("local", 1, key.public(), now).unwrap();
        let issuer = serde_json::to_string(&issuer).unwrap();
        set_property(&mut ctx, "identity_issuer", &issuer).await;
        crate::environment::reconcile_deployment(&mut ctx, "local", "app", Some("1.0.0"))
            .await
            .unwrap();
        for product in ["db", "app"] {
            follow(&mut ctx, product, "1.1.0").await;
        }
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(
            step_order(&plan),
            [("db", Action::Install), ("app", Action::Upgrade)]
        );
        let restore = plan.steps[1].restore_identity.as_ref().unwrap();
        assert_eq!(
            restore.peers.servers,
            BTreeMap::from([(
                "database".to_string(),
                crate::workload_identity::uri("local", "db")
            )])
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn reconcile_observes_each_instance_and_restarts_an_absent_one() {
        use crate::software_executor::{
            SoftwareApplyRequest, SoftwareExecutor, SoftwareExecutorKind, SoftwareExecutors,
            SoftwareObserveStatus,
        };
        /// A target where only the instance `blue` still runs.
        struct OnlyBlue;
        impl SoftwareExecutor for OnlyBlue {
            fn apply(&self, _: &SoftwareApplyRequest) -> Result<()> {
                Ok(())
            }
            fn remove(&self, _: &SoftwareApplyRequest) -> Result<()> {
                Ok(())
            }
            fn observe(&self, request: &SoftwareApplyRequest) -> Result<SoftwareObserveStatus> {
                Ok(match request.instance.as_str() {
                    "blue" => SoftwareObserveStatus::Present,
                    "" => SoftwareObserveStatus::Absent,
                    other => bail!("unexpected instance {other}"),
                })
            }
            fn observe_spec_drift(
                &self,
                request: &SoftwareApplyRequest,
            ) -> Result<crate::spec_drift::SpecDriftView> {
                Ok(crate::spec_drift::SpecDriftView {
                    status: format!("seen {}", request.instance_name()),
                    objects: Vec::new(),
                })
            }
        }
        let (root, mut ctx) = planner().await;
        let deploy = "[deploy]\ninstall = \"true\"\nexecutor = \"kubernetes-inprocess\"\ninstances = \"many\"\n";
        publish_release(&mut ctx, &root, "api", "1.0.0", deploy).await;
        follow(&mut ctx, "api", "1.0.0").await;
        crate::environment::subscribe_instance(&mut ctx, "local", "api", "stable", Some("blue"))
            .await
            .unwrap();
        for instance in ["api", "blue"] {
            set_property(&mut ctx, &format!("deployed.{instance}"), "1.0.0").await;
            let release = release_id("api", "1.0.0");
            set_property(&mut ctx, &format!("deployed_release.{instance}"), &release).await;
        }
        let executors = SoftwareExecutors::default().with_adapter(
            SoftwareExecutorKind::KubernetesInProcess,
            std::sync::Arc::new(OnlyBlue),
        );
        let policy = ConvergencePolicy::reconcile();
        let (inputs, steps, _) =
            compute_snapshot_with_policy(&mut ctx, "local", policy, &executors, None)
                .await
                .unwrap();
        let restarted: Vec<_> = steps.iter().map(|step| step.instance_name()).collect();
        assert_eq!(restarted, ["api"]);
        let mut named: Vec<_> = inputs.iter().map(|input| input.instance.as_str()).collect();
        named.sort_unstable();
        assert_eq!(named, ["", "blue"]);
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        for instance in ["api", "blue"] {
            let drift = &env.properties[&format!("spec_drift.{instance}")];
            assert!(drift.contains(&format!("seen {instance}")), "{drift}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_software_release_held_for_a_contract_does_not_hold_routing() {
        let (root, mut ctx) = planner().await;
        let raw = publish_compat_release(
            &mut ctx,
            &root,
            "app",
            "[compatibility.components.app.requires]\ndatabase = \"1.0.0\"\n",
        )
        .await;
        let evidence = compat_evidence(
            crate::manifest::digest(&raw),
            "app",
            &"a".repeat(40),
            BTreeMap::from([("database".into(), "1.0.0".into())]),
            BTreeMap::new(),
            BTreeMap::from([("database".into(), "0.9.0".into())]),
        );
        crate::software_compatibility::record_evidence(&mut ctx, "local", evidence)
            .await
            .unwrap();
        let routing_dir = root.join("routes-1.0.0");
        std::fs::create_dir_all(&routing_dir).unwrap();
        std::fs::write(
            routing_dir.join("routing.json"),
            include_str!("../../examples/routing-local/routing.json"),
        )
        .unwrap();
        let routing = "kind = \"routing_config\"\n[routing]\nconfig = \"routing.json\"\nallowed_providers = [\"local\"]\n";
        publish_release(&mut ctx, &root, "routes", "1.0.0", routing).await;
        for product in ["app", "routes"] {
            follow(&mut ctx, product, "1.0.0").await;
        }
        let plan = create_for_reconcile(&mut ctx, "local").await.unwrap();
        assert_eq!(step_order(&plan), [("routes", Action::Install)]);

        set_property(&mut ctx, "deployed.app", "1.0.0").await;
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let observed = observed_for(&mut ctx, "local", &env, "app").await.unwrap();
        assert_eq!(
            observed,
            BTreeMap::from([("database".into(), "0.9.0".into())])
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_retry_plans_only_the_held_release() {
        let (root, mut ctx) = planner().await;
        for product in ["api", "web"] {
            publish_release(&mut ctx, &root, product, "1.0.0", SHELL).await;
            follow(&mut ctx, product, "1.0.0").await;
        }
        let held = release_id("api", "1.0.0");
        create_for_held_target(&mut ctx, "local", "api", &held)
            .await
            .unwrap();
        for (product, release) in [("web", held), ("api", release_id("api", "2.0.0"))] {
            let error = create_for_held_target(&mut ctx, "local", product, &release)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("did not include held"), "{error}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_steps_of_the_plan_are_ranked_and_a_rerender_follows_its_provider() {
        let ranks = name_ordered_ranks(&BTreeSet::from(["app"]), &[("db", "app")]);
        assert_eq!(ranks, BTreeMap::from([("app".to_string(), 0)]));

        let overlay = [("db".to_string(), "app".to_string(), "database".to_string())];
        let check = |ordered: &[(&str, Action)]| {
            refuse_inverted_contract_order(ordered, &[], &[], &overlay, &BTreeSet::new())
        };
        check(&[("db", Action::Install), ("app", Action::Restart)]).unwrap();
        let error = check(&[("app", Action::Restart), ("db", Action::Install)])
            .unwrap_err()
            .to_string();
        assert!(error.contains("re-render"), "{error}");
    }

    #[tokio::test]
    async fn namespaces_are_created_before_the_releases_and_deleted_after_them() {
        use crate::cluster_namespace::{APPLIED_PROPERTY, DECLARED_PROPERTY, DELETES_PROPERTY};
        let (root, mut ctx) = planner().await;
        publish_release(&mut ctx, &root, "api", "1.0.0", SHELL).await;
        follow(&mut ctx, "api", "1.0.0").await;
        set_property(&mut ctx, DECLARED_PROPERTY, "{\"new\": {}}").await;
        set_property(&mut ctx, APPLIED_PROPERTY, "{\"gone\": {}}").await;
        set_property(&mut ctx, DELETES_PROPERTY, "[\"gone\"]").await;
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        let actions: Vec<_> = plan.steps.iter().map(|step| step.action).collect();
        assert_eq!(
            actions,
            [
                Action::CreateClusterNamespace,
                Action::Install,
                Action::DeleteClusterNamespace
            ]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_provider_keeps_a_caller_that_has_not_moved() {
        let uri = |instance: &str| crate::workload_identity::uri("local", instance);
        let mut env = crate::pb::record::Object::default();
        let mut grant = |instance: &str, servers: &[(&str, &str)], callers: &[&str]| {
            let peers = crate::workload_identity::Peers {
                servers: servers
                    .iter()
                    .map(|(contract, provider)| (contract.to_string(), uri(provider)))
                    .collect(),
                clients: BTreeMap::from([(
                    "database".to_string(),
                    callers.iter().map(|caller| uri(caller)).collect(),
                )]),
            };
            env.properties.insert(
                format!(
                    "{}{instance}",
                    crate::dependency_document::APPLIED_PEERS_PREFIX
                ),
                serde_json::to_string(&peers).unwrap(),
            );
        };
        grant("db", &[], &["moved", "stepping", "still"]);
        grant("moved", &[("database", "db-b")], &[]);
        grant("still", &[("database", "db")], &[]);
        let mut graph = BTreeMap::new();
        assert!(retain_unmoved_callers(
            "local",
            &env,
            &BTreeSet::from(["stepping"]),
            &mut graph
        ));
        assert_eq!(
            graph["db"].clients["database"],
            BTreeSet::from([uri("stepping"), uri("still")])
        );
    }

    #[test]
    fn a_provider_never_goes_down_before_its_dependent() {
        let edges = vec![("db".to_string(), "app".to_string(), "database".to_string())];
        let check = |ordered: &[(&str, Action)]| {
            refuse_inverted_contract_order(ordered, &[], &edges, &[], &BTreeSet::new())
        };
        check(&[("app", Action::Remove), ("db", Action::Remove)]).unwrap();
        let err = check(&[("db", Action::Remove), ("app", Action::Remove)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("app must precede db"), "{err}");
    }

    #[test]
    fn only_a_binding_to_an_offering_instance_is_a_contract_edge() {
        let profiles = BTreeMap::from([
            ("app".into(), test_profile(&[("database", "1.0.0")], &[])),
            ("cache".into(), test_profile(&[], &[])),
            ("db".into(), test_profile(&[], &[("database", "1.0.0")])),
        ]);
        let edges = |bound: &str| {
            let mut bindings = crate::environment_bindings::EnvironmentBindings::default();
            bindings.insert("app", "database", bound);
            cross_release_contract_edges(&profiles, &bindings)
        };
        assert_eq!(
            edges("db"),
            [("db".into(), "app".into(), "database".into())]
        );
        for bound in [crate::environment_bindings::OBSERVED_INSTANCE, "cache"] {
            assert_eq!(edges(bound), [], "{bound}");
        }
    }

    #[test]
    fn a_dirty_host_starts_from_the_deployed_side() {
        let side = |version: &str| serde_json::json!({"version": version, "manifest_digest": "0"});
        let record = serde_json::from_value(serde_json::json!({
            "schema": "", "environment": "prod", "product": "os", "generation": 2,
            "state": "dirty", "from": side("1.0.0"), "to": side("2.0.0"),
        }))
        .unwrap();
        for (deployed, source) in [
            (Some("2.0.0"), "2.0.0"),
            (Some("1.0.0"), "1.0.0"),
            (Some("3.0.0"), "1.0.0"),
            (None, "1.0.0"),
        ] {
            assert_eq!(host_source(&record, deployed).as_deref(), Some(source));
        }
    }

    #[test]
    fn contract_order_refuses_when_agent_last_inverts_a_provider_edge() {
        let agent = crate::runtime_self_upgrade::SELF_PRODUCT;
        let edges = vec![(agent.to_string(), "app".to_string(), "runtime".to_string())];
        let err = refuse_inverted_contract_order(
            &[("app", Action::Upgrade), (agent, Action::Upgrade)],
            &edges,
            &[],
            &[],
            &BTreeSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("inverted"), "{err}");
        assert!(err.contains("runtime"), "{err}");
        assert!(err.contains(agent), "{err}");
        assert!(err.contains("app"), "{err}");
    }

    #[tokio::test]
    async fn plan_orders_provider_before_dependent_instead_of_name_order() {
        use crate::software_compatibility::{
            CompatibilityEvidence, ComponentObservation, ComponentPin, MigrationState,
        };
        let root = std::env::temp_dir().join(format!(
            "tenkai-plan-order-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let pin = "a".repeat(40);
        let publish = |product: &str, extra: &str| {
            format!(
                "[product]\nname = \"{product}\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\n[compatibility]\nversion = 1\nmax_evidence_age_ms = 60000\n[compatibility.components.{product}.pin]\nkind = \"revision\"\nvalue = \"{pin}\"\n{extra}"
            )
        };
        let db_raw = publish(
            "db",
            "[compatibility.components.db.provides]\ndatabase = \"1.0.0\"\n",
        );
        let app_raw = publish(
            "app",
            "[compatibility.components.app.requires]\ndatabase = \"1.0.0\"\n",
        );
        for (product, raw) in [("db", &db_raw), ("app", &app_raw)] {
            let dir = root.join(product);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("tenkai.toml"), raw).unwrap();
            crate::catalog::publish(
                &mut ctx,
                &dir.join("tenkai.toml"),
                &crate::catalog::PublishOptions {
                    allow_unsigned_development: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
        let actor = crate::auth_context::test_management_context("plan-order");
        crate::catalog::promote(&mut ctx, &actor, "db@1.0.0", "stable")
            .await
            .unwrap();
        crate::catalog::promote(&mut ctx, &actor, "app@1.0.0", "stable")
            .await
            .unwrap();
        subscribe(&mut ctx, "local", "db", "stable").await.unwrap();
        subscribe(&mut ctx, "local", "app", "stable").await.unwrap();
        let evidence = |component: &str, digest: String, requires, provides, contracts| {
            CompatibilityEvidence {
                version: 1,
                release_digest: digest,
                environment: "local".into(),
                observed_at_ms: crate::now_millis() - 1_000,
                components: BTreeMap::from([(
                    component.into(),
                    ComponentObservation {
                        pin: ComponentPin::Revision(pin.clone()),
                        requires,
                        provides,
                    },
                )]),
                contracts,
                capabilities: Vec::new(),
                schema_version: None,
                migration: MigrationState::Stable,
            }
        };
        crate::software_compatibility::record_evidence(
            &mut ctx,
            "local",
            evidence(
                "db",
                crate::manifest::digest(&db_raw),
                BTreeMap::new(),
                BTreeMap::from([("database".into(), "1.0.0".into())]),
                BTreeMap::from([("database".into(), "1.0.0".into())]),
            ),
        )
        .await
        .unwrap();
        crate::software_compatibility::record_evidence(
            &mut ctx,
            "local",
            evidence(
                "app",
                crate::manifest::digest(&app_raw),
                BTreeMap::from([("database".into(), "1.0.0".into())]),
                BTreeMap::new(),
                BTreeMap::from([("database".into(), "1.0.0".into())]),
            ),
        )
        .await
        .unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        let products: Vec<_> = plan
            .steps
            .iter()
            .map(|step| step.product.as_str())
            .collect();
        assert_eq!(products, vec!["db", "app"], "{products:?}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_retried_removal_still_removes_the_dependent_before_its_provider() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-removal-retry-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let pin = "a".repeat(40);
        for (product, contract) in [
            ("db", "provides]\ndatabase = \"1.0.0\""),
            ("web", "requires]\ndatabase = \"1.0.0\""),
        ] {
            let dir = root.join(product);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("tenkai.toml"),
                format!(
                    "[product]\nname = \"{product}\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\nuninstall = \"true\"\n[compatibility]\nversion = 1\nmax_evidence_age_ms = 60000\n[compatibility.components.{product}.pin]\nkind = \"revision\"\nvalue = \"{pin}\"\n[compatibility.components.{product}.{contract}\n"
                ),
            )
            .unwrap();
            crate::catalog::publish(
                &mut ctx,
                &dir.join("tenkai.toml"),
                &crate::catalog::PublishOptions {
                    allow_unsigned_development: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
        // Both unsubscribed; web's removal failed and left it unknown.
        crate::environment::reconcile_deployment(&mut ctx, "local", "db", Some("1.0.0"))
            .await
            .unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.insert(
            "failed_target.web".into(),
            "tenkai:release:web@1.0.0".into(),
        );
        env.properties
            .insert("deployment_health.web".into(), "unknown".into());
        ctx.put(env).await.unwrap();

        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();

        let order: Vec<_> = plan
            .steps
            .iter()
            .map(|step| (step.action, step.product.as_str()))
            .collect();
        assert_eq!(order, [(Action::Remove, "web"), (Action::Remove, "db")]);
        std::fs::remove_dir_all(root).unwrap();
    }

    async fn publish_compat_release(
        ctx: &mut Ctx,
        root: &std::path::Path,
        product: &str,
        extra: &str,
    ) -> String {
        let pin = "a".repeat(40);
        let raw = format!(
            "[product]\nname = \"{product}\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\n[compatibility]\nversion = 1\nmax_evidence_age_ms = 60000\n[compatibility.components.{product}.pin]\nkind = \"revision\"\nvalue = \"{pin}\"\n{extra}"
        );
        let dir = root.join(product);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tenkai.toml"), &raw).unwrap();
        crate::catalog::publish(
            ctx,
            &dir.join("tenkai.toml"),
            &crate::catalog::PublishOptions {
                allow_unsigned_development: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        raw
    }

    fn compat_evidence(
        digest: String,
        component: &str,
        pin: &str,
        requires: BTreeMap<String, String>,
        provides: BTreeMap<String, String>,
        contracts: BTreeMap<String, String>,
    ) -> crate::software_compatibility::CompatibilityEvidence {
        use crate::software_compatibility::{
            CompatibilityEvidence, ComponentObservation, ComponentPin, MigrationState,
        };
        CompatibilityEvidence {
            version: 1,
            release_digest: digest,
            environment: "local".into(),
            observed_at_ms: crate::now_millis() - 1_000,
            components: BTreeMap::from([(
                component.into(),
                ComponentObservation {
                    pin: ComponentPin::Revision(pin.into()),
                    requires,
                    provides,
                },
            )]),
            contracts,
            capabilities: Vec::new(),
            schema_version: None,
            migration: MigrationState::Stable,
        }
    }

    #[tokio::test]
    async fn reconcile_holds_unmet_required_contract_and_resumes_when_provider_deploys() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-dep-hold-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let db_path = root.join("state.db");
        let mut ctx = Ctx::embedded(&db_path).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let pin = "a".repeat(40);
        let db_raw = publish_compat_release(
            &mut ctx,
            &root,
            "db",
            "[compatibility.components.db.provides]\ndatabase = \"1.0.0\"\n",
        )
        .await;
        let app_raw = publish_compat_release(
            &mut ctx,
            &root,
            "app",
            "[compatibility.components.app.requires]\ndatabase = \"1.0.0\"\n",
        )
        .await;
        let side_raw = publish_compat_release(&mut ctx, &root, "side", "").await;
        let actor = crate::auth_context::test_management_context("dep-hold");
        for product in ["db", "app", "side"] {
            crate::catalog::promote(&mut ctx, &actor, &format!("{product}@1.0.0"), "stable")
                .await
                .unwrap();
        }
        subscribe(&mut ctx, "local", "app", "stable").await.unwrap();
        subscribe(&mut ctx, "local", "side", "stable")
            .await
            .unwrap();
        crate::software_compatibility::record_evidence(
            &mut ctx,
            "local",
            compat_evidence(
                crate::manifest::digest(&app_raw),
                "app",
                &pin,
                BTreeMap::from([("database".into(), "1.0.0".into())]),
                BTreeMap::new(),
                BTreeMap::new(),
            ),
        )
        .await
        .unwrap();
        crate::software_compatibility::record_evidence(
            &mut ctx,
            "local",
            compat_evidence(
                crate::manifest::digest(&side_raw),
                "side",
                &pin,
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
            ),
        )
        .await
        .unwrap();
        crate::software_compatibility::record_evidence(
            &mut ctx,
            "local",
            compat_evidence(
                crate::manifest::digest(&db_raw),
                "db",
                &pin,
                BTreeMap::new(),
                BTreeMap::from([("database".into(), "1.0.0".into())]),
                BTreeMap::new(),
            ),
        )
        .await
        .unwrap();

        let err = crate::plan::create(&mut ctx, "local").await.unwrap_err();
        assert!(
            err.downcast_ref::<crate::software_compatibility::CompatibilityBlocked>()
                .is_some(),
            "{err}"
        );

        let held = crate::plan::create_for_reconcile(&mut ctx, "local")
            .await
            .unwrap();
        let products: Vec<_> = held
            .steps
            .iter()
            .map(|step| step.product.as_str())
            .collect();
        assert_eq!(products, vec!["side"], "{products:?}");
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let hold = crate::environment::dependency_hold(&env.properties, "app").unwrap();
        assert_eq!(hold.release_id, "tenkai:release:app@1.0.0");
        assert_eq!(hold.contracts, vec![("database".into(), "1.0.0".into())]);
        let held_at = hold.held_at;

        let again = crate::plan::create_for_reconcile(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(
            again
                .steps
                .iter()
                .map(|step| step.product.as_str())
                .collect::<Vec<_>>(),
            vec!["side"]
        );
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(
            crate::environment::dependency_hold(&env.properties, "app")
                .unwrap()
                .held_at,
            held_at
        );

        drop(ctx);
        let mut ctx = Ctx::embedded(&db_path).unwrap();
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(
            crate::environment::dependency_hold(&env.properties, "app")
                .unwrap()
                .held_at,
            held_at
        );

        // The provider is subscribed and deployed; a deployment nothing
        // subscribes to would be removed instead (ADR 0049).
        subscribe(&mut ctx, "local", "db", "stable").await.unwrap();
        crate::environment::reconcile_deployment(&mut ctx, "local", "db", Some("1.0.0"))
            .await
            .unwrap();
        let resumed = crate::plan::create_for_reconcile(&mut ctx, "local")
            .await
            .unwrap();
        let products: Vec<_> = resumed
            .steps
            .iter()
            .map(|step| step.product.as_str())
            .collect();
        assert!(products.contains(&"app"), "{products:?}");
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(
            crate::environment::dependency_hold(&env.properties, "app"),
            None
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A channel whose head was removed (#1174) stops delivery: an
    /// environment that has the product keeps it, one without it gets no
    /// install.
    #[tokio::test]
    async fn a_removed_channel_head_plans_neither_install_nor_removal() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-channel-remove-plan-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let dir = root.join("app");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("tenkai.toml"),
            "[product]\nname = \"app\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\n",
        )
        .unwrap();
        crate::catalog::publish(
            &mut ctx,
            &dir.join("tenkai.toml"),
            &crate::catalog::PublishOptions {
                allow_unsigned_development: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("channel-remove-plan");
        // Not installed: the removed head is never installed.
        crate::catalog::promote(&mut ctx, &actor, "app@1.0.0", "stable")
            .await
            .unwrap();
        subscribe(&mut ctx, "local", "app", "stable").await.unwrap();
        let removed = crate::catalog::remove_channel_head(&mut ctx, &actor, "app", "stable", None)
            .await
            .unwrap();
        assert_eq!(removed.as_deref(), Some("app@1.0.0"));
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert!(plan.steps.is_empty(), "{:?}", plan.steps);

        // Installed: the instance stays until the environment unsubscribes.
        crate::catalog::promote(&mut ctx, &actor, "app@1.0.0", "stable")
            .await
            .unwrap();
        crate::environment::reconcile_deployment(&mut ctx, "local", "app", Some("1.0.0"))
            .await
            .unwrap();
        let removed = crate::catalog::remove_channel_head(&mut ctx, &actor, "app", "stable", None)
            .await
            .unwrap();
        assert_eq!(removed.as_deref(), Some("app@1.0.0"));
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert!(plan.steps.is_empty(), "{:?}", plan.steps);
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(
            env.properties.get("deployed.app").map(String::as_str),
            Some("1.0.0")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn optional_requirement_does_not_hold_on_reconcile() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-dep-hold-opt-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let pin = "a".repeat(40);
        let raw = format!(
            "[product]\nname = \"app\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\n[compatibility]\nversion = 2\nmax_evidence_age_ms = 60000\n[compatibility.components.app.pin]\nkind = \"revision\"\nvalue = \"{pin}\"\n[compatibility.components.app.requires]\ndatabase = {{ minimum = \"1.0.0\", optional = true }}\n"
        );
        let dir = root.join("app");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tenkai.toml"), &raw).unwrap();
        crate::catalog::publish(
            &mut ctx,
            &dir.join("tenkai.toml"),
            &crate::catalog::PublishOptions {
                allow_unsigned_development: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("dep-hold-opt");
        crate::catalog::promote(&mut ctx, &actor, "app@1.0.0", "stable")
            .await
            .unwrap();
        subscribe(&mut ctx, "local", "app", "stable").await.unwrap();
        crate::software_compatibility::record_evidence(
            &mut ctx,
            "local",
            compat_evidence(
                crate::manifest::digest(&raw),
                "app",
                &pin,
                BTreeMap::from([("database".into(), "1.0.0".into())]),
                BTreeMap::new(),
                BTreeMap::new(),
            ),
        )
        .await
        .unwrap();
        let plan = crate::plan::create_for_reconcile(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(plan.steps[0].product, "app");
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(
            crate::environment::dependency_hold(&env.properties, "app"),
            None
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn unbound_several_providers_hold_until_a_binding_selects_one() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-bind-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let pin = "a".repeat(40);
        let app_raw = publish_compat_release(
            &mut ctx,
            &root,
            "app",
            "[compatibility.components.app.requires]\ndatabase = \"1.0.0\"\n",
        )
        .await;
        let db_a_raw = publish_compat_release(
            &mut ctx,
            &root,
            "db-a",
            "[compatibility.components.db-a.provides]\ndatabase = \"1.0.0\"\n",
        )
        .await;
        let db_b_raw = publish_compat_release(
            &mut ctx,
            &root,
            "db-b",
            "[compatibility.components.db-b.provides]\ndatabase = \"1.1.0\"\n",
        )
        .await;
        let actor = crate::auth_context::test_management_context("env-bind");
        for product in ["app", "db-a", "db-b"] {
            crate::catalog::promote(&mut ctx, &actor, &format!("{product}@1.0.0"), "stable")
                .await
                .unwrap();
            subscribe(&mut ctx, "local", product, "stable")
                .await
                .unwrap();
        }
        for (product, raw, provides) in [
            ("app", app_raw.as_str(), BTreeMap::new()),
            (
                "db-a",
                db_a_raw.as_str(),
                BTreeMap::from([("database".into(), "1.0.0".into())]),
            ),
            (
                "db-b",
                db_b_raw.as_str(),
                BTreeMap::from([("database".into(), "1.1.0".into())]),
            ),
        ] {
            crate::software_compatibility::record_evidence(
                &mut ctx,
                "local",
                compat_evidence(
                    crate::manifest::digest(raw),
                    product,
                    &pin,
                    if product == "app" {
                        BTreeMap::from([("database".into(), "1.0.0".into())])
                    } else {
                        BTreeMap::new()
                    },
                    provides,
                    BTreeMap::new(),
                ),
            )
            .await
            .unwrap();
        }
        crate::environment::reconcile_deployment(&mut ctx, "local", "db-a", Some("1.0.0"))
            .await
            .unwrap();
        crate::environment::reconcile_deployment(&mut ctx, "local", "db-b", Some("1.0.0"))
            .await
            .unwrap();

        let err = crate::plan::create(&mut ctx, "local").await.unwrap_err();
        let blocked = err
            .downcast_ref::<crate::software_compatibility::CompatibilityBlocked>()
            .unwrap_or_else(|| panic!("{err}"));
        assert!(
            blocked.report.failures.contains(
                &crate::software_compatibility::CompatibilityFailure::AmbiguousContract {
                    contract: "database".into(),
                    candidates: vec!["db-a".into(), "db-b".into()],
                    dependent: None
                }
            ),
            "{blocked:?}"
        );

        // Deployed at its head it needs no choice; an upgrade still does.
        set_property(&mut ctx, "deployed.app", "1.0.0").await;
        crate::plan::create(&mut ctx, "local").await.unwrap();
        set_property(&mut ctx, "deployed.app", "0.9.0").await;
        let upgrade = crate::plan::create(&mut ctx, "local").await.unwrap_err();
        assert!(
            upgrade.is::<crate::software_compatibility::CompatibilityBlocked>(),
            "{upgrade:#}"
        );
        crate::environment::reconcile_deployment(&mut ctx, "local", "app", None)
            .await
            .unwrap();

        let held = crate::plan::create_for_reconcile(&mut ctx, "local")
            .await
            .unwrap();
        assert!(
            !held.steps.iter().any(|step| step.product == "app"),
            "{held:?}"
        );
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let hold = crate::environment::dependency_hold(&env.properties, "app").unwrap();
        assert_eq!(
            hold.candidates.get("database"),
            Some(&vec!["db-a".to_string(), "db-b".to_string()])
        );

        let missing =
            crate::environment_bindings::bind(&mut ctx, "local", "app", "database", "missing")
                .await
                .unwrap_err()
                .to_string();
        assert!(missing.contains("app"), "{missing}");
        assert!(missing.contains("database"), "{missing}");
        assert!(missing.contains("missing"), "{missing}");

        let bound = crate::environment_bindings::bind(&mut ctx, "local", "app", "database", "db-a")
            .await
            .unwrap();
        assert!(bound.contains("db-a"), "{bound}");

        let planned = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert!(
            planned.steps.iter().any(|step| step.product == "app"),
            "{planned:?}"
        );
        let app_input = planned
            .inputs
            .iter()
            .find(|input| input.product == "app")
            .unwrap();
        assert_eq!(
            app_input.providers.get("database").map(String::as_str),
            Some("db-a")
        );
        crate::environment::reconcile_deployment(&mut ctx, "local", "app", Some("1.0.0"))
            .await
            .unwrap();
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let profile = crate::dependency_document::stored_profile(&mut ctx, "app", "1.0.0")
            .await
            .unwrap()
            .unwrap();
        let document =
            crate::dependency_document::json_for_product(&mut ctx, &env, "app", &profile)
                .await
                .unwrap()
                .unwrap();
        assert!(document.contains("\"product\":\"db-a\""), "{document}");

        let unbind = crate::environment_bindings::unbind(&mut ctx, "local", "app", "database")
            .await
            .unwrap_err()
            .to_string();
        assert!(unbind.contains("app"), "{unbind}");
        assert!(unbind.contains("database"), "{unbind}");

        let rebound =
            crate::environment_bindings::bind(&mut ctx, "local", "app", "database", "db-b")
                .await
                .unwrap();
        assert!(rebound.contains("db-b"), "{rebound}");
        let rebound_plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_ne!(planned.content_id, rebound_plan.content_id);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Unix seconds strictly after `instance`'s last deployment. Reports at
    /// or before that second do not count as take-up.
    fn observed_after_deployment(env: &crate::pb::record::Object, instance: &str, now: i64) -> i64 {
        env.properties
            .get(&format!("{}{instance}", crate::environment::DEPLOYMENT_AT))
            .and_then(|at| at.parse::<i64>().ok())
            .map(|ms| ms / 1000)
            .unwrap_or(now)
            .max(now)
            + 1
    }

    /// The issue step of a rotation waits until every deployed instance
    /// whose release asks for a certificate took up the bundle with the
    /// next issuer (ADR 0046 §7), and names each one still waiting and why.
    #[tokio::test]
    async fn the_issue_step_waits_for_every_instance_to_take_up_the_bundle() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-take-up-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        publish_compat_release(
            &mut ctx,
            &root,
            "api",
            "[deploy.identity]\ncertificate = \"server\"\nreload = \"restart\"\n",
        )
        .await;
        let actor = crate::auth_context::test_management_context("env-take-up");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let sealing = root.join("sealing");
        std::fs::create_dir_all(&sealing).unwrap();
        let public = crate::sealing_key::SealingKey::open_or_generate(&sealing)
            .unwrap()
            .public()
            .clone();
        let now = crate::now_millis() / 1000;
        let current = crate::identity_issuer::generate("local", 1, &public, now).unwrap();
        let next = crate::identity_issuer::generate("local", 2, &public, now).unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        for (property, key) in [
            ("identity_issuer", &current),
            ("identity_issuer_next", &next),
        ] {
            env.properties
                .insert(property.into(), serde_json::to_string(key).unwrap());
        }
        ctx.put(env).await.unwrap();
        crate::environment::reconcile_deployment(&mut ctx, "local", "api", Some("1.0.0"))
            .await
            .unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.insert(
            format!("{}api", crate::environment::DEPLOYMENT_AT),
            ((now + 2) * 1000).to_string(),
        );
        ctx.put(env.clone()).await.unwrap();
        let observed_at = observed_after_deployment(&env, "api", now);

        async fn refusal(ctx: &mut Ctx, now: i64) -> String {
            let env = crate::environment::environment(ctx, "local").await.unwrap();
            format!(
                "{:#}",
                crate::identity_issuer::issue_step(ctx, &env, now)
                    .await
                    .unwrap_err()
            )
        }
        assert!(
            refusal(&mut ctx, now)
                .await
                .contains("api (no certificate reported)")
        );
        let mut not_after = now + 24 * 3600;
        let mut report = |trust: Vec<String>, written: i64| {
            not_after += 1;
            crate::certificate_reports::CertificateReport {
                schema: crate::certificate_reports::CERTIFICATE_REPORT_SCHEMA.into(),
                environment: "local".into(),
                instance: "api".into(),
                not_before: written - 60,
                not_after,
                last_renewal: None,
                trust,
                restart_pending: false,
                observed_at,
            }
        };
        let both = vec![current.fingerprint.clone(), next.fingerprint.clone()];
        let long_ago = now - crate::identity_issuer::TAKE_UP_SECS - 60;
        let old_bundle = report(vec![current.fingerprint.clone()], now - 3600);
        let pending = crate::certificate_reports::CertificateReport {
            restart_pending: true,
            ..report(both.clone(), long_ago)
        };
        let fresh = report(both.clone(), now - 60);
        let settled = report(both, long_ago);
        for (report, why) in [
            (old_bundle, "bundle without the next issuer"),
            (pending, "restart pending"),
            (fresh, "written too recently"),
        ] {
            crate::certificate_reports::admit(&mut ctx, "local", &[report])
                .await
                .unwrap();
            let refused = refusal(&mut ctx, now).await;
            assert!(refused.contains(why), "{refused}");
        }
        crate::certificate_reports::admit(&mut ctx, "local", &[settled])
            .await
            .unwrap();
        // A deployment after the report voids it until a later observation.
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let deployment = format!("{}api", crate::environment::DEPLOYMENT_AT);
        env.properties
            .insert(deployment.clone(), (observed_at * 1000 + 999).to_string());
        ctx.put(env.clone()).await.unwrap();
        assert!(
            refusal(&mut ctx, now)
                .await
                .contains("api (not reported since its last deployment)")
        );
        env.properties.remove(&deployment);
        ctx.put(env).await.unwrap();
        // An instance no longer subscribed still runs until its removal
        // completes, and still counts.
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.insert(
            "deployed_release.api-old".into(),
            crate::ontology::release_id("api", "1.0.0"),
        );
        ctx.put(env.clone()).await.unwrap();
        let refused = refusal(&mut ctx, now).await;
        assert!(
            refused.contains("api-old (no certificate reported)") && !refused.contains("api ("),
            "{refused}"
        );
        // An instance whose deployment is unknown waits.
        env.properties.remove("deployed_release.api-old");
        env.properties
            .insert("deployment_health.api-old".into(), "unknown".into());
        ctx.put(env.clone()).await.unwrap();
        let refused = refusal(&mut ctx, now).await;
        assert!(
            refused.contains("api-old (deployment state unknown)"),
            "{refused}"
        );
        env.properties.remove("deployment_health.api-old");
        // A release whose manifest cannot be read waits, never skipped.
        env.properties.insert(
            "deployed_release.api-old".into(),
            "tenkai:release:gone".into(),
        );
        ctx.put(env.clone()).await.unwrap();
        let refused = refusal(&mut ctx, now).await;
        assert!(
            refused.contains("api-old (release manifest unreadable)"),
            "{refused}"
        );
        env.properties.remove("deployed_release.api-old");
        ctx.put(env).await.unwrap();
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let step = crate::identity_issuer::issue_step(&mut ctx, &env, now)
            .await
            .unwrap();
        assert_eq!(step.issuer.unwrap().key, next);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A rotation resumes from what the server recorded (ADR 0046 §7): after
    /// any step, planning again yields the step after it and never one
    /// already recorded, a replayed completion changes nothing, and the
    /// remove step waits until no instance holds a live certificate of the
    /// old issuer, checked again when it is recorded.
    #[tokio::test]
    async fn a_rotation_resumes_at_the_next_step_and_removes_only_an_unused_issuer() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-rotation-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        publish_compat_release(
            &mut ctx,
            &root,
            "api",
            "[deploy.identity]\ncertificate = \"server\"\nreload = \"runtime\"\n",
        )
        .await;
        let actor = crate::auth_context::test_management_context("env-rotation");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let sealing = root.join("sealing");
        std::fs::create_dir_all(&sealing).unwrap();
        let public = crate::sealing_key::SealingKey::open_or_generate(&sealing)
            .unwrap()
            .public()
            .clone();
        let now = crate::now_millis() / 1000;
        let first = crate::identity_issuer::generate("local", 1, &public, now).unwrap();
        let second = crate::identity_issuer::generate("local", 2, &public, now).unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        for (property, key) in [
            ("identity_issuer", &first),
            ("identity_issuer_next", &second),
        ] {
            env.properties
                .insert(property.into(), serde_json::to_string(key).unwrap());
        }
        ctx.put(env).await.unwrap();
        crate::environment::reconcile_deployment(&mut ctx, "local", "api", Some("1.0.0"))
            .await
            .unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.insert(
            format!("{}api", crate::environment::DEPLOYMENT_AT),
            ((now + 2) * 1000).to_string(),
        );
        ctx.put(env.clone()).await.unwrap();
        let observed_at = observed_after_deployment(&env, "api", now);
        let mut not_after = now + 24 * 3600;
        let mut report = |trust: Vec<&str>| {
            not_after += 1;
            crate::certificate_reports::CertificateReport {
                schema: crate::certificate_reports::CERTIFICATE_REPORT_SCHEMA.into(),
                environment: "local".into(),
                instance: "api".into(),
                not_before: now - crate::identity_issuer::TAKE_UP_SECS - 120,
                not_after,
                last_renewal: None,
                trust: trust.into_iter().map(Into::into).collect(),
                restart_pending: false,
                observed_at,
            }
        };
        async fn planned(ctx: &mut Ctx, now: i64) -> anyhow::Result<crate::plan::Step> {
            let env = crate::environment::environment(ctx, "local").await.unwrap();
            crate::identity_issuer::rotation_step(ctx, &env, now).await
        }
        let phase = |step: &crate::plan::Step| step.issuer.as_ref().unwrap().phase;
        use crate::identity_issuer::RotationPhase;

        // Taken up: the plan is the issue step, recorded once.
        let taken_up = report(vec![&first.fingerprint, &second.fingerprint]);
        crate::certificate_reports::admit(&mut ctx, "local", &[taken_up])
            .await
            .unwrap();
        let issue = planned(&mut ctx, now).await.unwrap();
        assert_eq!(phase(&issue), Some(RotationPhase::Issue));
        crate::identity_issuer::record_activated(&mut ctx, "local", "plan-issue", &[&issue])
            .await
            .unwrap();

        // Resumed after the issue step: the plan is the remove step, refused
        // while the certificate from the first issuer is live.
        let refused = format!("{:#}", planned(&mut ctx, now).await.unwrap_err());
        assert!(
            refused.contains("api (certificate from an earlier issuer"),
            "{refused}"
        );
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let waiting = crate::identity_issuer::rotation_waiting(&mut ctx, &env, now)
            .await
            .unwrap();
        assert_eq!(waiting.len(), 1, "{waiting:?}");
        // Renewed but not yet rolled out: replicas may still present the
        // old certificate.
        let rolling = crate::certificate_reports::CertificateReport {
            restart_pending: true,
            ..report(vec![&second.fingerprint, &first.fingerprint])
        };
        crate::certificate_reports::admit(&mut ctx, "local", &[rolling])
            .await
            .unwrap();
        let refused = format!("{:#}", planned(&mut ctx, now).await.unwrap_err());
        assert!(refused.contains("api (restart pending)"), "{refused}");
        let renewed = report(vec![&second.fingerprint, &first.fingerprint]);
        crate::certificate_reports::admit(&mut ctx, "local", &[renewed])
            .await
            .unwrap();
        let remove = planned(&mut ctx, now).await.unwrap();
        assert_eq!(phase(&remove), Some(RotationPhase::Remove));
        assert_eq!(remove.issuer.as_ref().unwrap().key, first);

        // Recording checks again: a deployment since the report voids it.
        let deployment = format!("{}api", crate::environment::DEPLOYMENT_AT);
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties
            .insert(deployment.clone(), (observed_at * 1000 + 999).to_string());
        ctx.put(env).await.unwrap();
        let refused =
            crate::identity_issuer::record_activated(&mut ctx, "local", "plan-remove", &[&remove])
                .await
                .unwrap_err();
        assert!(
            format!("{refused:#}").contains("not reported since its last deployment"),
            "{refused:#}"
        );
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.remove(&deployment);
        ctx.put(env).await.unwrap();
        crate::identity_issuer::record_activated(&mut ctx, "local", "plan-remove", &[&remove])
            .await
            .unwrap();

        // Replays of both steps change nothing, and the rotation is done.
        let before = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        for step in [&issue, &remove] {
            crate::identity_issuer::record_activated(&mut ctx, "local", "plan-replay", &[step])
                .await
                .unwrap();
        }
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(env.properties, before.properties);
        assert_eq!(crate::identity_issuer::current(&env).unwrap(), Some(second));
        assert_eq!(crate::identity_issuer::previous(&env).unwrap(), None);
        assert_eq!(
            crate::identity_issuer::removed_plan(&env),
            Some("plan-remove")
        );
        // A runtime that missed the promotion still learns it first.
        assert_eq!(
            crate::identity_issuer::previous_plan(&env),
            Some("plan-issue")
        );
        let refused = format!("{:#}", planned(&mut ctx, now).await.unwrap_err());
        assert!(refused.contains("prepare one first"), "{refused}");
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Peers come only from bindings (ADR 0046 §5): rebinding moves the
    /// grant on both sides in one plan, and an instance without an edge is
    /// never an allowed caller.
    #[tokio::test]
    async fn rebinding_grants_the_new_provider_and_revokes_the_old_one_next_plan() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-peers-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let pin = "a".repeat(40);
        let identity = "[deploy.identity]\ncertificate = \"both\"\nreload = \"restart\"\n";
        let mut raws = BTreeMap::new();
        for (product, contracts) in [
            (
                "app",
                "[compatibility.components.app.requires]\ndatabase = \"1.0.0\"\n",
            ),
            (
                "db-a",
                "[compatibility.components.db-a.provides]\ndatabase = \"1.0.0\"\n",
            ),
            (
                "db-b",
                "[compatibility.components.db-b.provides]\ndatabase = \"1.0.0\"\n",
            ),
        ] {
            let raw =
                publish_compat_release(&mut ctx, &root, product, &format!("{contracts}{identity}"))
                    .await;
            raws.insert(product, raw);
        }
        let actor = crate::auth_context::test_management_context("env-peers");
        for (product, raw) in &raws {
            crate::catalog::promote(&mut ctx, &actor, &format!("{product}@1.0.0"), "stable")
                .await
                .unwrap();
            subscribe(&mut ctx, "local", product, "stable")
                .await
                .unwrap();
            let database = BTreeMap::from([("database".into(), "1.0.0".into())]);
            let (requires, provides) = if *product == "app" {
                (database, BTreeMap::new())
            } else {
                (BTreeMap::new(), database)
            };
            crate::software_compatibility::record_evidence(
                &mut ctx,
                "local",
                compat_evidence(
                    crate::manifest::digest(raw),
                    product,
                    &pin,
                    requires,
                    provides,
                    BTreeMap::new(),
                ),
            )
            .await
            .unwrap();
        }
        let sealing = root.join("sealing");
        std::fs::create_dir_all(&sealing).unwrap();
        let public = crate::sealing_key::SealingKey::open_or_generate(&sealing)
            .unwrap()
            .public()
            .clone();
        let issuer =
            crate::identity_issuer::generate("local", 1, &public, crate::now_millis() / 1000)
                .unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.insert(
            "identity_issuer".into(),
            serde_json::to_string(&issuer).unwrap(),
        );
        ctx.put(env).await.unwrap();
        for product in ["db-a", "db-b"] {
            crate::environment::reconcile_deployment(&mut ctx, "local", product, Some("1.0.0"))
                .await
                .unwrap();
        }
        crate::environment_bindings::bind(&mut ctx, "local", "app", "database", "db-a")
            .await
            .unwrap();
        crate::environment::reconcile_deployment(&mut ctx, "local", "app", Some("1.0.0"))
            .await
            .unwrap();

        // Apply a plan the way a runtime completion records it.
        async fn applied(ctx: &mut Ctx, plan: &Plan) {
            let mut env = crate::environment::environment(ctx, "local").await.unwrap();
            crate::environment::update_runtime_deployments_object(
                ctx,
                &mut env,
                &plan.steps,
                crate::now_millis(),
            )
            .await
            .unwrap();
            ctx.put(env).await.unwrap();
        }
        fn peers(plan: &Plan) -> BTreeMap<String, crate::workload_identity::Peers> {
            plan.steps
                .iter()
                .map(|step| {
                    let peers = step.granted_peers().cloned().unwrap_or_default();
                    (step.instance_name().to_string(), peers)
                })
                .collect()
        }
        let uri = |instance: &str| crate::workload_identity::uri("local", instance);
        let serves = |contract: &str, instance: &str| {
            BTreeMap::from([(contract.to_string(), uri(instance))])
        };
        let calls = |contract: &str, instance: &str| {
            BTreeMap::from([(contract.to_string(), BTreeSet::from([uri(instance)]))])
        };

        let first = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(
            peers(&first),
            BTreeMap::from([
                (
                    "app".to_string(),
                    crate::workload_identity::Peers {
                        servers: serves("database", "db-a"),
                        clients: BTreeMap::new(),
                    }
                ),
                (
                    "db-a".to_string(),
                    crate::workload_identity::Peers {
                        servers: BTreeMap::new(),
                        clients: calls("database", "app"),
                    }
                ),
                // A certificate holder always gets a document; db-b has no
                // edge, so it names no caller.
                (
                    "db-b".to_string(),
                    crate::workload_identity::Peers::default()
                ),
            ]),
            "{first:?}"
        );
        applied(&mut ctx, &first).await;
        let view = crate::environment_dependencies::for_environment(&mut ctx, "local")
            .await
            .unwrap();
        assert!(
            view.to_text().contains("db-a@1.0.0 (1.0.0) granted"),
            "{}",
            view.to_text()
        );
        let settled = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert!(settled.steps.is_empty(), "{settled:?}");

        crate::environment_bindings::bind(&mut ctx, "local", "app", "database", "db-b")
            .await
            .unwrap();
        // Alone, a restart would move app onto db-b before db-b admits it.
        let restart = crate::plan::restart_step(&mut ctx, "local", "app")
            .await
            .unwrap();
        let refused = crate::plan::create_from_steps(&mut ctx, "local", vec![restart])
            .await
            .unwrap_err();
        assert!(
            refused.to_string().contains("needs db-b to admit it"),
            "{refused:#}"
        );
        // Nor does an earlier step of the provider it leaves.
        let mut both = Vec::new();
        for instance in ["db-a", "app"] {
            both.push(
                crate::plan::restart_step(&mut ctx, "local", instance)
                    .await
                    .unwrap(),
            );
        }
        let refused = crate::plan::create_from_steps(&mut ctx, "local", both)
            .await
            .unwrap_err();
        assert!(
            refused.to_string().contains("needs db-b to admit it"),
            "{refused:#}"
        );
        let rebound = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(
            peers(&rebound),
            BTreeMap::from([
                (
                    "app".to_string(),
                    crate::workload_identity::Peers {
                        servers: serves("database", "db-b"),
                        clients: BTreeMap::new(),
                    }
                ),
                // db-a keeps admitting app while app switches.
                (
                    "db-b".to_string(),
                    crate::workload_identity::Peers {
                        servers: BTreeMap::new(),
                        clients: calls("database", "app"),
                    }
                ),
            ]),
            "{rebound:?}"
        );
        // A restore or rollback of db-a never withdraws the moving caller.
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let restored = current_peers(&mut ctx, "local", &env, "db-a", "tenkai:release:db-a@1.0.0")
            .await
            .unwrap();
        assert_eq!(restored.clients, calls("database", "app"));
        applied(&mut ctx, &rebound).await;
        let revoked = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(
            peers(&revoked),
            BTreeMap::from([(
                "db-a".to_string(),
                crate::workload_identity::Peers::default()
            )]),
            "{revoked:?}"
        );
        applied(&mut ctx, &revoked).await;
        let settled = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert!(settled.steps.is_empty(), "{settled:?}");
    }

    #[tokio::test]
    async fn optional_provider_arrival_rerenders_installed_dependent() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-dep-doc-arrive-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let pin = "a".repeat(40);
        let app_raw = format!(
            "[product]\nname = \"app\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\n[compatibility]\nversion = 2\nmax_evidence_age_ms = 60000\n[compatibility.components.app.pin]\nkind = \"revision\"\nvalue = \"{pin}\"\n[compatibility.components.app.requires]\ndatabase = {{ minimum = \"1.0.0\", optional = true }}\n"
        );
        let db_raw = format!(
            "[product]\nname = \"db\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\n[compatibility]\nversion = 2\nmax_evidence_age_ms = 60000\n[compatibility.components.db.pin]\nkind = \"revision\"\nvalue = \"{pin}\"\n[compatibility.components.db.provides]\ndatabase = \"1.0.0\"\n"
        );
        for (product, raw) in [("app", &app_raw), ("db", &db_raw)] {
            let dir = root.join(product);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("tenkai.toml"), raw).unwrap();
            crate::catalog::publish(
                &mut ctx,
                &dir.join("tenkai.toml"),
                &crate::catalog::PublishOptions {
                    allow_unsigned_development: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
        let actor = crate::auth_context::test_management_context("dep-doc-arrive");
        crate::catalog::promote(&mut ctx, &actor, "app@1.0.0", "stable")
            .await
            .unwrap();
        crate::catalog::promote(&mut ctx, &actor, "db@1.0.0", "stable")
            .await
            .unwrap();
        subscribe(&mut ctx, "local", "app", "stable").await.unwrap();
        crate::software_compatibility::record_evidence(
            &mut ctx,
            "local",
            compat_evidence(
                crate::manifest::digest(&app_raw),
                "app",
                &pin,
                BTreeMap::from([("database".into(), "1.0.0".into())]),
                BTreeMap::new(),
                BTreeMap::new(),
            ),
        )
        .await
        .unwrap();
        crate::environment::reconcile_deployment(&mut ctx, "local", "app", Some("1.0.0"))
            .await
            .unwrap();
        subscribe(&mut ctx, "local", "db", "stable").await.unwrap();
        crate::software_compatibility::record_evidence(
            &mut ctx,
            "local",
            compat_evidence(
                crate::manifest::digest(&db_raw),
                "db",
                &pin,
                BTreeMap::new(),
                BTreeMap::from([("database".into(), "1.0.0".into())]),
                BTreeMap::new(),
            ),
        )
        .await
        .unwrap();
        publish_release(&mut ctx, &root, "web", "1.0.0", SHELL).await;
        follow(&mut ctx, "web", "1.0.0").await;
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        let steps: Vec<_> = plan
            .steps
            .iter()
            .map(|step| (step.product.as_str(), step.action))
            .collect();
        assert_eq!(
            steps,
            vec![
                ("db", Action::Install),
                ("app", Action::Restart),
                ("web", Action::Install)
            ],
            "{steps:?}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn removing_original_unique_provider_rerenders_to_remaining() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-dep-rerender-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let pin = "a".repeat(40);
        let app_raw = publish_compat_release(
            &mut ctx,
            &root,
            "app",
            "[compatibility.components.app.requires]\ndatabase = \"1.0.0\"\n",
        )
        .await;
        let db_a_raw = publish_compat_release(
            &mut ctx,
            &root,
            "db-a",
            "[compatibility.components.db-a.provides]\ndatabase = \"1.0.0\"\n",
        )
        .await;
        let db_b_raw = publish_compat_release(
            &mut ctx,
            &root,
            "db-b",
            "[compatibility.components.db-b.provides]\ndatabase = \"1.1.0\"\n",
        )
        .await;
        let actor = crate::auth_context::test_management_context("env-rerender");
        for product in ["app", "db-a", "db-b"] {
            crate::catalog::promote(&mut ctx, &actor, &format!("{product}@1.0.0"), "stable")
                .await
                .unwrap();
            subscribe(&mut ctx, "local", product, "stable")
                .await
                .unwrap();
        }
        for (product, raw, provides) in [
            ("app", app_raw.as_str(), BTreeMap::new()),
            (
                "db-a",
                db_a_raw.as_str(),
                BTreeMap::from([("database".into(), "1.0.0".into())]),
            ),
            (
                "db-b",
                db_b_raw.as_str(),
                BTreeMap::from([("database".into(), "1.1.0".into())]),
            ),
        ] {
            crate::software_compatibility::record_evidence(
                &mut ctx,
                "local",
                compat_evidence(
                    crate::manifest::digest(raw),
                    product,
                    &pin,
                    if product == "app" {
                        BTreeMap::from([("database".into(), "1.0.0".into())])
                    } else {
                        BTreeMap::new()
                    },
                    provides,
                    BTreeMap::new(),
                ),
            )
            .await
            .unwrap();
        }
        crate::environment::reconcile_deployment(&mut ctx, "local", "db-a", Some("1.0.0"))
            .await
            .unwrap();
        crate::environment::reconcile_deployment(&mut ctx, "local", "app", Some("1.0.0"))
            .await
            .unwrap();
        crate::environment::reconcile_deployment(&mut ctx, "local", "db-b", Some("1.0.0"))
            .await
            .unwrap();
        let env_obj = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let mut installed_profiles = BTreeMap::new();
        for instance in ["app", "db-a", "db-b"] {
            installed_profiles.insert(
                instance.to_string(),
                crate::dependency_document::stored_profile(&mut ctx, instance, "1.0.0")
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        let pin = pin_release(&mut ctx, "tenkai:release:db-a@1.0.0", "local")
            .await
            .unwrap();
        let mut pending = vec![PendingChange {
            instance: String::new(),
            product: "db-a".into(),
            action: Action::Remove,
            from: Some("1.0.0".into()),
            to: "1.0.0".into(),
            release: pin,
            restore: None,
            kind: crate::manifest::ProductKind::Software,
        }];
        schedule_dependency_rerenders(
            &mut ctx,
            "local",
            &mut pending,
            &installed_profiles,
            &BTreeMap::new(),
            &env_obj,
            &std::collections::HashSet::new(),
        )
        .await
        .unwrap();
        assert!(
            pending
                .iter()
                .all(|entry| entry.product != "app" || entry.action != Action::Restart),
            "same-plan Restart while both providers are live cannot pass apply preflight"
        );
        let mut remaining_env = env_obj.clone();
        remaining_env.properties.remove("deployed.db-a");
        remaining_env.properties.remove("deployed_release.db-a");
        installed_profiles.remove("db-a");
        let mut follow_up = Vec::new();
        schedule_dependency_rerenders(
            &mut ctx,
            "local",
            &mut follow_up,
            &installed_profiles,
            &BTreeMap::new(),
            &remaining_env,
            &std::collections::HashSet::new(),
        )
        .await
        .unwrap();
        assert!(
            follow_up
                .iter()
                .any(|entry| entry.product == "app" && entry.action == Action::Restart),
            "expected app Restart after uniqueness returns, got {:?}",
            follow_up
                .iter()
                .map(|entry| (entry.product.as_str(), entry.action))
                .collect::<Vec<_>>(),
        );
        // A host release is never restarted for a changed document.
        let mut host_follow_up = Vec::new();
        schedule_dependency_rerenders(
            &mut ctx,
            "local",
            &mut host_follow_up,
            &installed_profiles,
            &BTreeMap::new(),
            &remaining_env,
            &std::collections::HashSet::from(["app".to_string()]),
        )
        .await
        .unwrap();
        assert!(host_follow_up.is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn apply_writes_identical_dependency_document_on_retry() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-dep-doc-apply-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let pin = "a".repeat(40);
        let db_raw = format!(
            "[product]\nname = \"db\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\n[compatibility]\nversion = 2\nmax_evidence_age_ms = 60000\n[compatibility.components.db.pin]\nkind = \"revision\"\nvalue = \"{pin}\"\n[compatibility.components.db.provides]\ndatabase = \"1.3.0\"\n"
        );
        let app_raw = format!(
            "[product]\nname = \"app\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\n[compatibility]\nversion = 2\nmax_evidence_age_ms = 60000\n[compatibility.components.app.pin]\nkind = \"revision\"\nvalue = \"{pin}\"\n[compatibility.components.app.requires]\ndatabase = \"1.0.0\"\nconnector = {{ minimum = \"0.1.0\", optional = true }}\n"
        );
        for (product, raw) in [("db", &db_raw), ("app", &app_raw)] {
            let dir = root.join(product);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("tenkai.toml"), raw).unwrap();
            crate::catalog::publish(
                &mut ctx,
                &dir.join("tenkai.toml"),
                &crate::catalog::PublishOptions {
                    allow_unsigned_development: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
        let actor = crate::auth_context::test_management_context("dep-doc-apply");
        crate::catalog::promote(&mut ctx, &actor, "db@1.0.0", "stable")
            .await
            .unwrap();
        crate::catalog::promote(&mut ctx, &actor, "app@1.0.0", "stable")
            .await
            .unwrap();
        subscribe(&mut ctx, "local", "db", "stable").await.unwrap();
        crate::software_compatibility::record_evidence(
            &mut ctx,
            "local",
            compat_evidence(
                crate::manifest::digest(&db_raw),
                "db",
                &pin,
                BTreeMap::new(),
                BTreeMap::from([("database".into(), "1.3.0".into())]),
                BTreeMap::new(),
            ),
        )
        .await
        .unwrap();
        crate::environment::reconcile_deployment(&mut ctx, "local", "db", Some("1.0.0"))
            .await
            .unwrap();
        subscribe(&mut ctx, "local", "app", "stable").await.unwrap();
        crate::software_compatibility::record_evidence(
            &mut ctx,
            "local",
            compat_evidence(
                crate::manifest::digest(&app_raw),
                "app",
                &pin,
                BTreeMap::from([
                    ("database".into(), "1.0.0".into()),
                    ("connector".into(), "0.1.0".into()),
                ]),
                BTreeMap::new(),
                BTreeMap::new(),
            ),
        )
        .await
        .unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(
            plan.steps
                .iter()
                .map(|step| step.product.as_str())
                .collect::<Vec<_>>(),
            vec!["app"]
        );
        let executor = std::sync::Arc::new(crate::software_executor::FakeSoftwareExecutor::new());
        let outcomes = crate::apply::execute_with_options(
            &mut ctx,
            &plan.id,
            crate::apply::ExecutionOptions {
                rollback_hold: true,
                skip_gates: true,
                emergency_reason: None,
                authorization: crate::apply::ExecutionAuthorization::LocalDevelopment {
                    reason: "dependency document fixture",
                },
                software_executors: crate::software_executor::SoftwareExecutors::with_default(
                    executor.clone(),
                ),
                model_runtime_executor: None,
                worker_lifecycle: None,
                artifact_registry: None,
                delivery_adapter: None,
            },
        )
        .await
        .unwrap();
        assert!(outcomes.iter().all(|outcome| outcome.status == "succeeded"));
        let documents = executor.applied_documents();
        assert_eq!(documents.len(), 1, "{documents:?}");
        let first = documents[0].clone();
        assert!(first.contains("\"state\":\"present\""), "{first}");
        assert!(first.contains("\"state\":\"absent\""), "{first}");
        assert!(first.contains("\"product\":\"db\""), "{first}");
        assert!(first.contains("\"contract\":\"1.3.0\""), "{first}");
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        let profile = crate::manifest::parse_raw(&app_raw)
            .unwrap()
            .compatibility
            .unwrap();
        let retry = crate::dependency_document::json_for_product(&mut ctx, &env, "app", &profile)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retry, first);
        std::fs::remove_dir_all(root).unwrap();
    }

    fn write_model_runtime_manifest(
        dir: &std::path::Path,
        version: &str,
        memory_gib: u32,
        quantization: &str,
    ) {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let body = format!(
            r#"[product]
name = "qwen-coder"
version = "{version}"
kind = "model_runtime"
description = "variant fixture"

[model]
source = "file:///tmp/weights.bin"
revision = "fixture"
format = "gguf"
quantization = "{quantization}"
artifact_digest = "{digest}"
license = "apache-2.0"

[runtime]
engine = "llama.cpp"
port = 8080
context_length = 8192

[requirements]
architecture = ["arm64"]
memory_gib = {memory_gib}
accelerator = ["apple-metal"]

[health]
endpoint = "http://127.0.0.1:8080/v1/models"
smoke_prompt = "OK"
max_startup_seconds = 60
"#
        );
        std::fs::write(dir.join("tenkai.toml"), body).unwrap();
    }

    /// #689: a release declaring a topology plans only while its replicas
    /// sit on distinct hosts; the refusal names the shared fact.
    #[tokio::test]
    async fn plan_refuses_replicas_that_share_a_host() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-topology-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        let product = root.join("product");
        std::fs::create_dir_all(&product).unwrap();
        std::fs::write(
            product.join("tenkai.toml"),
            r#"[product]
name = "ledger"
version = "1.0.0"

[deploy]
workdir = "."
install = "true"

[topology]
name = "ledger-ha"
environments = ["ledger-a", "ledger-b"]
anti_affinity = "host"
"#,
        )
        .unwrap();
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        // Replicas are not `local`, so the release must be signed.
        let keys = root.join("keys");
        crate::dev_sign::init_dev_keys(&keys).unwrap();
        let manifest = product.join("tenkai.toml");
        let signature = product.join("release.sig.json");
        let trust = product.join("release-trust.toml");
        crate::dev_sign::sign_release(&keys, &manifest, &signature, &trust).unwrap();
        let options = crate::catalog::PublishOptions {
            signature: Some(signature),
            trust_roots: Some(trust),
            allow_unsigned_development: false,
            provenance: Vec::new(),
            provenance_trust_roots: None,
            change_set_evidence: None,
            family_release: None,
            artifact_registry: None,
            state_dir: None,
        };
        crate::catalog::publish(&mut ctx, &manifest, &options)
            .await
            .unwrap();
        let actor = crate::auth_context::test_management_context("topology-promote");
        crate::catalog::promote(&mut ctx, &actor, "ledger@1.0.0", "stable")
            .await
            .unwrap();
        for env in ["ledger-a", "ledger-b"] {
            env_add(&mut ctx, env, "replica").await.unwrap();
            subscribe(&mut ctx, env, "ledger", "stable").await.unwrap();
        }
        set_environment_fact(&mut ctx, "ledger-a", "host", "h1")
            .await
            .unwrap();
        set_environment_fact(&mut ctx, "ledger-b", "host", "h1")
            .await
            .unwrap();

        let err = crate::plan::create(&mut ctx, "ledger-a").await.unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains("replicas ledger-a and ledger-b both have host=h1"),
            "{err}"
        );

        set_environment_fact(&mut ctx, "ledger-b", "host", "h2")
            .await
            .unwrap();
        let plan = crate::plan::create(&mut ctx, "ledger-a").await.unwrap();
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].product, "ledger");

        // The stored plan is re-checked before mutation: a replica that moved
        // onto the same host after planning blocks it.
        set_environment_fact(&mut ctx, "ledger-b", "host", "h1")
            .await
            .unwrap();
        let err =
            crate::topology::require_placement(&mut ctx, "ledger-a", &plan.steps[0].release_id)
                .await
                .unwrap_err();
        assert!(
            err.downcast_ref::<crate::topology::PlacementRefused>()
                .is_some(),
            "{err:#}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn plan_selects_feasible_model_runtime_variant() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-variant-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        let database = root.join("tenkai.db");
        let q4_dir = root.join("q4");
        let q8_dir = root.join("q8");
        std::fs::create_dir_all(&q4_dir).unwrap();
        std::fs::create_dir_all(&q8_dir).unwrap();
        write_model_runtime_manifest(&q4_dir, "1.0.0", 16, "Q4_K_M");
        write_model_runtime_manifest(&q8_dir, "1.1.0", 48, "Q8_0");

        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let options = crate::catalog::PublishOptions {
            signature: None,
            trust_roots: None,
            allow_unsigned_development: true,
            provenance: Vec::new(),
            provenance_trust_roots: None,
            change_set_evidence: None,
            family_release: None,
            artifact_registry: None,
            state_dir: None,
        };
        crate::catalog::publish(&mut ctx, &q4_dir.join("tenkai.toml"), &options)
            .await
            .unwrap();
        crate::catalog::publish(&mut ctx, &q8_dir.join("tenkai.toml"), &options)
            .await
            .unwrap();
        crate::model_release_evidence::record_passing_evaluation_for_release(
            &mut ctx,
            "qwen-coder@1.0.0",
        )
        .await
        .unwrap();
        crate::model_release_evidence::record_passing_evaluation_for_release(
            &mut ctx,
            "qwen-coder@1.1.0",
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("convergence-promote");
        crate::catalog::promote(&mut ctx, &actor, "qwen-coder@1.0.0", "stable")
            .await
            .unwrap();
        crate::catalog::promote(&mut ctx, &actor, "qwen-coder@1.1.0", "stable")
            .await
            .unwrap();

        env_add(&mut ctx, "local", "fixture").await.unwrap();
        subscribe(&mut ctx, "local", "qwen-coder", "stable")
            .await
            .unwrap();
        set_environment_fact(&mut ctx, "local", "architecture", "arm64")
            .await
            .unwrap();
        set_environment_fact(&mut ctx, "local", "accelerator", "apple-metal")
            .await
            .unwrap();
        // Only enough memory for Q4; channel head is Q8 (1.1.0).
        set_environment_fact(&mut ctx, "local", "memory_gib", "24")
            .await
            .unwrap();

        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].product, "qwen-coder");
        assert_eq!(plan.steps[0].to, "1.0.0");
        assert_eq!(plan.steps[0].release_id, release_id("qwen-coder", "1.0.0"));

        // Infeasible: too little memory for any published variant.
        set_environment_fact(&mut ctx, "local", "memory_gib", "8")
            .await
            .unwrap();
        let err = crate::plan::create(&mut ctx, "local")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("no model_runtime variant") || err.contains("memory_gib"),
            "{err}"
        );

        // High memory selects channel head Q8.
        set_environment_fact(&mut ctx, "local", "memory_gib", "64")
            .await
            .unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(plan.steps[0].to, "1.1.0");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// A variant is deployable only when it is the channel release or a
    /// semver release at or below a semver channel head. An unpromoted
    /// non-semver release never wins, whichever head the channel has.
    #[tokio::test]
    async fn model_runtime_variants_stay_at_or_below_the_channel_head() {
        // Unsigned fixtures deploy only to `local`, so each channel gets its
        // own store.
        for (channel, expected) in [("stable", "1.0.0"), ("edge", "2024-r1")] {
            let root = std::env::temp_dir().join(format!(
                "tenkai-variant-head-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4().simple()
            ));
            let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
            crate::ontology::register(&mut ctx).await.unwrap();
            let options = crate::catalog::PublishOptions {
                signature: None,
                trust_roots: None,
                allow_unsigned_development: true,
                provenance: Vec::new(),
                provenance_trust_roots: None,
                change_set_evidence: None,
                family_release: None,
                artifact_registry: None,
                state_dir: None,
            };
            let actor = crate::auth_context::test_management_context("variant-head");
            // `nightly` is published but never promoted. Under the old string
            // ordering it outranked both heads.
            let releases = [
                ("1.0.0", Some("stable")),
                ("nightly", None),
                ("2024-r1", Some("edge")),
            ];
            for (version, promoted_to) in releases {
                let dir = root.join(version);
                std::fs::create_dir_all(&dir).unwrap();
                write_model_runtime_manifest(&dir, version, 16, "Q4_K_M");
                crate::catalog::publish(&mut ctx, &dir.join("tenkai.toml"), &options)
                    .await
                    .unwrap();
                let release = format!("qwen-coder@{version}");
                crate::model_release_evidence::record_passing_evaluation_for_release(
                    &mut ctx, &release,
                )
                .await
                .unwrap();
                if let Some(promoted_to) = promoted_to {
                    crate::catalog::promote(&mut ctx, &actor, &release, promoted_to)
                        .await
                        .unwrap();
                }
            }
            env_add(&mut ctx, "local", "fixture").await.unwrap();
            subscribe(&mut ctx, "local", "qwen-coder", channel)
                .await
                .unwrap();
            for (fact, value) in [
                ("architecture", "arm64"),
                ("accelerator", "apple-metal"),
                ("memory_gib", "24"),
            ] {
                set_environment_fact(&mut ctx, "local", fact, value)
                    .await
                    .unwrap();
            }
            let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
            assert_eq!(plan.steps[0].to, expected, "{channel}");
            assert_eq!(plan.steps[0].release_id, release_id("qwen-coder", expected));
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[tokio::test]
    async fn an_upgrade_records_a_service_port_change_and_refuses_a_moved_target() {
        use crate::software_executor::{
            FakeSoftwareExecutor, SoftwareExecutorKind, SoftwareExecutors,
        };
        use serde_json::json;
        let root = std::env::temp_dir().join(format!(
            "tenkai-target-change-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let dir = root.join("1.1.0");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("tenkai.toml"),
            r#"
[product]
name = "api"
version = "1.1.0"

[deploy]
install = "true"
executor = "kubernetes-inprocess"
"#,
        )
        .unwrap();
        crate::catalog::publish(
            &mut ctx,
            &dir.join("tenkai.toml"),
            &crate::catalog::PublishOptions {
                allow_unsigned_development: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("target-change");
        crate::catalog::promote(&mut ctx, &actor, "api@1.1.0", "stable")
            .await
            .unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let executor = std::sync::Arc::new(FakeSoftwareExecutor::new());
        let desired = json!({
            "kind": "Service",
            "metadata": {"name": "web"},
            "spec": {"ports": [{"port": 80, "targetPort": 8080}]}
        });
        let live = json!({
            "kind": "Service",
            "metadata": {"name": "web"},
            "spec": {"ports": [{"port": 8080, "targetPort": 8080}]}
        });
        executor.set_object("Service", "web", desired.clone(), Some(live));
        let secret_desired = json!({
            "kind": "Secret",
            "metadata": {"name": "token"},
            "data": {"password": "c2VjcmV0LXZhbHVl"}
        });
        let secret_live = json!({
            "kind": "Secret",
            "metadata": {"name": "token"},
            "data": {"password": "b2xkLXZhbHVl"}
        });
        executor.set_object("Secret", "token", secret_desired, Some(secret_live));
        let executors = SoftwareExecutors::default()
            .with_adapter(SoftwareExecutorKind::KubernetesInProcess, executor.clone());
        let plan = crate::plan::create_with(&mut ctx, "local", &executors)
            .await
            .unwrap();
        assert_eq!(plan.steps.len(), 1);
        let again = crate::plan::create_with(&mut ctx, "local", &executors)
            .await
            .unwrap();
        assert_eq!(plan.steps[0].target_changes, again.steps[0].target_changes);
        let service = plan.steps[0]
            .target_changes
            .iter()
            .find(|change| change.kind == "Service")
            .expect("service change");
        assert_eq!(service.name, "web");
        assert_eq!(service.fields[0].field, "ports");
        let from = service.fields[0].from.as_deref().unwrap();
        let to = service.fields[0].to.as_deref().unwrap();
        assert!(from.contains("8080"), "{from}");
        assert!(to.contains("80"), "{to}");
        let secret = plan.steps[0]
            .target_changes
            .iter()
            .find(|change| change.kind == "Secret")
            .expect("secret change");
        let encoded = serde_json::to_string(secret).unwrap();
        assert!(!encoded.contains("c2VjcmV0LXZhbHVl"), "{encoded}");
        assert!(!encoded.contains("secret-value"), "{encoded}");
        executor.set_live(
            "Service",
            "web",
            json!({
                "kind": "Service",
                "metadata": {"name": "web"},
                "spec": {"ports": [{"port": 9090, "targetPort": 8080}]}
            }),
        );
        let outcomes = crate::apply::execute_with_options(
            &mut ctx,
            &plan.id,
            crate::apply::ExecutionOptions {
                rollback_hold: true,
                skip_gates: true,
                emergency_reason: None,
                authorization: crate::apply::ExecutionAuthorization::LocalDevelopment {
                    reason: "target-change fixture",
                },
                software_executors: executors,
                model_runtime_executor: None,
                worker_lifecycle: None,
                artifact_registry: None,
                delivery_adapter: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(outcomes[0].status, "failed");
        assert!(
            outcomes[0].detail.contains("stale") && outcomes[0].detail.contains("Service web"),
            "{}",
            outcomes[0].detail
        );
        let _ = std::fs::remove_dir_all(root);
    }

    async fn published_software(ctx: &mut Ctx, root: &std::path::Path, version: &str) {
        let dir = root.join(version);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("tenkai.toml"),
            format!(
                r#"
[product]
name = "api"
version = "{version}"

[deploy]
install = "true"
"#
            ),
        )
        .unwrap();
        crate::catalog::publish(
            ctx,
            &dir.join("tenkai.toml"),
            &crate::catalog::PublishOptions {
                allow_unsigned_development: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    }

    /// Every recorded step outcome leaves one feedback observation with a
    /// typed reason, committed with it, surviving a restart, unchanged by
    /// later outcomes, and holding no detail text (#802).
    #[tokio::test]
    async fn step_outcomes_capture_feedback_observations_without_detail() {
        use crate::feedback_observation::Reason;
        let root = std::env::temp_dir().join(format!("tenkai-feedback-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        for version in ["1.0.0", "1.1.0"] {
            published_software(&mut ctx, &root, version).await;
        }
        let actor = crate::auth_context::test_management_context("feedback-test");
        crate::catalog::promote(&mut ctx, &actor, "api@1.1.0", "stable")
            .await
            .unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        let lease = crate::apply::claim_environment(&mut ctx, "local", "feedback-test")
            .await
            .unwrap();
        let cases = [
            ("succeeded", "", Reason::None),
            (
                "failed",
                "deployment executor failed: spawn refused",
                Reason::TenkaiFailed,
            ),
            (
                "failed",
                "exit 3: token=secret-value-1",
                Reason::ProductFailed,
            ),
            (
                "failed",
                "deployment command interrupted by SIGINT",
                Reason::Cancelled,
            ),
        ];
        for (status, detail, _) in cases {
            crate::environment::record_deployment_observation(
                &mut ctx,
                &lease,
                crate::environment::DeploymentObservation {
                    environment: "local",
                    plan_id: &plan.id,
                    step: &plan.steps[0],
                    status,
                    detail,
                    transition: crate::environment::DeploymentTransition::Unchanged,
                    started_at_ms: Some(crate::now_millis() - 25),
                    cause: None,
                    restore: None,
                },
            )
            .await
            .unwrap();
            // Deployment attempts are keyed by the millisecond.
            tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        }
        let first = ctx
            .catalog_port()
            .unwrap()
            .0
            .feedback_observations(None, "local")
            .unwrap();
        drop(ctx);
        let ctx = Ctx::embedded(&database).unwrap();
        let stored = ctx
            .catalog_port()
            .unwrap()
            .0
            .feedback_observations(None, "local")
            .unwrap();
        assert_eq!(stored, first, "observations survive a restart unchanged");
        assert_eq!(
            stored.iter().map(|o| o.reason).collect::<Vec<_>>(),
            cases
                .iter()
                .map(|(_, _, reason)| *reason)
                .collect::<Vec<_>>()
        );
        for observation in &stored {
            assert_eq!(observation.plan_id, plan.id);
            assert_eq!(observation.lease_generation, lease.generation);
            assert!(observation.duration_ms.is_some_and(|ms| ms >= 25));
            let encoded = serde_json::to_string(observation).unwrap();
            assert!(!encoded.contains("secret-value"), "{encoded}");
            assert!(!encoded.contains("spawn refused"), "{encoded}");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn rolled_back_target_is_durably_held_but_operator_retry_and_new_head_are_planned() {
        let root =
            std::env::temp_dir().join(format!("tenkai-failed-target-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        for version in ["1.0.0", "1.1.0", "1.2.0"] {
            published_software(&mut ctx, &root, version).await;
        }
        let actor = crate::auth_context::test_management_context("hold-test");
        crate::catalog::promote(&mut ctx, &actor, "api@1.1.0", "stable")
            .await
            .unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let mut environment = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        environment
            .properties
            .insert("deployed.api".into(), "1.0.0".into());
        ctx.put(environment).await.unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        let lease = crate::apply::claim_environment(&mut ctx, "local", "hold-test")
            .await
            .unwrap();
        crate::environment::record_deployment_observation(
            &mut ctx,
            &lease,
            crate::environment::DeploymentObservation {
                environment: "local",
                plan_id: &plan.id,
                step: &plan.steps[0],
                status: "rolled_back",
                detail: "health failed; previous release restored",
                transition: crate::environment::DeploymentTransition::Unchanged,
                started_at_ms: None,
                cause: None,
                restore: None,
            },
        )
        .await
        .unwrap();
        drop(ctx);
        let mut ctx = Ctx::embedded(&database).unwrap();
        for _ in 0..2 {
            assert!(
                create_for_reconcile(&mut ctx, "local")
                    .await
                    .unwrap()
                    .steps
                    .is_empty()
            );
        }
        assert!(
            crate::environment::status(&mut ctx, "local").await.unwrap()[0]
                .error
                .as_deref()
                .unwrap()
                .contains("held")
        );
        assert_eq!(
            crate::plan::create(&mut ctx, "local").await.unwrap().steps[0].to,
            "1.1.0"
        );
        let mut environment = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        environment
            .properties
            .insert("deployment_health.api".into(), "unknown".into());
        environment.properties.insert(
            "deployment_error.api".into(),
            "restore needs manual recovery".into(),
        );
        ctx.put(environment).await.unwrap();
        // Rollback is named only when there is a version to roll back to.
        for (previous, next) in [
            ("", "; reconcile it before"),
            ("1.0.0", "; reconcile it or use rollback before"),
        ] {
            let mut environment = crate::environment::environment(&mut ctx, "local")
                .await
                .unwrap();
            environment
                .properties
                .insert("deployed_prev.api".into(), previous.into());
            ctx.put(environment).await.unwrap();
            let refused = create_for_reconcile(&mut ctx, "local")
                .await
                .unwrap_err()
                .to_string();
            assert!(refused.contains(next), "{refused}");
        }
        assert_eq!(
            crate::environment::status(&mut ctx, "local").await.unwrap()[0]
                .error
                .as_deref(),
            Some("restore needs manual recovery")
        );
        let mut environment = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        environment
            .properties
            .insert("deployment_health.api".into(), "healthy".into());
        environment.properties.remove("deployment_error.api");
        ctx.put(environment).await.unwrap();
        crate::catalog::promote(&mut ctx, &actor, "api@1.2.0", "stable")
            .await
            .unwrap();
        assert_eq!(
            create_for_reconcile(&mut ctx, "local").await.unwrap().steps[0].to,
            "1.2.0"
        );
        crate::environment::record_deployment_observation(
            &mut ctx,
            &lease,
            crate::environment::DeploymentObservation {
                environment: "local",
                plan_id: &plan.id,
                step: &plan.steps[0],
                status: "succeeded",
                detail: "operator retry succeeded",
                transition: crate::environment::DeploymentTransition::Deployed {
                    version: "1.1.0".into(),
                    previous: Some("1.0.0".into()),
                },
                started_at_ms: None,
                cause: None,
                restore: None,
            },
        )
        .await
        .unwrap();
        // The retry's observation says it retried the held target (#803);
        // the rollback that set the hold did not.
        let observations = ctx
            .catalog_port()
            .unwrap()
            .0
            .feedback_observations(None, "local")
            .unwrap();
        let retried = observations
            .iter()
            .map(|observation| observation.context.failed_target_retry)
            .collect::<Vec<_>>();
        assert_eq!(retried.first(), Some(&false), "{observations:?}");
        assert_eq!(retried.last(), Some(&true), "{observations:?}");
        let environment = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert!(!environment.properties.contains_key("failed_target.api"));
        assert!(
            !environment
                .properties
                .contains_key("failed_target_plan.api")
        );
        drop(ctx);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn failed_target_hold_preserves_model_and_routing_coordination() {
        let root =
            std::env::temp_dir().join(format!("tenkai-coordinated-hold-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let options = crate::catalog::PublishOptions {
            allow_unsigned_development: true,
            ..Default::default()
        };
        let mut model = String::new();
        for version in ["1.0.0", "2.0.0"] {
            let dir = root.join(format!("model-{version}"));
            std::fs::create_dir_all(&dir).unwrap();
            write_model_runtime_manifest(&dir, version, 16, "Q4_K_M");
            let path = dir.join("tenkai.toml");
            model = crate::manifest::load(&path).unwrap().manifest.product.name;
            crate::catalog::publish(&mut ctx, &path, &options)
                .await
                .unwrap();
        }
        let routing_dir = root.join("routing");
        std::fs::create_dir_all(&routing_dir).unwrap();
        std::fs::write(
            routing_dir.join("routing.json"),
            include_str!("../../examples/routing-local/routing.json"),
        )
        .unwrap();
        std::fs::write(
            routing_dir.join("tenkai.toml"),
            r#"[product]
name = "routes"
version = "1.0.0"
kind = "routing_config"
[routing]
config = "routing.json"
allowed_providers = ["local"]
"#,
        )
        .unwrap();
        crate::catalog::publish(&mut ctx, &routing_dir.join("tenkai.toml"), &options)
            .await
            .unwrap();
        crate::model_release_evidence::record_passing_evaluation_for_release(
            &mut ctx,
            &format!("{model}@1.0.0"),
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("coordinated-hold");
        crate::catalog::promote(&mut ctx, &actor, &format!("{model}@1.0.0"), "stable")
            .await
            .unwrap();
        crate::catalog::promote(&mut ctx, &actor, "routes@1.0.0", "stable")
            .await
            .unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        for product in [&model, "routes"] {
            subscribe(&mut ctx, "local", product, "stable")
                .await
                .unwrap();
        }
        for (key, value) in [
            ("architecture", "arm64"),
            ("accelerator", "apple-metal"),
            ("memory_gib", "64"),
        ] {
            set_environment_fact(&mut ctx, "local", key, value)
                .await
                .unwrap();
        }
        let mut environment = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        environment.properties.insert(
            format!("failed_target.{model}"),
            release_id(&model, "1.0.0"),
        );
        ctx.put(environment).await.unwrap();
        assert!(
            create_for_reconcile(&mut ctx, "local")
                .await
                .unwrap()
                .steps
                .is_empty()
        );

        let mut environment = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        environment
            .properties
            .remove(&format!("failed_target.{model}"));
        environment
            .properties
            .insert("failed_target.routes".into(), release_id("routes", "1.0.0"));
        environment
            .properties
            .insert(format!("deployed.{model}"), "2.0.0".into());
        ctx.put(environment).await.unwrap();
        assert!(
            create_for_reconcile(&mut ctx, "local")
                .await
                .unwrap()
                .steps
                .is_empty()
        );

        let mut environment = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        environment
            .properties
            .insert(format!("deployed.{model}"), "1.0.0".into());
        ctx.put(environment).await.unwrap();
        crate::model_release_evidence::record_passing_evaluation_for_release(
            &mut ctx,
            &format!("{model}@2.0.0"),
        )
        .await
        .unwrap();
        crate::catalog::promote(&mut ctx, &actor, &format!("{model}@2.0.0"), "stable")
            .await
            .unwrap();
        let forward = create_for_reconcile(&mut ctx, "local").await.unwrap();
        assert_eq!(forward.steps.len(), 1);
        assert_eq!(forward.steps[0].product, model);
        assert_eq!(forward.steps[0].action, Action::Upgrade);
        drop(ctx);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn overlay_change_emits_same_version_restart() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-overlay-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        published_software(&mut ctx, &root, "1.0.0").await;
        let actor = crate::auth_context::test_management_context("overlay-promote");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.insert("deployed.api".into(), "1.0.0".into());
        env.properties
            .insert("deployed_release.api".into(), release_id("api", "1.0.0"));
        ctx.put(env).await.unwrap();

        let idle = create_for_reconcile(&mut ctx, "local").await.unwrap();
        assert!(idle.steps.is_empty(), "{idle:?}");
        assert!(
            list_for_environment(&mut ctx, "local", None)
                .await
                .unwrap()
                .is_empty(),
            "reconcile zero-step plans must not persist"
        );

        set_environment_overlay(&mut ctx, "local", "api", "region", "eu")
            .await
            .unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].action, Action::Restart);
        assert_eq!(plan.steps[0].from.as_deref(), Some("1.0.0"));
        assert_eq!(plan.steps[0].to, "1.0.0");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stopped_instance_holds_channel_upgrade() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-stop-hold-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        published_software(&mut ctx, &root, "1.0.0").await;
        published_software(&mut ctx, &root, "2.0.0").await;
        let actor = crate::auth_context::test_management_context("stop-hold");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.insert("deployed.api".into(), "1.0.0".into());
        env.properties
            .insert("deployed_release.api".into(), release_id("api", "1.0.0"));
        env.properties.insert(
            "deployment_health.api".into(),
            crate::environment::STOPPED_HEALTH.into(),
        );
        env.properties
            .insert("stopped_reason.api".into(), "drain for maintenance".into());
        ctx.put(env).await.unwrap();

        crate::catalog::promote(&mut ctx, &actor, "api@2.0.0", "stable")
            .await
            .unwrap();
        let held = create_for_reconcile(&mut ctx, "local").await.unwrap();
        assert!(held.steps.is_empty(), "{held:?}");

        let stop = crate::plan::stop_step(&mut ctx, "local", "api", "")
            .await
            .unwrap_err();
        assert!(
            stop.to_string().contains("stop reason must not be empty"),
            "{stop:#}"
        );
        let already = crate::plan::stop_step(&mut ctx, "local", "api", "again")
            .await
            .unwrap_err();
        assert!(
            already.to_string().contains("already stopped"),
            "{already:#}"
        );

        let start = crate::plan::start_step(&mut ctx, "local", "api")
            .await
            .unwrap();
        assert_eq!(start.action, Action::Start);
        assert_eq!(start.from.as_deref(), Some("1.0.0"));
        assert_eq!(start.to, "1.0.0");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn live_unmanaged_helm_is_listed_and_not_installed() {
        use crate::software_executor::{FakeSoftwareExecutor, LiveWorkload, SoftwareExecutors};
        let root = std::env::temp_dir().join(format!(
            "tenkai-unmanaged-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        published_software(&mut ctx, &root, "1.0.0").await;
        let actor = crate::auth_context::test_management_context("unmanaged");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let executor = std::sync::Arc::new(FakeSoftwareExecutor::new());
        let executors = SoftwareExecutors::with_default(executor.clone());

        let install = crate::plan::create_with(&mut ctx, "local", &executors)
            .await
            .unwrap();
        assert_eq!(install.steps.len(), 1);
        assert_eq!(install.steps[0].action, Action::Install);

        executor.set_live_workloads(vec![
            LiveWorkload {
                kind: "helm".into(),
                name: "api".into(),
            },
            LiveWorkload {
                kind: "helm".into(),
                name: "orphan".into(),
            },
        ]);
        let held = crate::plan::create_with(&mut ctx, "local", &executors)
            .await
            .unwrap();
        assert!(held.steps.is_empty(), "{held:?}");

        let rows = crate::environment::status(&mut ctx, "local").await.unwrap();
        let api = rows.iter().find(|row| row.instance == "api").unwrap();
        assert_eq!(crate::environment::status_state(api), "unmanaged");
        assert_eq!(
            api.unmanaged
                .as_ref()
                .map(|workload| workload.kind.as_str()),
            Some("helm")
        );
        let orphan = rows.iter().find(|row| row.instance == "orphan").unwrap();
        assert_eq!(crate::environment::status_state(orphan), "unmanaged");
        assert_eq!(orphan.channel, "");
        assert_eq!(orphan.head, "-");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_adopt_refusal_says_which_volume_differs() {
        use serde_json::json;
        let pod = |image: &str, volumes: serde_json::Value| {
            json!({"spec": {"template": {"spec": {
                "containers": [{"name": "app", "image": image}],
                "volumes": volumes
            }}}})
        };
        let change = crate::spec_drift::compare_desired_live(
            "Deployment",
            "web",
            &pod("app:1", json!([{"name": "tmp"}])),
            Some(&pod("app:2", json!([]))),
        );
        let error = refuse_adopt_diffs("tenkai:release:api@1.0.0", &[change])
            .unwrap_err()
            .to_string();
        assert!(error.contains("Deployment/web containers,"), "{error}");
        assert!(
            error.contains(
                r#"Deployment/web volumes: live [], release [{"name":"tmp","source":{"emptyDir":true}}]"#
            ),
            "{error}"
        );
    }

    #[tokio::test]
    async fn adopt_refuses_when_desired_and_live_differ() {
        use crate::software_executor::{
            FakeSoftwareExecutor, SoftwareExecutorKind, SoftwareExecutors,
        };
        use serde_json::json;
        let root = std::env::temp_dir().join(format!(
            "tenkai-adopt-diff-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let dir = root.join("1.0.0");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("tenkai.toml"),
            r#"
[product]
name = "api"
version = "1.0.0"

[deploy]
install = "true"
executor = "kubernetes-inprocess"
"#,
        )
        .unwrap();
        crate::catalog::publish(
            &mut ctx,
            &dir.join("tenkai.toml"),
            &crate::catalog::PublishOptions {
                allow_unsigned_development: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("adopt-diff");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let executor = std::sync::Arc::new(FakeSoftwareExecutor::new());
        executor.set_object(
            "Service",
            "web",
            json!({
                "kind": "Service",
                "metadata": {"name": "web"},
                "spec": {"ports": [{"port": 80}]}
            }),
            Some(json!({
                "kind": "Service",
                "metadata": {"name": "web"},
                "spec": {"ports": [{"port": 8080}]}
            })),
        );
        let executors = SoftwareExecutors::default()
            .with_adapter(SoftwareExecutorKind::KubernetesInProcess, executor);
        let error = crate::plan::adopt_step_with(&mut ctx, "local", "api@1.0.0", None, &executors)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("adopt refused"), "{error}");
        assert!(error.contains("Service/web"), "{error}");
        assert!(error.contains("ports"), "{error}");

        let _ = std::fs::remove_dir_all(&root);
    }

    async fn published_with_presets(
        ctx: &mut Ctx,
        root: &std::path::Path,
        version: &str,
        extra: &str,
    ) {
        let dir = root.join(version);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("tenkai.toml"),
            format!(
                r#"
[product]
name = "api"
version = "{version}"

[deploy]
install = "true"

[config.overlay.replicas]
type = "integer"
{extra}
"#
            ),
        )
        .unwrap();
        crate::catalog::publish(
            ctx,
            &dir.join("tenkai.toml"),
            &crate::catalog::PublishOptions {
                allow_unsigned_development: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("preset-promote");
        crate::catalog::promote(ctx, &actor, &format!("api@{version}"), "stable")
            .await
            .unwrap();
    }

    /// Selecting a preset restarts the instance with the plan naming its
    /// source; an upgrade that changes the preset under an override reports
    /// the key, and one that drops an overridden key is refused (#1095).
    #[tokio::test]
    async fn a_preset_is_planned_with_its_sources_and_upgrade_conflicts() {
        let root = std::env::temp_dir().join(format!("tenkai-preset-{}", uuid::Uuid::new_v4()));
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let region = "[config.overlay.region]\ntype = \"string\"\n";
        published_with_presets(
            &mut ctx,
            &root,
            "1.0.0",
            &format!("{region}[config.presets.large]\nreplicas = \"5\"\nregion = \"us\"\n"),
        )
        .await;
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.insert("deployed.api".into(), "1.0.0".into());
        env.properties
            .insert("deployed_release.api".into(), release_id("api", "1.0.0"));
        ctx.put(env).await.unwrap();

        let missing =
            crate::environment::set_environment_preset(&mut ctx, "local", "api", Some("huge"))
                .await
                .unwrap_err();
        assert!(missing.to_string().contains("no preset huge"), "{missing}");
        crate::environment::set_environment_preset(&mut ctx, "local", "api", Some("large"))
            .await
            .unwrap();
        set_environment_overlay(&mut ctx, "local", "api", "replicas", "3")
            .await
            .unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(plan.steps.len(), 1, "{plan:?}");
        assert_eq!(plan.steps[0].action, Action::Restart);
        assert_eq!(
            plan.config_presets,
            [crate::environment::ConfigPresetView {
                product: "api".into(),
                preset: "large".into(),
                from_preset: vec!["region".into()],
                overridden: vec!["replicas".into()],
                conflicts: Vec::new(),
            }]
        );

        published_with_presets(
            &mut ctx,
            &root,
            "1.1.0",
            &format!("{region}[config.presets.large]\nreplicas = \"8\"\nregion = \"us\"\n"),
        )
        .await;
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(
            plan.config_presets[0].conflicts,
            ["replicas: override 3 hides preset large change 5 -> 8"]
        );

        set_environment_overlay(&mut ctx, "local", "api", "region", "eu")
            .await
            .unwrap();
        published_with_presets(
            &mut ctx,
            &root,
            "1.2.0",
            "[config.presets.large]\nreplicas = \"8\"\n",
        )
        .await;
        let refused = crate::plan::create(&mut ctx, "local").await.unwrap_err();
        assert!(
            format!("{refused:#}").contains("overlay region is not declared"),
            "{refused:#}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    async fn published_config(ctx: &mut Ctx, root: &std::path::Path, product: &str, config: &str) {
        let dir = root.join(product);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("tenkai.toml"),
            format!(
                "[product]\nname = \"{product}\"\nversion = \"1.0.0\"\n\n[deploy]\ninstall = \"true\"\n\n{config}"
            ),
        )
        .unwrap();
        crate::catalog::publish(
            ctx,
            &dir.join("tenkai.toml"),
            &crate::catalog::PublishOptions {
                allow_unsigned_development: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("value-promote");
        crate::catalog::promote(ctx, &actor, &format!("{product}@1.0.0"), "stable")
            .await
            .unwrap();
    }

    /// An environment value restarts only the instance that declares its
    /// key, and a value of the wrong type for a declaring product is refused
    /// naming the product and key (#1186).
    #[tokio::test]
    async fn an_environment_value_restarts_only_products_that_read_it() {
        let root = std::env::temp_dir().join(format!("tenkai-env-value-{}", uuid::Uuid::new_v4()));
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        published_config(
            &mut ctx,
            &root,
            "api",
            "[config.overlay.domain]\ntype = \"string\"\n",
        )
        .await;
        published_config(
            &mut ctx,
            &root,
            "web",
            "[config.overlay.size]\ntype = \"integer\"\n",
        )
        .await;
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        for product in ["api", "web"] {
            subscribe(&mut ctx, "local", product, "stable")
                .await
                .unwrap();
            env.properties
                .insert(format!("deployed.{product}"), "1.0.0".into());
            env.properties.insert(
                format!("deployed_release.{product}"),
                release_id(product, "1.0.0"),
            );
        }
        ctx.put(env).await.unwrap();

        let refused = crate::environment::set_environment_value(&mut ctx, "local", "size", "big")
            .await
            .unwrap_err();
        assert_eq!(
            format!("{refused:#}"),
            "web declares size: overlay size must be an integer"
        );
        crate::environment::set_environment_value(&mut ctx, "local", "domain", "a.test")
            .await
            .unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        let restarted: Vec<_> = plan
            .steps
            .iter()
            .map(|step| (step.product.as_str(), step.action))
            .collect();
        assert_eq!(restarted, [("api", Action::Restart)]);

        // A stored value a candidate rejects refuses the plan, naming the key.
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.insert(
            "config_values".into(),
            r#"{"domain":"a.test","size":"big"}"#.into(),
        );
        ctx.put(env).await.unwrap();
        let refused = crate::plan::create(&mut ctx, "local").await.unwrap_err();
        assert!(
            format!("{refused:#}").contains("overlay size must be an integer"),
            "{refused:#}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn operator_zero_step_plan_remains_loadable() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-operator-empty-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        published_software(&mut ctx, &root, "1.0.0").await;
        let actor = crate::auth_context::test_management_context("operator-empty");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        subscribe(&mut ctx, "local", "api", "stable").await.unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.insert("deployed.api".into(), "1.0.0".into());
        env.properties
            .insert("deployed_release.api".into(), release_id("api", "1.0.0"));
        ctx.put(env).await.unwrap();

        let stored = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert!(stored.steps.is_empty(), "{stored:?}");
        let loaded = load(&mut ctx, &stored.id).await.unwrap();
        assert_eq!(loaded.id, stored.id);
        assert_eq!(loaded.state, PlanState::Computed);
        assert!(loaded.steps.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn rollback_onto_recalled_pin_requires_audited_reason() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-recovery-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        published_software(&mut ctx, &root, "1.0.0").await;
        published_software(&mut ctx, &root, "1.1.0").await;
        env_add(&mut ctx, "local", "fixture").await.unwrap();
        let mut env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        env.properties.insert("deployed.api".into(), "1.1.0".into());
        env.properties
            .insert("deployed_prev.api".into(), "1.0.0".into());
        ctx.put(env).await.unwrap();
        let actor = crate::auth_context::test_management_context("recovery-recall");
        crate::catalog::recall(&mut ctx, &actor, "api@1.0.0")
            .await
            .unwrap();

        let denied = rollback_step(&mut ctx, "local", "api")
            .await
            .unwrap_err()
            .to_string();
        assert!(denied.contains("recalled"), "{denied}");

        let step = rollback_step_with_recovery(
            &mut ctx,
            "local",
            "api",
            Some("restore last known-good after faulty recall"),
        )
        .await
        .unwrap();
        assert_eq!(step.action, Action::Rollback);
        assert_eq!(step.to, "1.0.0");

        let _ = std::fs::remove_dir_all(&root);
    }
}
