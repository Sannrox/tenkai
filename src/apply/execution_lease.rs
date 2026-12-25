//! Environment execution ownership and generation fencing.
//!
//! One catalog lease per environment (`tenkai/environment-execution`) is the
//! only execution claim. Earlier releases also kept a claim object
//! (`<env>:execution`, then `<env>:execution:v2` with an
//! `active_environment_execution` link); those are no longer read or written.
//! Every release since 0.2.0 takes this lease before it writes such an
//! object, so a live holder of one is still refused by the lease. Only a
//! controller older than 0.2.0 held the object alone, which is outside the
//! one-minor rolling-deploy window.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context as _, Result, bail};

use crate::client::Ctx;
use crate::pb::record::Lease;

use super::ReleaseContent;

const ENVIRONMENT_LEASE_MS: i64 = 2 * 60 * 60 * 1000;
const EXECUTION_LEASE_MS: i64 = 30_000;
const MANUAL_UNLOCK_LEASE_MS: i64 = 5_000;
pub(crate) const ENVIRONMENT_LEASE_NAMESPACE: &str = "tenkai/environment-execution";

#[derive(Clone)]
pub(crate) struct EnvironmentLease {
    pub(crate) environment: String,
    owner: String,
    pub(crate) generation: u64,
    pub(crate) fencing_token: String,
    ttl_ms: i64,
    /// The lease was taken over from an expired holder (#803).
    pub(crate) took_over: bool,
}

pub(crate) async fn claim_environment(
    ctx: &mut Ctx,
    environment: &str,
    owner: &str,
) -> Result<EnvironmentLease> {
    claim_environment_with_options(ctx, environment, owner, ENVIRONMENT_LEASE_MS, false).await
}

/// A claim refused because another holder runs an apply on the environment:
/// contention, which callers may retry, unlike a store fault (#1310).
#[derive(Debug)]
pub(crate) struct ApplyInProgress {
    environment: String,
    owner: String,
}

impl std::fmt::Display for ApplyInProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "environment {} already has an apply in progress owned by {}",
            self.environment, self.owner
        )
    }
}

impl std::error::Error for ApplyInProgress {}

/// Whether `error` is contention on the environment lease, not a fault.
pub(crate) fn is_apply_in_progress(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<ApplyInProgress>()
            || matches!(
                cause.downcast_ref::<crate::client::LeaseError>(),
                Some(crate::client::LeaseError::AlreadyExists)
            )
    })
}

/// Apply lease for a topology drill. An expired holder owned by another
/// drill is taken over so crash recovery does not wait on `env unlock`.
pub(crate) async fn claim_environment_for_drill(
    ctx: &mut Ctx,
    environment: &str,
    owner: &str,
) -> Result<EnvironmentLease> {
    let now = ctx.clock().now_millis();
    let expired_drill = get_environment_lease(ctx, environment)
        .await?
        .is_some_and(|existing| {
            existing.status == "active"
                && existing.expires_at_ms <= now
                && existing.owner.starts_with("drill:")
        });
    claim_environment_with_options(ctx, environment, owner, ENVIRONMENT_LEASE_MS, expired_drill)
        .await
}

/// Owner prefix of [`claim_environment_for_completion`] leases.
const COMPLETION_OWNER: &str = "runtime-completion:";

/// Whether `lease` was left by a completion that stopped. The next one takes it
/// over, so it blocks nobody.
fn is_expired_completion(lease: &Lease, now: i64) -> bool {
    lease.status == "active"
        && lease.expires_at_ms <= now
        && lease.owner.starts_with(COMPLETION_OWNER)
}

/// How long a runtime completion may hold the environment lease.
const COMPLETION_LEASE_MS: i64 = 2 * 60 * 1000;

/// Environment lease for applying a runtime completion (#1139): short, and
/// an expired completion lease is taken over, so a server that crashed
/// mid-completion stalls delivery only for minutes and needs no unlock. Safe
/// because a completion writes only through the lease's fence and a replay
/// of an applied one changes nothing. `purpose` names the completion.
pub(crate) async fn claim_environment_for_completion(
    ctx: &mut Ctx,
    environment: &str,
    purpose: &str,
) -> Result<EnvironmentLease> {
    let now = ctx.clock().now_millis();
    let expired_completion = get_environment_lease(ctx, environment)
        .await?
        .is_some_and(|existing| is_expired_completion(&existing, now));
    claim_environment_with_options(
        ctx,
        environment,
        &format!("{COMPLETION_OWNER}{purpose}"),
        COMPLETION_LEASE_MS,
        expired_completion,
    )
    .await
}

/// Release a leftover drill apply lease from its durable fencing token.
pub(crate) async fn release_environment_fence(
    ctx: &mut Ctx,
    environment: &str,
    fencing_token: &str,
) -> Result<()> {
    release_environment(
        ctx,
        &EnvironmentLease {
            environment: environment.into(),
            owner: "released".into(),
            generation: 0,
            fencing_token: fencing_token.into(),
            ttl_ms: 0,
            took_over: false,
        },
    )
    .await
}

pub(super) async fn claim_execution_environment(
    ctx: &mut Ctx,
    environment: &str,
    owner: &str,
) -> Result<EnvironmentLease> {
    let lease =
        claim_environment_with_options(ctx, environment, owner, EXECUTION_LEASE_MS, true).await?;
    // An environment with an enrolled runtime is run by that runtime only
    // (#630). Checked while this lease is held, and a runtime claims no work
    // while it is, so the two never execute one environment together.
    let delegated = crate::runtime_credentials::runtime_managed(ctx, environment).await;
    if !matches!(delegated, Ok(false)) {
        release_environment(ctx, &lease).await?;
        delegated?;
        bail!("environment {environment} is runtime-managed; its enrolled runtime runs its plans");
    }
    crate::telemetry::record_metric(
        crate::telemetry::METRIC_LEASE_ACQUIRED,
        1.0,
        &crate::telemetry::DeliveryAttributes::new(crate::telemetry::Operation::Apply)
            .environment(environment)
            .fencing_generation(lease.generation),
    );
    Ok(lease)
}

async fn claim_environment_with_options(
    ctx: &mut Ctx,
    environment: &str,
    owner: &str,
    ttl_ms: i64,
    automatic_takeover: bool,
) -> Result<EnvironmentLease> {
    // Every new environment lease, whether from reconcile, an API apply or
    // a configuration change, needs a trusted clock.
    crate::clock_guard::require_trusted_time("environment lease grant")?;
    ctx.require_spoke_writer().await?;
    let now = ctx.clock().now_millis();
    if crate::environment::environment_retirement(ctx, environment)
        .await?
        .is_some()
    {
        anyhow::bail!("retired environment {environment} cannot accept new apply leases");
    }
    reject_foreign_migration_lock(ctx, environment, owner).await?;
    // An expired active holder replaced by this claim is a takeover (#803),
    // whether the backend replaces it inside AcquireLease (embedded) or
    // through the explicit takeover below.
    let expired_holder = get_environment_lease(ctx, environment)
        .await?
        .is_some_and(|existing| existing.status == "active" && existing.expires_at_ms <= now);
    // Maintenance/canary claims must not silently reclaim an expired active
    // lease via AcquireLease. Embedded (and the mock) treat expired holders as
    // free for acquire, which would otherwise skip the unlock gate and the
    // AlreadyExists → takeover path below.
    if !automatic_takeover
        && let Some(existing) = get_environment_lease(ctx, environment).await?
        && existing.status == "active"
        && existing.expires_at_ms <= now
    {
        bail!(
            "environment {environment} has an expired apply lease; verify no operation is running, then run `tenkaictl env unlock {environment}`"
        );
    }
    let mut took_over = expired_holder;
    let lease = match ctx
        .acquire_lease(ENVIRONMENT_LEASE_NAMESPACE, environment, owner, ttl_ms)
        .await
    {
        Ok(lease) => lease,
        Err(crate::client::LeaseError::AlreadyExists) => {
            if let Some(existing) = get_environment_lease(ctx, environment).await? {
                if existing.status == "active" && existing.expires_at_ms <= now {
                    if !automatic_takeover {
                        bail!(
                            "environment {environment} has an expired apply lease; verify no operation is running, then run `tenkaictl env unlock {environment}`"
                        );
                    }
                    took_over = true;
                    ctx.takeover_expired_lease(
                        ENVIRONMENT_LEASE_NAMESPACE,
                        environment,
                        owner,
                        &existing.fencing_token,
                        existing.expires_at_ms,
                        ttl_ms,
                    )
                    .await?
                } else {
                    return Err(ApplyInProgress {
                        environment: environment.into(),
                        owner: existing.owner,
                    }
                    .into());
                }
            } else {
                return Err(crate::client::LeaseError::AlreadyExists.into());
            }
        }
        Err(error) => return Err(error.into()),
    };
    let environment_lease = EnvironmentLease {
        environment: environment.into(),
        owner: owner.into(),
        generation: lease.generation,
        fencing_token: lease.fencing_token,
        ttl_ms,
        took_over,
    };
    if let Err(error) = reject_foreign_migration_lock(ctx, environment, owner).await {
        let _ = release_environment_lease(ctx, &environment_lease).await;
        return Err(error);
    }
    Ok(environment_lease)
}

async fn reject_foreign_migration_lock(
    ctx: &mut Ctx,
    environment: &str,
    owner: &str,
) -> Result<()> {
    let Some(lock) = ctx
        .get(&crate::ontology::package_migration_lock_id(environment))
        .await?
    else {
        return Ok(());
    };
    let lock_owner = lock
        .properties
        .get("owner")
        .map(String::as_str)
        .unwrap_or_default();
    let allowed_plan = lock
        .properties
        .get("allowed_plan_id")
        .map(String::as_str)
        .unwrap_or_default();
    let migration_owner = format!("package-migration:{lock_owner}");
    if owner != allowed_plan && owner != migration_owner {
        bail!("environment {environment} has package migration {lock_owner} in progress");
    }
    Ok(())
}

/// Named wave or topology lease the current plan execution lost (#834).
#[derive(Debug)]
pub(crate) struct ExecutionFenceLost {
    namespace: String,
    key: String,
    detail: String,
}

impl std::fmt::Display for ExecutionFenceLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "lost {} lease {}: {}",
            self.namespace, self.key, self.detail
        )
    }
}

impl std::error::Error for ExecutionFenceLost {}

pub(crate) fn is_execution_fence_lost(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<ExecutionFenceLost>())
}

pub(crate) async fn refresh_environment_lease(
    ctx: &mut Ctx,
    lease: &EnvironmentLease,
) -> Result<()> {
    Box::pin(refresh_environment_lease_inner(ctx, lease)).await
}

async fn refresh_environment_lease_inner(ctx: &mut Ctx, lease: &EnvironmentLease) -> Result<()> {
    // A copy promoted since the grant is a lost fence, not a failed step:
    // recovery would touch the target beside the new writer.
    if let Err(refusal) = ctx.require_spoke_writer().await {
        return Err(ExecutionFenceLost {
            namespace: ENVIRONMENT_LEASE_NAMESPACE.into(),
            key: lease.environment.clone(),
            detail: format!("{refusal:#}"),
        }
        .into());
    }
    let now = ctx.clock().now_millis();
    let mut refreshes = Vec::new();
    let mut held_slots = Vec::new();
    for (idx, held) in ctx.held_execution_leases.iter().enumerate() {
        refreshes.push(crate::storage::LeaseRefresh {
            namespace: held.namespace.clone(),
            key: held.key.clone(),
            fencing_token: held.fencing_token.clone(),
            ttl_ms: held.ttl_ms,
            extend: held.due_for_refresh(now),
        });
        held_slots.push(idx);
    }
    refreshes.push(crate::storage::LeaseRefresh {
        namespace: ENVIRONMENT_LEASE_NAMESPACE.into(),
        key: lease.environment.clone(),
        fencing_token: lease.fencing_token.clone(),
        ttl_ms: lease.ttl_ms,
        extend: true,
    });
    let refreshed = ctx
        .refresh_leases(refreshes)
        .await
        .map_err(|error| map_held_lease_error(ctx, lease, error))?;
    let Some(env) = refreshed.last() else {
        bail!("Tenkai refreshed no environment lease");
    };
    if env.generation != lease.generation || env.owner != lease.owner {
        bail!("Tenkai refreshed a different environment lease generation");
    }
    for (slot, updated) in held_slots.iter().zip(refreshed.iter()) {
        ctx.held_execution_leases[*slot].expires_at_ms = updated.expires_at_ms;
    }
    Ok(())
}

/// Attribute a failed batch refresh to the lease it names as
/// `namespace/key`. Naming the environment lease is a lost environment fence
/// whether or not wave leases are held. An error that names no lease fails
/// closed as the first held wave lease when one is held, and passes through
/// unchanged otherwise. A bare key is not matched: an environment name can
/// appear inside a wave lease key.
fn map_held_lease_error(
    ctx: &Ctx,
    lease: &EnvironmentLease,
    error: anyhow::Error,
) -> anyhow::Error {
    let detail = format!("{error:#}");
    let names = |namespace: &str, key: &str| detail.contains(&format!("{namespace}/{key}"));
    let (namespace, key) = if names(ENVIRONMENT_LEASE_NAMESPACE, &lease.environment) {
        (
            ENVIRONMENT_LEASE_NAMESPACE.to_string(),
            lease.environment.clone(),
        )
    } else if let Some(held) = ctx
        .held_execution_leases
        .iter()
        .find(|held| names(&held.namespace, &held.key))
        .or_else(|| ctx.held_execution_leases.first())
    {
        (held.namespace.clone(), held.key.clone())
    } else {
        return error;
    };
    ExecutionFenceLost {
        namespace,
        key,
        detail,
    }
    .into()
}

/// The environment lease as the fence of a mutation: refreshing renews it.
pub(super) struct ApplyMutationFence<'a> {
    pub(super) ctx: &'a mut Ctx,
    pub(super) lease: &'a EnvironmentLease,
}

impl crate::fenced_mutation::MutationFence for ApplyMutationFence<'_> {
    fn generation(&self) -> u64 {
        self.lease.generation
    }

    fn refresh(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(refresh_environment_lease(self.ctx, self.lease))
    }
}

/// Run an in-process mutation under the executor guard: refresh the
/// environment fence, hold the mutation lock for the whole call, and keep
/// refreshing the fence while the blocking work runs, like
/// [`run_mutation_command`] does for shell commands. Fence and lock failures
/// are outer errors. In-process work cannot be killed when the fence is lost;
/// it keeps the mutation lock until it returns, so no second guarded mutation
/// can start, and the lost fence is reported as soon as it is observed.
pub(super) async fn run_guarded_mutation<T>(
    ctx: &mut Ctx,
    lease: &EnvironmentLease,
    content: &ReleaseContent,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<Result<T, String>>
where
    T: Send + 'static,
{
    refresh_environment_lease(ctx, lease).await?;
    let lock_path = content.mutation_lock.clone();
    let (acquired_tx, mut acquired_rx) = tokio::sync::oneshot::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let mut guarded = tokio::task::spawn_blocking(move || {
        crate::fenced_mutation::with_mutation_lock_authorized(
            &lock_path,
            move || {
                // Ready/go handshake, as in the shell guard: announce the
                // held lock, then start only on explicit authorization.
                let _ = acquired_tx.send(());
                go_rx
                    .recv()
                    .map_err(|_| anyhow::anyhow!("model-runtime mutation was not authorized"))
            },
            work,
        )
    });
    let mut refresh = tokio::time::interval(std::time::Duration::from_secs(10));
    refresh.tick().await;
    // Wait for the lock while keeping the fence fresh. Losing the fence here
    // drops the go channel, so the queued task releases the lock unused.
    loop {
        tokio::select! {
            acquired = &mut acquired_rx => {
                acquired.context("guarded model-runtime mutation ended before acquiring the lock")?;
                break;
            }
            joined = &mut guarded => {
                let finished = joined.context("guarded model-runtime mutation task failed")??;
                refresh_environment_lease(ctx, lease).await?;
                return Ok(finished.map_err(|error| error.to_string()));
            }
            _ = refresh.tick() => refresh_environment_lease(ctx, lease).await?,
        }
    }
    // The lock is held; revalidate the fence before authorizing any mutation.
    refresh_environment_lease(ctx, lease).await?;
    let _ = go_tx.send(());
    let mut refresh = tokio::time::interval(std::time::Duration::from_secs(10));
    refresh.tick().await;
    let guarded = loop {
        tokio::select! {
            joined = &mut guarded => break joined.context("guarded model-runtime mutation task failed")??,
            _ = refresh.tick() => refresh_environment_lease(ctx, lease).await?,
        }
    };
    refresh_environment_lease(ctx, lease).await?;
    Ok(guarded.map_err(|error| error.to_string()))
}

/// Renew at a quarter of the shortest TTL this apply holds (#988). With the
/// production two-hour leases that is every 30 minutes, so a wait of a few
/// minutes renews only once, when it ends. A renewal that does not finish
/// within [`renewal_timeout`] counts as failed, so the work is told to stop
/// with at least half a TTL of the lease left.
fn renewal_interval(ctx: &Ctx, lease: &EnvironmentLease) -> std::time::Duration {
    let shortest = ctx
        .held_execution_leases
        .iter()
        .map(|held| held.ttl_ms)
        .fold(lease.ttl_ms, i64::min);
    interval_for_ttl(shortest)
}

fn interval_for_ttl(shortest_ttl_ms: i64) -> std::time::Duration {
    std::time::Duration::from_millis(u64::try_from(shortest_ttl_ms / 4).unwrap_or(0).max(10))
}

/// How long one renewal may take: one interval, and never more than 10 s,
/// so a stalled store is noticed as fast as before the interval grew.
fn renewal_timeout(interval: std::time::Duration) -> std::time::Duration {
    interval.min(std::time::Duration::from_secs(10))
}

/// One renewal, failing as a lost fence when it errs or does not finish
/// within `within`.
async fn renew_within(
    ctx: &mut Ctx,
    lease: &EnvironmentLease,
    within: std::time::Duration,
) -> Result<()> {
    // Once the work is told to stop, every failed renewal is a lost fence,
    // so the step takes the fence-loss exit instead of recovery.
    let detail = match tokio::time::timeout(within, refresh_environment_lease(ctx, lease)).await {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(error)) if is_execution_fence_lost(&error) => return Err(error),
        Ok(Err(error)) => format!("renewal failed: {error:#}"),
        Err(_) => format!("renewal did not finish within {} ms", within.as_millis()),
    };
    Err(ExecutionFenceLost {
        namespace: ENVIRONMENT_LEASE_NAMESPACE.into(),
        key: lease.environment.clone(),
        detail,
    }
    .into())
}

/// Sets the stop flag when dropped.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Run a blocking software-executor call while renewing the environment lease
/// (#982). A rollout may wait longer than the lease TTL; renewal keeps the
/// lease for as long as the call runs. When a renewal fails or stalls, `work`
/// sees its stop flag set and should return soon after. This waits for
/// `work` to return either way, so no executor call outlives this function.
/// If this future is dropped instead, the stop flag is set as well.
///
/// The inner result is the work's own. A lost fence is the outer error; when
/// the work failed too, the outer error names the work's failure first.
pub(crate) async fn run_with_lease_renewal<T>(
    ctx: &mut Ctx,
    lease: &EnvironmentLease,
    work: impl FnOnce(&AtomicBool) -> Result<T> + Send + 'static,
) -> Result<Result<T>>
where
    T: Send + 'static,
{
    let stop = Arc::new(AtomicBool::new(false));
    // Dropping this future (a cancelled apply) also stops the work: renewal
    // ends with the future, so the work must not keep running unfenced.
    let _stop_on_drop = StopOnDrop(stop.clone());
    let mut running = tokio::task::spawn_blocking({
        let stop = stop.clone();
        move || work(&stop)
    });
    let interval = renewal_interval(ctx, lease);
    let timeout = renewal_timeout(interval);
    let mut renew = tokio::time::interval(interval);
    renew.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    renew.tick().await;
    let mut lost = None;
    let finished = loop {
        tokio::select! {
            joined = &mut running => break joined,
            _ = renew.tick(), if lost.is_none() => {
                if let Err(error) = renew_within(ctx, lease, timeout).await {
                    stop.store(true, Ordering::SeqCst);
                    lost = Some(error);
                }
            }
        }
    };
    let finished = finished.context("software executor task failed")?;
    let fenced = match lost {
        Some(error) => Err(error),
        None => renew_within(ctx, lease, timeout).await,
    };
    match (fenced, finished) {
        (Ok(()), finished) => Ok(finished),
        (Err(fence), Ok(_)) => Err(fence),
        (Err(fence), Err(failure)) => {
            let failure =
                crate::software_executor::sanitize_diagnostic_text(&format!("{failure:#}"));
            let message = format!("{failure}; the apply lease was also lost: {fence}");
            Err(fence.context(message))
        }
    }
}

pub(super) async fn run_mutation_command(
    ctx: &mut Ctx,
    lease: &EnvironmentLease,
    content: &ReleaseContent,
    cmd: &str,
) -> Result<Result<(), String>> {
    let mut fence = ApplyMutationFence { ctx, lease };
    crate::fenced_mutation::run(
        &mut fence,
        crate::fenced_mutation::MutationCommand {
            lock_path: &content.mutation_lock,
            workdir: &content.workdir,
            environment: &content.environment,
            product: &content.product,
            instance: &content.instance,
            version: &content.manifest.product.version,
            command: cmd,
        },
    )
    .await
}

async fn release_environment_lease(ctx: &mut Ctx, lease: &EnvironmentLease) -> Result<()> {
    ctx.release_lease(
        ENVIRONMENT_LEASE_NAMESPACE,
        &lease.environment,
        &lease.fencing_token,
    )
    .await?;
    Ok(())
}

pub(crate) async fn release_environment(ctx: &mut Ctx, lease: &EnvironmentLease) -> Result<()> {
    release_environment_lease(ctx, lease).await?;
    crate::telemetry::record_metric(
        crate::telemetry::METRIC_LEASE_RELEASED,
        1.0,
        &crate::telemetry::DeliveryAttributes::new(crate::telemetry::Operation::Apply)
            .environment(&lease.environment)
            .fencing_generation(lease.generation),
    );
    Ok(())
}

pub(crate) struct EnvironmentLeaseStatus {
    pub owner: String,
}

/// Operator-facing lease/fence summary. Never includes credentials.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct EnvironmentLeaseInspect {
    /// Whether an active apply/execution lease is held.
    pub held: bool,
    /// Lease owner identity (controller id), never a bearer token.
    pub owner: Option<String>,
    pub generation: Option<u64>,
    pub expires_at_ms: Option<i64>,
    pub status: String,
}

async fn get_environment_lease(ctx: &mut Ctx, environment: &str) -> Result<Option<Lease>> {
    ctx.get_lease(ENVIRONMENT_LEASE_NAMESPACE, environment)
        .await
}

/// Inspect generation-fenced execution lease state for an environment.
pub async fn inspect_environment_lease(
    ctx: &mut Ctx,
    environment: &str,
) -> Result<EnvironmentLeaseInspect> {
    crate::ontology::validate_identifier("environment", environment)?;
    let Some(lease) = get_environment_lease(ctx, environment).await? else {
        return Ok(EnvironmentLeaseInspect {
            held: false,
            owner: None,
            generation: None,
            expires_at_ms: None,
            status: "absent".into(),
        });
    };
    Ok(EnvironmentLeaseInspect {
        held: lease.status == "active",
        owner: Some(lease.owner),
        generation: Some(lease.generation),
        expires_at_ms: Some(lease.expires_at_ms),
        status: lease.status,
    })
}

pub(crate) async fn environment_lease_status(
    ctx: &mut Ctx,
    environment: &str,
) -> Result<Option<EnvironmentLeaseStatus>> {
    let Some(lease) = get_environment_lease(ctx, environment).await? else {
        return Ok(None);
    };
    if lease.status != "active" || is_expired_completion(&lease, ctx.clock().now_millis()) {
        return Ok(None);
    }
    Ok(Some(EnvironmentLeaseStatus { owner: lease.owner }))
}

/// Whether a runtime may take work in `environment` after it enrolled
/// (#630): no server execution may still be running there. A server lease
/// past its expiry is taken over atomically, as server execution takes one
/// over, and released: its holder can no longer renew it, and its writes fail
/// their generation fence. A live lease keeps the runtime waiting. Polls
/// write nothing unless a lease is taken over.
pub(crate) async fn runtime_may_take_over(ctx: &mut Ctx, environment: &str) -> Result<bool> {
    match get_environment_lease(ctx, environment).await? {
        Some(lease) if lease.status == "active" => {
            if lease.expires_at_ms > ctx.clock().now_millis() {
                return Ok(false);
            }
        }
        _ => return Ok(true),
    }
    // Renewed meanwhile, the lease refuses this takeover, and the runtime retries.
    let lease = claim_environment_with_options(
        ctx,
        environment,
        "runtime-handoff",
        ENVIRONMENT_LEASE_MS,
        true,
    )
    .await?;
    release_environment(ctx, &lease).await?;
    Ok(true)
}

pub async fn unlock_environment(ctx: &mut Ctx, environment: &str) -> Result<String> {
    crate::ontology::validate_identifier("environment", environment)?;
    let Some(existing) = get_environment_lease(ctx, environment).await? else {
        return Ok(format!("environment {environment} has no apply lease"));
    };
    if existing.status != "active" {
        return Ok(format!("environment {environment} has no apply lease"));
    }
    if existing.expires_at_ms > ctx.clock().now_millis() {
        bail!(
            "environment {environment} has an unexpired apply lease owned by {}; stop that controller and retry after lease expiry at {}",
            existing.owner,
            existing.expires_at_ms
        );
    }
    let takeover = ctx
        .takeover_expired_lease(
            ENVIRONMENT_LEASE_NAMESPACE,
            environment,
            &format!("manual-unlock:{}", uuid::Uuid::new_v4()),
            &existing.fencing_token,
            existing.expires_at_ms,
            MANUAL_UNLOCK_LEASE_MS,
        )
        .await?;
    ctx.release_lease(
        ENVIRONMENT_LEASE_NAMESPACE,
        environment,
        &takeover.fencing_token,
    )
    .await?;
    Ok(format!("removed apply lease for environment {environment}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Ctx;

    fn context(name: &str) -> Ctx {
        let database = std::env::temp_dir().join(format!(
            "tenkai-execution-lease-{name}-{}-{}.db",
            std::process::id(),
            crate::now_millis()
        ));
        let _ = std::fs::remove_file(&database);
        Ctx::embedded(database).unwrap()
    }

    #[tokio::test]
    async fn claim_environment_requires_unlock_for_expired_lease() {
        let mut ctx = context("expired-unlock");
        ctx.acquire_lease(ENVIRONMENT_LEASE_NAMESPACE, "prod", "owner-a", 1)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let err = match claim_environment(&mut ctx, "prod", "owner-b").await {
            Ok(_) => panic!("expired lease must require unlock"),
            Err(error) => error.to_string(),
        };
        assert!(
            err.contains("expired apply lease") && err.contains("env unlock"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn only_a_lapsed_completion_lease_is_taken_over_by_a_completion() {
        let mut ctx = context("completion-takeover");
        // A server crashed while applying a completion.
        ctx.acquire_lease(
            ENVIRONMENT_LEASE_NAMESPACE,
            "prod",
            "runtime-completion:plan-1",
            1,
        )
        .await
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let lease = claim_environment_for_completion(&mut ctx, "prod", "plan-1")
            .await
            .unwrap();
        assert!(lease.took_over);
        release_environment(&mut ctx, &lease).await.unwrap();

        // Any other lapsed holder still needs an operator's unlock.
        ctx.acquire_lease(ENVIRONMENT_LEASE_NAMESPACE, "prod", "plan-2", 1)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let refused = match claim_environment_for_completion(&mut ctx, "prod", "plan-1").await {
            Ok(_) => panic!("a lapsed apply lease must require unlock"),
            Err(error) => error.to_string(),
        };
        assert!(refused.contains("env unlock"), "{refused}");
    }

    #[tokio::test]
    async fn claim_execution_environment_takeovers_expired_lease() {
        let mut ctx = context("expired-takeover");
        ctx.acquire_lease(ENVIRONMENT_LEASE_NAMESPACE, "prod", "owner-a", 1)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let lease = claim_execution_environment(&mut ctx, "prod", "owner-b")
            .await
            .unwrap();
        assert!(lease.generation >= 2);
        // Observations under this lease attribute it to a takeover (#803).
        assert!(lease.took_over);
        release_environment(&mut ctx, &lease).await.unwrap();
        let fresh = claim_execution_environment(&mut ctx, "prod", "owner-c")
            .await
            .unwrap();
        assert!(!fresh.took_over);
        release_environment(&mut ctx, &fresh).await.unwrap();
    }

    #[tokio::test]
    async fn the_server_does_not_execute_an_environment_with_an_enrolled_runtime() {
        let mut ctx = context("enrolled-runtime");
        crate::runtime_credentials::mark_runtime_managed(&mut ctx, "prod")
            .await
            .unwrap();
        let refused = match claim_execution_environment(&mut ctx, "prod", "plan-1").await {
            Ok(_) => panic!("an enrolled environment must not execute on the server"),
            Err(error) => error.to_string(),
        };
        assert!(refused.contains("runtime-managed"), "{refused}");
        // The lease it took to check is released again.
        assert!(
            environment_lease_status(&mut ctx, "prod")
                .await
                .unwrap()
                .is_none()
        );
        // Other environment work, such as a configuration change, still runs.
        let lease = claim_environment(&mut ctx, "prod", "config").await.unwrap();
        release_environment(&mut ctx, &lease).await.unwrap();
    }

    #[tokio::test]
    async fn a_held_execution_lease_is_refreshed_with_the_environment_fence() {
        let mut ctx = context("held-refresh");
        let held = ctx
            .acquire_lease("tenkai/topology-availability", "ledger-ha", "wave", 60_000)
            .await
            .unwrap();
        ctx.held_execution_leases = vec![crate::client::HeldExecutionLease::new(
            "tenkai/topology-availability",
            "ledger-ha",
            held.fencing_token.clone(),
            120_000,
        )];
        let before = ctx
            .get_lease("tenkai/topology-availability", "ledger-ha")
            .await
            .unwrap()
            .unwrap();
        let lease = claim_environment(&mut ctx, "prod", "plan-1").await.unwrap();
        refresh_environment_lease(&mut ctx, &lease).await.unwrap();
        let after = ctx
            .get_lease("tenkai/topology-availability", "ledger-ha")
            .await
            .unwrap()
            .unwrap();
        assert!(
            after.expires_at_ms > before.expires_at_ms,
            "before={} after={}",
            before.expires_at_ms,
            after.expires_at_ms
        );
        let err = ctx
            .acquire_lease("tenkai/topology-availability", "ledger-ha", "other", 1_000)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("already exists") || err.contains("held"),
            "{err}"
        );
        release_environment(&mut ctx, &lease).await.unwrap();
    }

    #[tokio::test]
    async fn a_lost_held_execution_lease_fails_closed_naming_it() {
        let mut ctx = context("held-lost");
        let held = ctx
            .acquire_lease("tenkai/topology-availability", "ledger-ha", "wave", 60_000)
            .await
            .unwrap();
        ctx.release_lease(
            "tenkai/topology-availability",
            "ledger-ha",
            &held.fencing_token,
        )
        .await
        .unwrap();
        ctx.held_execution_leases = vec![crate::client::HeldExecutionLease::new(
            "tenkai/topology-availability",
            "ledger-ha",
            held.fencing_token,
            60_000,
        )];
        let lease = claim_environment(&mut ctx, "prod", "plan-1").await.unwrap();
        let err = refresh_environment_lease(&mut ctx, &lease)
            .await
            .unwrap_err();
        assert!(is_execution_fence_lost(&err), "{err:#}");
        assert!(err.to_string().contains("ledger-ha"), "{err:#}");
        release_environment(&mut ctx, &lease).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_wait_longer_than_the_lease_ttl_keeps_the_lease() {
        // An 8 s TTL renews every 2 s and gives each renewal 2 s. That is twice
        // the 1 s that flaked under full-suite load (#1031, #1473), and the
        // test runs about as long as before.
        const TTL_MS: i64 = 8_000;
        let mut ctx = context("renew-slow");
        let claimed_at = crate::now_millis();
        let lease = claim_environment_with_options(&mut ctx, "prod", "plan-1", TTL_MS, false)
            .await
            .unwrap();
        // The control: same TTL, never renewed.
        let control = claim_environment_with_options(&mut ctx, "stage", "plan-2", TTL_MS, false)
            .await
            .unwrap();
        // Work until both leases' first expiry has passed, by the store's clock.
        let past_expiry = claimed_at + TTL_MS + TTL_MS / 4;
        let waited = run_with_lease_renewal(&mut ctx, &lease, move |stop| {
            while crate::now_millis() <= past_expiry {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Ok(stop.load(Ordering::SeqCst))
        })
        .await
        .unwrap()
        .unwrap();
        assert!(!waited, "a renewed lease must not stop the work");
        // The control lease expired, so the wait outlived the TTL.
        release_environment(&mut ctx, &control)
            .await
            .expect_err("an unrenewed lease is gone after the wait");
        // Releasing proves this apply is still the fenced holder.
        release_environment(&mut ctx, &lease).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_lease_stops_the_work_before_reporting_it() {
        let mut ctx = context("renew-lost");
        ctx.held_execution_leases = vec![crate::client::HeldExecutionLease::new(
            "tenkai/topology-availability",
            "ledger-ha",
            "stale",
            60_000,
        )];
        let lease = claim_environment_with_options(&mut ctx, "prod", "plan-1", 300, false)
            .await
            .unwrap();
        let stopped = Arc::new(AtomicBool::new(false));
        let err = run_with_lease_renewal(&mut ctx, &lease, {
            let stopped = stopped.clone();
            move |stop| -> Result<()> {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while std::time::Instant::now() < deadline {
                    if stop.load(Ordering::SeqCst) {
                        stopped.store(true, Ordering::SeqCst);
                        bail!("Deployment web cannot become Available: CrashLoopBackOff");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Ok(())
            }
        })
        .await
        .unwrap_err();
        assert!(is_execution_fence_lost(&err), "{err:#}");
        assert!(
            stopped.load(Ordering::SeqCst),
            "the work must see the stop before the lost fence is reported"
        );
        // The step's own failure leads; the lost lease follows it.
        assert!(
            err.to_string()
                .starts_with("Deployment web cannot become Available: CrashLoopBackOff; the apply lease was also lost: lost tenkai/topology-availability lease ledger-ha"),
            "{err}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancelled_apply_stops_the_work() {
        let mut ctx = context("renew-cancel");
        let lease = claim_environment(&mut ctx, "prod", "plan-1").await.unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
        let apply = tokio::spawn(async move {
            run_with_lease_renewal(&mut ctx, &lease, move |stop| {
                started_tx.send(()).unwrap();
                while !stop.load(Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                stopped_tx.send(()).unwrap();
                Ok(())
            })
            .await
        });
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        apply.abort();
        tokio::task::spawn_blocking(move || {
            stopped_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("dropping the apply must stop the work")
        })
        .await
        .unwrap();
    }

    /// Hour-long leases renew every quarter TTL, not every 10 s (#988); a
    /// renewal still times out within 10 s, and short TTLs keep a short
    /// cadence.
    #[test]
    fn renewal_follows_the_shortest_ttl_and_times_out_within_ten_seconds() {
        use std::time::Duration;
        let two_hours = interval_for_ttl(ENVIRONMENT_LEASE_MS);
        assert_eq!(two_hours, Duration::from_secs(30 * 60));
        assert_eq!(renewal_timeout(two_hours), Duration::from_secs(10));
        let short = interval_for_ttl(30_000);
        assert_eq!(short, Duration::from_millis(7_500));
        assert_eq!(renewal_timeout(short), short);
        assert_eq!(interval_for_ttl(0), Duration::from_millis(10));
    }

    #[test]
    fn a_held_lease_is_due_when_less_than_a_third_of_ttl_remains() {
        let held = crate::client::HeldExecutionLease::new(
            "tenkai/wave-execution",
            "roll",
            "token",
            120_000,
        );
        assert!(held.due_for_refresh(1_000), "unknown expiry must refresh");
        let held = held.until(1_000 + 80_000);
        assert!(
            !held.due_for_refresh(1_000),
            "two-thirds of TTL remaining must skip"
        );
        let held = held.until(1_000 + 30_000);
        assert!(held.due_for_refresh(1_000), "ttl/4 remaining must refresh");
    }

    #[tokio::test]
    async fn a_held_execution_lease_with_ttl_remaining_is_not_refreshed() {
        let mut ctx = context("held-skip");
        let held = ctx
            .acquire_lease("tenkai/topology-availability", "ledger-ha", "wave", 120_000)
            .await
            .unwrap();
        ctx.held_execution_leases = vec![
            crate::client::HeldExecutionLease::new(
                "tenkai/topology-availability",
                "ledger-ha",
                held.fencing_token.clone(),
                120_000,
            )
            .until(held.expires_at_ms),
        ];
        let before = ctx
            .get_lease("tenkai/topology-availability", "ledger-ha")
            .await
            .unwrap()
            .unwrap();
        let lease = claim_environment(&mut ctx, "prod", "plan-1").await.unwrap();
        refresh_environment_lease(&mut ctx, &lease).await.unwrap();
        let after = ctx
            .get_lease("tenkai/topology-availability", "ledger-ha")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            after.expires_at_ms, before.expires_at_ms,
            "a 2h-class lease must not refresh on the 10s fence"
        );
        release_environment(&mut ctx, &lease).await.unwrap();
    }

    fn prod_lease() -> EnvironmentLease {
        EnvironmentLease {
            environment: "prod".into(),
            owner: "apply".into(),
            generation: 1,
            fencing_token: "token".into(),
            ttl_ms: 60_000,
            took_over: false,
        }
    }

    /// #1349: a refresh error is attributed to the lease it names, and the
    /// environment lease is a lost fence whether or not wave leases are held.
    #[test]
    fn a_batch_refresh_failure_is_attributed_to_the_lease_it_names() {
        let mut ctx = context("map-held-err");
        let lease = prod_lease();
        let lost = |ctx: &Ctx, message: &str| {
            let err = map_held_lease_error(ctx, &lease, anyhow::anyhow!(message.to_owned()));
            err.chain()
                .find_map(|cause| cause.downcast_ref::<ExecutionFenceLost>())
                .map(|lost| format!("{}/{}", lost.namespace, lost.key))
        };
        let environment_lost =
            "embedded lease tenkai/environment-execution/prod is not the active fenced holder";

        assert_eq!(lost(&ctx, "catalog writer unavailable"), None);
        assert_eq!(
            lost(&ctx, environment_lost).as_deref(),
            Some("tenkai/environment-execution/prod")
        );

        ctx.held_execution_leases = ["prod-roll", "roll"]
            .into_iter()
            .map(|key| {
                crate::client::HeldExecutionLease::new(
                    "tenkai/wave-execution",
                    key,
                    "token",
                    60_000,
                )
            })
            .collect();
        assert_eq!(
            lost(&ctx, environment_lost).as_deref(),
            Some("tenkai/environment-execution/prod")
        );
        // The full `namespace/key` decides; `roll` inside `prod-roll` does not.
        assert_eq!(
            lost(
                &ctx,
                "lease tenkai/wave-execution/roll is not the active fenced holder"
            )
            .as_deref(),
            Some("tenkai/wave-execution/roll")
        );
        // Naming no lease still fails closed while wave leases are held.
        assert_eq!(
            lost(&ctx, "catalog writer unavailable").as_deref(),
            Some("tenkai/wave-execution/prod-roll")
        );
    }

    #[test]
    fn fence_loss_is_visible_through_anyhow_context() {
        let err = anyhow::Error::from(ExecutionFenceLost {
            namespace: "tenkai/wave-execution".into(),
            key: "ledger-roll".into(),
            detail: "lease not held".into(),
        })
        .context("refreshing environment apply lease during SLO sampling");
        assert!(is_execution_fence_lost(&err), "{err:#}");
        assert!(format!("{err:#}").contains("ledger-roll"), "{err:#}");
    }
}
