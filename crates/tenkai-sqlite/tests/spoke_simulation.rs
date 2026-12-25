//! Spoke promotion under seeded schedules (#1741, ADR 0067).
//!
//! Three hosts share one lease folder and one shipped backup. Every host has
//! its own clock and its own copies of the store, and runs the real promotion,
//! the real receipt path and real applies. A wrapper around the store draws
//! from the seed before and after every call: it continues, stalls, fails the
//! call, crashes the host, or runs steps of the other hosts first. The same
//! seed gives the same schedule.
//!
//! Run more seeds by hand when promotion or fencing changes:
//! `SPOKE_SIM_FIRST=1000 SPOKE_SIM_SEEDS=500 cargo test -p tenkai-sqlite
//! --test spoke_simulation -- --nocapture`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tenkai::apply::{ExecutionAuthorization, ExecutionOptions, execute_with_options};
use tenkai::client::Ctx;
use tenkai::clock::Clock;
use tenkai::feedback_observation::FeedbackObservation;
use tenkai::pb::graph_action::{ActionResult, ActionTypeDef};
use tenkai::pb::record::{Decision, Lease, Link, Object, ObjectChange, ObjectType};
use tenkai::plan;
use tenkai::software_executor::{
    SoftwareApplyRequest, SoftwareExecutor, SoftwareExecutors, SoftwareObserveStatus,
};
use tenkai::spoke_fence::SpokeFence;
use tenkai::spoke_standby::{LEASE_TTL, SpokeNode, SpokeStep, example_profile, promote_on_disk};
use tenkai::storage::*;
use tenkai_sqlite::{SqliteStore, copy_store_file};

type AnyResult<T> = anyhow::Result<T>;
type Result<T> = std::result::Result<T, StoreError>;

const HOSTS: u64 = 3;
/// Top-level and nested steps of one run.
const STEPS: u64 = 240;
const START_MS: i64 = 1_800_000_000_000;
/// The first action of [`Sim::act`] that applies a new plan.
const APPLY: u64 = 11;
const PRODUCTS: [&str; 2] = ["core", "edge"];
/// The high half of a generation is the promotion's epoch (ADR 0066).
const EPOCH_SHIFT: u32 = 32;

/// One simulated machine. `node` is the running process, `copy` its disk.
struct Host {
    clock: Clock,
    node: Option<Node>,
    copy: Option<String>,
    /// The process crashed: every later call of it fails.
    dead: bool,
    /// A step of this host is on the stack.
    busy: bool,
    /// The running apply passed its fence check while this copy was the last
    /// one promoted, and has not deployed since. ADR 0066 allows the one
    /// command that follows such a check, however long the host stalls.
    checked: bool,
    /// The running apply is of a plan its store already records as succeeded.
    replaying: bool,
}

struct Node {
    copy: String,
    store: Arc<FaultStore>,
    spoke: Option<SpokeNode>,
}

struct World {
    template: Arc<Template>,
    root: PathBuf,
    rng: u64,
    hosts: Vec<Host>,
    steps: u64,
    depth: u32,
    copies: u32,
    shipped: bool,
    plans: Vec<String>,
    /// Epoch each copy was last promoted at, and the highest of them.
    promoted: BTreeMap<String, u64>,
    latest: u64,
    /// The copy that first recorded or deployed at a generation.
    writers: BTreeMap<u64, String>,
    executors: BTreeMap<u64, String>,
    run: Run,
}

/// What one seed did.
#[derive(Default, Debug, PartialEq)]
struct Run {
    trace: Vec<String>,
    violations: Vec<String>,
    counts: BTreeMap<&'static str, u64>,
}

#[derive(Clone)]
struct Sim(Arc<Mutex<World>>);

/// The store as one host sees it. Every call may be disturbed on both sides.
struct FaultStore {
    sim: Sim,
    host: usize,
    copy: String,
    inner: SqliteStore,
}

macro_rules! forward {
    ($port:ident; $(fn $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {$(
        fn $name(&self $(, $arg: $ty)*) -> $ret {
            self.call(stringify!($name), || $port::$name(&self.inner $(, $arg)*))
        }
    )*};
}

impl CatalogGraph for FaultStore {
    forward! {
        CatalogGraph;
        fn writes_after(tenant: Option<&str>, after: i64, limit: usize) -> AnyResult<Vec<CatalogWrite>>;
        fn latest_write(tenant: Option<&str>) -> AnyResult<i64>;
        fn prune_writes(tenant: Option<&str>, before_ms: i64) -> AnyResult<()>;
        fn get(tenant: Option<&str>, id: &str) -> AnyResult<Option<Object>>;
        fn create(tenant: Option<&str>, object: Object) -> Result<Object>;
        fn put(tenant: Option<&str>, object: Object) -> AnyResult<Object>;
        fn delete(tenant: Option<&str>, id: &str) -> AnyResult<()>;
        fn list_kind(tenant: Option<&str>, kind: &str) -> AnyResult<Vec<Object>>;
        fn list_kind_ids(tenant: Option<&str>, kind: &str) -> AnyResult<Vec<String>>;
        fn find_by_property(tenant: Option<&str>, kind: &str, key: &str, value: &str) -> AnyResult<Vec<Object>>;
        fn find_by_property_matching(tenant: Option<&str>, query: tenkai::embedded::PropertyIndexQuery<'_>) -> AnyResult<Vec<Object>>;
        fn create_link(tenant: Option<&str>, link: Link, fail_if_exists: bool) -> Result<()>;
        fn unlink(tenant: Option<&str>, id: &str) -> AnyResult<()>;
        fn links(tenant: Option<&str>, object_id: &str, relation: &str, direction: &str) -> AnyResult<Vec<Link>>;
        fn linked(tenant: Option<&str>, object_id: &str, relation: &str, direction: &str) -> AnyResult<Vec<Object>>;
        fn acquire_lease(tenant: Option<&str>, namespace: &str, key: &str, owner: &str, ttl_ms: i64) -> AnyResult<Lease>;
        fn get_lease(tenant: Option<&str>, namespace: &str, key: &str) -> AnyResult<Option<Lease>>;
        fn refresh_lease(tenant: Option<&str>, namespace: &str, key: &str, fencing_token: &str, ttl_ms: i64) -> AnyResult<Lease>;
        fn refresh_leases_and_guarded_put(tenant: Option<&str>, refreshes: &[LeaseRefresh], object: Object, object_namespace: &str, object_key: &str, object_fencing_token: &str) -> AnyResult<(Vec<Lease>, Object)>;
        fn release_lease(tenant: Option<&str>, namespace: &str, key: &str, fencing_token: &str) -> AnyResult<Lease>;
        fn takeover_lease(tenant: Option<&str>, namespace: &str, key: &str, owner: &str, expected_token: &str, expected_expires_at: i64, ttl_ms: i64) -> AnyResult<Lease>;
        fn guarded_put(tenant: Option<&str>, object: Object, namespace: &str, key: &str, fencing_token: &str, create: bool) -> AnyResult<Object>;
        fn guarded_put_many(tenant: Option<&str>, objects: Vec<Object>, namespace: &str, key: &str, fencing_token: &str) -> AnyResult<()>;
        fn put_with_provider_events(tenant: Option<&str>, object: Object, events: &[ProviderEventRecord], observations: &[FeedbackObservation]) -> AnyResult<Object>;
        fn put_objects_with_provider_events(tenant: Option<&str>, objects: &[Object], events: &[ProviderEventRecord], observations: &[FeedbackObservation]) -> AnyResult<()>;
        fn guarded_put_objects_with_provider_events(tenant: Option<&str>, objects: Vec<Object>, namespace: &str, key: &str, fencing_token: &str, events: &[ProviderEventRecord], observations: &[FeedbackObservation]) -> AnyResult<()>;
        fn feedback_observations(tenant: Option<&str>, environment: &str) -> AnyResult<Vec<FeedbackObservation>>;
        fn register_schema(tenant: Option<&str>, schema: ObjectType) -> Result<()>;
        fn schemas(tenant: Option<&str>) -> AnyResult<Vec<ObjectType>>;
        fn register_action(tenant: Option<&str>, action: ActionTypeDef) -> Result<()>;
        fn execute_action(tenant: Option<&str>, action: &str, params: HashMap<String, String>, dry_run: bool) -> AnyResult<ActionResult>;
        fn decisions(tenant: Option<&str>, actor: &str, action: &str, after: i64) -> AnyResult<Vec<Decision>>;
        fn changes(tenant: Option<&str>, object_id: &str) -> AnyResult<Vec<ObjectChange>>;
        fn put_keeping_property(tenant: Option<&str>, object: Object, key: &str) -> AnyResult<Object>;
        fn delete_if_property(tenant: Option<&str>, id: &str, key: &str, value: &str) -> AnyResult<bool>;
    }

    /// The last store call of a fence check. The shared folder was read right
    /// before it, so this is the moment the check is judged at.
    fn refresh_leases(
        &self,
        tenant: Option<&str>,
        refreshes: &[LeaseRefresh],
    ) -> AnyResult<Vec<Lease>> {
        {
            let mut world = self.sim.world();
            let last = world.promoted.get(&self.copy) == Some(&world.latest);
            world.hosts[self.host].checked = last;
        }
        self.call("refresh_leases", || {
            CatalogGraph::refresh_leases(&self.inner, tenant, refreshes)
        })
    }
}

impl OperationalStore for FaultStore {
    forward! {
        OperationalStore;
        fn publish_release(release: &ReleaseRecord) -> Result<()>;
        fn get_release(id: &str) -> Result<Option<ReleaseRecord>>;
        fn promote_channel(channel: &ChannelRecord) -> Result<ChannelRecord>;
        fn put_environment(environment: &EnvironmentRecord) -> Result<EnvironmentRecord>;
        fn get_environment(id: &str) -> Result<Option<EnvironmentRecord>>;
        fn list_environment_ids() -> Result<Vec<String>>;
        fn list_active_environment_ids() -> Result<Vec<String>>;
        fn create_plan(plan: &PlanRecord) -> Result<()>;
        fn get_plan(id: &str) -> Result<Option<PlanRecord>>;
        fn transition_plan(id: &str, owner: &str, generation: u64, status: PlanStatus, detail: &str) -> Result<PlanRecord>;
        fn acquire_lease(environment: &str, owner: &str, expires_at: i64) -> Result<LeaseRecord>;
        fn current_lease(environment: &str) -> Result<Option<LeaseRecord>>;
        fn get_receipt(id: &str) -> Result<Option<ReceiptRecord>>;
        fn record_offline_import(receipt: &OfflineImportRecord, steps: &[OfflineStepImportRecord]) -> Result<()>;
        fn get_offline_import(bundle_digest: &str) -> Result<Option<OfflineImportRecord>>;
        fn create_rollback(owner: &str, rollback: &RollbackRecord) -> Result<()>;
        fn transition_rollback(id: &str, owner: &str, generation: u64, status: RollbackStatus, checkpoint_json: &str, detail: &str) -> Result<RollbackRecord>;
        fn pending_rollbacks() -> Result<Vec<RollbackRecord>>;
        fn enqueue_provider_event(event: &ProviderEventRecord) -> Result<()>;
        fn list_provider_events(provider_kind: &str, environment_id: &str, limit: usize) -> Result<Vec<ProviderEventRecord>>;
        fn list_provider_events_after(provider_kind: &str, environment_id: &str, after: Option<&ProviderEventPosition>, limit: usize) -> Result<Vec<(ProviderEventPosition, ProviderEventRecord)>>;
        fn list_failing_provider_events(provider_kind: &str, environment_id: &str, limit: usize) -> Result<Vec<ProviderEventRecord>>;
        fn claim_provider_events(now: i64, limit: usize, claim_token: &str, claim_until: i64) -> Result<Vec<ProviderEventRecord>>;
        fn claim_provider_events_for_kind(provider_kind: &str, now: i64, limit: usize, claim_token: &str, claim_until: i64) -> Result<Vec<ProviderEventRecord>>;
        fn reserve_provider_event_sequence(provider_kind: &str, id: &str, claim_token: &str) -> Result<i64>;
        fn bind_provider_event_collection_time(provider_kind: &str, id: &str, claim_token: &str, payload_json: &str) -> Result<()>;
        fn record_provider_failure(provider_kind: &str, id: &str, claim_token: &str, next_attempt_at: i64, error: &str) -> Result<()>;
        fn mark_provider_event_delivered(provider_kind: &str, id: &str, claim_token: &str, delivered_at: i64) -> Result<()>;
        fn append_audit(event: &AuditRecord) -> Result<()>;
        fn audit_events() -> Result<Vec<AuditRecord>>;
        fn append_change_event(occurred_at: i64, kind: &str, resource: &str, environment_id: &str) -> Result<tenkai::change_stream::ChangeEvent>;
        fn append_change_event_once(occurred_at: i64, kind: tenkai::change_stream::ChangeEventKind, resource: &str, since: i64, only_after_another: bool) -> Result<Option<tenkai::change_stream::ChangeEvent>>;
        fn list_change_events_after(cursor: i64, limit: usize) -> Result<Vec<tenkai::change_stream::ChangeEvent>>;
        fn check_health() -> Result<()>;
        fn claim_runtime_plan(environment: &str, plan_id: &str, owner: &str, expires_at: i64) -> Result<Option<RuntimeClaim>>;
        fn renew_runtime_plan(plan_id: &str, owner: &str, generation: u64, expires_at: i64) -> Result<Option<RuntimeClaim>>;
        fn complete_runtime_plan(plan_id: &str, owner: &str, generation: u64, completion_json: &str) -> Result<()>;
        fn runtime_runners() -> Result<Vec<RuntimeRunnerRecord>>;
        fn runtime_activity() -> Result<Vec<RuntimeActivityRecord>>;
        fn certified_runtime_runners() -> Result<Vec<String>>;
        fn live_runtime_claim_owners(now: i64) -> Result<Vec<String>>;
    }

    fn runtime_capabilities(&self) -> tenkai::runtime_capabilities::ComponentCapabilities {
        self.inner.runtime_capabilities()
    }

    fn takeover_expired_lease(
        &self,
        environment: &str,
        owner: &str,
        generation: u64,
        expires_at: i64,
        evidence_json: &str,
    ) -> Result<LeaseRecord> {
        self.call("takeover_expired_lease", || {
            let lease = self.inner.takeover_expired_lease(
                environment,
                owner,
                generation,
                expires_at,
                evidence_json,
            )?;
            self.sim.promoted(&self.copy, lease.generation);
            Ok(lease)
        })
    }

    fn record_receipt(&self, owner: &str, receipt: &ReceiptRecord) -> Result<()> {
        self.call("record_receipt", || {
            if self.inner.get_receipt(&receipt.id)?.is_some() {
                self.sim
                    .violate(format!("replay: {} already had a receipt", receipt.id));
            }
            self.inner.record_receipt(owner, receipt)?;
            self.sim.recorded(&self.copy, receipt.lease_generation);
            Ok(())
        })
    }
}

impl StoreBackup for FaultStore {
    fn backup(&self, destination: &Path) -> AnyResult<()> {
        self.call("backup", || self.inner.backup(destination))
    }
}

impl FaultStore {
    fn call<T, E: From<StoreError>>(
        &self,
        name: &str,
        call: impl FnOnce() -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        self.sim.disturb(self.host, name, "before")?;
        let result = call();
        self.sim.disturb(self.host, name, "after")?;
        result
    }
}

/// The deploy target. A deploy is the effect the fence protects.
struct Deployer {
    sim: Sim,
    host: usize,
    copy: String,
}

impl SoftwareExecutor for Deployer {
    fn apply(&self, request: &SoftwareApplyRequest) -> AnyResult<()> {
        let generation = request
            .apply_attempt
            .strip_prefix("lease-")
            .and_then(|generation| generation.parse().ok())
            .expect("a leased apply names its generation");
        self.sim
            .deployed(self.host, &self.copy, generation, &request.product)
    }
    fn remove(&self, request: &SoftwareApplyRequest) -> AnyResult<()> {
        self.apply(request)
    }
    fn observe(&self, _request: &SoftwareApplyRequest) -> AnyResult<SoftwareObserveStatus> {
        Ok(SoftwareObserveStatus::Present)
    }
}

impl World {
    /// splitmix64: a number below `n`.
    fn random(&mut self, n: u64) -> u64 {
        self.rng = self.rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % n
    }

    fn log(&mut self, line: impl std::fmt::Display) {
        let clocks: Vec<_> = self
            .hosts
            .iter()
            .map(|host| host.clock.now_millis() - START_MS)
            .collect();
        let indent = self.depth as usize * 2;
        self.run
            .trace
            .push(format!("{:indent$}{clocks:?} {line}", ""));
    }

    fn advance(&self, ms: u64) {
        for host in &self.hosts {
            host.clock.advance(Duration::from_millis(ms));
        }
    }

    fn count(&mut self, what: &'static str) {
        *self.run.counts.entry(what).or_default() += 1;
    }

    fn violate(&mut self, violation: String) {
        self.log(format_args!("VIOLATION {violation}"));
        self.run.violations.push(violation);
    }
}

impl Sim {
    /// Never held while another host's steps run.
    fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap()
    }

    fn violate(&self, violation: String) {
        self.world().violate(violation);
    }

    /// What a store call of `host` meets on either side.
    fn disturb(&self, host: usize, call: &str, side: &str) -> Result<()> {
        let down = || {
            Err(StoreError::AdapterUnavailable(
                "simulated: unavailable".into(),
            ))
        };
        let mut world = self.world();
        if world.hosts[host].dead {
            return down();
        }
        // An apply makes about a hundred calls. The ones that decide who may
        // write are disturbed often, the rest rarely.
        let fencing = call.contains("lease") || call.contains("receipt");
        let nested = match world.random(if fencing { 120 } else { 2_000 }) {
            0 => {
                world.log(format_args!("h{host} CRASH {side} {call}"));
                world.hosts[host].dead = true;
                return down();
            }
            1 => {
                world.log(format_args!("h{host} FAULT {side} {call}"));
                return down();
            }
            2..=5 => {
                let ms = 1 + world.random(20_000);
                world.log(format_args!("h{host} STALL {ms} {side} {call}"));
                world.advance(ms);
                return Ok(());
            }
            6..=17 if world.depth < 3 => 1 + world.random(6),
            _ => return Ok(()),
        };
        world.log(format_args!("h{host} preempted {side} {call}"));
        world.depth += 1;
        drop(world);
        // A new thread: this one may be inside the apply's async runtime.
        std::thread::scope(|scope| {
            scope.spawn(|| (0..nested).for_each(|_| self.step()));
        });
        self.world().depth -= 1;
        Ok(())
    }

    /// `copy` took its lease over at `generation`.
    fn promoted(&self, copy: &str, generation: u64) {
        let mut world = self.world();
        let epoch = generation >> EPOCH_SHIFT;
        world.promoted.insert(copy.into(), epoch);
        world.latest = world.latest.max(epoch);
        world.count("promotions");
    }

    /// `copy` recorded a receipt at writer `generation`.
    fn recorded(&self, copy: &str, generation: u64) {
        let mut world = self.world();
        world.count("receipts");
        let first = world.writers.entry(generation).or_insert(copy.into());
        if first != copy {
            let shared = format!("shared generation: {first} and {copy} recorded at {generation}");
            world.violate(shared);
        }
    }

    /// `copy` on `host` deploys `product` at execution `generation`.
    fn deployed(&self, host: usize, copy: &str, generation: u64, product: &str) -> AnyResult<()> {
        let mut world = self.world();
        anyhow::ensure!(!world.hosts[host].dead, "simulated: host is down");
        world.count("deploys");
        world.log(format_args!(
            "h{host} DEPLOY {product} from {copy} at {generation:#x}"
        ));
        let first = world.executors.entry(generation).or_insert(copy.into());
        if first != copy {
            let shared = format!("shared generation: {first} and {copy} deployed at {generation}");
            world.violate(shared);
        }
        if world.hosts[host].replaying {
            world.violate(format!("replay: {copy} ran a plan it records as succeeded"));
        }
        let superseded = world.promoted.get(copy) != Some(&world.latest);
        if !std::mem::take(&mut world.hosts[host].checked) {
            world.violate(format!(
                "stale: {copy} deployed without a passing fence check"
            ));
        } else if superseded {
            world.count("deploys in the ADR 0066 window");
        }
        Ok(())
    }

    /// One step of a random host, or time passing.
    fn step(&self) {
        let (host, action) = {
            let mut world = self.world();
            world.steps += 1;
            let host = world.random(HOSTS) as usize;
            let action = world.random(20);
            if action < 2 {
                let ms = 1 + world.random(20_000);
                if action == 0 {
                    world.log(format_args!("time +{ms}"));
                    world.advance(ms);
                } else {
                    world.log(format_args!("h{host} clock jumps +{ms}"));
                    let clock = &world.hosts[host].clock;
                    clock.advance(Duration::from_millis(ms));
                }
                return;
            }
            if std::mem::replace(&mut world.hosts[host].busy, true) {
                return;
            }
            (host, action)
        };
        let node = self.world().hosts[host].node.take();
        let node = match node {
            Some(node) => self.act(host, node, action),
            None => self.come_up(host, action),
        };
        let mut world = self.world();
        let host = &mut world.hosts[host];
        host.busy = false;
        host.node = node.filter(|_| !std::mem::take(&mut host.dead));
    }

    /// A stopped host starts its copy, promotes it, or restores the backup.
    fn come_up(&self, host: usize, action: u64) -> Option<Node> {
        let (copy, promoted) = {
            let world = self.world();
            let copy = world.hosts[host].copy.clone();
            let promoted = copy
                .as_ref()
                .is_some_and(|c| world.promoted.contains_key(c));
            (copy, promoted)
        };
        let copy = match (copy, action) {
            (Some(copy), 2..=15) => copy,
            _ => self.restore(host)?,
        };
        match action {
            2..=9 if promoted => self.start(host, &copy),
            // The operator forgot the promotion, and the spoke applies at once.
            2..=4 | 17..=19 => {
                let node = self.start(host, &copy)?;
                self.act(host, node, APPLY)
            }
            _ => self.promote(host, &copy),
        }
    }

    fn restore(&self, host: usize) -> Option<String> {
        let (copy, shipped) = {
            let mut world = self.world();
            if !world.shipped {
                return None;
            }
            world.copies += 1;
            let copy = format!("copy-{}", world.copies);
            world.log(format_args!("h{host} restores {copy}"));
            world.hosts[host].copy = Some(copy.clone());
            (copy, world.root.join("shipped.db"))
        };
        copy_store_file(&shipped, &self.path(&copy)).unwrap();
        Some(copy)
    }

    fn path(&self, copy: &str) -> PathBuf {
        self.world().root.join(format!("{copy}.db"))
    }

    fn open(&self, host: usize, copy: &str) -> AnyResult<Arc<FaultStore>> {
        let clock = self.world().hosts[host].clock.clone();
        Ok(Arc::new(FaultStore {
            sim: self.clone(),
            host,
            copy: copy.into(),
            inner: SqliteStore::open(self.path(copy))?.with_clock(clock),
        }))
    }

    fn start(&self, host: usize, copy: &str) -> Option<Node> {
        self.world().log(format_args!("h{host} starts {copy}"));
        let mut node = Node {
            copy: copy.into(),
            store: self.open(host, copy).unwrap(),
            spoke: None,
        };
        self.lead(host, &mut node);
        Some(node)
    }

    fn promote(&self, host: usize, copy: &str) -> Option<Node> {
        let (root, clock) = {
            let world = self.world();
            (world.root.clone(), world.hosts[host].clock.clone())
        };
        let promotion = promote_on_disk(
            &example_profile(),
            &format!("spoke-{host}"),
            "local",
            &self.path(copy),
            &lease_dir(&root),
            &root.join("seed"),
            |_| {
                let store = self.open(host, copy)?;
                Ok((store.clone() as _, store as _))
            },
            &clock,
        );
        let promoted = promotion.is_ok();
        self.report(
            host,
            &format!("promote {copy}"),
            promotion.map(|_| "ok".into()),
        );
        promoted.then(|| self.start(host, copy)).flatten()
    }

    /// Lead and record a receipt while the lease of this copy's own promotion
    /// is live. Taking a lapsed one would raise the generation past the
    /// promotion, and the fence would refuse every later apply. A restored
    /// copy may hold a live lease of this host too, but only applies are
    /// fenced against it, so the harness does not lead there.
    fn lead(&self, host: usize, node: &mut Node) {
        if !self.world().promoted.contains_key(&node.copy) {
            return;
        }
        let clock = self.world().hosts[host].clock.clone();
        let (holder, environment) = (format!("spoke-{host}"), tenkai::ontology::env_id("local"));
        let lease = node.store.inner.current_lease(&environment).unwrap();
        if !lease.is_some_and(|l| l.owner == holder && l.expires_at > clock.now_millis()) {
            return;
        }
        let (store, files) = (node.store.clone() as _, node.store.clone() as _);
        let mut spoke =
            SpokeNode::new(&holder, &environment, store, files, LEASE_TTL, clock).unwrap();
        let lead = spoke.acquire();
        node.spoke = lead.is_ok().then_some(spoke);
        self.report(
            host,
            "lead",
            lead.map(|generation| format!("{generation:#x}")),
        );
        self.record(host, node);
    }

    /// Record one of a few receipts, so copies often meet the same one.
    fn record(&self, host: usize, node: &mut Node) {
        let Some(spoke) = &mut node.spoke else {
            return;
        };
        let (template, id) = {
            let mut world = self.world();
            (
                world.template.clone(),
                format!("receipt-{}", world.random(4)),
            )
        };
        let recorded = spoke.apply(&SpokeStep {
            receipt_id: &id,
            plan_id: &template.plan,
            step_id: &id,
            release: "edge@1.0.0",
        });
        self.report(host, &id, recorded.map(|outcome| format!("{outcome:?}")));
    }

    fn act(&self, host: usize, mut node: Node, action: u64) -> Option<Node> {
        match action {
            2 | 3 => {
                let root = self.world().root.clone();
                let shipping = node.store.backup(&root.join(format!("shipping-{host}.db")));
                if shipping.is_ok() {
                    std::fs::rename(
                        root.join(format!("shipping-{host}.db")),
                        root.join("shipped.db"),
                    )
                    .unwrap();
                    self.world().shipped = true;
                }
                self.report(host, "ship backup", shipping.map(|()| node.copy.clone()));
            }
            4 | 5 => {
                self.world().log(format_args!("h{host} stops"));
                return None;
            }
            6 | 7 => self.lead(host, &mut node),
            8..=10 => self.record(host, &mut node),
            _ => {
                let plans = self.world().plans.clone();
                let mut plans: Vec<_> = plans
                    .into_iter()
                    .filter(|plan| node.store.inner.get_plan(plan).unwrap().is_some())
                    .collect();
                let again = action >= 17 && !plans.is_empty();
                let choices = if again { plans.len() } else { 3 };
                let picked = self.world().random(choices as u64) as usize;
                let plan = again.then(|| plans.swap_remove(picked));
                block_on(self.apply(host, &node, plan, picked));
            }
        }
        Some(node)
    }

    /// Apply `plan` again, or a new plan that restarts one or both products.
    async fn apply(&self, host: usize, node: &Node, plan: Option<String>, products: usize) {
        let (root, clock) = {
            let world = self.world();
            (world.root.clone(), world.hosts[host].clock.clone())
        };
        let store = &node.store;
        let mut ctx = Ctx::from_embedded(store.clone(), store.clone(), |_| Ok(()))
            .with_clock(clock)
            .with_spoke_fence(Some(SpokeFence::new(
                lease_dir(&root),
                &self.path(&node.copy),
            )));
        let plan = match plan {
            Some(plan) => plan,
            None => match restart_plan(&mut ctx, products).await {
                Ok(plan) => {
                    self.world().plans.push(plan.clone());
                    plan
                }
                Err(error) => return self.report(host, "plan", Err(error)),
            },
        };
        let label = {
            let mut world = self.world();
            let number = world.plans.iter().position(|known| *known == plan);
            let label = format!("apply plan-{} on {}", number.unwrap(), node.copy);
            world.log(format_args!("h{host} {label}"));
            label
        };
        let status = store.inner.get_plan(&plan).unwrap().map(|plan| plan.status);
        {
            let mut world = self.world();
            world.hosts[host].replaying = status == Some(PlanStatus::Succeeded);
            world.hosts[host].checked = false;
        }
        let deployer = Deployer {
            sim: self.clone(),
            host,
            copy: node.copy.clone(),
        };
        let applied = execute(&mut ctx, &plan, Arc::new(deployer)).await;
        self.report(host, &label, applied.map(|()| "ok".into()));
    }

    fn report(&self, host: usize, what: &str, result: AnyResult<String>) {
        let mut world = self.world();
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                // Leave out what differs between two runs of a seed: a lock
                // claimant's process and uuid, and the time in a plan id.
                let mut error = format!("{error:#}");
                for (number, plan) in world.plans.iter().enumerate() {
                    error = error.replace(plan, &format!("plan-{number}"));
                }
                if let Some(contended) = error.find("lease contended by") {
                    error.truncate(contended + "lease contended".len());
                }
                if error.contains("records a later promotion") {
                    world.count("superseded refusals");
                } else if error.contains("was never promoted") {
                    world.count("unpromoted refusals");
                }
                format!("refused: {error}")
            }
        };
        world.log(format_args!("h{host} {what} -> {result}"));
    }
}

/// One folder for every host, as `docs/spoke-standby.md` asks.
fn lease_dir(root: &Path) -> PathBuf {
    root.join("leases")
}

fn block_on<T>(work: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(work)
}

async fn restart_plan(ctx: &mut Ctx, products: usize) -> AnyResult<String> {
    let mut steps = Vec::new();
    for (index, product) in PRODUCTS.iter().enumerate() {
        if products == index || products == PRODUCTS.len() {
            steps.push(plan::restart_step(ctx, "local", product).await?);
        }
    }
    Ok(plan::create_from_steps(ctx, "local", steps).await?.id)
}

async fn execute(ctx: &mut Ctx, plan: &str, executor: Arc<dyn SoftwareExecutor>) -> AnyResult<()> {
    let options = ExecutionOptions {
        rollback_hold: true,
        skip_gates: true,
        emergency_reason: None,
        authorization: ExecutionAuthorization::LocalDevelopment {
            reason: "spoke simulation",
        },
        software_executors: SoftwareExecutors::with_default(executor),
        model_runtime_executor: None,
        worker_lifecycle: None,
        artifact_registry: None,
        delivery_adapter: None,
    };
    execute_with_options(ctx, plan, options).await.map(|_| ())
}

/// A store with both products deployed, built once and copied by every seed.
struct Template {
    store: PathBuf,
    /// An unapplied plan for the receipts to name.
    plan: String,
}

struct Always;
impl SoftwareExecutor for Always {
    fn apply(&self, _request: &SoftwareApplyRequest) -> AnyResult<()> {
        Ok(())
    }
    fn remove(&self, _request: &SoftwareApplyRequest) -> AnyResult<()> {
        Ok(())
    }
    fn observe(&self, _request: &SoftwareApplyRequest) -> AnyResult<SoftwareObserveStatus> {
        Ok(SoftwareObserveStatus::Present)
    }
}

async fn build_template(root: &Path) -> Template {
    let path = root.join("template.db");
    let store = Arc::new(SqliteStore::open(&path).unwrap());
    let mut ctx = Ctx::from_embedded(store.clone(), store.clone(), |_| Ok(()));
    tenkai::ontology::register(&mut ctx).await.unwrap();
    plan::env_add(&mut ctx, "local", "simulation")
        .await
        .unwrap();
    let actor = actor();
    for product in PRODUCTS {
        let manifest = root.join(product).join("tenkai.toml");
        std::fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        std::fs::write(
            &manifest,
            format!(
                "[product]\nname = \"{product}\"\nversion = \"1.0.0\"\n\n[deploy]\ninstall = \"true\"\nuninstall = \"true\"\n"
            ),
        )
        .unwrap();
        let options = tenkai::catalog::PublishOptions {
            allow_unsigned_development: true,
            ..Default::default()
        };
        tenkai::catalog::publish(&mut ctx, &manifest, &options)
            .await
            .unwrap();
        let release = format!("{product}@1.0.0");
        tenkai::catalog::promote(&mut ctx, &actor, &release, "stable")
            .await
            .unwrap();
        plan::subscribe(&mut ctx, "local", product, "stable")
            .await
            .unwrap();
    }
    let install = plan::create(&mut ctx, "local").await.unwrap();
    execute(&mut ctx, &install.id, Arc::new(Always))
        .await
        .unwrap();
    let plan = restart_plan(&mut ctx, 0).await.unwrap();
    drop(ctx);
    let shipped = root.join("shipped.db");
    store.backup(&shipped).unwrap();
    Template {
        store: shipped,
        plan,
    }
}

fn actor() -> tenkai::auth_context::AuthenticatedRequestContext {
    use tenkai::auth_context::*;
    AuthenticatedRequestContextBuilder::new(
        "spoke-simulation",
        PrincipalIdentity {
            id: "spoke-simulation".into(),
            kind: PrincipalKind::Management,
        },
        "test-auth",
    )
    .build()
    .unwrap()
}

fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "tenkai-spoke-simulation-{}-{}-{name}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn run(seed: u64, template: &Arc<Template>) -> Run {
    use std::os::unix::fs::PermissionsExt as _;
    let root = scratch(&seed.to_string());
    std::fs::create_dir_all(lease_dir(&root)).unwrap();
    std::fs::write(root.join("seed"), [9; 32]).unwrap();
    std::fs::set_permissions(root.join("seed"), std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::copy(&template.store, root.join("first.db")).unwrap();
    let host = |copy: Option<String>| Host {
        clock: Clock::manual(START_MS),
        node: None,
        copy,
        dead: false,
        busy: false,
        checked: false,
        replaying: false,
    };
    let sim = Sim(Arc::new(Mutex::new(World {
        template: template.clone(),
        root: root.clone(),
        rng: seed,
        hosts: vec![host(Some("first".into())), host(None), host(None)],
        steps: 0,
        depth: 0,
        copies: 0,
        shipped: false,
        plans: Vec::new(),
        promoted: BTreeMap::new(),
        latest: 0,
        writers: BTreeMap::new(),
        executors: BTreeMap::new(),
        run: Run::default(),
    })));
    while sim.world().steps < STEPS {
        sim.step();
    }
    let run = {
        let mut world = sim.world();
        world.hosts.iter_mut().for_each(|host| host.node = None);
        std::mem::take(&mut world.run)
    };
    std::fs::remove_dir_all(&root).unwrap();
    run
}

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

/// Run every seed, a few at a time.
fn run_all(seeds: std::ops::Range<u64>, template: &Arc<Template>) -> BTreeMap<u64, Run> {
    let next = Mutex::new(seeds);
    let runs = Mutex::new(BTreeMap::new());
    let workers = std::thread::available_parallelism().map_or(1, |cores| cores.get().min(8));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let Some(seed) = next.lock().unwrap().next() else {
                        return;
                    };
                    let run = run(seed, template);
                    runs.lock().unwrap().insert(seed, run);
                }
            });
        }
    });
    runs.into_inner().unwrap()
}

/// Two copies never write at one generation, a step a store records as done
/// never runs again from it, and at most the one command ADR 0066 allows
/// follows a later promotion.
#[test]
fn promotion_keeps_one_writer_under_seeded_schedules() {
    let first = setting("SPOKE_SIM_FIRST", 1);
    let seeds = first..first + setting("SPOKE_SIM_SEEDS", 20);
    let root = scratch("template");
    let template = Arc::new(block_on(build_template(&root)));

    let runs = run_all(seeds.clone(), &template);
    let again = run_all(first..seeds.end.min(first + 2), &template);
    std::fs::remove_dir_all(&root).unwrap();

    let mut counts = BTreeMap::<_, u64>::new();
    let mut failed = BTreeMap::new();
    for (seed, run) in &runs {
        for (what, count) in &run.counts {
            *counts.entry(*what).or_default() += count;
        }
        if !run.violations.is_empty() {
            failed.insert(seed, &run.violations);
        }
    }
    println!("{counts:?}");
    if let Some((seed, _)) = failed.first_key_value() {
        panic!(
            "seeds that broke the fence: {failed:#?}\nseed {seed}:\n{}",
            runs[*seed].trace.join("\n")
        );
    }
    for (seed, run) in again {
        let differ = run
            .trace
            .iter()
            .zip(&runs[&seed].trace)
            .find(|(a, b)| a != b);
        assert_eq!(differ, None, "seed {seed} gave two different traces");
        assert!(run == runs[&seed], "seed {seed} gave two different traces");
    }
    // A schedule that never reaches these proves nothing.
    for what in [
        "promotions",
        "receipts",
        "deploys",
        "superseded refusals",
        "unpromoted refusals",
    ] {
        assert!(counts.contains_key(what), "no seed reached: {what}");
    }
}
