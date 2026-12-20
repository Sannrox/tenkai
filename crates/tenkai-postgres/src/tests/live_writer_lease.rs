use std::sync::Arc;

use tenkai::storage::{AuditRecord, OperationalStore, StoreError};
use tenkai::writer_fence::{WriterFence, WriterRole};

use super::super::*;

fn audit(id: &str) -> AuditRecord {
    AuditRecord {
        id: id.into(),
        occurred_at: 1,
        principal: "writer-lease-test".into(),
        operation: "test.write".into(),
        resource: "*".into(),
        outcome: "completed".into(),
    }
}

/// A database of its own for one run, dropped afterwards. The writer lease
/// is one hub-wide row, so two runs sharing a database would contend for it.
pub(super) struct ScratchDatabase {
    admin_url: String,
    name: String,
    pub(super) url: String,
}

impl ScratchDatabase {
    /// Created beside the database `TENKAI_POSTGRES_URL` names; needs
    /// `CREATEDB` there.
    pub(super) fn create() -> Self {
        let admin_url = PostgresTenantConfig::from_env()
            .expect("TENKAI_POSTGRES_URL")
            .url;
        let name = format!(
            "tenkai_lease_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let (base, query) = admin_url
            .split_once('?')
            .unwrap_or((admin_url.as_str(), ""));
        let prefix = &base[..base.rfind('/').expect("a database in the URL") + 1];
        let url = if query.is_empty() {
            format!("{prefix}{name}")
        } else {
            format!("{prefix}{name}?{query}")
        };
        // These tests run the lease 10x shorter than the server does, so a
        // commit that waits seconds on a busy runner's disk (other tests'
        // CREATE and DROP DATABASE force checkpoints) outlives a renewal
        // budget or the whole lease (#926). Commits here need not survive a
        // crash of the throwaway server, so they do not wait for the flush.
        let mut admin =
            postgres::Client::connect(&admin_url, postgres::NoTls).expect("admin connection");
        admin
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .expect("create scratch database");
        admin
            .batch_execute(&format!(
                "ALTER DATABASE {name} SET synchronous_commit = off"
            ))
            .expect("scratch database commits without waiting for the flush");
        Self {
            admin_url,
            name,
            url,
        }
    }
}

impl Drop for ScratchDatabase {
    fn drop(&mut self) {
        if let Ok(mut client) = postgres::Client::connect(&self.admin_url, postgres::NoTls) {
            let _ = client.batch_execute(&format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                self.name
            ));
        }
    }
}

/// A replica: its own store connection, fenced on its own lease.
struct Replica {
    store: PostgresTenantOperationalStore,
    hub: PostgresTenantPartition,
    lease: PostgresHubWriterLease,
    fence: Arc<WriterFence>,
}

fn replica(config: &PostgresTenantConfig, holder: &str, ttl_ms: i64) -> Replica {
    let fence = Arc::new(WriterFence::default());
    let store = config.open().expect("connect");
    store.fence_writes(fence.clone()).expect("fence");
    Replica {
        hub: store.hub_partition().expect("hub"),
        lease: PostgresHubWriterLease::open(config, holder, ttl_ms, fence.clone()).expect("lease"),
        fence,
        store,
    }
}

/// Two hubs (#748): exactly one leads and writes; the standby cannot. After
/// the leader's lease lapses the standby takes over at the next generation,
/// and the old leader's write under the old generation is refused: first by
/// its own lapsed deadline, and inside the transaction when a stale view
/// still says leader. Each run gets a database of its own.
#[cfg(feature = "postgres")]
#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_one_hub_leads_and_a_stale_generation_cannot_write_after_takeover() {
    let scratch = ScratchDatabase::create();
    let config = PostgresTenantConfig::new(scratch.url.clone()).expect("scratch config");
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let holder_a = format!("hub-a-{suffix}");
    let a = replica(&config, &holder_a, 1_500);
    let b = replica(&config, &format!("hub-b-{suffix}"), 1_500);

    let WriterRole::Leader {
        generation: first, ..
    } = a.lease.renew().expect("a")
    else {
        panic!("the first replica to ask leads");
    };
    assert_eq!(b.lease.renew().expect("b"), WriterRole::Standby);
    a.hub
        .append_audit(&audit(&format!("a1-{suffix}")))
        .expect("the leader writes");
    assert!(matches!(
        b.hub.append_audit(&audit(&format!("b1-{suffix}"))),
        Err(StoreError::NotActiveWriter(_))
    ));
    // Renewing keeps the generation.
    assert_eq!(
        a.lease.renew().expect("renew"),
        WriterRole::Leader {
            holder: holder_a.clone(),
            generation: first
        }
    );

    // The leader stops renewing; once its lease lapses the standby leads.
    std::thread::sleep(std::time::Duration::from_millis(1_600));
    let WriterRole::Leader {
        generation: second, ..
    } = b.lease.renew().expect("takeover")
    else {
        panic!("the standby takes over a lapsed lease");
    };
    assert_eq!(second, first + 1);
    b.hub
        .append_audit(&audit(&format!("b2-{suffix}")))
        .expect("the new leader writes");
    // The old leader's local deadline has lapsed: refused before the database.
    assert!(!a.fence.is_leader());
    assert!(matches!(
        a.hub.append_audit(&audit(&format!("a2-{suffix}"))),
        Err(StoreError::NotActiveWriter(_))
    ));
    // A stale view that still says leader is refused inside the transaction.
    a.fence.set(WriterRole::Leader {
        holder: holder_a.clone(),
        generation: first,
    });
    let refused = a.hub.append_audit(&audit(&format!("a3-{suffix}")));
    assert!(
        matches!(&refused, Err(StoreError::NotActiveWriter(detail)) if detail.contains("superseded")),
        "{refused:?}"
    );
    assert_eq!(a.lease.renew().expect("a again"), WriterRole::Standby);

    // Stepping down hands over without waiting out the lease.
    b.lease.release().expect("release");
    assert!(matches!(
        a.lease.renew().expect("a leads"),
        WriterRole::Leader { generation, .. } if generation == second + 1
    ));
    // Dropped connections cost leadership only until they reconnect.
    postgres::Client::connect(&scratch.url, postgres::NoTls)
        .expect("admin connection")
        .batch_execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
             WHERE datname = current_database() AND pid <> pg_backend_pid()",
        )
        .expect("terminate");
    if a.lease.renew().is_err() {
        assert!(!a.fence.is_leader(), "a failed renewal is standby");
    }
    assert!(
        matches!(
            a.lease.renew().expect("reconnects"),
            WriterRole::Leader { .. }
        ),
        "the lease reconnects on the next renewal"
    );
    // So does the store: the write that finds its connection closed may
    // fail, and the next one runs on a fresh connection.
    let _ = a.hub.append_audit(&audit(&format!("a4-{suffix}")));
    a.hub
        .append_audit(&audit(&format!("a5-{suffix}")))
        .expect("the store reconnects");
    a.lease.release().expect("release");
    drop((a, b));
    drop(scratch);
}

/// #1619: only the fenced path writes. A plain store transaction is
/// read-only, so a write placed there is refused by the database, and
/// pruning the write log is fenced: the standby's prune is refused and
/// leaves the rows, the leader's deletes them.
#[cfg(feature = "postgres")]
#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_only_the_fenced_path_writes_and_a_standby_cannot_prune() {
    use tenkai::pb::record::Object;
    use tenkai::storage::CatalogGraph;

    let scratch = ScratchDatabase::create();
    let config = PostgresTenantConfig::new(scratch.url.clone()).expect("scratch config");
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let a = replica(&config, &format!("hub-a-{suffix}"), 15_000);
    let b = replica(&config, &format!("hub-b-{suffix}"), 15_000);
    assert!(matches!(
        a.lease.renew().expect("a"),
        WriterRole::Leader { .. }
    ));
    assert_eq!(b.lease.renew().expect("b"), WriterRole::Standby);

    let refused = a.store.inner.with_schema("public", |tx| {
        tx.execute(
            "INSERT INTO tenkai_hub_replicas (holder, executors, version, checked_in_at)
             VALUES ('unfenced', '', 'test', 0)",
            &[],
        )
        .map_err(super::super::postgres_imp::pg)
    });
    assert!(
        matches!(&refused, Err(StoreError::Postgres(detail)) if detail.contains("read-only")),
        "{refused:?}"
    );

    // Switching the mode back inside the closure does not let a write
    // commit: the transaction that wrote is rolled back.
    let reopened = a.store.inner.with_schema("public", |tx| {
        tx.batch_execute(
            "SET TRANSACTION READ WRITE;
             INSERT INTO tenkai_hub_replicas (holder, executors, version, checked_in_at)
             VALUES ('unfenced', '', 'test', 0);
             SET TRANSACTION READ ONLY",
        )
        .map_err(super::super::postgres_imp::pg)
    });
    assert!(
        matches!(&reopened, Err(StoreError::InvalidData { detail, .. }) if detail.contains("wrote")),
        "{reopened:?}"
    );
    // Ending the transaction early does not leave a writable connection
    // (#1623): the session default is read-only, so the write is refused.
    let escaped = a.store.inner.with_schema("public", |tx| {
        tx.batch_execute("COMMIT")
            .map_err(super::super::postgres_imp::pg)?;
        tx.execute(
            "INSERT INTO tenkai_hub_replicas (holder, executors, version, checked_in_at)
             VALUES ('unfenced', '', 'test', 0)",
            &[],
        )
        .map_err(super::super::postgres_imp::pg)
    });
    assert!(
        matches!(&escaped, Err(StoreError::Postgres(detail)) if detail.contains("read-only")),
        "{escaped:?}"
    );
    let (replicas, _) = a.store.inner.hub_replicas(i64::MAX).expect("replicas");
    assert!(replicas.iter().all(|replica| replica.id != "unfenced"));

    let tenant = Some("prune");
    let object = Object {
        id: "tenkai:conformance:pruned".into(),
        kind: "tenkai.conformance".into(),
        name: "pruned".into(),
        ..Object::default()
    };
    a.store.create(tenant, object).expect("the leader writes");
    let logged = |replica: &Replica| replica.store.writes_after(tenant, 0, 10).expect("read");
    assert_eq!(logged(&a).len(), 1);
    let past_every_row = i64::MAX;
    let standby = b
        .store
        .prune_writes(tenant, past_every_row)
        .expect_err("a standby cannot prune");
    assert!(
        matches!(
            standby.downcast_ref::<StoreError>(),
            Some(StoreError::NotActiveWriter(_))
        ),
        "{standby:?}"
    );
    assert_eq!(logged(&b).len(), 1, "the standby's prune deleted nothing");
    a.store
        .prune_writes(tenant, past_every_row)
        .expect("the leader prunes");
    assert!(logged(&a).is_empty());

    a.lease.release().expect("release");
    drop((a, b));
    drop(scratch);
}

/// A trust threshold crossing (#784) is appended by the leader only, once:
/// neither a repeat by the same writer nor the new writer after a takeover
/// appends it again, and the superseded writer cannot append at all.
#[cfg(feature = "postgres")]
#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_a_trust_crossing_is_appended_once_across_a_takeover() {
    use tenkai::change_stream::ChangeEventKind::TrustThresholdCrossed;

    let scratch = ScratchDatabase::create();
    let config = PostgresTenantConfig::new(scratch.url.clone()).expect("scratch config");
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let a = replica(&config, &format!("hub-a-{suffix}"), 1_500);
    let b = replica(&config, &format!("hub-b-{suffix}"), 1_500);
    assert!(matches!(
        a.lease.renew().expect("a"),
        WriterRole::Leader { .. }
    ));
    assert_eq!(b.lease.renew().expect("b"), WriterRole::Standby);
    let crossing = |replica: &Replica, resource: &str, at: i64| {
        replica
            .hub
            .append_change_event_once(at, TrustThresholdCrossed, resource, 1_000, false)
    };

    assert!(
        crossing(&a, "trust/warning", 2_000)
            .expect("leader")
            .is_some()
    );
    assert!(matches!(
        crossing(&b, "trust/warning", 2_001),
        Err(StoreError::NotActiveWriter(_))
    ));
    assert!(
        crossing(&a, "trust/warning", 2_002)
            .expect("repeat")
            .is_none()
    );

    std::thread::sleep(std::time::Duration::from_millis(1_600));
    assert!(matches!(
        b.lease.renew().expect("takeover"),
        WriterRole::Leader { .. }
    ));
    assert!(
        crossing(&b, "trust/warning", 3_000)
            .expect("new leader")
            .is_none()
    );
    assert!(
        crossing(&b, "trust/critical", 3_001)
            .expect("new leader")
            .is_some()
    );
    assert!(matches!(
        crossing(&a, "trust/critical", 3_002),
        Err(StoreError::NotActiveWriter(_))
    ));

    // Recovery is recorded once, and only after an announcement.
    let recovered = |at: i64| {
        b.hub
            .append_change_event_once(at, TrustThresholdCrossed, "trust/ok", i64::MIN, true)
    };
    assert!(recovered(3_003).expect("recovery").is_some());
    assert!(recovered(3_004).expect("repeat").is_none());

    let resources: Vec<_> = b
        .hub
        .list_change_events_after(0, 10)
        .expect("list")
        .into_iter()
        .map(|event| event.resource)
        .collect();
    assert_eq!(resources, ["trust/warning", "trust/critical", "trust/ok"]);
    b.lease.release().expect("release");
    drop((a, b));
    drop(scratch);
}

/// Every replica records its executors on each renewal, a standby too, so
/// the leader's view names the standby and what it lacks (ADR 0057). A
/// replica that stops checking in leaves the view after three lifetimes.
#[cfg(feature = "postgres")]
#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_replicas_record_their_executors_before_competing_for_the_lease() {
    let scratch = ScratchDatabase::create();
    let config = PostgresTenantConfig::new(scratch.url.clone()).expect("scratch config");
    let open = |holder: &str, executors: &str| {
        PostgresHubWriterLease::open(&config, holder, 1_000, Arc::new(WriterFence::default()))
            .expect("lease")
            .with_executors(executors)
    };
    let leader = open("hub-a", "docker,shell");
    let standby = open("hub-b", "shell");

    assert!(matches!(
        leader.renew().expect("a"),
        WriterRole::Leader { .. }
    ));
    assert_eq!(standby.renew().expect("b"), WriterRole::Standby);
    leader.renew().expect("a again");

    let view = leader.replicas();
    assert_eq!(view.leader.as_deref(), Some("hub-a"));
    assert_eq!(
        view.replicas
            .iter()
            .map(|replica| (replica.id.as_str(), replica.executors.clone().unwrap()))
            .collect::<Vec<_>>(),
        [
            (
                "hub-a",
                tenkai::execution_capabilities::parse_names("docker,shell")
            ),
            (
                "hub-b",
                tenkai::execution_capabilities::parse_names("shell")
            ),
        ]
    );
    assert_eq!(view.differing_peers(), ["hub-b"]);

    // The standby stops; past three lifetimes it is no longer counted.
    std::thread::sleep(std::time::Duration::from_millis(3_100));
    leader.renew().expect("a after the standby left");
    let view = leader.replicas();
    assert_eq!(
        view.replicas
            .iter()
            .map(|replica| replica.id.as_str())
            .collect::<Vec<_>>(),
        ["hub-a"]
    );
}
