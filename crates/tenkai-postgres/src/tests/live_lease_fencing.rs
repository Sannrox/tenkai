use super::super::*;
use proptest::prelude::*;
use tenkai::auth_context::{
    AuthenticatedRequestContextBuilder, PrincipalIdentity, PrincipalKind, TenantDerivationAuthority,
};
use tenkai::pb::record::Object;
use tenkai::storage::lease_fencing_contract::{LeaseOp, check_lease_fencing};
use tenkai::storage::{
    CatalogGraph as _, EnvironmentRecord, LeaseRefresh, OperationalStore as _, PlanRecord,
    PlanStatus, ReceiptRecord, StoreError,
};

/// #1657: the Postgres catalog answers generated lease histories as the model
/// does. Requires feature `postgres` and `TENKAI_POSTGRES_URL`.
#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_lease_fencing_refuses_every_older_lease() {
    let config = PostgresTenantConfig::from_env().expect("TENKAI_POSTGRES_URL");
    let tenants = super::LiveTenants::new(&config);
    let store = config.open().expect("connect");
    let tenant = tenants.tenant("fencing");
    let histories = prop::collection::vec(prop::sample::select(LeaseOp::choices()), 1..24);
    proptest!(ProptestConfig::with_cases(64), |(history in histories)| {
        check_lease_fencing(&store, Some(tenant.as_str()), &history)
            .map_err(TestCaseError::fail)?;
    });
}

const EXECUTION: &str = "tenkai/environment-execution";
const TTL: i64 = 60_000;
const RETIRED: &str = r#"{"_tenkai_retirement":{"reason":"done","actor":"op","retired_at":1}}"#;

fn partition(store: &PostgresTenantOperationalStore, tenant: &str) -> PostgresTenantPartition {
    let principal = PrincipalIdentity {
        id: "fencing".into(),
        kind: PrincipalKind::Service,
    };
    let context = AuthenticatedRequestContextBuilder::new("fencing", principal, "test")
        .with_tenant(tenant, &TenantDerivationAuthority::new("test"))
        .unwrap()
        .build()
        .unwrap();
    store.partition_for(&context).unwrap()
}

fn environment(id: &str, configuration_json: &str) -> EnvironmentRecord {
    EnvironmentRecord {
        id: id.into(),
        revision: 0,
        configuration_json: configuration_json.into(),
    }
}

/// An environment has one apply lease, whether a caller takes it through the
/// catalog or the operational store and whichever form of its id it uses.
#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_an_environment_has_one_apply_lease_across_both_stores() {
    let config = PostgresTenantConfig::from_env().expect("TENKAI_POSTGRES_URL");
    let tenants = super::LiveTenants::new(&config);
    let store = config.open().expect("connect");
    let id = tenants.tenant("exclusion");
    let tenant = Some(id.as_str());
    let typed = partition(&store, &id);
    typed.put_environment(&environment("prod", "{}")).unwrap();

    for key in ["prod", "tenkai:env:prod"] {
        let held = store
            .acquire_lease(tenant, EXECUTION, key, "a", TTL)
            .unwrap();
        for other in ["prod", "tenkai:env:prod"] {
            store
                .acquire_lease(tenant, EXECUTION, other, "b", TTL)
                .unwrap_err();
        }
        assert!(matches!(
            typed.acquire_lease("prod", "b", tenkai::now_millis() + TTL),
            Err(StoreError::LeaseHeld { owner, .. }) if owner == "a"
        ));
        // Any other lease of the same name is unrelated.
        let other = store.acquire_lease(tenant, "other", key, "b", TTL).unwrap();
        store
            .release_lease(tenant, "other", key, &other.fencing_token)
            .unwrap();
        store
            .release_lease(tenant, EXECUTION, key, &held.fencing_token)
            .unwrap();
    }

    // An expired catalog lease blocks nobody; an operational one that is
    // still held refuses both a new catalog lease and a takeover.
    let expired = store
        .acquire_lease(tenant, EXECUTION, "prod", "a", 1)
        .unwrap();
    while tenkai::now_millis() <= expired.expires_at_ms {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let first = typed
        .acquire_lease("prod", "b", tenkai::now_millis() + TTL)
        .unwrap();
    let take_over = || {
        let (token, expires) = (&expired.fencing_token, expired.expires_at_ms);
        store.takeover_lease(tenant, EXECUTION, "prod", "c", token, expires, TTL)
    };
    take_over().unwrap_err();
    store
        .acquire_lease(tenant, EXECUTION, "prod", "c", TTL)
        .unwrap_err();
    assert!(matches!(
        typed.acquire_lease("prod", "c", tenkai::now_millis() + TTL),
        Err(StoreError::LeaseHeld { owner, .. }) if owner == "b"
    ));
    // The holder extends its own lease under the same generation.
    let renewed = typed
        .acquire_lease("prod", "b", tenkai::now_millis() + 2 * TTL)
        .unwrap();
    assert_eq!(renewed.generation, first.generation);
    assert_eq!(typed.current_lease("prod").unwrap(), Some(renewed));
    typed.expire_lease_for_conformance("prod").unwrap();
    let taken = take_over().unwrap();
    assert_eq!(taken.generation, expired.generation + 1);
    let mut retired = environment("prod", RETIRED);
    retired.revision = 1;
    let busy = typed.put_environment(&retired).unwrap_err();
    assert!(busy.to_string().contains("active delivery work"), "{busy}");
    // While it is held, the other form of the id cannot be taken over either.
    let alias = "tenkai:env:prod";
    let released = store.get_lease(tenant, EXECUTION, alias).unwrap().unwrap();
    let (token, expires) = (&released.fencing_token, released.expires_at_ms);
    store
        .takeover_lease(tenant, EXECUTION, alias, "d", token, expires, TTL)
        .unwrap_err();
}

#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_a_retired_environment_grants_no_execution_lease() {
    let config = PostgresTenantConfig::from_env().expect("TENKAI_POSTGRES_URL");
    let tenants = super::LiveTenants::new(&config);
    let store = config.open().expect("connect");
    let id = tenants.tenant("retired");
    let tenant = Some(id.as_str());
    partition(&store, &id)
        .put_environment(&environment("prod", RETIRED))
        .unwrap();
    let refused = store
        .acquire_lease(tenant, EXECUTION, "prod", "a", TTL)
        .unwrap_err();
    assert!(refused.to_string().contains("retired"), "{refused}");
    store
        .acquire_lease(tenant, "other", "prod", "a", TTL)
        .unwrap();
}

/// A refresh answers with the stored leases, extends only those asked for,
/// and writes nothing when one of them is not held.
#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_refreshing_leases_extends_the_ones_asked_for_or_none() {
    let config = PostgresTenantConfig::from_env().expect("TENKAI_POSTGRES_URL");
    let tenants = super::LiveTenants::new(&config);
    let store = config.open().expect("connect");
    let id = tenants.tenant("refresh");
    let tenant = Some(id.as_str());
    let stored = |key| store.get_lease(tenant, "locks", key).unwrap();
    assert_eq!(stored("a"), None);
    let a = store
        .acquire_lease(tenant, "locks", "a", "me", TTL)
        .unwrap();
    let b = store
        .acquire_lease(tenant, "locks", "b", "me", TTL)
        .unwrap();
    assert_eq!(stored("a"), Some(a.clone()));

    let refreshed = store
        .refresh_lease(tenant, "locks", "a", &a.fencing_token, 2 * TTL)
        .unwrap();
    assert!(refreshed.expires_at_ms >= a.expires_at_ms + TTL);
    assert_eq!(stored("a"), Some(refreshed.clone()));
    store
        .refresh_lease(tenant, "locks", "a", &a.fencing_token, 0)
        .unwrap_err();

    let refresh = |lease: &tenkai::pb::record::Lease, extend| LeaseRefresh {
        namespace: lease.namespace.clone(),
        key: lease.key.clone(),
        fencing_token: lease.fencing_token.clone(),
        ttl_ms: 5 * TTL,
        extend,
    };
    let leases = store
        .refresh_leases(tenant, &[refresh(&a, true), refresh(&b, false)])
        .unwrap();
    assert!(leases[0].expires_at_ms > refreshed.expires_at_ms);
    assert_eq!(leases[1], b);
    assert_eq!(stored("a").as_ref(), Some(&leases[0]));

    let mut foreign = refresh(&b, true);
    foreign.fencing_token = "not-the-holder".into();
    store
        .refresh_leases(tenant, &[refresh(&a, true), foreign.clone()])
        .unwrap_err();
    assert_eq!(stored("a").as_ref(), Some(&leases[0]));

    let mut object = Object {
        id: "tenkai:fencing:object".into(),
        kind: "tenkai.conformance".into(),
        name: "before".into(),
        ..Object::default()
    };
    store.create(tenant, object.clone()).unwrap();
    object.name = "after".into();
    let put = |refreshes: &[LeaseRefresh], token: &str| {
        store.refresh_leases_and_guarded_put(tenant, refreshes, object.clone(), "locks", "b", token)
    };
    put(&[refresh(&a, true)], "not-the-holder").unwrap_err();
    put(&[foreign], &b.fencing_token).unwrap_err();
    assert_eq!(
        store.get(tenant, &object.id).unwrap().unwrap().name,
        "before"
    );
    let (kept, written) = put(&[refresh(&a, false)], &b.fencing_token).unwrap();
    assert_eq!(kept, leases[..1]);
    assert_eq!(written.name, "after");
    assert_eq!(store.get(tenant, &object.id).unwrap(), Some(written));
}

/// A takeover names the lease it replaces, and only once that has expired.
#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_a_takeover_needs_the_expired_lease_it_names() {
    let config = PostgresTenantConfig::from_env().expect("TENKAI_POSTGRES_URL");
    let tenants = super::LiveTenants::new(&config);
    let store = config.open().expect("connect");
    let id = tenants.tenant("takeover");
    let tenant = Some(id.as_str());
    let take =
        |token: &str, expires| store.takeover_lease(tenant, "locks", "a", "b", token, expires, TTL);
    let held = store.acquire_lease(tenant, "locks", "a", "a", TTL).unwrap();
    take(&held.fencing_token, held.expires_at_ms).unwrap_err();
    let expired = store
        .refresh_lease(tenant, "locks", "a", &held.fencing_token, 1)
        .unwrap();
    while tenkai::now_millis() <= expired.expires_at_ms {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    take("not-the-holder", expired.expires_at_ms).unwrap_err();
    take(&expired.fencing_token, expired.expires_at_ms - 1).unwrap_err();
    let taken = take(&expired.fencing_token, expired.expires_at_ms).unwrap();
    assert_eq!(taken.generation, held.generation + 1);
}

#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_a_receipt_cannot_name_another_environments_plan() {
    let config = PostgresTenantConfig::from_env().expect("TENKAI_POSTGRES_URL");
    let tenants = super::LiveTenants::new(&config);
    let store = config.open().expect("connect");
    let typed = partition(&store, &tenants.tenant("receipt"));
    for name in ["prod", "other"] {
        typed.put_environment(&environment(name, "{}")).unwrap();
    }
    typed
        .create_plan(&PlanRecord {
            id: "plan".into(),
            environment_id: "prod".into(),
            format_version: 1,
            content_digest: "sha256:plan".into(),
            plan_json: "{}".into(),
            status: PlanStatus::Computed,
            status_detail: String::new(),
        })
        .unwrap();
    let lease = typed
        .acquire_lease("other", "worker", tenkai::now_millis() + TTL)
        .unwrap();
    let receipt = ReceiptRecord {
        id: "receipt".into(),
        environment_id: "other".into(),
        plan_id: "plan".into(),
        step_id: "step".into(),
        lease_generation: lease.generation,
        payload_json: "{}".into(),
    };
    assert!(matches!(
        typed.record_receipt("worker", &receipt),
        Err(StoreError::EnvironmentMismatch { .. })
    ));
}

/// Every lease write waits for the lock of the lease it reads. Two replicas
/// could otherwise both read a free lease and both take it.
#[test]
#[ignore = "requires Postgres; set TENKAI_POSTGRES_URL and cargo test --features postgres -- --ignored"]
fn live_lease_writes_wait_for_the_lease_lock() {
    let config = PostgresTenantConfig::from_env().expect("TENKAI_POSTGRES_URL");
    let tenants = super::LiveTenants::new(&config);
    let store = config.open().expect("connect");
    let id = tenants.tenant("locks");
    let schema = tenants.adopt(&id);
    let tenant = Some(id.as_str());
    let typed = partition(&store, &id);
    typed.put_environment(&environment("prod", "{}")).unwrap();
    typed.put_environment(&environment("typed", "{}")).unwrap();
    let apply = store
        .acquire_lease(tenant, EXECUTION, "prod", "a", TTL)
        .unwrap();
    let lock = store.acquire_lease(tenant, "locks", "a", "a", TTL).unwrap();

    let refresh = |lease: &tenkai::pb::record::Lease| {
        let refresh = LeaseRefresh {
            namespace: lease.namespace.clone(),
            key: lease.key.clone(),
            fencing_token: lease.fencing_token.clone(),
            ttl_ms: TTL,
            extend: true,
        };
        store.refresh_leases(tenant, &[refresh]).unwrap();
    };
    let acquire = |namespace, key| {
        store
            .acquire_lease(tenant, namespace, key, "b", TTL)
            .unwrap();
    };
    let cases: [(&str, &(dyn Fn() + Sync)); 7] = [
        ("catalog_lease:locks/b", &|| acquire("locks", "b")),
        ("catalog_lease:locks/a", &|| refresh(&lock)),
        ("catalog_lease:tenkai/environment-execution/prod", &|| {
            refresh(&apply)
        }),
        (
            "catalog_lease:tenkai/environment-execution/tenkai:env:prod",
            &|| refresh(&apply),
        ),
        ("lease:prod", &|| refresh(&apply)),
        ("lease:typed", &|| {
            typed
                .acquire_lease("typed", "b", tenkai::now_millis() + TTL)
                .unwrap();
        }),
        ("catalog_lease:tenkai/environment-execution/free", &|| {
            acquire(EXECUTION, "free")
        }),
    ];
    let mut holder = postgres::Client::connect(&config.url, postgres::NoTls).expect("holder");
    for (name, write) in cases {
        let mut held = holder.transaction().unwrap();
        held.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&format!("{schema}:{name}")],
        )
        .unwrap();
        std::thread::scope(|scope| {
            let writer = scope.spawn(write);
            loop {
                let waiting: bool = held
                    .query_one(
                        "SELECT EXISTS(
                            SELECT 1 FROM pg_locks waiter JOIN pg_locks mine
                                USING (locktype, database, classid, objid, objsubid)
                            WHERE mine.pid = pg_backend_pid() AND mine.granted
                              AND locktype = 'advisory' AND NOT waiter.granted)",
                        &[],
                    )
                    .unwrap()
                    .get(0);
                if waiting {
                    break;
                }
                assert!(!writer.is_finished(), "{name}: written without its lock");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            held.commit().unwrap();
            writer.join().unwrap();
        });
    }
}
