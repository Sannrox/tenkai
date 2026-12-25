use super::*;
use proptest::prelude::*;
use tenkai::storage::lease_fencing_contract::{LeaseOp, check_lease_fencing};

/// #1657: generated lease histories, answered as the model does.
#[test]
fn sqlite_catalog_refuses_every_older_lease() {
    let store = SqliteStore::open_in_memory().unwrap();
    let histories = prop::collection::vec(prop::sample::select(LeaseOp::choices()), 1..24);
    proptest!(ProptestConfig::with_cases(64), |(history in histories)| {
        check_lease_fencing(&store, None, &history).map_err(TestCaseError::fail)?;
    });
}

#[test]
fn generations_fence_receipts_and_rollback_updates() {
    let store = SqliteStore::open_in_memory().unwrap();
    environment(&store);
    plan(&store);
    let now = tenkai::now_millis();
    // Long enough that worker-b's first acquire below runs before it expires,
    // even on a loaded machine (#1343).
    let first_expires = now + 1_000;
    let first = OperationalStore::acquire_lease(&store, "prod", "worker-a", first_expires).unwrap();
    let rollback = RollbackRecord {
        id: "rollback-1".into(),
        environment_id: "prod".into(),
        plan_id: "plan-1".into(),
        lease_generation: first.generation,
        checkpoint_json: "{}".into(),
        status: RollbackStatus::Pending,
        status_detail: String::new(),
    };
    store.create_rollback("worker-a", &rollback).unwrap();
    assert!(matches!(
        OperationalStore::acquire_lease(&store, "prod", "worker-b", now + 10_000),
        Err(StoreError::LeaseHeld { .. })
    ));
    // The store judges expiry by its own clock, so wait until it has passed.
    while tenkai::now_millis() <= first_expires {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let second = OperationalStore::acquire_lease(&store, "prod", "worker-b", now + 10_000).unwrap();
    assert!(matches!(
        store.record_receipt(
            "worker-a",
            &ReceiptRecord {
                id: "receipt-1".into(),
                environment_id: "prod".into(),
                plan_id: "plan-1".into(),
                step_id: "step-1".into(),
                lease_generation: first.generation,
                payload_json: "{}".into()
            }
        ),
        Err(StoreError::StaleLease { .. })
    ));
    assert!(matches!(
        store.transition_rollback(
            "rollback-1",
            "worker-a",
            first.generation,
            RollbackStatus::Running,
            "{}",
            "retry"
        ),
        Err(StoreError::StaleLease { .. })
    ));
    let resumed = store
        .transition_rollback(
            "rollback-1",
            "worker-b",
            second.generation,
            RollbackStatus::Running,
            "{\"resumed\":true}",
            "recovered after takeover",
        )
        .unwrap();
    assert_eq!(resumed.lease_generation, second.generation);
    store.create_rollback("worker-a", &rollback).unwrap();
    let mut collision = rollback.clone();
    collision.checkpoint_json = "{\"different\":true}".into();
    assert!(matches!(
        store.create_rollback("worker-a", &collision),
        Err(StoreError::ImmutableConflict { .. })
    ));
    let mut detail_collision = rollback.clone();
    detail_collision.status_detail = "different intent".into();
    assert!(matches!(
        store.create_rollback("worker-a", &detail_collision),
        Err(StoreError::ImmutableConflict { .. })
    ));
}

#[test]
fn pending_rollback_survives_restart_and_receipts_are_idempotent() {
    let path = std::env::temp_dir().join(format!("tenkai-recovery-{}.db", uuid::Uuid::new_v4()));
    let receipt = ReceiptRecord {
        id: "receipt-1".into(),
        environment_id: "prod".into(),
        plan_id: "plan-1".into(),
        step_id: "step-1".into(),
        lease_generation: 1,
        payload_json: "{\"ok\":true}".into(),
    };
    {
        let store = SqliteStore::open(&path).unwrap();
        environment(&store);
        plan(&store);
        let now = tenkai::now_millis();
        let lease =
            OperationalStore::acquire_lease(&store, "prod", "worker", now + 10_000).unwrap();
        assert_eq!(lease.generation, receipt.lease_generation);
        store.record_receipt("worker", &receipt).unwrap();
        store.record_receipt("worker", &receipt).unwrap();
        store
            .create_rollback(
                "worker",
                &RollbackRecord {
                    id: "rollback-1".into(),
                    environment_id: "prod".into(),
                    plan_id: "plan-1".into(),
                    lease_generation: receipt.lease_generation,
                    checkpoint_json: "{\"next\":1}".into(),
                    status: RollbackStatus::Pending,
                    status_detail: String::new(),
                },
            )
            .unwrap();
    }
    let reopened = SqliteStore::open(&path).unwrap();
    assert_eq!(reopened.get_receipt("receipt-1").unwrap(), Some(receipt));
    assert_eq!(reopened.pending_rollbacks().unwrap().len(), 1);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn revisions_prevent_stale_environment_and_channel_writes() {
    let store = SqliteStore::open_in_memory().unwrap();
    let first = store
        .put_environment(&EnvironmentRecord {
            id: "prod".into(),
            revision: 0,
            configuration_json: "{}".into(),
        })
        .unwrap();
    let updated = store
        .put_environment(&EnvironmentRecord {
            configuration_json: "{\"region\":\"eu\"}".into(),
            ..first.clone()
        })
        .unwrap();
    assert_eq!(updated.revision, 2);
    assert!(matches!(
        store.put_environment(&first),
        Err(StoreError::RevisionConflict { .. })
    ));

    store
        .publish_release(&ReleaseRecord {
            id: "release-1".into(),
            product: "api".into(),
            version: "1.0.0".into(),
            content_digest: "sha256:a".into(),
            descriptor_json: "{}".into(),
        })
        .unwrap();
    let channel = store
        .promote_channel(&ChannelRecord {
            id: "api/stable".into(),
            product: "api".into(),
            name: "stable".into(),
            release_id: "release-1".into(),
            revision: 0,
        })
        .unwrap();
    store
        .publish_release(&ReleaseRecord {
            id: "release-other".into(),
            product: "other".into(),
            version: "1.0.0".into(),
            content_digest: "sha256:other".into(),
            descriptor_json: "{}".into(),
        })
        .unwrap();
    assert!(matches!(
        store.promote_channel(&ChannelRecord {
            product: "other".into(),
            release_id: "release-other".into(),
            ..channel
        }),
        Err(StoreError::ImmutableConflict { .. })
    ));
    assert!(matches!(
        store.promote_channel(&ChannelRecord {
            id: "api/dev".into(),
            product: "api".into(),
            name: "dev".into(),
            release_id: "release-other".into(),
            revision: 0,
        }),
        Err(StoreError::InvalidData {
            kind: "channel",
            ..
        })
    ));
}

#[test]
fn execution_records_cannot_cross_environment_boundaries() {
    let store = SqliteStore::open_in_memory().unwrap();
    environment(&store);
    plan(&store);
    store
        .put_environment(&EnvironmentRecord {
            id: "other".into(),
            revision: 0,
            configuration_json: "{}".into(),
        })
        .unwrap();
    let now = tenkai::now_millis();
    let lease = OperationalStore::acquire_lease(&store, "other", "worker", now + 10_000).unwrap();
    assert!(matches!(
        store.record_receipt(
            "worker",
            &ReceiptRecord {
                id: "receipt-other".into(),
                environment_id: "other".into(),
                plan_id: "plan-1".into(),
                step_id: "step-1".into(),
                lease_generation: lease.generation,
                payload_json: "{}".into(),
            }
        ),
        Err(StoreError::EnvironmentMismatch { .. })
    ));
}

/// A takeover must raise the generation, and leaves its owner and evidence
/// under the generation it issued.
#[test]
fn a_takeover_raises_the_generation_and_keeps_its_evidence() {
    let store = SqliteStore::open_in_memory().unwrap();
    environment(&store);
    let expired_lease = |owner| {
        let expires = tenkai::now_millis() + 200;
        let lease = OperationalStore::acquire_lease(&store, "prod", owner, expires).unwrap();
        while tenkai::now_millis() <= expires {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        lease.generation
    };
    assert_eq!(expired_lease("worker-a"), 1);
    assert_eq!(expired_lease("worker-b"), 2);

    let take = |generation| {
        let expires = tenkai::now_millis() + 60_000;
        store.takeover_expired_lease("prod", "standby", generation, expires, "{\"signed\":true}")
    };
    for not_higher in [1, 2] {
        assert!(matches!(
            take(not_higher).map_err(StoreError::from),
            Err(StoreError::InvalidData { kind: "lease", .. })
        ));
    }
    assert_eq!(take(7).unwrap().generation, 7);
    assert_eq!(
        store.lease_takeover("prod", 7).unwrap(),
        Some(("standby".into(), "{\"signed\":true}".into()))
    );
    assert_eq!(store.lease_takeover("prod", 2).unwrap(), None);
}

/// Only the environment namespace is bound to an environment's lifetime.
#[test]
fn a_retired_environment_grants_no_execution_lease() {
    let store = SqliteStore::open_in_memory().unwrap();
    store
        .put_environment(&EnvironmentRecord {
            id: "prod".into(),
            revision: 0,
            configuration_json:
                r#"{"_tenkai_retirement":{"reason":"done","actor":"op","retired_at":1}}"#.into(),
        })
        .unwrap();
    let refused = store
        .acquire_namespaced_lease("tenkai/environment-execution", "prod", "worker", 1_000)
        .unwrap_err();
    assert!(refused.to_string().contains("retired environment"));
    store
        .acquire_namespaced_lease("other", "prod", "worker", 1_000)
        .unwrap();
}
