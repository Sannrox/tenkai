use std::collections::{BTreeMap, HashMap};

use postgres::Transaction;
use prost::Message;
use tenkai::feedback_observation::FeedbackObservation;
use tenkai::ontology::{
    CHANNEL_REVISION_FLOOR, KIND_CHANNEL, KIND_ENVIRONMENT, KIND_PLAN, KIND_RELEASE, NS, env_id,
};
use tenkai::pb::graph_action::{ActionResult, ActionTypeDef};
use tenkai::pb::record::{Decision, Lease, Link, Object, ObjectChange, ObjectType};
use tenkai::plan::Plan;
use tenkai::storage::{
    CATALOG_HISTORY_RETENTION_MS, ChannelRecord, LeaseRefresh, PlanStatus, encode_object,
    environment_record_to_object, plan_record_to_object, release_record_to_object,
    skip_execution_claim_heartbeat, stamp_claim_expiry,
};

use super::provider_queue::enqueue_provider_event_in;
use super::*;
use super::{Inner, ensure_environment_active, pg};

const STRICT_AUTHORITY_KINDS: &[&str] = &[KIND_PLAN, KIND_ENVIRONMENT, KIND_RELEASE];
const ENVIRONMENT_LEASE_NAMESPACE: &str = "tenkai/environment-execution";

impl Inner {
    pub(crate) fn catalog_get(&self, schema: &str, id: &str) -> Result<Option<Object>> {
        let id = id.to_owned();
        self.with_schema(schema, move |tx| catalog_get_in(tx, &id))
    }

    pub(crate) fn catalog_create(&self, schema: &str, object: &Object) -> Result<Object> {
        let object = object.clone();
        self.with_writer_schema(schema, move |tx| {
            lock_environment_writes(tx, &object)?;
            lock_catalog_object(tx, &object.id)?;
            if catalog_get_in(tx, &object.id)?.is_some() {
                return Err(StoreError::already_exists("object", object.id.clone()));
            }
            catalog_put_in(tx, &object)?;
            Ok(object)
        })
    }

    pub(crate) fn catalog_put(&self, schema: &str, object: &Object) -> Result<Object> {
        let object = object.clone();
        self.with_writer_schema(schema, move |tx| {
            lock_environment_writes(tx, &object)?;
            lock_catalog_object(tx, &object.id)?;
            let previous = catalog_get_in(tx, &object.id)?;
            catalog_put_in(tx, &object)?;
            if let Some(previous) = previous {
                record_changes_in(tx, &previous, &object)?;
            }
            Ok(object)
        })
    }

    pub(crate) fn catalog_delete(&self, schema: &str, id: &str) -> Result<()> {
        let id = id.to_owned();
        self.with_writer_schema(schema, move |tx| {
            if let Some(record) = load_environment(tx, &id)? {
                lock_lease(tx, &record.id)?;
                lock_catalog_apply_leases(tx, &record.id)?;
            }
            lock_catalog_object(tx, &id)?;
            super::write_log::record_stored_write(tx, &id)?;
            super::write_log::record_object_link_writes(tx, &id)?;
            tx.execute("DELETE FROM plans WHERE id=$1", &[&id])
                .map_err(pg)?;
            let environment_id = load_environment(tx, &id)?
                .map(|record| record.id)
                .unwrap_or_else(|| id.clone());
            tx.execute("DELETE FROM environments WHERE id=$1", &[&environment_id])
                .map_err(pg)?;
            tx.execute("DELETE FROM releases WHERE id=$1", &[&id])
                .map_err(pg)?;
            tx.execute("DELETE FROM channels WHERE id=$1", &[&id])
                .map_err(pg)?;
            tx.execute(
                "DELETE FROM catalog_links WHERE from_id=$1 OR to_id=$1",
                &[&id],
            )
            .map_err(pg)?;
            tx.execute(
                "DELETE FROM catalog_object_properties WHERE object_id=$1",
                &[&id],
            )
            .map_err(pg)?;
            tx.execute("DELETE FROM catalog_objects WHERE id=$1", &[&id])
                .map_err(pg)?;
            Ok(())
        })
    }

    pub(crate) fn catalog_list_kind(&self, schema: &str, kind: &str) -> Result<Vec<Object>> {
        let kind = kind.to_owned();
        self.with_schema(schema, move |tx| catalog_list_kind_in(tx, &kind))
    }

    pub(crate) fn catalog_list_kind_ids(&self, schema: &str, kind: &str) -> Result<Vec<String>> {
        let kind = kind.to_owned();
        self.with_schema(schema, move |tx| catalog_list_kind_ids_in(tx, &kind))
    }

    pub(crate) fn catalog_find_by_property(
        &self,
        schema: &str,
        kind: &str,
        key: &str,
        value: &str,
    ) -> Result<Vec<Object>> {
        if kind.trim().is_empty() || key.trim().is_empty() {
            return Err(StoreError::InvalidData {
                kind: "catalog",
                detail: "find_by_property requires non-empty kind and key".into(),
            });
        }
        let kind = kind.to_owned();
        let key = key.to_owned();
        let value = value.to_owned();
        self.with_schema(schema, move |tx| {
            let rows = tx
                .query(
                    &format!(
                        "SELECT o.payload FROM catalog_objects o
                         INNER JOIN catalog_object_properties p
                           ON p.object_id = o.id AND p.kind = $1 AND p.key = $2
                          AND left(p.value, {PROPERTY_LOOKUP_PREFIX_CHARS})
                              = left($3, {PROPERTY_LOOKUP_PREFIX_CHARS})
                          AND p.value = $3
                         ORDER BY o.id"
                    ),
                    &[&kind, &key, &value],
                )
                .map_err(pg)?;
            let mut objects = decode_objects(rows)?;
            // KIND_PLAN overlays plans.status and unions typed-only rows so
            // tenant recovery and plan selection survive upgrade. Other kinds
            // stay sidecar-indexed; HTTP lists use list_kind.
            if kind == KIND_PLAN {
                // One read for every sidecar's typed row; a sidecar without one
                // is not a plan.
                let ids: Vec<&str> = objects.iter().map(|object| object.id.as_str()).collect();
                let mut records = tx
                    .query(
                        "SELECT id,environment_id,format_version,content_digest,plan_json,status,status_detail
                         FROM plans WHERE id = ANY($1)",
                        &[&ids],
                    )
                    .map_err(pg)?
                    .iter()
                    .map(|row| plan_record(row).map(|record| (record.id.clone(), record)))
                    .collect::<Result<HashMap<_, _>>>()?;
                let mut by_id = BTreeMap::new();
                for mut object in objects {
                    let Some(record) = records.remove(&object.id) else {
                        continue;
                    };
                    overlay_plan_lifecycle(&mut object, &record)?;
                    if object_matches_property(&object, &key, &value) {
                        by_id.insert(object.id.clone(), object);
                    }
                }
                for object in typed_plan_objects_matching(tx, &key, &value)? {
                    by_id.entry(object.id.clone()).or_insert(object);
                }
                objects = by_id.into_values().collect();
            }
            Ok(objects)
        })
    }

    pub(crate) fn catalog_create_link(
        &self,
        schema: &str,
        link: &Link,
        fail_if_exists: bool,
    ) -> Result<()> {
        let link = link.clone();
        self.with_writer_schema(schema, move |tx| {
            let payload = link.encode_to_vec();
            let changed = tx
                .execute(
                    "INSERT INTO catalog_links(id,from_id,to_id,relation,payload)
                     VALUES($1,$2,$3,$4,$5)
                     ON CONFLICT(id) DO NOTHING",
                    &[
                        &link.id,
                        &link.from_id,
                        &link.to_id,
                        &link.relation,
                        &payload,
                    ],
                )
                .map_err(pg)?;
            if fail_if_exists && changed == 0 {
                return Err(StoreError::already_exists("link", link.id.clone()));
            }
            if changed > 0 {
                super::write_log::record_link_write(tx, &link.id)?;
            }
            Ok(())
        })
    }

    pub(crate) fn catalog_unlink(&self, schema: &str, id: &str) -> Result<()> {
        let id = id.to_owned();
        self.with_writer_schema(schema, move |tx| {
            super::write_log::record_link_write(tx, &id)?;
            tx.execute("DELETE FROM catalog_links WHERE id=$1", &[&id])
                .map_err(pg)?;
            Ok(())
        })
    }

    pub(crate) fn catalog_links(
        &self,
        schema: &str,
        object_id: &str,
        relation: &str,
        direction: &str,
    ) -> Result<Vec<Link>> {
        let sql = match direction {
            "out" => {
                "SELECT payload FROM catalog_links WHERE from_id=$1 AND relation=$2 ORDER BY id"
            }
            "in" => "SELECT payload FROM catalog_links WHERE to_id=$1 AND relation=$2 ORDER BY id",
            other => {
                return Err(StoreError::InvalidData {
                    kind: "link",
                    detail: format!("unsupported embedded link direction {other:?}"),
                });
            }
        };
        let object_id = object_id.to_owned();
        let relation = relation.to_owned();
        self.with_schema(schema, move |tx| {
            let rows = tx.query(sql, &[&object_id, &relation]).map_err(pg)?;
            rows.into_iter()
                .map(|row| {
                    let payload: Vec<u8> = row.get(0);
                    Link::decode(payload.as_slice()).map_err(|error| StoreError::InvalidData {
                        kind: "link",
                        detail: error.to_string(),
                    })
                })
                .collect()
        })
    }

    pub(crate) fn catalog_acquire_lease(
        &self,
        schema: &str,
        namespace: &str,
        key: &str,
        owner: &str,
        ttl_ms: i64,
    ) -> Result<Lease> {
        if ttl_ms <= 0 {
            return Err(StoreError::InvalidData {
                kind: "lease",
                detail: "embedded lease TTL must be positive".into(),
            });
        }
        let namespace = namespace.to_owned();
        let key = key.to_owned();
        let owner = owner.to_owned();
        self.with_writer_schema(schema, move |tx| {
            let now = tenkai::now_millis();
            if namespace == ENVIRONMENT_LEASE_NAMESPACE {
                lock_typed_environment_if_present(tx, &key)?;
                lock_catalog_apply_leases(tx, &key)?;
                ensure_environment_active(tx, &key, "new apply leases")?;
                refuse_fixture_environment(tx, &key, "fixture environments are non-executable")?;
            } else {
                lock_catalog_lease(tx, &namespace, &key)?;
            }
            if namespace == ENVIRONMENT_LEASE_NAMESPACE
                && (typed_apply_lease_is_active(tx, &key)?
                    || catalog_apply_lease(tx, &key)?.is_some())
            {
                return Err(StoreError::already_exists(
                    "lease",
                    format!("{namespace}/{key}"),
                ));
            }
            let current = load_lease_in(tx, &namespace, &key)?;
            if namespace != ENVIRONMENT_LEASE_NAMESPACE
                && current
                    .as_ref()
                    .is_some_and(|lease| lease.status == "active" && lease.expires_at_ms > now)
            {
                return Err(StoreError::already_exists(
                    "lease",
                    format!("{namespace}/{key}"),
                ));
            }
            let generation = current
                .as_ref()
                .map(|lease| lease.generation.saturating_add(1))
                .unwrap_or(1);
            let lease = Lease {
                namespace: namespace.clone(),
                key: key.clone(),
                generation,
                fencing_token: uuid::Uuid::new_v4().to_string(),
                owner,
                status: "active".into(),
                acquired_at_ms: now,
                refreshed_at_ms: now,
                expires_at_ms: now.saturating_add(ttl_ms),
                released_at_ms: 0,
                site_id: String::new(),
            };
            save_lease_in(tx, &lease)?;
            Ok(lease)
        })
    }

    pub(crate) fn catalog_get_lease(
        &self,
        schema: &str,
        namespace: &str,
        key: &str,
    ) -> Result<Option<Lease>> {
        let namespace = namespace.to_owned();
        let key = key.to_owned();
        self.with_schema(schema, move |tx| load_lease_in(tx, &namespace, &key))
    }

    pub(crate) fn catalog_refresh_lease(
        &self,
        schema: &str,
        namespace: &str,
        key: &str,
        fencing_token: &str,
        ttl_ms: i64,
    ) -> Result<Lease> {
        if ttl_ms <= 0 {
            return Err(StoreError::InvalidData {
                kind: "lease",
                detail: "embedded lease TTL must be positive".into(),
            });
        }
        let namespace = namespace.to_owned();
        let key = key.to_owned();
        let fencing_token = fencing_token.to_owned();
        self.with_writer_schema(schema, move |tx| {
            lock_catalog_lease(tx, &namespace, &key)?;
            refresh_lease_in(tx, &namespace, &key, &fencing_token, ttl_ms)
        })
    }

    /// Refresh every lease in `refreshes` in one writer transaction.
    pub(crate) fn catalog_refresh_leases(
        &self,
        schema: &str,
        refreshes: Vec<LeaseRefresh>,
    ) -> Result<Vec<Lease>> {
        self.with_writer_schema(schema, move |tx| {
            refresh_leases_locked_in(tx, &refreshes, None)
        })
    }

    pub(crate) fn catalog_refresh_leases_and_guarded_put(
        &self,
        schema: &str,
        refreshes: Vec<LeaseRefresh>,
        mut object: Object,
        object_namespace: &str,
        object_key: &str,
        object_fencing_token: &str,
    ) -> Result<(Vec<Lease>, Object)> {
        let object_namespace = object_namespace.to_owned();
        let object_key = object_key.to_owned();
        let object_fencing_token = object_fencing_token.to_owned();
        self.with_writer_schema(schema, move |tx| {
            let leases = refresh_leases_locked_in(
                tx,
                &refreshes,
                Some((object_namespace.as_str(), object_key.as_str())),
            )?;
            stamp_claim_expiry(&mut object, &leases, &object_namespace, &object_key);
            lock_catalog_object(tx, &object.id)?;
            require_active_lease_in(tx, &object_namespace, &object_key, &object_fencing_token)?;
            let previous = catalog_get_in(tx, &object.id)?.ok_or_else(|| StoreError::NotFound {
                kind: "object",
                id: object.id.clone(),
            })?;
            catalog_put_in(tx, &object)?;
            record_changes_in(tx, &previous, &object)?;
            Ok((leases, object))
        })
    }

    pub(crate) fn catalog_release_lease(
        &self,
        schema: &str,
        namespace: &str,
        key: &str,
        fencing_token: &str,
    ) -> Result<Lease> {
        let namespace = namespace.to_owned();
        let key = key.to_owned();
        let fencing_token = fencing_token.to_owned();
        self.with_writer_schema(schema, move |tx| {
            lock_catalog_lease(tx, &namespace, &key)?;
            let mut lease = require_active_lease_in(tx, &namespace, &key, &fencing_token)?;
            lease.status = "released".into();
            lease.released_at_ms = tenkai::now_millis();
            save_lease_in(tx, &lease)?;
            Ok(lease)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "a takeover names both the lease it replaces and the one it issues"
    )]
    pub(crate) fn catalog_takeover_lease(
        &self,
        schema: &str,
        namespace: &str,
        key: &str,
        owner: &str,
        expected_token: &str,
        expected_expires_at: i64,
        ttl_ms: i64,
    ) -> Result<Lease> {
        if ttl_ms <= 0 {
            return Err(StoreError::InvalidData {
                kind: "lease",
                detail: "embedded lease TTL must be positive".into(),
            });
        }
        let namespace = namespace.to_owned();
        let key = key.to_owned();
        let owner = owner.to_owned();
        let expected_token = expected_token.to_owned();
        self.with_writer_schema(schema, move |tx| {
            if namespace == ENVIRONMENT_LEASE_NAMESPACE {
                lock_typed_environment_if_present(tx, &key)?;
                lock_catalog_apply_leases(tx, &key)?;
                ensure_environment_active(tx, &key, "apply lease takeover")?;
                refuse_fixture_environment(tx, &key, "fixture environments are non-executable")?;
                if typed_apply_lease_is_active(tx, &key)?
                    || catalog_apply_lease(tx, &key)?.is_some()
                {
                    return Err(StoreError::InvalidData {
                        kind: "lease",
                        detail: "embedded lease takeover precondition failed".into(),
                    });
                }
            } else {
                lock_catalog_lease(tx, &namespace, &key)?;
            }
            let current =
                load_lease_in(tx, &namespace, &key)?.ok_or_else(|| StoreError::NotFound {
                    kind: "lease",
                    id: format!("{namespace}/{key}"),
                })?;
            if current.fencing_token != expected_token
                || current.expires_at_ms != expected_expires_at
                || current.expires_at_ms > tenkai::now_millis()
            {
                return Err(StoreError::InvalidData {
                    kind: "lease",
                    detail: "embedded lease takeover precondition failed".into(),
                });
            }
            let now = tenkai::now_millis();
            let lease = Lease {
                namespace: namespace.clone(),
                key: key.clone(),
                generation: current.generation.saturating_add(1),
                fencing_token: uuid::Uuid::new_v4().to_string(),
                owner,
                status: "active".into(),
                acquired_at_ms: now,
                refreshed_at_ms: now,
                expires_at_ms: now.saturating_add(ttl_ms),
                released_at_ms: 0,
                site_id: String::new(),
            };
            save_lease_in(tx, &lease)?;
            Ok(lease)
        })
    }

    pub(crate) fn catalog_guarded_put(
        &self,
        schema: &str,
        object: &Object,
        namespace: &str,
        key: &str,
        fencing_token: &str,
        create: bool,
    ) -> Result<Object> {
        let object = object.clone();
        let namespace = namespace.to_owned();
        let key = key.to_owned();
        let fencing_token = fencing_token.to_owned();
        self.with_writer_schema(schema, move |tx| {
            if namespace == ENVIRONMENT_LEASE_NAMESPACE {
                lock_typed_environment_if_present(tx, &key)?;
                lock_catalog_apply_leases(tx, &key)?;
            } else {
                lock_catalog_lease(tx, &namespace, &key)?;
            }
            lock_catalog_object(tx, &object.id)?;
            require_active_lease_in(tx, &namespace, &key, &fencing_token)?;
            let previous = catalog_get_in(tx, &object.id)?;
            if create && previous.is_some() {
                return Err(StoreError::already_exists("object", object.id.clone()));
            }
            if !create && previous.is_none() {
                return Err(StoreError::NotFound {
                    kind: "object",
                    id: object.id.clone(),
                });
            }
            catalog_put_in(tx, &object)?;
            if let Some(previous) = previous {
                record_changes_in(tx, &previous, &object)?;
            }
            Ok(object)
        })
    }

    pub(crate) fn catalog_guarded_put_many(
        &self,
        schema: &str,
        objects: Vec<Object>,
        namespace: &str,
        key: &str,
        fencing_token: &str,
    ) -> Result<()> {
        let namespace = namespace.to_owned();
        let key = key.to_owned();
        let fencing_token = fencing_token.to_owned();
        self.with_writer_schema(schema, move |tx| {
            if namespace == ENVIRONMENT_LEASE_NAMESPACE {
                lock_typed_environment_if_present(tx, &key)?;
                lock_catalog_apply_leases(tx, &key)?;
            } else {
                lock_catalog_lease(tx, &namespace, &key)?;
            }
            require_active_lease_in(tx, &namespace, &key, &fencing_token)?;
            for object in objects {
                lock_environment_writes(tx, &object)?;
                lock_catalog_object(tx, &object.id)?;
                let previous = catalog_get_in(tx, &object.id)?;
                if previous.is_none() {
                    return Err(StoreError::NotFound {
                        kind: "object",
                        id: object.id.clone(),
                    });
                }
                catalog_put_in(tx, &object)?;
                if let Some(previous) = previous {
                    record_changes_in(tx, &previous, &object)?;
                }
            }
            Ok(())
        })
    }

    pub(crate) fn catalog_put_objects_with_provider_events(
        &self,
        schema: &str,
        objects: &[Object],
        events: &[ProviderEventRecord],
        observations: &[FeedbackObservation],
    ) -> Result<()> {
        if objects.is_empty() {
            return Err(StoreError::InvalidData {
                kind: "catalog",
                detail: "object update is empty".into(),
            });
        }
        let objects = objects.to_vec();
        let events = events.to_vec();
        let observations = observations.to_vec();
        self.with_writer_schema(schema, move |tx| {
            catalog_put_objects_with_provider_events_in(tx, &objects, &events, &observations, None)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the write, its fence and its events commit in one call"
    )]
    pub(crate) fn catalog_guarded_put_objects_with_provider_events(
        &self,
        schema: &str,
        objects: Vec<Object>,
        namespace: &str,
        key: &str,
        fencing_token: &str,
        events: &[ProviderEventRecord],
        observations: &[FeedbackObservation],
    ) -> Result<()> {
        if objects.is_empty() {
            return Err(StoreError::InvalidData {
                kind: "catalog",
                detail: "object update is empty".into(),
            });
        }
        let namespace = namespace.to_owned();
        let key = key.to_owned();
        let fencing_token = fencing_token.to_owned();
        let events = events.to_vec();
        let observations = observations.to_vec();
        self.with_writer_schema(schema, move |tx| {
            catalog_put_objects_with_provider_events_in(
                tx,
                &objects,
                &events,
                &observations,
                Some((namespace.as_str(), key.as_str(), fencing_token.as_str())),
            )
        })
    }

    pub(crate) fn catalog_register_schema(
        &self,
        schema: &str,
        object_type: &ObjectType,
    ) -> Result<()> {
        let object_type = object_type.clone();
        self.with_writer_schema(schema, move |tx| {
            let payload = object_type.encode_to_vec();
            tx.execute(
                "INSERT INTO catalog_schema_types(name,payload) VALUES($1,$2)
                 ON CONFLICT(name) DO UPDATE SET payload=EXCLUDED.payload",
                &[&object_type.kind, &payload],
            )
            .map_err(pg)?;
            Ok(())
        })
    }

    pub(crate) fn catalog_schemas(&self, schema: &str) -> Result<Vec<ObjectType>> {
        self.with_schema(schema, move |tx| {
            let rows = tx
                .query("SELECT payload FROM catalog_schema_types", &[])
                .map_err(pg)?;
            rows.into_iter()
                .map(|row| {
                    let payload: Vec<u8> = row.get(0);
                    ObjectType::decode(payload.as_slice()).map_err(|error| {
                        StoreError::InvalidData {
                            kind: "schema",
                            detail: error.to_string(),
                        }
                    })
                })
                .collect()
        })
    }

    pub(crate) fn catalog_register_action(
        &self,
        schema: &str,
        action: &ActionTypeDef,
    ) -> Result<()> {
        let action = action.clone();
        self.with_writer_schema(schema, move |tx| {
            let payload = action.encode_to_vec();
            tx.execute(
                "INSERT INTO catalog_action_types(name,payload) VALUES($1,$2)
                 ON CONFLICT(name) DO UPDATE SET payload=EXCLUDED.payload",
                &[&action.name, &payload],
            )
            .map_err(pg)?;
            Ok(())
        })
    }

    pub(crate) fn catalog_execute_action(
        &self,
        schema: &str,
        action_name: &str,
        params: &std::collections::HashMap<String, String>,
        dry_run: bool,
    ) -> Result<ActionResult> {
        let action_name = action_name.to_owned();
        let params = params.clone();
        self.with_writer_schema(schema, move |tx| {
            let payload = tx
                .query_opt(
                    "SELECT payload FROM catalog_action_types WHERE name=$1",
                    &[&action_name],
                )
                .map_err(pg)?
                .map(|row| row.get::<_, Vec<u8>>(0))
                .ok_or_else(|| StoreError::NotFound {
                    kind: "action",
                    id: action_name.clone(),
                })?;
            let action = ActionTypeDef::decode(payload.as_slice()).map_err(|error| {
                StoreError::InvalidData {
                    kind: "action",
                    detail: error.to_string(),
                }
            })?;
            let writes =
                tenkai::storage::ActionWrites::plan("embedded", &action_name, &action, &params)
                    .map_err(|error| StoreError::InvalidData {
                        kind: "action",
                        detail: error.to_string(),
                    })?;
            let target_id = &writes.target_id;
            if let Some(record) = load_environment(tx, target_id)? {
                lock_lease(tx, &record.id)?;
                lock_catalog_apply_leases(tx, &record.id)?;
            } else if let Some(plan) = load_plan(tx, target_id)? {
                lock_typed_environment_if_present(tx, &plan.environment_id)?;
                lock_catalog_apply_leases(tx, &plan.environment_id)?;
            }
            lock_catalog_object(tx, target_id)?;
            let previous = catalog_get_in(tx, target_id)?.ok_or_else(|| StoreError::NotFound {
                kind: "object",
                id: target_id.clone(),
            })?;
            let planned_ops = action
                .ops
                .iter()
                .map(|op| op.op.clone())
                .collect::<Vec<_>>();
            if !dry_run {
                for write in &writes.writes {
                    match write {
                        tenkai::storage::ActionWrite::SetProperty { .. } => {}
                        tenkai::storage::ActionWrite::CreateLink(link) => {
                            let payload = link.encode_to_vec();
                            let changed = tx
                                .execute(
                                    "INSERT INTO catalog_links(id,from_id,to_id,relation,payload)
                                     VALUES($1,$2,$3,$4,$5)
                                     ON CONFLICT(id) DO NOTHING",
                                    &[
                                        &link.id,
                                        &link.from_id,
                                        &link.to_id,
                                        &link.relation,
                                        &payload,
                                    ],
                                )
                                .map_err(pg)?;
                            if changed > 0 {
                                super::write_log::record_link_write(tx, &link.id)?;
                            }
                        }
                        tenkai::storage::ActionWrite::DeleteLink(link_id) => {
                            super::write_log::record_link_write(tx, link_id)?;
                            tx.execute("DELETE FROM catalog_links WHERE id=$1", &[link_id])
                                .map_err(pg)?;
                        }
                    }
                }
                let mut target = previous.clone();
                writes.apply_properties(&mut target);
                catalog_put_in(tx, &target)?;
                record_changes_in(tx, &previous, &target)?;
                record_decision_in(tx, &action_name, target_id, "allow", &params)?;
            }
            Ok(ActionResult {
                action: action_name,
                message: "allowed by embedded host policy".into(),
                dry_run,
                planned_ops,
                decision: "allow".into(),
                approval_id: String::new(),
            })
        })
    }

    pub(crate) fn catalog_decisions(
        &self,
        schema: &str,
        actor: &str,
        action: &str,
        after: i64,
    ) -> Result<Vec<Decision>> {
        let actor = actor.to_owned();
        let action = action.to_owned();
        self.with_schema(schema, move |tx| {
            let rows = tx
                .query(
                    "SELECT payload FROM catalog_decisions
                     WHERE ($1='' OR actor=$1) AND ($2='' OR action=$2) AND timestamp>$3
                     ORDER BY timestamp,id",
                    &[&actor, &action, &after],
                )
                .map_err(pg)?;
            rows.into_iter()
                .map(|row| {
                    let payload: Vec<u8> = row.get(0);
                    Decision::decode(payload.as_slice()).map_err(|error| StoreError::InvalidData {
                        kind: "decision",
                        detail: error.to_string(),
                    })
                })
                .collect()
        })
    }

    /// Feedback observations of `environment` in the tenant schema, oldest
    /// first. A record this version cannot read is skipped and logged.
    pub(crate) fn catalog_feedback_observations(
        &self,
        schema: &str,
        environment: &str,
    ) -> Result<Vec<FeedbackObservation>> {
        let environment = environment.to_owned();
        self.with_schema(schema, move |tx| {
            let rows = tx
                .query(
                    "SELECT id, body_json FROM feedback_observations
                     WHERE environment_id=$1 ORDER BY observed_at, id",
                    &[&environment],
                )
                .map_err(pg)?;
            Ok(rows
                .into_iter()
                .filter_map(|row| {
                    let id: String = row.get(0);
                    let body: String = row.get(1);
                    serde_json::from_str(&body)
                        .inspect_err(|error| {
                            eprintln!("skipping unreadable feedback observation {id}: {error}")
                        })
                        .ok()
                })
                .collect())
        })
    }

    pub(crate) fn catalog_changes(
        &self,
        schema: &str,
        object_id: &str,
    ) -> Result<Vec<ObjectChange>> {
        let object_id = object_id.to_owned();
        self.with_schema(schema, move |tx| {
            let rows = tx
                .query(
                    "SELECT payload FROM catalog_changes WHERE object_id=$1 ORDER BY timestamp,id",
                    &[&object_id],
                )
                .map_err(pg)?;
            rows.into_iter()
                .map(|row| {
                    let payload: Vec<u8> = row.get(0);
                    ObjectChange::decode(payload.as_slice()).map_err(|error| {
                        StoreError::InvalidData {
                            kind: "object change",
                            detail: error.to_string(),
                        }
                    })
                })
                .collect()
        })
    }
}

/// The object `id` names, read in the typed tables' precedence: plan,
/// environment, release, channel, then a plain catalog object. One probe
/// says which table holds it and carries the catalog payload, so a read
/// costs one or two round trips, not one per table it misses (#1554).
fn catalog_get_in(tx: &mut Transaction<'_>, id: &str) -> Result<Option<Object>> {
    let probe = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM plans WHERE id = $1),
                    EXISTS(SELECT 1 FROM environments WHERE id = ANY($2)),
                    EXISTS(SELECT 1 FROM releases WHERE id = $1),
                    EXISTS(SELECT 1 FROM channels WHERE id = $1),
                    (SELECT payload FROM catalog_objects WHERE id = $1)",
            &[&id, &environment_candidates(id)],
        )
        .map_err(pg)?;
    let stored = probe
        .get::<_, Option<Vec<u8>>>(4)
        .map(|payload| decode_object(&payload))
        .transpose()?;
    if probe.get::<_, bool>(0)
        && let Some(record) = load_plan(tx, id)?
    {
        return plan_object(&record, stored).map(Some);
    }
    if probe.get::<_, bool>(1)
        && let Some(record) = load_environment(tx, id)?
    {
        return environment_object(&record).map(Some);
    }
    if probe.get::<_, bool>(2)
        && let Some(record) = load_release(tx, id)?
    {
        return release_object(&record).map(Some);
    }
    if probe.get::<_, bool>(3)
        && let Some(record) = load_channel(tx, id)?
    {
        let mut object =
            stored.unwrap_or_else(|| tenkai::storage::channel_record_to_object(&record));
        overlay_channel_head(tx, &mut object, &record)?;
        return Ok(Some(object));
    }
    Ok(stored.filter(|object| !STRICT_AUTHORITY_KINDS.contains(&object.kind.as_str())))
}

/// A typed plan row as its catalog object: the sidecar payload with the
/// authoritative lifecycle overlaid, or the row alone when no sidecar exists.
fn plan_object(record: &tenkai::storage::PlanRecord, stored: Option<Object>) -> Result<Object> {
    match stored {
        Some(mut stored) => {
            overlay_plan_lifecycle(&mut stored, record)?;
            Ok(stored)
        }
        None => plan_record_to_object(record).map_err(|error| StoreError::InvalidData {
            kind: "plan",
            detail: error.to_string(),
        }),
    }
}

fn environment_object(record: &tenkai::storage::EnvironmentRecord) -> Result<Object> {
    let mut object =
        environment_record_to_object(record).map_err(|error| StoreError::InvalidData {
            kind: "environment",
            detail: error.to_string(),
        })?;
    object.id = env_id(&object.name);
    Ok(object)
}

fn release_object(record: &tenkai::storage::ReleaseRecord) -> Result<Object> {
    release_record_to_object(record).map_err(|error| StoreError::InvalidData {
        kind: "release",
        detail: error.to_string(),
    })
}

/// List every object of `kind` in set-based reads: one query per typed table,
/// joined to its sidecar payload, so the cost does not grow with a query per
/// row (#869). Each branch yields what `catalog_get_in` returns for that id.
fn catalog_list_kind_in(tx: &mut Transaction<'_>, kind: &str) -> Result<Vec<Object>> {
    match kind {
        KIND_ENVIRONMENT => tx
            .query(
                "SELECT id, revision, configuration_json FROM environments
                 WHERE retired_at IS NULL ORDER BY id ASC",
                &[],
            )
            .map_err(pg)?
            .iter()
            .map(|row| environment_object(&environment_record(row)))
            .collect(),
        KIND_RELEASE => tx
            .query(
                "SELECT id,product,version,content_digest,descriptor_json FROM releases ORDER BY id",
                &[],
            )
            .map_err(pg)?
            .iter()
            .map(|row| release_object(&release_record(row)))
            .collect(),
        KIND_PLAN => tx
            .query(
                "SELECT p.id,p.environment_id,p.format_version,p.content_digest,p.plan_json,
                        p.status,p.status_detail,o.payload
                 FROM plans p LEFT JOIN catalog_objects o ON o.id = p.id
                 ORDER BY p.id",
                &[],
            )
            .map_err(pg)?
            .iter()
            .map(|row| {
                let stored = row
                    .get::<_, Option<Vec<u8>>>(7)
                    .map(|payload| decode_object(&payload))
                    .transpose()?;
                plan_object(&plan_record(row)?, stored)
            })
            .collect(),
        KIND_CHANNEL => {
            let mut objects = tx
                .query(
                    // Per-channel key lookups: a join let the planner hash
                    // every catalog object of the tenant, on each list (#1554).
                    "SELECT c.id,c.product,c.name,c.release_id,c.revision,
                            (SELECT o.payload FROM catalog_objects o WHERE o.id = c.id),
                            (SELECT r.version FROM releases r WHERE r.id = c.release_id)
                     FROM channels c",
                    &[],
                )
                .map_err(pg)?
                .iter()
                .map(|row| {
                    let record = channel_record(row);
                    let mut object = match row.get::<_, Option<Vec<u8>>>(5) {
                        Some(payload) => decode_object(&payload)?,
                        None => tenkai::storage::channel_record_to_object(&record),
                    };
                    apply_channel_head(&mut object, &record, row.get(6));
                    Ok(object)
                })
                .collect::<Result<Vec<_>>>()?;
            objects.extend(decode_objects(
                tx.query(
                    "SELECT o.payload FROM catalog_objects o
                     WHERE o.kind=$1 AND NOT EXISTS (SELECT 1 FROM channels c WHERE c.id = o.id)",
                    &[&kind],
                )
                .map_err(pg)?,
            )?);
            objects.sort_by(|left, right| left.id.cmp(&right.id));
            Ok(objects)
        }
        _ => decode_objects(
            tx.query(
                "SELECT payload FROM catalog_objects WHERE kind=$1 ORDER BY id",
                &[&kind],
            )
            .map_err(pg)?,
        ),
    }
}

/// The ids `catalog_list_kind_in` would return, without reading payloads.
/// An environment's object id comes from the name in its configuration, not
/// its row id, so environments (one small row each) reuse the listing.
fn catalog_list_kind_ids_in(tx: &mut Transaction<'_>, kind: &str) -> Result<Vec<String>> {
    let rows = match kind {
        KIND_ENVIRONMENT => {
            return Ok(catalog_list_kind_in(tx, kind)?
                .into_iter()
                .map(|object| object.id)
                .collect());
        }
        KIND_RELEASE => tx.query("SELECT id FROM releases ORDER BY id", &[]),
        KIND_PLAN => tx.query("SELECT id FROM plans ORDER BY id", &[]),
        KIND_CHANNEL => tx.query(
            "SELECT id FROM channels
             UNION SELECT id FROM catalog_objects WHERE kind=$1
             ORDER BY id",
            &[&kind],
        ),
        _ => tx.query(
            "SELECT id FROM catalog_objects WHERE kind=$1 ORDER BY id",
            &[&kind],
        ),
    }
    .map_err(pg)?;
    Ok(rows.iter().map(|row| row.get(0)).collect())
}

fn catalog_put_objects_with_provider_events_in(
    tx: &mut Transaction<'_>,
    objects: &[Object],
    events: &[ProviderEventRecord],
    observations: &[FeedbackObservation],
    lease: Option<(&str, &str, &str)>,
) -> Result<()> {
    let unique = objects
        .iter()
        .map(|object| object.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    if unique.len() != objects.len() {
        return Err(StoreError::InvalidData {
            kind: "catalog",
            detail: "object update contains duplicate identities".into(),
        });
    }
    if let Some((namespace, key, fencing_token)) = lease {
        if namespace == ENVIRONMENT_LEASE_NAMESPACE {
            lock_typed_environment_if_present(tx, key)?;
            lock_catalog_apply_leases(tx, key)?;
        } else {
            lock_catalog_lease(tx, namespace, key)?;
        }
        require_active_lease_in(tx, namespace, key, fencing_token)?;
    }
    for object in objects {
        lock_environment_writes(tx, object)?;
        lock_catalog_object(tx, &object.id)?;
        let previous = catalog_get_in(tx, &object.id)?;
        if previous.is_none() {
            return Err(StoreError::NotFound {
                kind: "object",
                id: object.id.clone(),
            });
        }
        catalog_put_in(tx, object)?;
        if let Some(previous) = previous {
            record_changes_in(tx, &previous, object)?;
        }
    }
    for event in events {
        enqueue_provider_event_in(tx, event)?;
    }
    for observation in observations {
        insert_feedback_observation_in(tx, observation);
    }
    Ok(())
}

/// Store `observation` unless one with its id exists, under a savepoint so a
/// refused insert rolls back alone and the write it rides with still commits
/// (#802, #868). An identical replay changes nothing; a conflicting one keeps
/// the stored record. Either refusal is logged.
fn insert_feedback_observation_in(tx: &mut Transaction<'_>, observation: &FeedbackObservation) {
    let stored = (|| -> Result<()> {
        let body = serde_json::to_string(observation).map_err(|error| StoreError::InvalidData {
            kind: "feedback observation",
            detail: error.to_string(),
        })?;
        let mut savepoint = tx.savepoint("feedback_observation").map_err(pg)?;
        let inserted = savepoint
            .execute(
                // The immutability rule rules out ON CONFLICT. A concurrent
                // insert of the same id fails the savepoint alone.
                "INSERT INTO feedback_observations
                     (id, schema, environment_id, observed_at, body_json)
                 SELECT $1, $2, $3, $4, $5
                 WHERE NOT EXISTS (SELECT 1 FROM feedback_observations WHERE id=$1)",
                &[
                    &observation.id,
                    &observation.schema,
                    &observation.environment,
                    &observation.observed_at_ms,
                    &body,
                ],
            )
            .map_err(pg)?;
        if inserted == 0 {
            let row = savepoint
                .query_one(
                    "SELECT body_json FROM feedback_observations WHERE id=$1",
                    &[&observation.id],
                )
                .map_err(pg)?;
            if row.get::<_, String>(0) != body {
                eprintln!(
                    "feedback observation {} conflicts with the stored one; kept the stored observation",
                    observation.id
                );
            }
        }
        savepoint.commit().map_err(pg)
    })();
    if let Err(error) = stored {
        eprintln!(
            "feedback observation {} was not stored: {error}",
            observation.id
        );
    }
}

fn catalog_put_in(tx: &mut Transaction<'_>, object: &Object) -> Result<()> {
    match object.kind.as_str() {
        KIND_ENVIRONMENT => upsert_environment(tx, object)?,
        KIND_RELEASE => upsert_release(tx, object)?,
        KIND_CHANNEL => {
            let object = upsert_channel(tx, object)?;
            upsert_catalog_sidecar(tx, &object)?;
            return super::write_log::record_write(tx, &object.id, &object.kind);
        }
        KIND_PLAN => upsert_plan(tx, object)?,
        _ => {}
    }
    upsert_catalog_sidecar(tx, object)?;
    super::write_log::record_write(tx, &object.id, &object.kind)
}

/// Write the sidecar payload and its property rows in three statements,
/// whatever the property count. Only removed keys are deleted and only
/// changed rows are rewritten, so a status change leaves the plan body's
/// property row and its index entries alone (#873).
fn upsert_catalog_sidecar(tx: &mut Transaction<'_>, object: &Object) -> Result<()> {
    let payload = object.encode_to_vec();
    tx.execute(
        "INSERT INTO catalog_objects(id,kind,payload) VALUES($1,$2,$3)
         ON CONFLICT(id) DO UPDATE SET kind=EXCLUDED.kind, payload=EXCLUDED.payload
         WHERE (catalog_objects.kind, catalog_objects.payload)
               IS DISTINCT FROM (EXCLUDED.kind, EXCLUDED.payload)",
        &[&object.id, &object.kind, &payload],
    )
    .map_err(pg)?;
    let (keys, values): (Vec<&str>, Vec<&str>) = object
        .properties
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .unzip();
    tx.execute(
        "DELETE FROM catalog_object_properties
         WHERE object_id=$1 AND NOT (key = ANY($2))",
        &[&object.id, &keys],
    )
    .map_err(pg)?;
    tx.execute(
        "INSERT INTO catalog_object_properties(object_id,kind,key,value)
         SELECT $1, $2, key, value FROM unnest($3::text[], $4::text[]) AS p(key, value)
         ON CONFLICT(object_id,key) DO UPDATE SET kind=EXCLUDED.kind, value=EXCLUDED.value
         WHERE (catalog_object_properties.kind, catalog_object_properties.value)
               IS DISTINCT FROM (EXCLUDED.kind, EXCLUDED.value)",
        &[&object.id, &object.kind, &keys, &values],
    )
    .map_err(pg)?;
    Ok(())
}

fn upsert_environment(tx: &mut Transaction<'_>, object: &Object) -> Result<()> {
    let row_id = environment_row_id(tx, object)?;
    refuse_fixture_environment(tx, &row_id, "fixture environments are immutable")?;
    lock_typed_environment_if_present(tx, &row_id)?;
    lock_catalog_apply_leases(tx, &row_id)?;
    let existing = tx
        .query_opt(
            "SELECT revision,configuration_json FROM environments WHERE id=$1",
            &[&row_id],
        )
        .map_err(pg)?;
    let was_retired = existing.as_ref().is_some_and(|row| {
        tenkai::environment::retirement_from_configuration_json(&row.get::<_, String>(1)).is_some()
    });
    if was_retired {
        return Err(StoreError::InvalidData {
            kind: "environment",
            detail: format!(
                "environment {} is retired and cannot be updated",
                object.name
            ),
        });
    }
    let configuration = encode_object(object);
    if tenkai::environment::retirement_from_configuration_json(&configuration).is_some() {
        refuse_retire_while_active(tx, &row_id, &object.name)?;
    }
    let next = existing
        .as_ref()
        .map(|row| row.get::<_, i64>(0) + 1)
        .unwrap_or(1);
    let retired_at = tenkai::environment::retirement_from_configuration_json(&configuration)
        .map(|retirement| retirement.retired_at);
    tx.execute(
        "INSERT INTO environments(id,revision,configuration_json,retired_at)
         VALUES($1,$2,$3,$4)
         ON CONFLICT(id) DO UPDATE SET revision=EXCLUDED.revision,
           configuration_json=EXCLUDED.configuration_json, retired_at=EXCLUDED.retired_at",
        &[&row_id, &next, &configuration, &retired_at],
    )
    .map_err(pg)?;
    Ok(())
}

fn refuse_retire_while_active(
    tx: &mut Transaction<'_>,
    environment: &str,
    display_name: &str,
) -> Result<()> {
    let now = tenkai::now_millis();
    let keys = apply_lease_keys(environment);
    let key0 = keys[0].as_str();
    let key1 = keys.get(1).map(String::as_str).unwrap_or(key0);
    let active_runtime_claim: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM runtime_claims
             WHERE (environment_id=$1 OR environment_id=$2)
               AND expires_at>$3 AND completion_json IS NULL)",
            &[&key0, &key1, &now],
        )
        .map_err(pg)?
        .get(0);
    if active_runtime_claim
        || typed_apply_lease_is_active(tx, environment)?
        || catalog_apply_lease(tx, environment)?.is_some()
    {
        return Err(StoreError::InvalidData {
            kind: "environment",
            detail: format!("environment {display_name} has active delivery work"),
        });
    }
    Ok(())
}

fn upsert_release(tx: &mut Transaction<'_>, object: &Object) -> Result<()> {
    let product = object
        .properties
        .get("product")
        .cloned()
        .unwrap_or_default();
    let version = object
        .properties
        .get("version")
        .cloned()
        .unwrap_or_default();
    let digest = object
        .properties
        .get("digest")
        .cloned()
        .or_else(|| object.properties.get("content_digest").cloned())
        .unwrap_or_default();
    let descriptor = encode_object(object);
    if let Some(existing) = tx
        .query_opt(
            "SELECT content_digest FROM releases WHERE id=$1",
            &[&object.id],
        )
        .map_err(pg)?
    {
        let stored: String = existing.get(0);
        if stored != digest {
            return Err(StoreError::ImmutableConflict {
                kind: "release",
                id: object.id.clone(),
            });
        }
        tx.execute(
            "UPDATE releases SET descriptor_json=$2 WHERE id=$1",
            &[&object.id, &descriptor],
        )
        .map_err(pg)?;
        return Ok(());
    }
    tx.execute(
        "INSERT INTO releases(id,product,version,content_digest,descriptor_json)
         VALUES($1,$2,$3,$4,$5)",
        &[&object.id, &product, &version, &digest, &descriptor],
    )
    .map_err(pg)?;
    Ok(())
}

/// The revision a removed channel head reached, kept on the headless
/// catalog object (#1174). A floor that does not parse is corrupt state and
/// fails with `InvalidData`, as in the SQLite store.
pub(super) fn channel_revision_floor(tx: &mut Transaction<'_>, id: &str) -> Result<Option<u64>> {
    tx.query_opt(
        "SELECT value FROM catalog_object_properties WHERE object_id=$1 AND key=$2",
        &[&id, &CHANNEL_REVISION_FLOOR],
    )
    .map_err(pg)?
    .map(|row| {
        let value = row.get::<_, String>(0);
        value.parse().map_err(|_| StoreError::InvalidData {
            kind: "channel",
            detail: format!("channel {id} revision floor {value:?} is not a revision"),
        })
    })
    .transpose()
}

/// Write the typed channel row and return the object for the sidecar: a
/// headless channel (#1174) carries the revision floor its row reached.
fn upsert_channel(tx: &mut Transaction<'_>, object: &Object) -> Result<Object> {
    let product = object
        .properties
        .get("product")
        .cloned()
        .unwrap_or_default();
    let name = object
        .properties
        .get("name")
        .cloned()
        .or_else(|| object.properties.get("channel").cloned())
        .unwrap_or_else(|| object.name.clone());
    let release = object
        .properties
        .get("current_release")
        .cloned()
        .unwrap_or_default();
    let typed = tx
        .query_opt("SELECT revision FROM channels WHERE id=$1", &[&object.id])
        .map_err(pg)?
        .map(|row| row.get::<_, i64>(0) as u64);
    let floor = match typed {
        Some(revision) => Some(revision),
        None => channel_revision_floor(tx, &object.id)?,
    };
    if release.is_empty() {
        // A removed head (#1174) leaves no typed row; reads fall back to the
        // catalog object. Leaving the row would overlay the old release.
        tx.execute("DELETE FROM channels WHERE id=$1", &[&object.id])
            .map_err(pg)?;
        let mut headless = object.clone();
        if let Some(floor) = floor {
            headless
                .properties
                .insert(CHANNEL_REVISION_FLOOR.into(), floor.to_string());
        }
        return Ok(headless);
    }
    let release_exists = tx
        .query_opt("SELECT 1 FROM releases WHERE id=$1", &[&release])
        .map_err(pg)?
        .is_some();
    if !release_exists {
        return Ok(object.clone());
    }
    let revision = (floor.unwrap_or(0) + 1) as i64;
    tx.execute(
        "INSERT INTO channels(id,product,name,release_id,revision) VALUES($1,$2,$3,$4,$5)
         ON CONFLICT(id) DO UPDATE SET release_id=EXCLUDED.release_id, revision=EXCLUDED.revision",
        &[&object.id, &product, &name, &release, &revision],
    )
    .map_err(pg)?;
    Ok(object.clone())
}

fn upsert_plan(tx: &mut Transaction<'_>, object: &Object) -> Result<()> {
    let Some(raw) = object.properties.get("plan") else {
        return Ok(());
    };
    let Ok(plan) = serde_json::from_str::<Plan>(raw) else {
        return Ok(());
    };
    lock_typed_environment_if_present(tx, &plan.environment)?;
    lock_catalog_apply_leases(tx, &plan.environment)?;
    let plan_exists: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM plans WHERE id=$1)",
            &[&object.id],
        )
        .map_err(pg)?
        .get(0);
    if !plan_exists {
        ensure_environment_active(tx, &plan.environment, "new plans")?;
    }
    let environment_id = match load_environment(tx, &plan.environment)? {
        Some(record) => record.id,
        None => {
            let environment_id = plan.environment.clone();
            let configuration = encode_object(&Object {
                id: env_id(&plan.environment),
                kind: KIND_ENVIRONMENT.into(),
                name: plan.environment.clone(),
                namespace: NS.into(),
                ..Object::default()
            });
            tx.execute(
                "INSERT INTO environments(id,revision,configuration_json) VALUES($1,1,$2)",
                &[&environment_id, &configuration],
            )
            .map_err(pg)?;
            environment_id
        }
    };
    let digest = object
        .properties
        .get("content_digest")
        .cloned()
        .unwrap_or_default();
    let status = object
        .properties
        .get("status")
        .and_then(|value| PlanStatus::parse(value).ok())
        .unwrap_or(PlanStatus::Computed);
    let format = plan.format_version as i32;
    tx.execute(
        "INSERT INTO plans(id,environment_id,format_version,content_digest,plan_json,status,status_detail)
         VALUES($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT(id) DO UPDATE SET
            status=EXCLUDED.status,
            status_detail=EXCLUDED.status_detail,
            -- Keep the stored body when it is equal, so a status change
            -- does not write a new TOAST copy of the plan.
            plan_json=CASE WHEN plans.plan_json = EXCLUDED.plan_json
                           THEN plans.plan_json ELSE EXCLUDED.plan_json END
         WHERE (plans.status, plans.status_detail, plans.plan_json)
               IS DISTINCT FROM (EXCLUDED.status, EXCLUDED.status_detail, EXCLUDED.plan_json)",
        &[
            &object.id,
            &environment_id,
            &format,
            &digest,
            raw,
            &status.as_str(),
            &plan.status_detail,
        ],
    )
    .map_err(pg)?;
    Ok(())
}

fn load_environment_exact(
    tx: &mut Transaction<'_>,
    id: &str,
) -> Result<Option<tenkai::storage::EnvironmentRecord>> {
    Ok(tx
        .query_opt(
            "SELECT id, revision, configuration_json FROM environments WHERE id=$1",
            &[&id],
        )
        .map_err(pg)?
        .map(|row| environment_record(&row)))
}

/// Columns `id, revision, configuration_json`.
fn environment_record(row: &postgres::Row) -> tenkai::storage::EnvironmentRecord {
    tenkai::storage::EnvironmentRecord {
        id: row.get(0),
        revision: row.get::<_, i64>(1) as u64,
        configuration_json: row.get(2),
    }
}

/// Every `environments.id` that [`load_environment`] tries for `id`.
fn environment_candidates(id: &str) -> Vec<String> {
    let mut candidates = vec![id.to_owned()];
    match id.strip_prefix("tenkai:env:") {
        Some(name) => candidates.push(name.to_owned()),
        None => candidates.push(env_id(id)),
    }
    candidates
}

/// The environment `id` names: the exact row first, then the other
/// [`environment_candidates`], in one round trip.
fn load_environment(
    tx: &mut Transaction<'_>,
    id: &str,
) -> Result<Option<tenkai::storage::EnvironmentRecord>> {
    Ok(tx
        .query_opt(
            "SELECT id, revision, configuration_json FROM environments
              WHERE id = ANY($1) ORDER BY array_position($1, id) LIMIT 1",
            &[&environment_candidates(id)],
        )
        .map_err(pg)?
        .as_ref()
        .map(environment_record))
}

fn environment_row_id(tx: &mut Transaction<'_>, object: &Object) -> Result<String> {
    if load_environment_exact(tx, &object.id)?.is_some() {
        return Ok(object.id.clone());
    }
    if !object.name.is_empty() && load_environment_exact(tx, &object.name)?.is_some() {
        return Ok(object.name.clone());
    }
    if !object.name.is_empty() && object.id == env_id(&object.name) {
        return Ok(object.name.clone());
    }
    Ok(object.id.clone())
}

fn lock_environment_writes(tx: &mut Transaction<'_>, object: &Object) -> Result<()> {
    let key = match object.kind.as_str() {
        KIND_ENVIRONMENT if !object.name.is_empty() => object.name.as_str(),
        KIND_ENVIRONMENT => object.id.as_str(),
        KIND_PLAN => object
            .properties
            .get("environment")
            .map(String::as_str)
            .unwrap_or(""),
        _ => return Ok(()),
    };
    if key.is_empty() {
        return Ok(());
    }
    lock_typed_environment_if_present(tx, key)?;
    lock_catalog_apply_leases(tx, key)
}

fn object_matches_property(object: &Object, key: &str, value: &str) -> bool {
    object.properties.get(key) == Some(&value.to_string())
        || (key == "environment"
            && apply_lease_keys(value)
                .iter()
                .any(|alias| object.properties.get("environment") == Some(alias)))
}

fn lock_catalog_object(tx: &mut Transaction<'_>, id: &str) -> Result<()> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(
            hashtextextended(current_schema() || ':catalog_object:' || $1, 0)
         )",
        &[&id],
    )
    .map_err(pg)?;
    Ok(())
}

fn lock_catalog_lease(tx: &mut Transaction<'_>, namespace: &str, key: &str) -> Result<()> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(
            hashtextextended(current_schema() || ':catalog_lease:' || $1 || '/' || $2, 0)
         )",
        &[&namespace, &key],
    )
    .map_err(pg)?;
    Ok(())
}

fn apply_lease_keys(environment: &str) -> Vec<String> {
    let name = environment
        .strip_prefix("tenkai:env:")
        .unwrap_or(environment);
    let mut keys = vec![name.to_string(), env_id(name)];
    keys.sort();
    keys.dedup();
    keys
}

/// Catalog apply keys for `name` and `tenkai:env:<name>`, locked in sorted order.
pub(crate) fn lock_catalog_apply_leases(tx: &mut Transaction<'_>, environment: &str) -> Result<()> {
    for key in apply_lease_keys(environment) {
        lock_catalog_lease(tx, ENVIRONMENT_LEASE_NAMESPACE, &key)?;
    }
    Ok(())
}

pub(crate) fn catalog_apply_lease(
    tx: &mut Transaction<'_>,
    environment: &str,
) -> Result<Option<Lease>> {
    let now = tenkai::now_millis();
    for key in apply_lease_keys(environment) {
        if let Some(lease) = load_lease_in(tx, ENVIRONMENT_LEASE_NAMESPACE, &key)?
            && lease.status == "active"
            && lease.expires_at_ms > now
        {
            return Ok(Some(lease));
        }
    }
    Ok(None)
}

fn typed_apply_lease_is_active(tx: &mut Transaction<'_>, key: &str) -> Result<bool> {
    let now = tenkai::now_millis();
    let mut ids = apply_lease_keys(key);
    if let Some(record) = load_environment(tx, key)? {
        ids.push(record.id);
        ids.sort();
        ids.dedup();
    }
    for id in ids {
        if super::leases::lease_in(tx, &id)?.is_some_and(|lease| lease.expires_at > now) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn refuse_fixture_environment(
    tx: &mut Transaction<'_>,
    environment: &str,
    detail: &str,
) -> Result<()> {
    let env_id = env_id(environment);
    let fixture: bool = tx
        .query_one(
            "SELECT EXISTS(
                SELECT 1 FROM development_fixture_objects
                WHERE object_kind='environment' AND (object_id=$1 OR object_id=$2)
             )",
            &[&environment, &env_id],
        )
        .map_err(pg)?
        .get(0);
    if fixture {
        return Err(StoreError::InvalidData {
            kind: "development_fixture",
            detail: detail.into(),
        });
    }
    Ok(())
}

fn lock_typed_environment_if_present(tx: &mut Transaction<'_>, key: &str) -> Result<()> {
    if let Some(record) = load_environment(tx, key)? {
        lock_lease(tx, &record.id)?;
    }
    Ok(())
}

pub(crate) fn catalog_apply_lease_is_active(
    tx: &mut Transaction<'_>,
    environment: &str,
) -> Result<bool> {
    Ok(catalog_apply_lease(tx, environment)?.is_some())
}

fn load_release(
    tx: &mut Transaction<'_>,
    id: &str,
) -> Result<Option<tenkai::storage::ReleaseRecord>> {
    Ok(tx
        .query_opt(
            "SELECT id,product,version,content_digest,descriptor_json FROM releases WHERE id=$1",
            &[&id],
        )
        .map_err(pg)?
        .map(|row| release_record(&row)))
}

/// Columns `id, product, version, content_digest, descriptor_json`.
fn release_record(row: &postgres::Row) -> tenkai::storage::ReleaseRecord {
    tenkai::storage::ReleaseRecord {
        id: row.get(0),
        product: row.get(1),
        version: row.get(2),
        content_digest: row.get(3),
        descriptor_json: row.get(4),
    }
}

fn load_channel(tx: &mut Transaction<'_>, id: &str) -> Result<Option<ChannelRecord>> {
    Ok(tx
        .query_opt(
            "SELECT id,product,name,release_id,revision FROM channels WHERE id=$1",
            &[&id],
        )
        .map_err(pg)?
        .map(|row| channel_record(&row)))
}

/// Columns `id, product, name, release_id, revision`.
fn channel_record(row: &postgres::Row) -> ChannelRecord {
    ChannelRecord {
        id: row.get(0),
        product: row.get(1),
        name: row.get(2),
        release_id: row.get(3),
        revision: row.get::<_, i64>(4) as u64,
    }
}

// Typed channels.current_release is the head. Planning and apply admission
// require current_version and channel as well; a sidecar-only overlay would
// skip typed-only heads after upgrade and keep a stale version after promote.
fn overlay_channel_head(
    tx: &mut Transaction<'_>,
    object: &mut Object,
    record: &ChannelRecord,
) -> Result<()> {
    let version = load_release(tx, &record.release_id)?.map(|release| release.version);
    apply_channel_head(object, record, version);
    Ok(())
}

/// Overlay the typed head; `current_version` is the head release's version.
fn apply_channel_head(object: &mut Object, record: &ChannelRecord, version: Option<String>) {
    object
        .properties
        .insert("product".into(), record.product.clone());
    object.properties.insert("name".into(), record.name.clone());
    object
        .properties
        .insert("channel".into(), record.name.clone());
    object
        .properties
        .insert("current_release".into(), record.release_id.clone());
    if let Some(version) = version {
        object.properties.insert("current_version".into(), version);
    }
}

fn overlay_plan_lifecycle(object: &mut Object, record: &tenkai::storage::PlanRecord) -> Result<()> {
    let authoritative = plan_record_to_object(record).map_err(|error| StoreError::InvalidData {
        kind: "plan",
        detail: error.to_string(),
    })?;
    for key in ["status", "plan"] {
        if let Some(value) = authoritative.properties.get(key) {
            object.properties.insert(key.to_string(), value.clone());
        }
    }
    Ok(())
}

fn typed_plan_objects_matching(
    tx: &mut Transaction<'_>,
    key: &str,
    value: &str,
) -> Result<Vec<Object>> {
    let aliases = apply_lease_keys(value);
    let key0 = aliases[0].as_str();
    let key1 = aliases.get(1).map(String::as_str).unwrap_or(key0);
    let rows = match key {
        "environment" => tx
            .query(
                "SELECT id,environment_id,format_version,content_digest,plan_json,status,status_detail
                 FROM plans WHERE environment_id=$1 OR environment_id=$2",
                &[&key0, &key1],
            )
            .map_err(pg)?,
        "status" => tx
            .query(
                "SELECT id,environment_id,format_version,content_digest,plan_json,status,status_detail
                 FROM plans WHERE status=$1",
                &[&value],
            )
            .map_err(pg)?,
        _ => tx
            .query(
                "SELECT id,environment_id,format_version,content_digest,plan_json,status,status_detail
                 FROM plans",
                &[],
            )
            .map_err(pg)?,
    };
    let mut objects = Vec::new();
    for row in rows {
        let record = plan_record(&row)?;
        let object = plan_record_to_object(&record).map_err(|error| StoreError::InvalidData {
            kind: "plan",
            detail: error.to_string(),
        })?;
        let matches = object.properties.get(key) == Some(&value.to_string())
            || (key == "environment"
                && aliases.iter().any(|alias| {
                    object.properties.get("environment") == Some(alias)
                        || record.environment_id == *alias
                }));
        if matches {
            objects.push(object);
        }
    }
    Ok(objects)
}

fn load_plan(tx: &mut Transaction<'_>, id: &str) -> Result<Option<tenkai::storage::PlanRecord>> {
    tx.query_opt(
        "SELECT id,environment_id,format_version,content_digest,plan_json,status,status_detail
         FROM plans WHERE id=$1",
        &[&id],
    )
    .map_err(pg)?
    .map(|row| plan_record(&row))
    .transpose()
}

/// Columns `id, environment_id, format_version, content_digest, plan_json,
/// status, status_detail`.
fn plan_record(row: &postgres::Row) -> Result<tenkai::storage::PlanRecord> {
    let status: String = row.get(5);
    Ok(tenkai::storage::PlanRecord {
        id: row.get(0),
        environment_id: row.get(1),
        format_version: row.get::<_, i32>(2) as u32,
        content_digest: row.get(3),
        plan_json: row.get(4),
        status: PlanStatus::parse(&status)?,
        status_detail: row.get(6),
    })
}

fn load_lease_in(tx: &mut Transaction<'_>, namespace: &str, key: &str) -> Result<Option<Lease>> {
    tx.query_opt(
        "SELECT payload FROM catalog_leases WHERE namespace=$1 AND lease_key=$2",
        &[&namespace, &key],
    )
    .map_err(pg)?
    .map(|row| {
        let payload: Vec<u8> = row.get(0);
        Lease::decode(payload.as_slice()).map_err(|error| StoreError::InvalidData {
            kind: "lease",
            detail: error.to_string(),
        })
    })
    .transpose()
}

fn require_active_lease_in(
    tx: &mut Transaction<'_>,
    namespace: &str,
    key: &str,
    fencing_token: &str,
) -> Result<Lease> {
    let lease = load_lease_in(tx, namespace, key)?.ok_or_else(|| StoreError::NotFound {
        kind: "lease",
        id: format!("{namespace}/{key}"),
    })?;
    if lease.status != "active"
        || lease.fencing_token != fencing_token
        || lease.expires_at_ms <= tenkai::now_millis()
    {
        return Err(StoreError::InvalidData {
            kind: "lease",
            detail: format!("embedded lease {namespace}/{key} is not the active fenced holder"),
        });
    }
    Ok(lease)
}

fn save_lease_in(tx: &mut Transaction<'_>, lease: &Lease) -> Result<()> {
    let payload = lease.encode_to_vec();
    tx.execute(
        "INSERT INTO catalog_leases(namespace,lease_key,payload) VALUES($1,$2,$3)
         ON CONFLICT(namespace,lease_key) DO UPDATE SET payload=EXCLUDED.payload",
        &[&lease.namespace, &lease.key, &payload],
    )
    .map_err(pg)?;
    Ok(())
}

fn refresh_lease_in(
    tx: &mut Transaction<'_>,
    namespace: &str,
    key: &str,
    fencing_token: &str,
    ttl_ms: i64,
) -> Result<Lease> {
    if ttl_ms <= 0 {
        return Err(StoreError::InvalidData {
            kind: "lease",
            detail: "embedded lease TTL must be positive".into(),
        });
    }
    let mut lease = require_active_lease_in(tx, namespace, key, fencing_token)?;
    let now = tenkai::now_millis();
    lease.refreshed_at_ms = now;
    lease.expires_at_ms = now.saturating_add(ttl_ms);
    save_lease_in(tx, &lease)?;
    Ok(lease)
}

/// Lock and refresh `refreshes` inside `tx`, in the lock order every
/// environment write uses. `object_lease` is locked as well when a guarded
/// put follows.
fn refresh_leases_locked_in(
    tx: &mut Transaction<'_>,
    refreshes: &[LeaseRefresh],
    object_lease: Option<(&str, &str)>,
) -> Result<Vec<Lease>> {
    let mut lock_keys: Vec<(String, String)> = refreshes
        .iter()
        .map(|refresh| (refresh.namespace.clone(), refresh.key.clone()))
        .collect();
    if let Some((namespace, key)) = object_lease {
        lock_keys.push((namespace.to_owned(), key.to_owned()));
    }
    lock_keys.sort();
    lock_keys.dedup();
    if lock_keys
        .iter()
        .any(|(namespace, _)| namespace == ENVIRONMENT_LEASE_NAMESPACE)
    {
        for (_, key) in lock_keys
            .iter()
            .filter(|(namespace, _)| namespace == ENVIRONMENT_LEASE_NAMESPACE)
        {
            lock_typed_environment_if_present(tx, key)?;
            lock_catalog_apply_leases(tx, key)?;
        }
    }
    for (namespace, key) in &lock_keys {
        if namespace != ENVIRONMENT_LEASE_NAMESPACE {
            lock_catalog_lease(tx, namespace, key)?;
        }
    }
    let mut leases = Vec::with_capacity(refreshes.len());
    for refresh in refreshes {
        if refresh.extend {
            leases.push(refresh_lease_in(
                tx,
                &refresh.namespace,
                &refresh.key,
                &refresh.fencing_token,
                refresh.ttl_ms,
            )?);
        } else {
            leases.push(require_active_lease_in(
                tx,
                &refresh.namespace,
                &refresh.key,
                &refresh.fencing_token,
            )?);
        }
    }
    Ok(leases)
}

/// Delete the written execution claim's change rows older than retention.
/// Scoped to that one claim through `catalog_changes_object`, so a write
/// costs the same at any fleet size; a fleet-wide sweep here scanned every
/// change row on every write (#1554).
fn prune_execution_claim_history_in(
    tx: &mut Transaction<'_>,
    claim: &Object,
    now: i64,
) -> Result<()> {
    if claim.kind != tenkai::ontology::KIND_ENVIRONMENT_EXECUTION {
        return Ok(());
    }
    let cutoff = now.saturating_sub(CATALOG_HISTORY_RETENTION_MS);
    tx.execute(
        "DELETE FROM catalog_changes WHERE object_id = $1 AND timestamp < $2",
        &[&claim.id, &cutoff],
    )
    .map_err(pg)?;
    Ok(())
}

fn record_decision_in(
    tx: &mut Transaction<'_>,
    action: &str,
    target_id: &str,
    outcome: &str,
    params: &std::collections::HashMap<String, String>,
) -> Result<()> {
    let timestamp = tenkai::now_millis();
    let mut evidence = params.clone();
    evidence.insert("decision".into(), outcome.into());
    let decision = Decision {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp,
        actor: "tenkai".into(),
        action: action.into(),
        reason: "execute_action".into(),
        evidence,
        target_id: target_id.into(),
        outcome: outcome.into(),
    };
    let payload = decision.encode_to_vec();
    tx.execute(
        "INSERT INTO catalog_decisions(id,timestamp,actor,action,payload)
         VALUES($1,$2,$3,$4,$5)",
        &[
            &decision.id,
            &decision.timestamp,
            &decision.actor,
            &decision.action,
            &payload,
        ],
    )
    .map_err(pg)?;
    Ok(())
}

fn record_changes_in(tx: &mut Transaction<'_>, previous: &Object, next: &Object) -> Result<()> {
    let timestamp = tenkai::now_millis();
    prune_execution_claim_history_in(tx, next, timestamp)?;
    if skip_execution_claim_heartbeat(previous, next) {
        return Ok(());
    }
    for key in previous
        .properties
        .keys()
        .chain(next.properties.keys())
        .collect::<std::collections::BTreeSet<_>>()
    {
        let old = previous.properties.get(key).cloned().unwrap_or_default();
        let new = next.properties.get(key).cloned().unwrap_or_default();
        if old == new {
            continue;
        }
        let change = ObjectChange {
            id: uuid::Uuid::new_v4().to_string(),
            object_id: next.id.clone(),
            field: format!("properties.{key}"),
            old_value: old,
            new_value: new,
            changed_by: "tenkai".into(),
            timestamp,
        };
        let payload = change.encode_to_vec();
        tx.execute(
            "INSERT INTO catalog_changes(id,object_id,timestamp,payload) VALUES($1,$2,$3,$4)",
            &[&change.id, &change.object_id, &change.timestamp, &payload],
        )
        .map_err(pg)?;
    }
    Ok(())
}

fn decode_objects(rows: Vec<postgres::Row>) -> Result<Vec<Object>> {
    rows.iter()
        .map(|row| decode_object(&row.get::<_, Vec<u8>>(0)))
        .collect()
}

fn decode_object(payload: &[u8]) -> Result<Object> {
    Object::decode(payload).map_err(|error| StoreError::InvalidData {
        kind: "object",
        detail: error.to_string(),
    })
}
