use postgres::{Client, Transaction};
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

use crate::tenant_schema::{EnsuredTenantSchemas, TenantSchemaOwners};

pub(crate) use tenkai::storage::{
    AuditRecord, ChannelRecord, EnvironmentRecord, LeaseRecord, OfflineImportRecord,
    OfflineStepImportRecord, PlanRecord, PlanStatus, ProviderEventRecord, ReceiptRecord,
    ReleaseRecord, Result, RollbackRecord, RollbackStatus, RuntimeActivityRecord,
    RuntimeAttestationRecord, RuntimeClaim, RuntimeCredentialRecord, RuntimeEnrollmentRecord,
    RuntimeRevocation, RuntimeRunnerRecord, RuntimeSealingKeyRecord, SCHEMA_VERSION, StoreError,
    provider_event_payloads_match, rollback_intent_digest,
};

pub struct Inner {
    worker: Worker<Client>,
    /// Set on multi-replica hubs (#748): writes need the writer lease.
    fence: std::sync::OnceLock<std::sync::Arc<tenkai::writer_fence::WriterFence>>,
    /// Schemas already migrated at this process's tenant stamp (#870).
    ensured_tenant_schemas: EnsuredTenantSchemas,
    /// Owner tenant id recorded for each tenant schema this process opened.
    tenant_schema_owners: TenantSchemaOwners,
}

enum WorkerMessage<C> {
    Run(Box<dyn FnOnce(&mut C) + Send + 'static>),
    Stop,
}

/// Keeps the synchronous client on one handle-free thread and bounds waiting callers.
/// A client the database closed is replaced before the next operation runs.
struct Worker<C> {
    sender: SyncSender<WorkerMessage<C>>,
    thread: Option<JoinHandle<()>>,
}

impl<C: Send + 'static> Worker<C> {
    #[cfg(test)]
    fn start(initialize: impl Fn() -> Result<C> + Send + 'static) -> Result<Self> {
        Self::start_recovering(initialize, |_| false)
    }

    /// Runs `initialize` once now, and again before any operation when
    /// `closed` reports the current client unusable. A failed reconnect
    /// keeps the closed client, so that operation fails and the next retries.
    fn start_recovering(
        initialize: impl Fn() -> Result<C> + Send + 'static,
        closed: impl Fn(&C) -> bool + Send + 'static,
    ) -> Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(0);
        let (ready_sender, ready_receiver) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("tenkai-postgres-client".into())
            .spawn(move || {
                let mut client = match initialize() {
                    Ok(client) => {
                        if ready_sender.send(Ok(())).is_err() {
                            return;
                        }
                        client
                    }
                    Err(error) => {
                        let _ = ready_sender.send(Err(error));
                        return;
                    }
                };

                while let Ok(WorkerMessage::Run(work)) = receiver.recv() {
                    if closed(&client)
                        && let Ok(fresh) = initialize()
                    {
                        client = fresh;
                    }
                    // A panic fails only this operation (#1305): its caller
                    // sees the dropped result channel as `worker_failure`.
                    // The unwind dropped any open transaction, but the
                    // client's state is unknown, so it is replaced. A failed
                    // reconnect keeps it; `closed` retries before the next.
                    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        work(&mut client)
                    }))
                    .is_err();
                    if panicked && let Ok(fresh) = initialize() {
                        client = fresh;
                    }
                }
            })
            .map_err(|error| {
                StoreError::Postgres(format!("failed to start postgres worker: {error}"))
            })?;

        match ready_receiver.recv() {
            Ok(Ok(())) => Ok(Self {
                sender,
                thread: Some(thread),
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                let _ = thread.join();
                Err(StoreError::AdapterUnavailable(
                    "postgres worker exited during startup".into(),
                ))
            }
        }
    }

    fn run<T: Send + 'static, E: Send + 'static>(
        &self,
        work: impl FnOnce(&mut C) -> std::result::Result<T, E> + Send + 'static,
        worker_failure: E,
    ) -> std::result::Result<T, E> {
        let (result_sender, result_receiver) = mpsc::sync_channel(1);
        let message = WorkerMessage::Run(Box::new(move |client| {
            let _ = result_sender.send(work(client));
        }));
        if self.sender.send(message).is_err() {
            return Err(worker_failure);
        }
        result_receiver.recv().unwrap_or(Err(worker_failure))
    }
}

impl<C> Drop for Worker<C> {
    fn drop(&mut self) {
        let _ = self.sender.send(WorkerMessage::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(crate) fn pg(err: postgres::Error) -> StoreError {
    let message = err
        .as_db_error()
        .map(|database| format!("{} ({})", database.message(), database.code().code()))
        .unwrap_or_else(|| err.to_string());
    StoreError::Postgres(message)
}

pub(crate) fn ensure_environment_active(
    tx: &mut Transaction<'_>,
    environment: &str,
    operation: &str,
) -> Result<()> {
    let name = environment
        .strip_prefix("tenkai:env:")
        .unwrap_or(environment);
    let catalog_id = tenkai::ontology::env_id(name);
    let configuration = tx
        .query_opt(
            "SELECT configuration_json FROM environments WHERE id=$1",
            &[&name],
        )
        .map_err(pg)?
        .map(|row| row.get::<_, String>(0));
    let configuration = match configuration {
        Some(configuration) => Some(configuration),
        None if catalog_id != name => tx
            .query_opt(
                "SELECT configuration_json FROM environments WHERE id=$1",
                &[&catalog_id],
            )
            .map_err(pg)?
            .map(|row| row.get::<_, String>(0)),
        None => None,
    };
    if configuration
        .as_deref()
        .and_then(tenkai::environment::retirement_from_configuration_json)
        .is_some()
    {
        return Err(StoreError::InvalidData {
            kind: "environment",
            detail: format!("retired environment {environment} cannot accept {operation}"),
        });
    }
    Ok(())
}

mod catalog;
mod catalog_graph;
mod change_events;
mod channels;
mod connect;
mod fixtures;
mod fixtures_reset;
mod fleet_probe;
mod grant_rules;
mod leases;
mod plans;
mod provider_claim;
mod provider_lifecycle;
mod provider_queue;
mod receipts;
mod rollbacks;
mod runtime;
mod runtime_enrollment;
mod schema;
mod write_log;
mod writer_lease;

pub(crate) use leases::{lock_lease, require_lease, require_plan_environment};
pub(crate) use schema::{PROPERTY_LOOKUP_PREFIX_CHARS, migrate_tenant_schema};

impl Inner {
    /// Run `f` in a read-only transaction on `schema` (#1619). The database
    /// refuses any write `f` attempts, so an authoritative write cannot skip
    /// the writer fence: writes go through [`Inner::with_writer_schema`].
    /// A transaction that `f` made writable and wrote in is rolled back, not
    /// committed.
    pub(crate) fn with_schema<T: Send + 'static>(
        &self,
        schema: &str,
        f: impl FnOnce(&mut Transaction<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let schema = schema.to_owned();
        self.worker.run(
            move |client| {
                let mut tx = client
                    .build_transaction()
                    .read_only(true)
                    .start()
                    .map_err(pg)?;
                // Identifier is sanitized by tenant_schema_name (alnum + underscore only).
                tx.batch_execute(&format!("SET LOCAL search_path TO {schema}, public"))
                    .map_err(pg)?;
                let out = f(&mut tx)?;
                // A transaction gets an id on its first write, so this
                // catches a write even when `f` reset the mode afterwards.
                let wrote: bool = tx
                    .query_one("SELECT txid_current_if_assigned() IS NOT NULL", &[])
                    .map_err(pg)?
                    .get(0);
                if wrote {
                    return Err(StoreError::InvalidData {
                        kind: "store transaction",
                        detail: "a read-only store transaction wrote; rolled back, \
                                 write through the writer fence"
                            .into(),
                    });
                }
                tx.commit().map_err(pg)?;
                Ok(out)
            },
            StoreError::Postgres("postgres operation panicked or the worker stopped".into()),
        )
    }
}

impl Inner {
    pub fn check_health(&self) -> Result<()> {
        self.worker.run(
            |client| {
                client.query_one("SELECT 1", &[]).map_err(pg)?;
                Ok(())
            },
            StoreError::Postgres("postgres operation panicked or the worker stopped".into()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::Worker;
    use std::thread;
    use tenkai::storage::StoreError;

    #[test]
    fn worker_reuses_one_handle_free_thread_for_multiple_operations() {
        let worker = Worker::start(|| {
            assert!(tokio::runtime::Handle::try_current().is_err());
            Ok::<_, StoreError>(thread::current().id())
        })
        .unwrap();
        let caller = thread::current().id();
        let worker_thread = worker
            .run(
                |owner| {
                    assert_eq!(*owner, thread::current().id());
                    assert!(tokio::runtime::Handle::try_current().is_err());
                    Ok::<_, StoreError>(thread::current().id())
                },
                StoreError::Poisoned,
            )
            .unwrap();
        let later_worker_thread = worker
            .run(
                |owner| {
                    assert_eq!(*owner, thread::current().id());
                    assert!(tokio::runtime::Handle::try_current().is_err());
                    Ok::<_, StoreError>(thread::current().id())
                },
                StoreError::Poisoned,
            )
            .unwrap();

        assert_ne!(worker_thread, caller);
        assert_eq!(later_worker_thread, worker_thread);
    }

    /// #1305: a panicking operation fails alone. The worker keeps serving
    /// and runs the next operation on a fresh client.
    #[test]
    fn a_panicking_operation_fails_alone_and_the_next_gets_a_fresh_client() {
        let connects = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let counter = std::sync::Arc::clone(&connects);
        let worker = Worker::start(move || {
            Ok::<_, StoreError>(counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
        })
        .unwrap();
        let failed = worker.run(
            |_| -> Result<(), StoreError> { panic!("a bad request") },
            StoreError::Poisoned,
        );
        assert!(matches!(failed, Err(StoreError::Poisoned)), "{failed:?}");
        let client = worker
            .run(|client| Ok::<_, StoreError>(*client), StoreError::Poisoned)
            .unwrap();
        assert_eq!(client, 1, "the client a panic left behind is replaced");
    }
}
