//! The hub writer lease (#748) for multi-replica tenant-mode hubs.
//!
//! [`PostgresHubWriterLease`] renews the lease on a connection of its own, so
//! a slow write never delays a renewal into a lapse, and publishes the result
//! to the shared [`WriterFence`] the store checks before every write.

#![deny(clippy::disallowed_methods)]

use std::sync::Arc;

use tenkai::execution_capabilities::ReplicaView;
use tenkai::storage::Result;
#[cfg(not(feature = "postgres"))]
use tenkai::storage::StoreError;
use tenkai::writer_fence::WriterFence;
#[cfg(feature = "postgres")]
use tenkai::writer_fence::WriterRole;

#[cfg(feature = "postgres")]
use super::{PostgresTenantConfig, postgres_imp};

/// Acquires and renews the writer lease for one holder.
///
/// The connection is dropped on any failure and opened again on the next
/// renewal, so a database restart or a dropped connection costs leadership
/// only until the database answers again.
#[cfg(feature = "postgres")]
pub struct PostgresHubWriterLease {
    url: String,
    inner: std::sync::Mutex<Option<postgres_imp::Inner>>,
    holder: String,
    ttl_ms: i64,
    fence: Arc<WriterFence>,
    /// This replica's installed executors, recorded before each renewal
    /// (ADR 0057). `None` records nothing.
    executors: Option<String>,
    /// This replica's configured engines. `None` writes NULL, as a version
    /// that recorded executors but not engines does.
    engines: Option<String>,
    /// The replicas seen at the last renewal.
    view: std::sync::RwLock<ReplicaView>,
}

/// A replica counts as checked in for three lease lifetimes (ADR 0057).
#[cfg(feature = "postgres")]
const REPLICA_WINDOW_TTLS: i64 = 3;
/// Rows older than this many lease lifetimes are deleted.
#[cfg(feature = "postgres")]
const REPLICA_FORGET_TTLS: i64 = 100;

#[cfg(feature = "postgres")]
impl PostgresHubWriterLease {
    pub fn open(
        config: &PostgresTenantConfig,
        holder: impl Into<String>,
        ttl_ms: i64,
        fence: Arc<WriterFence>,
    ) -> Result<Self> {
        Ok(Self {
            url: config.url.clone(),
            inner: std::sync::Mutex::new(Some(postgres_imp::Inner::connect(&config.url)?)),
            holder: holder.into(),
            ttl_ms,
            fence,
            executors: None,
            engines: None,
            view: std::sync::RwLock::new(ReplicaView::default()),
        })
    }

    /// Record `executors` (comma-separated canonical names) as this
    /// replica's set on every renewal, before it competes for the lease.
    pub fn with_executors(mut self, executors: impl Into<String>) -> Self {
        self.executors = Some(executors.into());
        self
    }

    /// Record `engines` (comma-separated canonical names) with the executor
    /// set on every renewal.
    pub fn with_engines(mut self, engines: impl Into<String>) -> Self {
        self.engines = Some(engines.into());
        self
    }

    /// The replicas that had checked in at the last renewal.
    pub fn replicas(&self) -> ReplicaView {
        self.view
            .read()
            .map(|view| view.clone())
            .unwrap_or_default()
    }

    /// Runs `work` on the lease connection, opening it if needed and
    /// dropping it on failure so the next call reconnects.
    fn on_connection<T>(&self, work: impl FnOnce(&postgres_imp::Inner) -> Result<T>) -> Result<T> {
        let mut slot = self
            .inner
            .lock()
            .map_err(|_| tenkai::storage::StoreError::Poisoned)?;
        let connection = match slot.take() {
            Some(connection) => connection,
            None => postgres_imp::Inner::connect(&self.url)?,
        };
        let result = work(&connection);
        if result.is_ok() {
            *slot = Some(connection);
        }
        result
    }

    /// Record this replica's set. A failure is reported, not returned: the
    /// record is a planning aid, and apply still checks on the replica
    /// that runs the step.
    fn record_executors(&self) {
        let Some(executors) = &self.executors else {
            return;
        };
        let recorded = self.on_connection(|inner| {
            inner.record_hub_replica(
                &self.holder,
                executors,
                self.engines.as_deref(),
                tenkai::version_skew::SERVER_VERSION,
                self.ttl_ms * REPLICA_FORGET_TTLS,
            )
        });
        if let Err(error) = recorded {
            eprintln!("tenkai-server warning: recording this replica's executors failed: {error}");
        }
    }

    /// Read every replica's set into the view. A failure keeps the last one.
    fn refresh_replicas(&self) {
        match self.on_connection(|inner| inner.hub_replicas(self.ttl_ms * REPLICA_WINDOW_TTLS)) {
            Ok((replicas, leader)) => {
                if let Ok(mut view) = self.view.write() {
                    *view = ReplicaView {
                        this: Some(self.holder.clone()),
                        leader,
                        replicas,
                    };
                }
            }
            Err(error) => {
                eprintln!("tenkai-server warning: reading replica executors failed: {error}");
            }
        }
    }

    /// Takes or renews the lease and publishes the role. A failed renewal
    /// fails closed: the fence becomes standby until a renewal succeeds.
    pub fn renew(&self) -> Result<WriterRole> {
        // Taken before the request: the database's expiry is at least this
        // plus the lifetime, so the local deadline never outlives the lease.
        let requested = self.fence.clock().instant();
        self.record_executors();
        match self.on_connection(|inner| inner.acquire_writer_lease(&self.holder, self.ttl_ms)) {
            Ok(role) => {
                let lifetime = std::time::Duration::from_millis(self.ttl_ms.max(0) as u64);
                self.fence.set_until(role.clone(), requested + lifetime);
                self.refresh_replicas();
                Ok(role)
            }
            Err(error) => {
                self.fence.set(WriterRole::Standby);
                Err(error)
            }
        }
    }

    /// Steps down: standby now, and the lease lapses for a quick takeover.
    pub fn release(&self) -> Result<()> {
        self.fence.set(WriterRole::Standby);
        self.on_connection(|inner| inner.release_writer_lease(&self.holder))
    }

    pub fn holder(&self) -> &str {
        &self.holder
    }
}

/// Opens the writer lease from `TENKAI_POSTGRES_URL`; refused without the
/// `postgres` feature.
pub fn open_hub_writer_lease(
    holder: impl Into<String>,
    ttl_ms: i64,
    fence: Arc<WriterFence>,
) -> Result<HubWriterLease> {
    #[cfg(feature = "postgres")]
    {
        let config = PostgresTenantConfig::from_env()?;
        PostgresHubWriterLease::open(&config, holder, ttl_ms, fence)
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = (holder.into(), ttl_ms, fence);
        Err(StoreError::AdapterUnavailable(
            "the hub writer lease requires --features postgres and TENKAI_POSTGRES_URL".into(),
        ))
    }
}

#[cfg(feature = "postgres")]
pub type HubWriterLease = PostgresHubWriterLease;
/// Uninhabited without the `postgres` feature: [`open_hub_writer_lease`]
/// refuses, so no value exists and these methods never run.
#[cfg(not(feature = "postgres"))]
pub enum HubWriterLease {}

#[cfg(not(feature = "postgres"))]
impl HubWriterLease {
    pub fn renew(&self) -> Result<tenkai::writer_fence::WriterRole> {
        match *self {}
    }

    pub fn release(&self) -> Result<()> {
        match *self {}
    }

    pub fn holder(&self) -> &str {
        match *self {}
    }

    pub fn with_executors(self, _executors: impl Into<String>) -> Self {
        match self {}
    }

    pub fn with_engines(self, _engines: impl Into<String>) -> Self {
        match self {}
    }

    pub fn replicas(&self) -> ReplicaView {
        match *self {}
    }
}
