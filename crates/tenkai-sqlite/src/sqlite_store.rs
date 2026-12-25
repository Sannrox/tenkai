use super::*;
use tenkai::clock::Clock;

pub struct SqliteStore {
    pub(super) connection: Mutex<Connection>,
    pub(super) principal: String,
    /// Decides when a lease or claim has lapsed. Record timestamps that decide
    /// nothing keep reading the system clock.
    clock: Clock,
}

/// Make every `transaction()` on `connection` take the write lock when it
/// begins. Store transactions read, then write; a deferred one that loses the
/// read-to-write upgrade to another handle on the same file (the CLI next to a
/// server) fails with `SQLITE_BUSY` without waiting. An immediate one waits on
/// the busy timeout instead (#1303).
pub(crate) fn immediate_transactions(connection: &mut Connection) {
    connection.set_transaction_behavior(rusqlite::TransactionBehavior::Immediate);
}

/// Open the SQLite file at `path` and migrate it. With `copy`, a schema
/// upgrade first leaves a verified copy of the store beside it, taken before
/// anything (even the WAL switch) touches the store.
fn open_file(path: &Path, copy: bool) -> Result<Connection> {
    let mut connection = Connection::open(path)?;
    connection.busy_timeout(std::time::Duration::from_secs(5))?;
    immediate_transactions(&mut connection);
    if copy {
        let exe = std::env::current_exe().and_then(std::fs::canonicalize).ok();
        copy_before_migrate(&connection, path, exe.as_deref())?;
    }
    connection.pragma_update(None, "foreign_keys", "ON")?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    migrate(&mut connection)?;
    Ok(connection)
}

impl tenkai::storage::StoreBackup for SqliteStore {
    fn backup(&self, destination: &Path) -> anyhow::Result<()> {
        SqliteStore::backup(self, destination)
    }
}

impl SqliteStore {
    /// Open and migrate the store at `path`. A schema upgrade first leaves a
    /// verified pre-migration copy beside it, or refuses to start (#906).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            connection: Mutex::new(open_file(path.as_ref(), true)?),
            principal: "tenkai".into(),
            clock: Clock::system(),
        })
    }

    /// Open and migrate a throwaway copy of a store, such as a store check
    /// or a restore drill, without a pre-migration copy beside it.
    pub(crate) fn open_scratch(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            connection: Mutex::new(open_file(path.as_ref(), false)?),
            principal: "tenkai".into(),
            clock: Clock::system(),
        })
    }

    /// Open the solo operator store and refuse `TENKAI_POSTGRES_URL` on this process.
    pub fn open_embedded(path: impl AsRef<Path>, principal: impl Into<String>) -> Result<Self> {
        tenkai::storage::refuse_postgres_on_embedded()?;
        Self::open_control_plane(path, principal)
    }

    /// Open SQLite control-plane state for a tenant-mode hub.
    ///
    /// Hub processes also set `TENKAI_POSTGRES_URL` for the tenant store. That
    /// URL is not the control-plane database; refusing it here made
    /// `tenkai-server --tenant-mode` unstartable.
    pub fn open_control_plane(
        path: impl AsRef<Path>,
        principal: impl Into<String>,
    ) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|error| {
                StoreError::AdapterUnavailable(format!(
                    "creating embedded state directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
        Ok(Self {
            connection: Mutex::new(open_file(path, true)?),
            principal: principal.into(),
            clock: Clock::system(),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let mut connection = Connection::open_in_memory()?;
        immediate_transactions(&mut connection);
        connection.pragma_update(None, "foreign_keys", "ON")?;
        migrate(&mut connection)?;
        Ok(Self {
            connection: Mutex::new(connection),
            principal: "tenkai".into(),
            clock: Clock::system(),
        })
    }

    /// Judge leases and claims by `clock` instead of the system clock.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub(super) fn now_millis(&self) -> i64 {
        self.clock.now_millis()
    }

    pub fn schema_version(&self) -> Result<u32> {
        let connection = self.connection()?;
        Ok(connection.query_row("PRAGMA user_version", [], |row| row.get(0))?)
    }

    pub(super) fn connection(&self) -> Result<MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|_| Error::Store(StoreError::Poisoned))
    }

    /// Load one environment by id (used by tenant-scoped adapters and inspect paths).
    pub fn get_environment(&self, id: &str) -> Result<Option<EnvironmentRecord>> {
        environment_record_in(&*self.connection()?, id)
    }

    /// List environment ids in stable order (no configuration payloads).
    pub fn list_environment_ids(&self) -> Result<Vec<String>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare("SELECT id FROM environments ORDER BY id ASC")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    /// Non-retired environment ids in stable order, served by `environments_active`.
    pub fn list_active_environment_ids(&self) -> Result<Vec<String>> {
        let connection = self.connection()?;
        let mut statement = connection
            .prepare("SELECT id FROM environments WHERE retired_at IS NULL ORDER BY id ASC")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Active catalog environment ids. A legacy name-keyed row is also hidden
    /// when its `tenkai:env:<name>` catalog row is retired.
    pub(crate) fn list_active_catalog_environment_ids(&self) -> Result<Vec<String>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            "SELECT e.id FROM environments e
             WHERE e.retired_at IS NULL
               AND (e.id GLOB 'tenkai:env:*' OR NOT EXISTS (
                    SELECT 1 FROM environments r
                    WHERE r.id = 'tenkai:env:' || e.id AND r.retired_at IS NOT NULL))
             ORDER BY e.id ASC",
        )?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

/// The environment row `id`, read through `connection` (a transaction too).
pub(crate) fn environment_record_in(
    connection: &Connection,
    id: &str,
) -> Result<Option<EnvironmentRecord>> {
    let mut statement = connection
        .prepare("SELECT id, revision, configuration_json FROM environments WHERE id=?1")?;
    let mut rows = statement.query(rusqlite::params![id])?;
    if let Some(row) = rows.next()? {
        Ok(Some(EnvironmentRecord {
            id: row.get(0)?,
            revision: row.get(1)?,
            configuration_json: row.get(2)?,
        }))
    } else {
        Ok(None)
    }
}
