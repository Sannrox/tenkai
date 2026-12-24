use super::Worker;
use crate::postgres_imp::*;
use crate::postgres_imp::{Inner, migrate_tenant_schema, pg};
use postgres::Client;
use postgres::config::{Config, Host, SslMode};
use std::net::IpAddr;
use std::sync::Arc;
use tokio_postgres_rustls::MakeRustlsConnect;

impl Inner {
    pub(crate) fn connect(url: &str) -> Result<Self> {
        let config = hub_transport(url)?;
        let tls = verified_tls()?;
        Ok(Self {
            worker: Worker::start_recovering(
                move || connect_client(&config, tls.clone()),
                Client::is_closed,
            )?,
            fence: std::sync::OnceLock::new(),
            ensured_tenant_schemas: crate::tenant_schema::EnsuredTenantSchemas::new(),
            tenant_schema_owners: crate::tenant_schema::TenantSchemaOwners::new(),
        })
    }
}

/// Apply the hub transport policy (#445) to a `postgres://` URL.
///
/// Tenant data and store credentials leave the host only over TLS: when any
/// host is not loopback or a unix socket, `sslmode=prefer` is raised to
/// `require` and `sslmode=disable` is refused. Loopback-only URLs keep their
/// configured mode. Certificates are always verified (see [`verified_tls`]).
pub(super) fn hub_transport(url: &str) -> Result<Config> {
    let mut config: Config = url
        .parse()
        .map_err(|err| StoreError::AdapterUnavailable(format!("invalid postgres URL: {err}")))?;
    if is_loopback_only(&config) {
        return Ok(config);
    }
    if config.get_ssl_mode() == SslMode::Disable {
        return Err(StoreError::AdapterUnavailable(
            "postgres URL with a non-loopback host requires TLS; \
             sslmode=disable is allowed only for loopback hosts or unix sockets"
                .into(),
        ));
    }
    config.ssl_mode(SslMode::Require);
    Ok(config)
}

/// True when every configured endpoint stays on this machine. An empty host
/// list means libpq's local default (unix socket or localhost).
fn is_loopback_only(config: &Config) -> bool {
    let hosts_local = config.get_hosts().iter().all(|host| match host {
        Host::Tcp(name) => {
            name.eq_ignore_ascii_case("localhost")
                || name
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }
        #[cfg(unix)]
        Host::Unix(_) => true,
    });
    hosts_local && config.get_hostaddrs().iter().all(IpAddr::is_loopback)
}

/// Verifying rustls connector with an explicit ring provider and PostgreSQL
/// ALPN. It trusts `TENKAI_CA_BUNDLE` plus, unless
/// `TENKAI_TLS_SYSTEM_ROOTS=false`, the platform store (which honors
/// `SSL_CERT_FILE`/`SSL_CERT_DIR`) and the Mozilla roots.
fn verified_tls() -> Result<MakeRustlsConnect> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    let trust = tenkai::outbound_tls::OutboundTrust::from_env()
        .map_err(|err| StoreError::AdapterUnavailable(format!("postgres TLS setup: {err:#}")))?;
    let mut roots = rustls::RootCertStore::empty();
    if trust.system_roots {
        roots.roots = webpki_roots::TLS_SERVER_ROOTS.to_vec();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    }
    if let Some(pem) = &trust.bundle_pem {
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let certificate = certificate.map_err(|err| {
                StoreError::AdapterUnavailable(format!("postgres TLS setup: {err}"))
            })?;
            roots.add(certificate).map_err(|err| {
                StoreError::AdapterUnavailable(format!("postgres TLS setup: {err}"))
            })?;
        }
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|err| StoreError::AdapterUnavailable(format!("postgres TLS setup: {err}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    // Required by PostgreSQL 17+ for `sslnegotiation=direct`; ignored otherwise.
    config.alpn_protocols = vec![b"postgresql".to_vec()];
    Ok(MakeRustlsConnect::new(config))
}

fn connect_client(config: &Config, tls: MakeRustlsConnect) -> Result<Client> {
    let mut client = config.connect(tls).map_err(pg)?;
    // PostgreSQL's IF NOT EXISTS DDL can still race in the system
    // catalogs when several replicas initialize a fresh database at
    // once. Serialize only the global adapter migration; the
    // session-scoped lock is released automatically if setup fails.
    client
        .query_one(
            "SELECT pg_advisory_lock(hashtextextended('tenkai_global_schema_migration', 0))",
            &[],
        )
        .map_err(pg)?;
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS tenkai_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                 );",
        )
        .map_err(pg)?;
    // Global adapter schema version (refuse newer).
    let found: Option<String> = client
        .query_opt(
            "SELECT value FROM tenkai_meta WHERE key = 'schema_version'",
            &[],
        )
        .map_err(pg)?
        .map(|row| row.get(0));
    match found {
        Some(value) => {
            let version: u32 = value.parse().map_err(|_| StoreError::InvalidData {
                kind: "schema",
                detail: format!("invalid schema_version {value}"),
            })?;
            if version > SCHEMA_VERSION {
                return Err(StoreError::UnsupportedSchema {
                    found: version,
                    supported: SCHEMA_VERSION,
                });
            }
            if version < SCHEMA_VERSION {
                client
                    .execute(
                        "UPDATE tenkai_meta SET value = $1 WHERE key = 'schema_version'",
                        &[&SCHEMA_VERSION.to_string()],
                    )
                    .map_err(pg)?;
            }
        }
        None => {
            client
                .execute(
                    "INSERT INTO tenkai_meta(key,value) VALUES('schema_version',$1)",
                    &[&SCHEMA_VERSION.to_string()],
                )
                .map_err(pg)?;
        }
    }
    // `tenkai_reconcile_tick_claims` is no longer created or read: the hub
    // writer lease below already lets only one replica tick. Existing
    // tables are left alone so older replicas keep working during a
    // rolling deploy.
    // The hub writer lease (#748): one row, a generation that only grows.
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS tenkai_hub_writer_lease (
                    id SMALLINT PRIMARY KEY CHECK (id = 1),
                    holder TEXT NOT NULL,
                    generation BIGINT NOT NULL,
                    expires_at BIGINT NOT NULL
                 );
             -- Each replica's installed executors (ADR 0057), written on
             -- every lease renewal, by standbys too. Additive; older
             -- binaries ignore it.
             CREATE TABLE IF NOT EXISTS tenkai_hub_replicas (
                    holder TEXT PRIMARY KEY,
                    executors TEXT NOT NULL,
                    version TEXT NOT NULL,
                    checked_in_at BIGINT NOT NULL
                 );
             ALTER TABLE tenkai_hub_replicas
                    ADD COLUMN IF NOT EXISTS engines TEXT;",
        )
        .map_err(pg)?;
    // Stored OIDC grant rules (#836): hub-wide, one row per claim value, and
    // a generation every replica polls. Additive; older binaries ignore it.
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS tenkai_grant_rules (
                    value TEXT PRIMARY KEY,
                    rule_json TEXT NOT NULL
                 );
             CREATE TABLE IF NOT EXISTS tenkai_grant_rule_generation (
                    id SMALLINT PRIMARY KEY CHECK (id = 1),
                    generation BIGINT NOT NULL
                 );",
        )
        .map_err(pg)?;
    // Per-tenant migrate stamp (#870). Additive; older binaries ignore it.
    // One indexed SELECT on this table short-circuits tenant DDL.
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS public.tenkai_tenant_schema_versions (
                    schema_name TEXT PRIMARY KEY,
                    version INTEGER NOT NULL
                 );",
        )
        .map_err(pg)?;
    // The exact tenant id that owns each tenant schema. Distinct ids can map
    // to one schema name, so the first id to open a schema owns it and any
    // other is refused. Additive; older binaries ignore it.
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS public.tenkai_tenant_schema_owners (
                    schema_name TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL
                 );",
        )
        .map_err(pg)?;
    client
        .query_one(
            "SELECT pg_advisory_unlock(hashtextextended('tenkai_global_schema_migration', 0))",
            &[],
        )
        .map_err(pg)?;
    // Every later transaction on this connection is read-only unless it asks
    // for read-write (#1623), so a statement that ends a transaction early
    // cannot write outside it: only this module asks for read-write.
    client
        .batch_execute("SET SESSION default_transaction_read_only = on")
        .map_err(pg)?;
    Ok(client)
}

impl Inner {
    /// Migrate `schema` once per process at this binary's tenant stamp.
    ///
    /// A current (or newer) `tenkai_tenant_schema_versions` row is one indexed
    /// SELECT and no tenant DDL. `CREATE INDEX` runs only inside that versioned
    /// migrate, never on a later request.
    pub(crate) fn ensure_tenant_schema(&self, schema: &str) -> Result<()> {
        if self.ensured_tenant_schemas.contains(schema) {
            return Ok(());
        }
        let schema = schema.to_owned();
        let current = i32::try_from(crate::tenant_schema::TENANT_SCHEMA_VERSION).map_err(|_| {
            StoreError::InvalidData {
                kind: "schema",
                detail: "tenant schema version does not fit INTEGER".into(),
            }
        })?;
        let worker_schema = schema.clone();
        self.worker.run(
            move |client| {
                let schema = worker_schema;
                let stored: Option<i32> = client
                    .query_opt(
                        "SELECT version FROM public.tenkai_tenant_schema_versions
                         WHERE schema_name = $1",
                        &[&schema],
                    )
                    .map_err(pg)?
                    .map(|row| row.get(0));
                if crate::tenant_schema::tenant_schema_is_current(
                    stored,
                    crate::tenant_schema::TENANT_SCHEMA_VERSION,
                ) {
                    return Ok(());
                }
                let mut tx = super::read_write(client)?;
                tx.query_one(
                    "SELECT pg_advisory_xact_lock(
                    hashtextextended('tenkai_tenant_schema:' || $1, 0)
                 )",
                    &[&schema],
                )
                .map_err(pg)?;
                let stored: Option<i32> = tx
                    .query_opt(
                        "SELECT version FROM public.tenkai_tenant_schema_versions
                         WHERE schema_name = $1",
                        &[&schema],
                    )
                    .map_err(pg)?
                    .map(|row| row.get(0));
                if crate::tenant_schema::tenant_schema_is_current(
                    stored,
                    crate::tenant_schema::TENANT_SCHEMA_VERSION,
                ) {
                    tx.commit().map_err(pg)?;
                    return Ok(());
                }
                tx.batch_execute(&format!("CREATE SCHEMA IF NOT EXISTS {schema}"))
                    .map_err(pg)?;
                tx.batch_execute(&format!("SET LOCAL search_path TO {schema}, public"))
                    .map_err(pg)?;
                migrate_tenant_schema(&mut tx)?;
                tx.execute(
                    "INSERT INTO public.tenkai_tenant_schema_versions(schema_name, version)
                     VALUES ($1, $2)
                     ON CONFLICT (schema_name) DO UPDATE
                     SET version = EXCLUDED.version
                     WHERE public.tenkai_tenant_schema_versions.version < EXCLUDED.version",
                    &[&schema, &current],
                )
                .map_err(pg)?;
                tx.commit().map_err(pg)?;
                Ok(())
            },
            StoreError::Postgres("postgres operation panicked or the worker stopped".into()),
        )?;
        self.ensured_tenant_schemas.insert(schema);
        Ok(())
    }

    /// The schema of `tenant_id`, migrated and bound to that exact id.
    ///
    /// The first tenant id to open a schema owns it, including a schema
    /// created before owners were recorded. Any other id that maps to the
    /// same schema name is refused before any DDL, so two tenant ids never
    /// share a partition.
    pub(crate) fn open_tenant_schema(&self, tenant_id: &str) -> Result<String> {
        let schema = crate::tenant_schema_name(tenant_id)?;
        let owner = match self.tenant_schema_owners.owner(&schema) {
            Some(owner) => owner,
            None => {
                let (worker_schema, claimant) = (schema.clone(), tenant_id.to_owned());
                let owner: String = self.worker.run(
                    move |client| {
                        let mut tx = super::read_write(client)?;
                        tx.execute(
                            "INSERT INTO public.tenkai_tenant_schema_owners(schema_name, tenant_id)
                             VALUES ($1, $2)
                             ON CONFLICT (schema_name) DO NOTHING",
                            &[&worker_schema, &claimant],
                        )
                        .map_err(pg)?;
                        let row = tx
                            .query_one(
                                "SELECT tenant_id FROM public.tenkai_tenant_schema_owners
                                 WHERE schema_name = $1",
                                &[&worker_schema],
                            )
                            .map_err(pg)?;
                        tx.commit().map_err(pg)?;
                        Ok(row.get(0))
                    },
                    StoreError::Postgres(
                        "postgres operation panicked or the worker stopped".into(),
                    ),
                )?;
                self.tenant_schema_owners
                    .record(schema.clone(), owner.clone());
                owner
            }
        };
        if owner != tenant_id {
            return Err(StoreError::InvalidData {
                kind: "tenant",
                detail: "tenant id maps to a schema that another tenant id owns".into(),
            });
        }
        self.ensure_tenant_schema(&schema)?;
        Ok(schema)
    }

    /// Drop the process memo so the next ensure consults the stamp row.
    /// Tests that rewrite tenant DDL must also delete that row.
    pub(crate) fn forget_ensured_schema(&self, schema: &str) {
        self.ensured_tenant_schemas.remove(schema);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(url: &str) -> SslMode {
        hub_transport(url).expect("accepted").get_ssl_mode()
    }

    #[test]
    fn remote_hosts_require_tls() {
        assert_eq!(mode("postgres://u:p@db.internal/tenkai"), SslMode::Require);
        assert_eq!(
            mode("postgres://u:p@10.0.0.5/tenkai?sslmode=prefer"),
            SslMode::Require
        );
        assert_eq!(
            mode("postgres://u:p@localhost,db.internal/tenkai"),
            SslMode::Require,
            "one remote host in a multi-host list makes the URL remote"
        );
        assert_eq!(
            mode("postgres://u:p@localhost/tenkai?hostaddr=10.0.0.5"),
            SslMode::Require,
            "a remote hostaddr overrides a loopback host name"
        );
    }

    #[test]
    fn remote_plaintext_fails_closed() {
        let err = hub_transport("postgres://u:p@db.internal/tenkai?sslmode=disable")
            .expect_err("plaintext to a remote host must be refused")
            .to_string();
        assert!(err.contains("requires TLS"), "{err}");
    }

    #[test]
    fn loopback_keeps_configured_mode() {
        for url in [
            "postgres://u:p@127.0.0.1:5432/tenkai?sslmode=disable",
            "postgres://u:p@localhost/tenkai?sslmode=disable",
            "postgres://u:p@[::1]/tenkai?sslmode=disable",
            "postgres://u:p@%2Fvar%2Frun%2Fpostgresql/tenkai?sslmode=disable",
        ] {
            assert_eq!(mode(url), SslMode::Disable, "{url}");
        }
        assert_eq!(mode("postgres://u:p@127.0.0.1/tenkai"), SslMode::Prefer);
    }
}
