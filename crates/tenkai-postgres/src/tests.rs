use super::*;

#[cfg(feature = "postgres")]
#[tokio::test]
async fn postgres_connect_from_tokio_runtime_does_not_nest_a_runtime() {
    let error =
        match super::postgres_imp::Inner::connect("postgres://127.0.0.1:1/tenkai_does_not_exist") {
            Ok(_) => panic!("unreachable postgres must fail without panicking"),
            Err(error) => error,
        };
    let message = error.to_string();
    assert!(
        message.contains("postgres") || message.contains("connection"),
        "{message}"
    );
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn postgres_connect_from_spawn_blocking_does_not_nest_a_runtime() {
    let result = tokio::task::spawn_blocking(|| {
        super::postgres_imp::Inner::connect("postgres://127.0.0.1:1/tenkai_does_not_exist")
    })
    .await
    .expect("blocking task joined");
    let error = match result {
        Ok(_) => panic!("unreachable postgres must fail without panicking"),
        Err(error) => error,
    };
    let message = error.to_string();
    assert!(
        message.contains("postgres") || message.contains("connection"),
        "{message}"
    );
}

#[test]
fn schema_names_are_safe() {
    assert_eq!(tenant_schema_name("tenant-a").unwrap(), "tenkai_t_tenant_a");
    assert!(tenant_schema_name("").is_err());
    assert!(tenant_schema_name("evil;drop").is_err());
    assert!(tenant_schema_name(&"x".repeat(65)).is_err());
}

/// Distinct ids can name one schema, so ownership, not the name, keeps
/// tenants apart. The name is cut where PostgreSQL cuts identifiers.
#[test]
fn distinct_tenant_ids_can_name_one_schema() {
    let same = tenant_schema_name("team_a").unwrap();
    assert_eq!(tenant_schema_name("Team-A").unwrap(), same);
    assert_eq!(tenant_schema_name("TEAM_A").unwrap(), same);
    let (left, right) = (
        format!("{}a", "x".repeat(60)),
        format!("{}b", "x".repeat(60)),
    );
    let long = tenant_schema_name(&left).unwrap();
    assert_eq!(long.len(), 63);
    assert_eq!(tenant_schema_name(&right).unwrap(), long);
}

#[test]
fn config_rejects_non_postgres_urls() {
    assert!(PostgresTenantConfig::new("postgres://localhost/tenkai").is_ok());
    assert!(PostgresTenantConfig::new("postgresql://localhost/tenkai").is_ok());
    assert!(PostgresTenantConfig::new("mysql://localhost/tenkai").is_err());
    assert!(PostgresTenantConfig::new("").is_err());
}

#[test]
fn open_without_feature_fails_closed() {
    if postgres_feature_enabled() {
        return;
    }
    let config = PostgresTenantConfig::new("postgres://localhost/tenkai").unwrap();
    let err = match config.open() {
        Ok(_) => panic!("open should fail without postgres feature"),
        Err(error) => error.to_string(),
    };
    assert!(err.contains("features postgres") || err.contains("postgres"));
}

#[test]
fn mixed_sqlite_and_postgres_configuration_is_refused() {
    refuse_mixed_store_configuration(true, true).expect_err("mixed stores");
    refuse_mixed_store_configuration(true, false).unwrap();
    refuse_mixed_store_configuration(false, true).unwrap();
    refuse_mixed_store_configuration(false, false).unwrap();
}

#[test]
fn enterprise_hub_profile_is_postgres_only() {
    use tenkai::runtime_capabilities::{
        CapabilityName, RuntimeRequirements, community_auth_capabilities,
        enterprise_auth_capabilities, validate_runtime_capabilities,
    };

    let provided = enterprise_postgres_hub_profile(enterprise_auth_capabilities());
    assert_eq!(provided.profile, "enterprise-experimental");
    assert!(
        !provided
            .components
            .iter()
            .any(|component| component.component_id == "store.sqlite")
    );
    validate_runtime_capabilities(
        &provided,
        &RuntimeRequirements {
            tenant_mode: true,
            replica_count: 2,
            require_enterprise_authentication: true,
            ..RuntimeRequirements::community()
        },
    )
    .expect("postgres-only hub satisfies ADR 0010 enterprise startup");
    let community = enterprise_postgres_hub_profile(community_auth_capabilities());
    assert!(
        validate_runtime_capabilities(
            &community,
            &RuntimeRequirements {
                tenant_mode: true,
                require_enterprise_authentication: true,
                ..RuntimeRequirements::community()
            },
        )
        .is_err()
    );
    assert!(community.supports(CapabilityName::TenantIsolation));
}

#[test]
fn capabilities_advertise_tenant_and_shared_replica_not_ha() {
    let caps = tenant_postgres_store_capabilities();
    let names = caps.names().join(",");
    assert!(names.contains("tenant_isolation"));
    assert!(names.contains("operational_store_migration"));
    assert!(names.contains("shared_replica_state"));
    assert!(!names.contains("high_availability"));
    assert_eq!(
        POSTGRES_SHARED_REPLICA_WRITER_MODEL,
        SharedReplicaWriterModel::SingleActiveWriter
    );
}

#[test]
fn multi_replica_requirement_accepts_postgres_hub_profile() {
    use tenkai::runtime_capabilities::{
        RuntimeRequirements, community_auth_capabilities, community_sqlite_profile,
        validate_runtime_capabilities,
    };

    // SQLite still fails closed for replica_count > 1.
    let sqlite = community_sqlite_profile(community_auth_capabilities());
    assert!(
        validate_runtime_capabilities(
            &sqlite,
            &RuntimeRequirements {
                replica_count: 2,
                ..RuntimeRequirements::community()
            },
        )
        .is_err()
    );

    // Postgres hub profile satisfies shared_replica_state (single-active-writer).
    let postgres = enterprise_postgres_hub_profile(community_auth_capabilities());
    validate_runtime_capabilities(
        &postgres,
        &RuntimeRequirements {
            replica_count: 2,
            tenant_mode: true,
            ..RuntimeRequirements::community()
        },
    )
    .expect("postgres hub must allow multi-replica capability gate");
    // HA product flag still requires separate high_availability capability.
    assert!(
        validate_runtime_capabilities(
            &postgres,
            &RuntimeRequirements {
                replica_count: 2,
                tenant_mode: true,
                require_high_availability: true,
                ..RuntimeRequirements::community()
            },
        )
        .is_err()
    );
}

#[test]
fn compiled_host_feature_report_matches_cargo_features() {
    let report = compiled_host_feature_report();
    if postgres_feature_enabled() {
        assert_eq!(report, "Compiled features: postgres");
    } else {
        assert_eq!(report, "Compiled features: (none)");
    }
}

#[test]
fn compiled_host_feature_report_with_covers_host_feature_pairs() {
    assert_eq!(
        compiled_host_feature_report_with(true, true),
        "Compiled features: postgres, ui"
    );
    assert_eq!(
        compiled_host_feature_report_with(true, false),
        "Compiled features: postgres"
    );
    assert_eq!(
        compiled_host_feature_report_with(false, true),
        "Compiled features: ui"
    );
    assert_eq!(
        compiled_host_feature_report_with(false, false),
        "Compiled features: (none)"
    );
}

#[test]
fn hub_host_without_tenant_mode_fails_closed_when_postgres_compiled() {
    match require_hub_tenant_mode(false) {
        Ok(()) => assert!(
            !postgres_feature_enabled(),
            "postgres hub host must not start as the community SQLite host"
        ),
        Err(error) => {
            assert!(postgres_feature_enabled(), "{error}");
            let message = error.to_string();
            assert!(message.contains("--tenant-mode"), "{message}");
            assert!(message.contains("TENKAI_POSTGRES_URL"), "{message}");
            assert!(message.contains("community tenkai-server-"), "{message}");
        }
    }
}

#[test]
fn hub_host_with_tenant_mode_passes_feature_guard() {
    require_hub_tenant_mode(true).expect("tenant mode is valid on every host");
}

#[test]
fn resolve_server_tenant_store_community_is_none() {
    let resolved = resolve_server_tenant_store(false).unwrap();
    assert!(resolved.is_none());
}

#[test]
fn resolve_server_tenant_store_fails_closed_without_feature_or_url() {
    let err = match resolve_server_tenant_store(true) {
        Ok(_) => panic!("tenant mode without config must fail closed"),
        Err(error) => error.to_string(),
    };
    assert!(
        err.contains("features postgres")
            || err.contains("TENKAI_POSTGRES_URL")
            || err.contains("postgres"),
        "{err}"
    );
}

#[test]
fn resolve_enterprise_hub_fails_closed_without_feature_or_url() {
    let fence = std::sync::Arc::new(tenkai::writer_fence::WriterFence::default());
    let err = match resolve_enterprise_hub(fence) {
        Ok(_) => panic!("enterprise hub without config must fail closed"),
        Err(error) => error.to_string(),
    };
    assert!(
        err.contains("features postgres")
            || err.contains("TENKAI_POSTGRES_URL")
            || err.contains("postgres"),
        "{err}"
    );
}

#[cfg(feature = "postgres")]
fn invalidate_tenant_schema_stamp(
    store: &PostgresTenantOperationalStore,
    raw: &mut postgres::Client,
    schema: &str,
) {
    raw.execute(
        "DELETE FROM public.tenkai_tenant_schema_versions WHERE schema_name = $1",
        &[&schema],
    )
    .expect("clear tenant schema stamp");
    store.inner.forget_ensured_schema(schema);
}

/// Tenant schemas a live test creates in the shared database. Dropping the
/// guard, also while a failed test unwinds, drops each schema and deletes its
/// version and owner rows, so repeated and concurrent runs leave no
/// `tenkai_t_*` schemas behind (#1344). Declare it before the store so it
/// drops after the store's connections.
#[cfg(feature = "postgres")]
pub(crate) struct LiveTenants {
    url: String,
    schemas: std::sync::Mutex<Vec<String>>,
}

#[cfg(feature = "postgres")]
impl LiveTenants {
    pub(crate) fn new(config: &PostgresTenantConfig) -> Self {
        Self {
            url: config.url.clone(),
            schemas: std::sync::Mutex::default(),
        }
    }

    /// A tenant id unique to this process and call, registered for cleanup.
    pub(crate) fn tenant(&self, label: &str) -> String {
        let tenant = format!(
            "{label}{}{}",
            std::process::id(),
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        self.adopt(&tenant);
        tenant
    }

    /// Register `tenant` and hand it back, for inline use.
    pub(crate) fn adopt_id(&self, tenant: String) -> String {
        self.adopt(&tenant);
        tenant
    }

    /// Register a tenant id the test built itself; returns its schema.
    pub(crate) fn adopt(&self, tenant: &str) -> String {
        let schema = tenant_schema_name(tenant).expect("valid tenant id");
        let mut schemas = self.schemas.lock().unwrap_or_else(|e| e.into_inner());
        if !schemas.contains(&schema) {
            schemas.push(schema.clone());
        }
        schema
    }
}

#[cfg(feature = "postgres")]
impl Drop for LiveTenants {
    fn drop(&mut self) {
        let schemas = std::mem::take(self.schemas.get_mut().unwrap_or_else(|e| e.into_inner()));
        if schemas.is_empty() {
            return;
        }
        // The blocking client starts its own runtime, which panics inside an
        // async test's runtime, so the cleanup runs on a thread of its own.
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let Ok(mut client) = postgres::Client::connect(&self.url, postgres::NoTls) else {
                    eprintln!("live test cleanup could not connect; schemas left: {schemas:?}");
                    return;
                };
                for schema in &schemas {
                    // A schema name is built from validated characters only.
                    let cleanup = format!(
                        "DROP SCHEMA IF EXISTS {schema} CASCADE;
                         DELETE FROM public.tenkai_tenant_schema_versions WHERE schema_name = '{schema}';
                         DELETE FROM public.tenkai_tenant_schema_owners WHERE schema_name = '{schema}';"
                    );
                    if let Err(error) = client.batch_execute(&cleanup) {
                        eprintln!("live test cleanup of {schema} failed: {error}");
                    }
                }
            });
        });
    }
}

#[cfg(feature = "postgres")]
mod live_catalog;
#[cfg(feature = "postgres")]
mod live_catalog_listing;
#[cfg(feature = "postgres")]
mod live_catalog_put;
#[cfg(feature = "postgres")]
mod live_change_events;
#[cfg(feature = "postgres")]
mod live_debug_session;
#[cfg(feature = "postgres")]
mod live_delivery;
#[cfg(feature = "postgres")]
mod live_delivery_pages;
#[cfg(feature = "postgres")]
mod live_enrollment;
#[cfg(feature = "postgres")]
mod live_failover_drill;
#[cfg(feature = "postgres")]
mod live_feedback_capture;
#[cfg(feature = "postgres")]
mod live_fixture;
#[cfg(feature = "postgres")]
mod live_grant_rules;
#[cfg(feature = "postgres")]
mod live_ha_qualification_drill;
#[cfg(feature = "postgres")]
mod live_hub_fleet;
#[cfg(feature = "postgres")]
mod live_isolation;
#[cfg(feature = "postgres")]
mod live_lease_fencing;
#[cfg(feature = "postgres")]
mod live_outcome_due;
#[cfg(feature = "postgres")]
mod live_property_lookup;
#[cfg(feature = "postgres")]
mod live_provider_claim;
#[cfg(feature = "postgres")]
mod live_provider_enqueue;
#[cfg(feature = "postgres")]
mod live_retirement;
#[cfg(feature = "postgres")]
mod live_schema_ensure;
#[cfg(feature = "postgres")]
mod live_schema_owner;
#[cfg(feature = "postgres")]
mod live_sole_store;
#[cfg(feature = "postgres")]
mod live_write_log;
#[cfg(feature = "postgres")]
mod live_writer_lease;
