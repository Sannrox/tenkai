use postgres::{Client, Transaction};

use crate::tenant_schema::{EnsuredTenantSchemas, TenantSchemaOwners};

pub(crate) use tenkai::storage::{
    AuditRecord, ChannelRecord, EnvironmentRecord, LeaseRecord, OfflineImportRecord,
    OfflineStepImportRecord, PlanRecord, PlanStatus, ProviderEventRecord, ReceiptRecord,
    ReleaseRecord, Result, RollbackRecord, RollbackStatus, RuntimeActivityRecord,
    RuntimeAttestationRecord, RuntimeClaim, RuntimeCredentialRecord, RuntimeEnrollmentRecord,
    RuntimeRevocation, RuntimeRunnerRecord, RuntimeSealingKeyRecord, SCHEMA_VERSION, StoreError,
    provider_event_payloads_match, rollback_intent_digest,
};

pub(crate) struct Inner {
    /// The connection. Only [`connection`] and its modules can run work on it.
    worker: connection::Worker<Client>,
    /// Set on multi-replica hubs (#748): writes need the writer lease.
    fence: std::sync::OnceLock<std::sync::Arc<tenkai::writer_fence::WriterFence>>,
    /// Schemas already migrated at this process's tenant stamp (#870).
    ensured_tenant_schemas: EnsuredTenantSchemas,
    /// Owner tenant id recorded for each tenant schema this process opened.
    tenant_schema_owners: TenantSchemaOwners,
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
mod connection;
mod fixtures;
mod fixtures_reset;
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

pub(crate) use leases::{lock_lease, require_lease, require_plan_environment};
pub(crate) use schema::{PROPERTY_LOOKUP_PREFIX_CHARS, migrate_tenant_schema};
