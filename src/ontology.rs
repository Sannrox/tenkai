//! The tenkai ontology: schema kinds and deterministic ids.
//!
//! Live plan, environment, release, channel, and lease identities live in
//! typed SQLite or Postgres rows. This module names those kinds and ids; it
//! is not the operational store.

use anyhow::{Result, bail};

pub const NS: &str = "tenkai";

pub const KIND_PRODUCT: &str = "tenkai.product";
pub const KIND_RELEASE: &str = "tenkai.release";
pub const KIND_RELEASE_VERIFICATION: &str = "tenkai.release_verification";
pub const KIND_RELEASE_RECALL: &str = "tenkai.release_recall";
pub const KIND_RELEASE_RECALL_RANGE: &str = "tenkai.release_recall_range";
pub const KIND_CHANNEL: &str = "tenkai.channel";
pub const KIND_ENVIRONMENT: &str = "tenkai.environment";
pub const KIND_MAINTENANCE_CONFIG: &str = "tenkai.maintenance_config";
pub const KIND_PRODUCT_MAINTENANCE_CONFIG: &str = "tenkai.product_maintenance_config";
pub const KIND_PLAN: &str = "tenkai.plan";
pub const KIND_PLAN_APPROVAL_VERIFICATION: &str = "tenkai.plan_approval_verification";
pub const KIND_PLAN_APPROVAL_ENVELOPE: &str = "tenkai.plan_approval_envelope";
/// A host applier record an environment runtime reported (ADR 0048 §2).
pub const KIND_HOST_RECORD: &str = "tenkai.host_record";
/// Image pre-pull preparation for a plan waiting on a maintenance window (#1093).
pub const KIND_IMAGE_PRE_PULL: &str = "tenkai.image_pre_pull";
pub const KIND_WORKLOAD_CERTIFICATE: &str = "tenkai.workload_certificate";
/// A runtime's latest health observation of one instance (#1057).
pub const KIND_INSTANCE_HEALTH: &str = "tenkai.instance_health";
pub const KIND_ENVIRONMENT_EXECUTION: &str = "tenkai.environment_execution";
pub const KIND_DEPLOYMENT: &str = "tenkai.deployment";
pub const KIND_INSTANCE: &str = "tenkai.instance";
pub const KIND_HEALTH_GATE_EVIDENCE: &str = "tenkai.health_gate_evidence";
pub const KIND_CANARY_DESIGNATION: &str = "tenkai.canary_designation";
pub const KIND_CANARY_POLICY: &str = "tenkai.canary_policy";
pub const KIND_CANARY_POLICY_POINTER: &str = "tenkai.canary_policy_pointer";
pub const KIND_CANARY_ATTEMPT: &str = "tenkai.canary_attempt";
pub const KIND_CANARY_OUTCOME: &str = "tenkai.canary_outcome";
pub const KIND_PROMOTION_AUDIT: &str = "tenkai.promotion_audit";
pub const KIND_PROMOTION_LOCK: &str = "tenkai.promotion_lock";
pub const KIND_CHANNEL_PROMOTION_POLICY: &str = "tenkai.channel_promotion_policy";
pub const KIND_CHANNEL_PROMOTION_POLICY_POINTER: &str = "tenkai.channel_promotion_policy_pointer";
pub const KIND_CHANNEL_PROMOTION_SOAK: &str = "tenkai.channel_promotion_soak";
pub const KIND_CHANNEL_PROMOTION_DECISION: &str = "tenkai.channel_promotion_decision";
/// One early upgrade-pace admission for a subscribed instance on a channel head.
pub const KIND_UPGRADE_PACE_ADMIT: &str = "tenkai.upgrade_pace_admit";
/// Immutable set event for an upgrade-pace early admission.
pub const KIND_UPGRADE_PACE_ADMIT_AUDIT: &str = "tenkai.upgrade_pace_admit_audit";
pub const KIND_RUNTIME_ENROLLMENT: &str = "tenkai.runtime_enrollment";
pub const KIND_WAVE: &str = "tenkai.wave";
pub const KIND_CONNECTIVITY_UPGRADE: &str = "tenkai.connectivity_upgrade";
pub const KIND_PACKAGE_MIGRATION: &str = "tenkai.package_migration";
pub const KIND_PACKAGE_MIGRATION_LOCK: &str = "tenkai.package_migration_lock";
/// A debug session on one instance (ADR 0061).
pub const KIND_DEBUG_SESSION: &str = "tenkai.debug_session";
/// What a runtime did with a debug session: attached it or closed it.
/// Created once, so the first runtime wins and its close is recorded once.
pub const KIND_DEBUG_SESSION_RUNTIME: &str = "tenkai.debug_session_runtime";
/// One fact of a debug session's elevation: its request, an approval, its
/// activation or its revocation (#1560). Each is created once.
pub const KIND_DEBUG_ELEVATION: &str = "tenkai.debug_elevation";

pub const REL_RELEASE_OF: &str = "release_of";
pub const REL_HAS_RELEASE_VERIFICATION: &str = "has_release_verification";
pub const REL_PROMOTES: &str = "promotes";
pub const REL_SUBSCRIBES: &str = "subscribes";
pub const REL_HAS_INSTANCE: &str = "has_instance";
pub const REL_DEPLOYED_RELEASE: &str = "deployed_release";
pub const REL_IN_ENVIRONMENT: &str = "in_environment";
pub const REL_PART_OF_PLAN: &str = "part_of_plan";
pub const REL_GOVERNS_RELEASE: &str = "governs_release";
pub const REL_EVIDENCE_FOR_POLICY: &str = "evidence_for_policy";
pub const REL_ATTEMPT_FOR_POLICY: &str = "attempt_for_policy";
pub const REL_AUDITS_PROMOTION: &str = "audits_promotion";
pub const ACTION_SUBSCRIBE: &str = "tenkai.subscribe";
pub const ACTION_REPLACE_SUBSCRIPTION: &str = "tenkai.replace_subscription";
pub const ACTION_CONFIGURE_MAINTENANCE: &str = "tenkai.configure_maintenance_windows";
pub const ACTION_CONFIGURE_PRODUCT_MAINTENANCE: &str =
    "tenkai.configure_product_maintenance_windows";
pub const ACTION_EMERGENCY_OVERRIDE: &str = "tenkai.emergency_maintenance_override";

pub const MAX_OPAQUE_IDENTIFIER_BYTES: usize = 256;

/// A name that fails Tenkai's identifier syntax. It is the caller's error:
/// hosts find it in an error chain (`error.chain().any(|e| e.is::<_>())`)
/// and answer invalid request instead of a server fault.
#[derive(Debug, thiserror::Error)]
#[error(
    "{label} must start with an ASCII letter or digit and contain only letters, digits, '.', '_', '-', or '+'"
)]
pub struct InvalidIdentifier {
    label: String,
}

pub fn validate_identifier(label: &str, value: &str) -> Result<()> {
    let mut chars = value.chars();
    if !matches!(chars.next(), Some(first) if first.is_ascii_alphanumeric())
        || !chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '+'))
    {
        return Err(InvalidIdentifier {
            label: label.to_owned(),
        }
        .into());
    }
    Ok(())
}

pub fn validate_opaque_identifier(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_OPAQUE_IDENTIFIER_BYTES
        || value.chars().any(char::is_control)
        || value.contains("://")
        || value.contains('/')
        || value.contains('\\')
    {
        bail!("{label} is empty, oversized, or not an opaque identifier");
    }
    Ok(())
}

pub use crate::client::{
    known_action, known_actions, known_object_types, register, require_canary_schema,
    require_connectivity_upgrade_schema, require_package_migration_schema, require_wave_schema,
};

pub fn product_id(name: &str) -> String {
    format!("tenkai:product:{name}")
}
pub fn release_id(product: &str, version: &str) -> String {
    format!("tenkai:release:{product}@{version}")
}
pub fn release_verification_id(release_id: &str) -> String {
    format!("{release_id}:verification")
}
pub fn release_recall_id(release_id: &str) -> String {
    format!("{release_id}:recall")
}
pub fn release_recall_range_id(product: &str, from: &str) -> String {
    format!("tenkai:release_recall_range:{product}:{from}")
}
pub fn channel_id(product: &str, channel: &str) -> String {
    format!("tenkai:channel:{product}/{channel}")
}

/// Early admission of one instance onto a paced channel head.
pub fn upgrade_pace_admit_id(
    product: &str,
    channel: &str,
    environment: &str,
    instance: &str,
    release: &str,
) -> String {
    format!("tenkai:upgrade_pace_admit:{product}/{channel}:{environment}:{instance}:{release}")
}
/// Property a headless channel object carries with the typed revision its
/// removed head reached (#1174). Stores restart the revision above it, so a
/// channel record read before the removal stays fenced.
pub const CHANNEL_REVISION_FLOOR: &str = "revision_floor";
pub fn env_id(name: &str) -> String {
    format!("tenkai:env:{name}")
}
/// Durable preparation event for one plan's image pre-pull.
pub fn image_pre_pull_id(plan_id: &str) -> String {
    format!("tenkai:image-pre-pull:{plan_id}")
}
pub fn wave_id(name: &str) -> String {
    format!("tenkai:wave:{name}")
}
pub fn connectivity_upgrade_id(name: &str) -> String {
    format!("tenkai:connectivity-upgrade:{name}")
}
pub fn package_migration_id(name: &str) -> String {
    package_migration_id_in(None, name)
}
pub fn package_migration_id_in(partition: Option<&str>, name: &str) -> String {
    match partition.filter(|value| !value.is_empty()) {
        Some(partition) => format!("tenkai:package-migration:{partition}:{name}"),
        None => format!("tenkai:package-migration:{name}"),
    }
}
pub fn package_migration_lock_id(environment: &str) -> String {
    package_migration_lock_id_in(None, environment)
}
pub fn package_migration_lock_id_in(partition: Option<&str>, environment: &str) -> String {
    match partition.filter(|value| !value.is_empty()) {
        Some(partition) => format!("tenkai:package-migration-lock:{partition}:{environment}"),
        None => format!("tenkai:package-migration-lock:{environment}"),
    }
}
pub fn plan_id(env: &str, ts: i64, content_id: &str) -> String {
    format!("tenkai:plan:{env}:{ts}:{content_id}")
}

/// The environment a [`plan_id`] names.
pub fn plan_id_environment(id: &str) -> Option<&str> {
    let (env, _) = id.strip_prefix("tenkai:plan:")?.split_once(':')?;
    Some(env)
}
pub fn deployment_id(env: &str, product: &str, ts: i64) -> String {
    format!("tenkai:deployment:{env}:{product}:{ts}")
}

/// One named instance of a product in an environment (ADR 0044 §1).
pub fn instance_id(env: &str, name: &str) -> String {
    format!("tenkai:instance:{env}:{name}")
}

/// Sentinel instance for a digest-bound contract observation (ADR 0044).
pub const OBSERVED_INSTANCE: &str = "observed";

/// Explicit instance names are DNS labels of at most 40 characters.
/// Default instance names equal the product and are not re-validated except
/// for the reserved observation sentinel.
pub fn validate_instance_name(name: &str) -> Result<()> {
    if name == OBSERVED_INSTANCE {
        bail!("instance name {name} is reserved");
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        bail!("instance name must be a DNS label of at most 40 characters");
    };
    if name.len() > 40
        || !first.is_ascii_alphanumeric()
        || !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        || name.ends_with('-')
    {
        bail!("instance name must be a DNS label of at most 40 characters");
    }
    Ok(())
}

/// `instance` when set, otherwise the product name (ADR 0044 §1 default).
pub fn instance_or_product(instance: Option<&str>, product: &str) -> Result<String> {
    let name = match instance.map(str::trim).filter(|name| !name.is_empty()) {
        None => product.to_string(),
        Some(name) if name == product => product.to_string(),
        Some(name) => {
            validate_instance_name(name)?;
            name.to_string()
        }
    };
    if name == OBSERVED_INSTANCE {
        bail!("instance name {name} is reserved");
    }
    Ok(name)
}
pub fn health_gate_evidence_id(plan_id: &str, step_id: &str) -> String {
    format!("{plan_id}:health-gate:{step_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_identifier_components_reject_delimiters() {
        assert!(validate_identifier("product", "api-service_2.0").is_ok());
        assert!(validate_identifier("product", "api@1").is_err());
        assert!(validate_identifier("environment", "prod:eu").is_err());
        assert!(validate_identifier("channel", "stable/eu").is_err());
    }

    #[test]
    fn instance_names_are_dns_labels() {
        assert!(validate_instance_name("db-a").is_ok());
        assert!(validate_instance_name("a").is_ok());
        assert!(validate_instance_name(&"a".repeat(40)).is_ok());
        assert!(validate_instance_name("").is_err());
        assert!(validate_instance_name("-db").is_err());
        assert!(validate_instance_name("db-").is_err());
        assert!(validate_instance_name("db_a").is_err());
        assert!(validate_instance_name(&"a".repeat(41)).is_err());
    }

    #[test]
    fn instance_or_product_defaults_and_validates() {
        assert_eq!(instance_or_product(None, "database").unwrap(), "database");
        assert_eq!(
            instance_or_product(Some("database"), "database").unwrap(),
            "database"
        );
        assert_eq!(
            instance_or_product(Some("db-a"), "database").unwrap(),
            "db-a"
        );
        assert!(instance_or_product(Some("db_a"), "database").is_err());
        assert!(instance_or_product(Some(OBSERVED_INSTANCE), "database").is_err());
        assert!(instance_or_product(None, OBSERVED_INSTANCE).is_err());
        assert!(validate_instance_name(OBSERVED_INSTANCE).is_err());
    }

    #[test]
    fn opaque_identifiers_reject_paths_and_controls() {
        assert!(validate_opaque_identifier("id", "acme").is_ok());
        assert!(validate_opaque_identifier("id", "").is_err());
        assert!(validate_opaque_identifier("id", "a".repeat(257).as_str()).is_err());
        assert!(validate_opaque_identifier("id", "acme/types").is_err());
        assert!(validate_opaque_identifier("id", "https://example").is_err());
        assert!(validate_opaque_identifier("id", "acme\\types").is_err());
        assert!(validate_opaque_identifier("id", "acme\n").is_err());
        let error = validate_opaque_identifier("change-set pin namespace", "acme/types")
            .expect_err("path must fail closed");
        assert_eq!(
            error.to_string(),
            "change-set pin namespace is empty, oversized, or not an opaque identifier"
        );
    }
}
