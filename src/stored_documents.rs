//! Every schema identifier Tenkai writes to its operational store, held to a
//! document a release wrote (#1704).
//!
//! `tests/fixtures/stored_documents/` holds one frozen document for each.
//! Releases 0.10.0-rc.1 and, for the `v1` formats it replaced, 0.6.0 wrote
//! them, signed with a key that was thrown away. Operators' databases hold
//! documents like these, so a failure here means an upgrade can no longer
//! read what it stored: restore the format or add a new version beside it.
//! Never edit a document to make its test pass.
//!
//! A new stored identifier gets a row in [`DOCUMENTS`] and a document written
//! by the first release that has it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::signature_verification::{TRUST_ROOT_VERSION, TrustRoots, TrustedSigner};

/// Inside the validity window of every signed document.
const NOW_MS: i64 = 1_700_000_100_000;

/// What verifying a plan approval records, under the approval's identifier.
const PLAN_APPROVAL_VERIFICATION: &str = "tenkai.plan-approval.v1.verification";

struct Stored {
    /// The identifier as stored, spelled out so changing the constant fails.
    id: &'static str,
    /// The identifier this version writes or accepts for it.
    current: &'static str,
    /// Where the document names its identifier.
    named_at: &'static str,
    /// Read the document as this version does.
    read: fn(&str) -> Result<()>,
}

const fn stored(
    id: &'static str,
    current: &'static str,
    named_at: &'static str,
    read: fn(&str) -> Result<()>,
) -> Stored {
    Stored {
        id,
        current,
        named_at,
        read,
    }
}

const DOCUMENTS: &[Stored] = &[
    stored(
        "chisei.model_evaluation_evidence.v1",
        crate::model_release_evidence::EVALUATION_EVIDENCE_SCHEMA,
        "/schema",
        |raw| {
            use crate::model_release_evidence::{
                ModelEvaluationEvidence, verify_evaluation_signature,
            };
            let evidence = ModelEvaluationEvidence::parse_json(raw)?;
            same(raw, &evidence)?;
            let mut roots = roots("")?;
            roots.signers[0].identity.clear();
            verify_evaluation_signature(&evidence, &roots)
        },
    ),
    stored(
        "example.build-attestation/v1",
        crate::release_provenance::BUILD_ATTESTATION_PROFILE,
        "/profile",
        provenance,
    ),
    stored(
        "example.governed-subject-receipt/v1",
        crate::release_provenance::GOVERNED_SUBJECT_PROFILE,
        "/profile",
        provenance,
    ),
    stored(
        "tenkai.advisory-feed.v1",
        crate::exposure::ADVISORY_FEED_SCHEMA,
        "/schema",
        |raw| same(raw, &crate::exposure::parse_advisory_feed(raw.as_bytes())?),
    ),
    stored(
        "tenkai.branch_pin.v1",
        crate::preview::PIN_CONTRACT,
        "/contract",
        |raw| round_trip::<crate::preview::BranchPin>(raw)?.validate(),
    ),
    stored(
        "tenkai.change_set_pin.v1",
        crate::change_set_pin::PIN_CONTRACT,
        "/contract",
        |raw| {
            round_trip::<crate::change_set_pin::ChangeSetPin>(raw)?;
            change_set(raw, &document("tenkai.change_set_publication_evidence.v1")?)
        },
    ),
    stored(
        "tenkai.change_set_publication_evidence.v1",
        crate::change_set_pin::EVIDENCE_SCHEMA,
        "/schema",
        |raw| {
            round_trip::<crate::change_set_pin::ChangeSetPublicationEvidence>(raw)?;
            change_set(&document("tenkai.change_set_pin.v1")?, raw)
        },
    ),
    stored(
        "tenkai.component-inventory.v1",
        crate::exposure::INVENTORY_SCHEMA,
        "/schema",
        |raw| {
            use sha2::{Digest as _, Sha256};
            let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
            let release = object([
                ("inventory.document", raw.to_string()),
                ("inventory.digest", digest.clone()),
            ]);
            let inventory = crate::exposure::stored_inventory(&release)?
                .context("the release has no inventory")?;
            let mut expected: Value = serde_json::from_str(raw)?;
            expected["digest"] = digest.into();
            same(&expected.to_string(), &inventory)
        },
    ),
    stored(
        "tenkai.debug-elevation-approval.v1",
        crate::debug_elevation::APPROVAL_SCHEMA,
        "/schema",
        |raw| {
            round_trip::<crate::debug_elevation::DebugElevationEnvelope>(raw)?
                .verify_signature(&roots("local-human")?, NOW_MS)
                .map(drop)
        },
    ),
    stored(
        "tenkai.deploy_webhook.envelope.v1",
        crate::deploy_webhook::DEPLOY_WEBHOOK_ENVELOPE_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::deploy_webhook::DeployWebhookEnvelope>(raw).map(drop),
    ),
    stored(
        "tenkai.deploy_webhook.v1",
        crate::deploy_webhook::DEPLOY_WEBHOOK_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::deploy_webhook::DeployWebhookPayload>(raw).map(drop),
    ),
    stored(
        "tenkai.feedback_observation.v1",
        crate::feedback_observation::FEEDBACK_OBSERVATION_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::feedback_observation::FeedbackObservation>(raw).map(drop),
    ),
    stored(
        "tenkai.feedback_webhook.envelope.v1",
        crate::feedback_webhook::ENVELOPE_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::feedback_webhook::Envelope>(raw).map(drop),
    ),
    stored(
        "tenkai.health_gate_evidence.v1",
        crate::health_gate::HEALTH_GATE_EVIDENCE_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::health_gate::HealthGateEvidence>(raw).map(drop),
    ),
    stored(
        "tenkai.host-applied-state.v1",
        crate::host_apply::state::APPLIED_STATE_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::host_apply::state::AppliedStateRecord>(raw).map(drop),
    ),
    stored(
        "tenkai.host-apply-result.v1",
        crate::host_apply::state::RESULT_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::host_apply::state::HostApplyResult>(raw).map(drop),
    ),
    stored(
        "tenkai.host-apply-started.v1",
        crate::host_apply::state::STARTED_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::host_apply::state::HostApplyStarted>(raw).map(drop),
    ),
    stored(
        "tenkai.image_pre_pull.v1",
        crate::image_pre_pull::EVENT_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::image_pre_pull::PrePullEvent>(raw).map(drop),
    ),
    stored(
        "tenkai.instance-health.v1",
        crate::instance_health::HEALTH_OBSERVATION_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::instance_health::HealthObservation>(raw).map(drop),
    ),
    stored(
        "tenkai.model_runtime_evidence.v1",
        crate::model_release_evidence::RUNTIME_EVIDENCE_SCHEMA,
        "/schema",
        |raw| {
            use crate::model_release_evidence::{
                ModelRuntimeEvidence, canonical_runtime_evidence_bytes,
            };
            let evidence = ModelRuntimeEvidence::parse_json(raw)?;
            same(raw, &evidence)?;
            crate::signature_verification::verify_strict(
                &crate::signature_verification::verifying_key(
                    "verification key",
                    &STANDARD.encode(public_key()?),
                )?,
                "model runtime evidence signature",
                &evidence.signer.signature,
                &canonical_runtime_evidence_bytes(&evidence)?,
            )
        },
    ),
    stored(
        "tenkai.operational_digest_line.v1",
        crate::smtp_digest::DIGEST_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::smtp_digest::DigestLine>(raw).map(drop),
    ),
    stored(
        "tenkai.operational_event.envelope.v1",
        crate::operational_events::ENVELOPE_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::operational_events::Envelope>(raw).map(drop),
    ),
    stored(
        "tenkai.operational_event.v1",
        crate::operational_events::OPERATIONAL_EVENT_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::operational_events::OperationalPayload>(raw).map(drop),
    ),
    stored(
        "tenkai.package_migration.v1",
        crate::package_migration::MIGRATION_PROFILE,
        "/declaration/profile",
        |raw| {
            round_trip::<crate::package_migration::MigrationRecord>(raw)?
                .declaration
                .validate()
        },
    ),
    stored(
        "tenkai.plan-approval.v1",
        crate::plan_approval::APPROVAL_SCHEMA,
        "/schema",
        |raw| {
            round_trip::<crate::plan_approval::VerificationEvidence>(&document(
                PLAN_APPROVAL_VERIFICATION,
            )?)?;
            round_trip::<crate::plan_approval::ApprovalEnvelope>(raw)?
                .verify_signature(&roots("local-human")?, NOW_MS)
                .map(drop)
        },
    ),
    stored(
        "tenkai.preflight.v1",
        crate::host_preflight::PREFLIGHT_SCHEMA,
        "/schema",
        |raw| {
            round_trip::<crate::host_preflight::PreflightEvidence>(raw)?;
            crate::host_preflight::require_passing(
                &object([(crate::host_preflight::EVIDENCE_PROPERTY, raw.to_string())]).properties,
                "production",
                &roots(crate::host_preflight::PREFLIGHT_PROVIDER)?,
                NOW_MS,
                3_600_000,
            )
        },
    ),
    stored(
        "tenkai.recall-notice.v1",
        crate::recall_notice::LEGACY_NOTICE_SCHEMA,
        "/schema",
        |raw| {
            let notice = crate::recall_notice::RecallNotice::parse(raw.as_bytes())?;
            same(raw, &notice)?;
            notice.verify(&roots("")?).map(drop)
        },
    ),
    stored(
        "tenkai.recall-notice.v2",
        crate::recall_notice::NOTICE_SCHEMA,
        "/schema",
        |raw| {
            let notice = crate::recall_notice::RecallNotice::parse(raw.as_bytes())?;
            same(raw, &notice)?;
            same(&signed(raw)?, &notice.verify(&roots("")?)?.statement)
        },
    ),
    stored(
        "tenkai.release-signature.v1",
        crate::release_signing::ENVELOPE_SCHEMA,
        "/schema",
        |raw| {
            let envelope = round_trip::<crate::release_signing::SignatureEnvelope>(raw)?;
            let statement = &envelope.statement;
            crate::release_signing::verify_release(
                &envelope,
                &roots("")?,
                &statement.manifest_digest,
                &statement.artifact_digest,
            )
            .map(drop)
        },
    ),
    stored(
        "tenkai.release-train.v1",
        crate::release_train::SCHEMA,
        "/schema",
        // The profile refuses unknown fields and requires every known one.
        |raw| Ok(serde_json::from_str::<crate::release_train::Profile>(raw).map(drop)?),
    ),
    stored(
        "tenkai.spoke-standby-promotion.v1",
        crate::spoke_standby::LEGACY_PROMOTION_SCHEMA,
        "/schema",
        |raw| promotion(raw).map(drop),
    ),
    stored(
        "tenkai.spoke-standby-promotion.v2",
        crate::spoke_standby::PROMOTION_SCHEMA,
        "/schema",
        |raw| same(&signed(raw)?, &promotion(raw)?),
    ),
    stored(
        "tenkai.terminal_outcome.v1",
        crate::providers::LEGACY_TERMINAL_OUTCOME_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::providers::TerminalOutcomePayload>(raw).map(drop),
    ),
    stored(
        "tenkai.terminal_outcome.v2",
        crate::providers::TERMINAL_OUTCOME_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::providers::TerminalOutcomePayload>(raw).map(drop),
    ),
    stored(
        "tenkai.topology-drill.v1",
        crate::topology_drill::LEGACY_DRILL_SCHEMA,
        "/schema",
        |raw| drill(raw).map(drop),
    ),
    stored(
        "tenkai.topology-drill.v2",
        crate::topology_drill::DRILL_SCHEMA,
        "/schema",
        |raw| same(&signed(raw)?, &drill(raw)?),
    ),
    stored(
        "tenkai.workload-certificate.v1",
        crate::certificate_reports::CERTIFICATE_REPORT_SCHEMA,
        "/schema",
        |raw| round_trip::<crate::certificate_reports::CertificateReport>(raw).map(drop),
    ),
    stored(
        "tenkai.workshop_module_activation.v1",
        crate::workshop_module::ACTIVATION_SCHEMA,
        "/schema",
        |raw| {
            let environment = object([("module_activation.sales-board", raw.to_string())]);
            let receipts = crate::workshop_module::activations_from_object(&environment)?;
            same(&format!("[{raw}]"), &receipts)
        },
    ),
];

fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/stored_documents")
}

fn file_name(id: &str) -> String {
    format!("{}.json", id.replace('/', "."))
}

fn document(id: &str) -> Result<String> {
    let path = directory().join(file_name(id));
    let raw =
        std::fs::read_to_string(&path).with_context(|| format!("no document {}", file_name(id)))?;
    Ok(raw.trim_end().to_string())
}

/// `value` serializes to exactly the document it was read from, so a renamed
/// or dropped field shows even when it is optional.
fn same(raw: &str, value: &impl Serialize) -> Result<()> {
    let expected: Value = serde_json::from_str(raw)?;
    let actual = serde_json::to_value(value)?;
    ensure!(
        actual == expected,
        "read back as {actual}\nbut the stored document is {expected}"
    );
    Ok(())
}

fn round_trip<T: DeserializeOwned + Serialize>(raw: &str) -> Result<T> {
    let value = serde_json::from_str(raw)?;
    same(raw, &value)?;
    Ok(value)
}

/// The statement bytes a `v2` envelope carries as base64.
fn signed(raw: &str) -> Result<String> {
    let envelope: Value = serde_json::from_str(raw)?;
    let statement = envelope["statement"].as_str().context("no statement")?;
    Ok(String::from_utf8(STANDARD.decode(statement)?)?)
}

fn public_key() -> Result<[u8; 32]> {
    let encoded = std::fs::read_to_string(directory().join("verification-key.pub"))?;
    crate::signature_verification::decode_exact("verification key", encoded.trim_end())
}

/// Trust roots pinning the committed key. A `provider` scopes the signer to
/// it and to `production`, as approvals and preflights need.
fn roots(provider: &str) -> Result<TrustRoots> {
    let key = public_key()?;
    let mut signer = TrustedSigner::new(
        crate::signature_verification::key_id(&key),
        "stored-documents",
        STANDARD.encode(key),
    );
    if !provider.is_empty() {
        signer.environments = vec!["production".into()];
        signer.providers = vec![provider.into()];
    }
    Ok(TrustRoots {
        version: TRUST_ROOT_VERSION,
        signers: vec![signer],
    })
}

fn object<const N: usize>(properties: [(&str, String); N]) -> crate::pb::record::Object {
    crate::pb::record::Object {
        properties: properties
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
        ..Default::default()
    }
}

fn provenance(raw: &str) -> Result<()> {
    let envelope = round_trip::<crate::release_provenance::ProvenanceEnvelope>(raw)?;
    envelope.validate(NOW_MS)?;
    let mut roots = roots("")?;
    roots.signers[0].identity = envelope.issuer.clone();
    envelope.verify_issuer(&roots)
}

fn change_set(pin: &str, evidence: &str) -> Result<()> {
    let digest = serde_json::from_str::<crate::change_set_pin::ChangeSetPin>(pin)?.digest()?;
    crate::change_set_pin::stored_projection(&object([
        ("change_set_pin", pin.to_string()),
        ("change_set_evidence", evidence.to_string()),
        ("change_set_pin_digest", digest),
    ]))?
    .context("the release has no change-set pin")
    .map(drop)
}

fn promotion(raw: &str) -> Result<crate::spoke_standby::PromotionStatement> {
    crate::spoke_standby::verify_evidence(raw.as_bytes(), &public_key()?)
}

fn drill(raw: &str) -> Result<crate::topology_drill::DrillStatement> {
    crate::topology_drill::ReceivedDrill::parse(raw.as_bytes())?.verify(&public_key()?)
}

fn check(entry: &Stored) -> Result<()> {
    ensure!(
        entry.current == entry.id,
        "this version calls it {}",
        entry.current
    );
    let raw = document(entry.id)?;
    let value: Value = serde_json::from_str(&raw)?;
    let named = value.pointer(entry.named_at).and_then(Value::as_str);
    ensure!(named == Some(entry.id), "the document names {named:?}");
    (entry.read)(&raw)
}

#[test]
fn every_stored_document_of_a_release_is_still_read() {
    let failures: Vec<String> = DOCUMENTS
        .iter()
        .filter_map(|entry| {
            let error = check(entry).err()?;
            Some(format!("{}: {error:#}", entry.id))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "documents a release stored are no longer read; restore the format or add a new version:\n{}",
        failures.join("\n")
    );
}

#[test]
fn every_committed_document_is_checked() {
    let checked: BTreeSet<String> = DOCUMENTS
        .iter()
        .map(|entry| file_name(entry.id))
        .chain([
            file_name(PLAN_APPROVAL_VERIFICATION),
            "verification-key.pub".into(),
        ])
        .collect();
    let committed: BTreeSet<String> = std::fs::read_dir(directory())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(committed, checked);
}
