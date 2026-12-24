//! Catalog operations: publish immutable releases, promote them into channels,
//! and export authorized release pins as a digest-pinned bundle section.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::auth_context::{AuthenticatedRequestContext, DeliveryCapability};
use crate::change_set_pin::{self, ChangeSetEvidenceInput, ChangeSetPinProjection};
use crate::client::Ctx;
use crate::manifest;
use crate::ontology::*;
use crate::pb::record::Object;
use crate::release_provenance::{self, ProvenanceEnvelope, ProvenanceProjection};
use crate::release_signing::{self, VerificationEvidence};

mod pin_export;
mod publication;
mod recall_range;
mod trust;

pub use pin_export::{
    PIN_BUNDLE_SCHEMA, PinImportReport, PinTransferFailure, ReleasePin, ReleasePinBundleSection,
    WithheldReleasePin, export_release_pins, import_release_pins,
};
pub use recall_range::{
    RecallRange, RecallRangeExclusionView, RecallRangePage, RecallRangeView, close_recall_range,
    exclude_from_recall_range, list_recall_ranges, record_recall_range,
    remove_recall_range_exclusion,
};
pub use trust::{inspect_release, require_deployable_trust, reverify_release};
pub(crate) use trust::{
    load_deployable_snapshot, load_recoverable_snapshot, release_is_recalled, signature_envelope,
};

/// Warning on status, env inspect, and the recall read when a holder is
/// recalled but its environment is not in the removal scope (ADR 0056).
pub const REMOVAL_NOT_IN_SCOPE: &str = "recalled, removal not in scope";

/// Version of the transport-independent Catalog application contract.
pub const CATALOG_CONTRACT_VERSION: u32 = 1;

/// Identifying fields and current digest/version for one published release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleaseListEntry {
    pub id: String,
    pub product: String,
    pub version: String,
    pub digest: String,
}

/// One page of [`ReleaseListEntry`] values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleasePage {
    pub items: Vec<ReleaseListEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub next_cursor: Option<String>,
}

/// One environment instance still holding a recalled release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecallRemovalProgress {
    pub environment: String,
    pub instance: String,
    pub deployed: String,
    pub remaining: bool,
}

/// Removal of a recalled release from one environment: `done` of `total`
/// instances have moved off it. `total` counts the instances holding it when
/// it was recalled plus any still holding it now; recalls recorded without
/// that snapshot count only the current holders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecallEnvironmentRemoval {
    pub environment: String,
    pub done: u32,
    pub total: u32,
}

/// Recorded recall of one published release for `GET /v1/releases/{release}/recall`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecallView {
    pub release: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub recalled_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub recalled_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub principal_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub policy_version: Option<String>,
    #[serde(default)]
    pub failing_instances: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub range: Option<String>,
    pub covers_future: bool,
    #[serde(default)]
    pub removal_progress: Vec<RecallRemovalProgress>,
    /// Per-environment removal counts, sorted by environment. Counts only
    /// environments in the removal scope; omitted scope is fleet-wide.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removal_environments: Vec<RecallEnvironmentRemoval>,
    /// Environments this recall's removal covers. Omitted when fleet-wide,
    /// including recalls recorded before scoped removal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub removal_scope: Option<Vec<String>>,
    /// Later audited writes that appended environments or switched the recall
    /// to fleet-wide. Oldest first. Empty when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub widenings: Vec<RecallWidening>,
    /// Environments that still run the release and are not in the removal
    /// scope. Each row's `status` is [`REMOVAL_NOT_IN_SCOPE`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub out_of_scope: Vec<RecallOutOfScopeHolder>,
    /// Share of soak time with every replica healthy when a promotion policy
    /// recalled the release. Omitted for other recalls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub healthy_share: Option<f64>,
    /// Share of soak time with any replica failing that tripped the recall.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub failing_share: Option<f64>,
    /// The policy's `failing_max_share` threshold that `failing_share` exceeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub failing_max_share: Option<f64>,
    /// The policy's `failing_max_instances` threshold that the failing
    /// instance count reached. Omitted when the recall tripped on share or
    /// was not a promotion-policy recall.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub failing_max_instances: Option<u32>,
    /// Measured failing instance count when the count threshold fired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub failing_instance_count: Option<u32>,
}

/// One audited widening of a recall's removal scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecallWidening {
    pub widened_at: i64,
    pub widened_by: String,
    pub principal_kind: String,
    pub reason: String,
    /// Environments appended by this write. Empty when the write switched
    /// the recall to fleet-wide.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environments: Vec<String>,
    pub fleet_wide: bool,
}

/// An environment still running a recalled release whose removal is not in
/// scope. A warning, not a hold or gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecallOutOfScopeHolder {
    pub environment: String,
    pub status: String,
}

impl From<crate::page::Page<ReleaseListEntry>> for ReleasePage {
    fn from(page: crate::page::Page<ReleaseListEntry>) -> Self {
        Self {
            items: page.items,
            next_cursor: page.next_cursor,
        }
    }
}

/// Identifying fields, current head, and active hold for one channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChannelListEntry {
    pub id: String,
    pub product: String,
    pub name: String,
    pub head: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub hold: Option<crate::delivery_hold::DeliveryHold>,
    /// Exposure grace window declared on this channel, in milliseconds.
    /// An environment's own grace takes precedence. Omitted when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub exposure_grace_ms: Option<i64>,
    /// Configured upgrade pace in milliseconds. Omitted means pacing is off.
    /// A changed duration applies from the next promotion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub upgrade_pace_ms: Option<i64>,
}

/// One page of [`ChannelListEntry`] values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChannelPage {
    pub items: Vec<ChannelListEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub next_cursor: Option<String>,
}

impl From<crate::page::Page<ChannelListEntry>> for ChannelPage {
    fn from(page: crate::page::Page<ChannelListEntry>) -> Self {
        Self {
            items: page.items,
            next_cursor: page.next_cursor,
        }
    }
}

/// Immutable metadata returned to planners and other Catalog consumers.
///
/// Payload bytes remain in the referenced content store. `content_path` is the
/// embedded filesystem adapter's locator; a remote adapter translates its own
/// opaque locator without changing the digest identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseDescriptor {
    pub contract_version: u32,
    pub release_id: String,
    pub product: String,
    pub version: String,
    pub manifest_digest: String,
    pub artifact_digest: String,
    pub content_path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<ProvenanceProjection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_set_pin: Option<ChangeSetPinProjection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishResult {
    pub release: String,
    pub provenance_digests: Vec<String>,
    pub message: String,
}

#[derive(Debug)]
pub enum CatalogLookupError {
    NotFound { release_id: String },
    Recalled { release_id: String },
    Malformed { release_id: String, reason: String },
    TrustDenied { release_id: String, reason: String },
    Provider(anyhow::Error),
}

impl std::fmt::Display for CatalogLookupError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound { release_id } => {
                write!(formatter, "release object {release_id} not found")
            }
            Self::Recalled { release_id } => write!(formatter, "release {release_id} is recalled"),
            Self::Malformed { release_id, reason } => {
                write!(formatter, "release {release_id} is malformed: {reason}")
            }
            Self::TrustDenied { release_id, reason } => {
                write!(
                    formatter,
                    "release {release_id} is not deployable: {reason}"
                )
            }
            Self::Provider(error) => write!(formatter, "Catalog provider failed: {error}"),
        }
    }
}

impl std::error::Error for CatalogLookupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Provider(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

pub type CatalogLookupResult<T> = std::result::Result<T, CatalogLookupError>;

/// Stable read port used by planning in embedded and server hosts.
///
/// Implementations must provide immutable lookup and fail closed for recalled
/// content. Remote transports must preserve the typed not-found/recalled
/// behavior and run the same conformance cases as the embedded adapter.
pub trait CatalogReader {
    fn lookup_release<'a>(
        &'a mut self,
        release_id: &'a str,
        environment: &'a str,
    ) -> impl std::future::Future<Output = CatalogLookupResult<ReleaseDescriptor>> + Send + 'a;
}

/// In-process Catalog adapter. This is intentionally an application boundary,
/// not a service boundary.
pub struct EmbeddedCatalog<'a> {
    ctx: &'a mut Ctx,
}

impl<'a> EmbeddedCatalog<'a> {
    pub fn new(ctx: &'a mut Ctx) -> Self {
        Self { ctx }
    }
}

impl CatalogReader for EmbeddedCatalog<'_> {
    #[expect(
        clippy::manual_async_fn,
        reason = "the trait promises an explicit `Send` bound"
    )]
    fn lookup_release<'a>(
        &'a mut self,
        release_id: &'a str,
        environment: &'a str,
    ) -> impl std::future::Future<Output = CatalogLookupResult<ReleaseDescriptor>> + Send + 'a {
        async move {
            let release = self
                .ctx
                .get(release_id)
                .await
                .map_err(CatalogLookupError::Provider)?
                .ok_or_else(|| CatalogLookupError::NotFound {
                    release_id: release_id.into(),
                })?;
            trust::descriptor_from_object(self.ctx, &release, environment).await
        }
    }
}

#[derive(Debug, Clone)]
enum PublicationTrust {
    Verified(Box<VerifiedPublication>),
    UnsignedDevelopment,
}

#[derive(Debug, Clone)]
struct VerifiedPublication {
    evidence: VerificationEvidence,
    envelope: release_signing::SignatureEnvelope,
}

impl PublicationTrust {
    fn properties(&self) -> Result<HashMap<String, String>> {
        match self {
            Self::Verified(verified) => Ok(HashMap::from([
                ("verification_status".into(), "verified".into()),
                (
                    "signature_algorithm".into(),
                    release_signing::SIGNATURE_ALGORITHM.into(),
                ),
                (
                    "signer_identity".into(),
                    verified.evidence.signer_identity.clone(),
                ),
                (
                    "signer_key_id".into(),
                    verified.evidence.signer_key_id.clone(),
                ),
                (
                    "signer_public_key".into(),
                    verified.evidence.signer_public_key.clone(),
                ),
                (
                    "signature_statement_digest".into(),
                    verified.evidence.statement_digest.clone(),
                ),
                (
                    "signature_envelope".into(),
                    serde_json::to_string(&verified.envelope)?,
                ),
                (
                    "provenance".into(),
                    serde_json::to_string(&verified.evidence.provenance)?,
                ),
            ])),
            Self::UnsignedDevelopment => Ok(HashMap::from([
                ("verification_status".into(), "unsigned-development".into()),
                ("signature_algorithm".into(), "none".into()),
            ])),
        }
    }

    fn description(&self) -> String {
        match self {
            Self::Verified(verified) => {
                format!("signed by {}", verified.evidence.signer_identity)
            }
            Self::UnsignedDevelopment => "unsigned development release".into(),
        }
    }
}

/// A family release manifest and its detached release signature.
#[derive(Clone, Debug)]
pub struct FamilyReleaseInput {
    pub manifest: PathBuf,
    pub signature: PathBuf,
}

#[derive(Clone, Default)]
pub struct PublishOptions {
    pub signature: Option<PathBuf>,
    pub trust_roots: Option<PathBuf>,
    pub allow_unsigned_development: bool,
    pub provenance: Vec<PathBuf>,
    pub provenance_trust_roots: Option<PathBuf>,
    pub change_set_evidence: Option<ChangeSetEvidenceInput>,
    /// Signed family release manifest from the component's `v*` workflow.
    /// Verified against `trust_roots`; its gate flags hold channels on promote.
    pub family_release: Option<FamilyReleaseInput>,
    /// Host-selected registry used to verify digest-bound artifacts at publish.
    pub artifact_registry: Option<std::sync::Arc<dyn crate::oci_artifact::ArtifactRegistry>>,
    /// Durable snapshot directory for this publication. When unset,
    /// `snapshot_workdir` uses `TENKAI_STATE_DIR` or a workdir sibling.
    pub state_dir: Option<PathBuf>,
}

impl std::fmt::Debug for PublishOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PublishOptions")
            .field("signature", &self.signature)
            .field("trust_roots", &self.trust_roots)
            .field(
                "allow_unsigned_development",
                &self.allow_unsigned_development,
            )
            .field("provenance", &self.provenance)
            .field("provenance_trust_roots", &self.provenance_trust_roots)
            .field("family_release", &self.family_release)
            .field("change_set_evidence", &self.change_set_evidence)
            .field("artifact_registry", &self.artifact_registry.is_some())
            .field("state_dir", &self.state_dir)
            .finish()
    }
}

/// What Tenkai stored when it verified a published release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleaseVerificationView {
    pub release_id: String,
    pub product: String,
    pub version: String,
    pub status: String,
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub signer_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub signer_key_id: Option<String>,
    pub manifest_digest: String,
    pub artifact_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub statement_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub provenance: Option<release_signing::Provenance>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub governance_provenance: Vec<ProvenanceProjection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub change_set_pin: Option<ChangeSetPinProjection>,
    /// The signed compatibility declaration, when the release has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub compatibility: Option<crate::software_compatibility::CompatibilityProfile>,
    /// Whether the release is recalled, by its own recall or a range. Omitted
    /// when it is not; `status` is the signature verification alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recalled: bool,
    /// Range that currently recalls this release, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub recall_range: Option<String>,
    /// Exclusions on the first of `recall_ranges`, even when this version is
    /// one of them. Empty when no range covers this release.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recall_range_exclusions: Vec<RecallRangeExclusionView>,
    /// Every range whose bounds cover this release, each with its exclusions,
    /// ordered by `from`. A range that excludes this version does not recall it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recall_ranges: Vec<RecallRangeView>,
    /// Environments the release's own recall removes it from. Omitted when
    /// removal is fleet-wide or the release has no recall of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(transform = crate::schema_contract::omitted_when_none)]
    pub recall_removal_scope: Option<Vec<String>>,
}

fn parse_release_spec(spec: &str) -> Result<(&str, &str)> {
    let Some((product, version)) = spec.split_once('@') else {
        bail!("expected <product>@<version>, got {spec:?}");
    };
    validate_identifier("product", product)?;
    validate_identifier("version", version)?;
    Ok((product, version))
}

async fn release_for_spec(ctx: &mut Ctx, spec: &str) -> Result<Object> {
    let (product, version) = parse_release_spec(spec)?;
    let id = release_id(product, version);
    let release = ctx
        .get(&id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("release {spec} is not published"))?;
    validate_release_identity(&release, product, version)?;
    Ok(release)
}

fn validate_release_identity(release: &Object, product: &str, version: &str) -> Result<()> {
    let expected_id = release_id(product, version);
    if release.kind != KIND_RELEASE
        || release.id != expected_id
        || release.properties.get("product").map(String::as_str) != Some(product)
        || release.properties.get("version").map(String::as_str) != Some(version)
    {
        bail!(
            "release object {} does not match expected identity {product}@{version}",
            release.id
        );
    }
    Ok(())
}

fn provenance_properties(
    envelopes: &[ProvenanceEnvelope],
) -> Result<(HashMap<String, String>, Vec<String>)> {
    if envelopes.is_empty() {
        return Ok((HashMap::new(), Vec::new()));
    }
    let digests = envelopes
        .iter()
        .map(ProvenanceEnvelope::digest)
        .collect::<Result<Vec<_>>>()?;
    let projections = envelopes
        .iter()
        .map(ProvenanceEnvelope::projection)
        .collect::<Result<Vec<_>>>()?;
    Ok((
        HashMap::from([
            (
                "provenance_envelopes".into(),
                serde_json::to_string(envelopes)?,
            ),
            (
                "provenance_digests".into(),
                serde_json::to_string(&digests)?,
            ),
            (
                "provenance_projections".into(),
                serde_json::to_string(&projections)?,
            ),
        ]),
        digests,
    ))
}

fn validate_stored_provenance(release: &Object, expected: &HashMap<String, String>) -> Result<()> {
    for key in [
        "provenance_envelopes",
        "provenance_digests",
        "provenance_projections",
    ] {
        let stored = release
            .properties
            .get(key)
            .map(String::as_str)
            .unwrap_or("");
        let wanted = expected.get(key).map(String::as_str).unwrap_or("");
        if stored != wanted {
            bail!(
                "release {} already exists with different immutable provenance",
                release.id
            );
        }
    }
    Ok(())
}

fn validate_provenance_admission(
    envelopes: &[ProvenanceEnvelope],
    existing_release: bool,
    now_unix_ms: i64,
) -> Result<()> {
    if !existing_release {
        for envelope in envelopes {
            envelope.validate(now_unix_ms)?;
        }
    }
    Ok(())
}

fn verify_publication(
    options: &PublishOptions,
    manifest_digest: &str,
    artifact_digest: &str,
) -> Result<PublicationTrust> {
    match (&options.signature, &options.trust_roots) {
        (Some(signature), Some(trust_roots)) => {
            if options.allow_unsigned_development {
                bail!("--allow-unsigned-development cannot be combined with signed publication");
            }
            let envelope = release_signing::SignatureEnvelope::load(signature)?;
            let roots = release_signing::TrustRoots::load(
                trust_roots,
                crate::signature_verification::TrustRootKind::Release,
            )?;
            let evidence = release_signing::verify_release(
                &envelope,
                &roots,
                manifest_digest,
                artifact_digest,
            )?;
            Ok(PublicationTrust::Verified(Box::new(VerifiedPublication {
                evidence,
                envelope,
            })))
        }
        (None, None) if options.allow_unsigned_development => {
            Ok(PublicationTrust::UnsignedDevelopment)
        }
        (None, None) => bail!(
            "release publication requires --signature and --trust-roots; use --allow-unsigned-development only for local development"
        ),
        _ => bail!("signed publication requires both --signature and --trust-roots"),
    }
}

async fn backfill_legacy_verification(
    ctx: &mut Ctx,
    release_id: &str,
    verification_properties: &HashMap<String, String>,
) -> Result<()> {
    let claim_id = release_verification_id(release_id);
    let mut claim_properties = verification_properties.clone();
    claim_properties.insert("release_id".into(), release_id.into());
    let claim = object(
        claim_id.clone(),
        KIND_RELEASE_VERIFICATION,
        format!("verification for {release_id}"),
        claim_properties.clone(),
    );
    match ctx.create_once(claim.clone()).await {
        Ok(_) => {}
        Err(status) if crate::client::is_unique_conflict(&status) => {
            let existing_claim = ctx.get(&claim_id).await?.ok_or_else(|| {
                anyhow::anyhow!("release verification claim {claim_id} appeared then vanished")
            })?;
            if existing_claim.id != claim.id
                || existing_claim.kind != claim.kind
                || existing_claim.name != claim.name
                || existing_claim.namespace != claim.namespace
                || existing_claim.external_id != claim.external_id
                || existing_claim.properties != claim_properties
            {
                bail!("release {release_id} already has different immutable verification evidence");
            }
        }
        Err(status) => return Err(status.into()),
    }
    ctx.link(release_id, &claim_id, REL_HAS_RELEASE_VERIFICATION)
        .await?;
    let expected_link_id = format!("{release_id}--{REL_HAS_RELEASE_VERIFICATION}--{claim_id}");
    if !ctx
        .links(release_id, REL_HAS_RELEASE_VERIFICATION)
        .await?
        .iter()
        .any(|link| {
            link.id == expected_link_id
                && link.from_id == release_id
                && link.to_id == claim_id
                && link.relation == REL_HAS_RELEASE_VERIFICATION
        })
    {
        bail!("release {release_id} verification link has conflicting immutable identity");
    }
    Ok(())
}

pub(super) fn object(
    id: String,
    kind: &str,
    name: String,
    properties: HashMap<String, String>,
) -> Object {
    let now = crate::now_millis();
    Object {
        id,
        kind: kind.into(),
        name,
        namespace: NS.into(),
        external_id: String::new(),
        properties,
        created: now,
        updated: now,
    }
}

fn validate_stored_release_content(
    release: &Object,
    expected_manifest_digest: &str,
    expected_artifact_digest: &str,
) -> Result<()> {
    let raw_manifest = release
        .properties
        .get("manifest")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow::anyhow!("legacy release {} has no stored manifest", release.id))?;
    let actual_manifest_digest = manifest::digest(raw_manifest);
    if actual_manifest_digest != expected_manifest_digest
        || release.properties.get("digest").map(String::as_str)
            != Some(actual_manifest_digest.as_str())
    {
        bail!(
            "legacy release {} stored manifest does not match its recorded or signed digest",
            release.id
        );
    }

    let stored_manifest = manifest::parse_raw(raw_manifest)?;
    let workdir = release
        .properties
        .get("workdir")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow::anyhow!("legacy release {} has no stored workdir", release.id))?;
    let actual_artifact_digest = manifest::identity_digest(
        Path::new(workdir),
        &stored_manifest.immutable_inputs(),
        &stored_manifest.artifacts,
    )?;
    if actual_artifact_digest != expected_artifact_digest
        || release
            .properties
            .get("artifact_digest")
            .filter(|value| !value.is_empty())
            .is_some_and(|value| value != &actual_artifact_digest)
    {
        bail!(
            "legacy release {} stored artifacts do not match their recorded or signed digest",
            release.id
        );
    }
    Ok(())
}

/// List published releases with identifying fields and current digest/version.
pub async fn list_releases(ctx: &mut Ctx) -> Result<Vec<ReleaseListEntry>> {
    let mut items = ctx
        .list_kind(KIND_RELEASE)
        .await?
        .into_iter()
        .map(release_list_entry)
        .collect::<Vec<_>>();
    items.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(items)
}

/// List channels with current head and any active delivery hold.
pub async fn list_channels(ctx: &mut Ctx) -> Result<Vec<ChannelListEntry>> {
    let holds = channel_hold_index(ctx).await?;
    let mut items = ctx
        .list_kind(KIND_CHANNEL)
        .await?
        .into_iter()
        .map(channel_list_entry)
        .collect::<Vec<_>>();
    for item in &mut items {
        item.hold = holds
            .get(&format!("channel:{}/{}", item.product, item.name))
            .cloned();
    }
    items.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(items)
}

pub(crate) fn release_list_entry(object: Object) -> ReleaseListEntry {
    let (product, version) = match (
        object
            .properties
            .get("product")
            .filter(|value| !value.is_empty()),
        object
            .properties
            .get("version")
            .filter(|value| !value.is_empty()),
    ) {
        (Some(product), Some(version)) => (product.clone(), version.clone()),
        _ => object
            .id
            .strip_prefix("tenkai:release:")
            .and_then(|spec| spec.split_once('@'))
            .map(|(product, version)| (product.to_string(), version.to_string()))
            .unwrap_or_default(),
    };
    let digest = object
        .properties
        .get("digest")
        .or_else(|| object.properties.get("content_digest"))
        .cloned()
        .unwrap_or_default();
    ReleaseListEntry {
        id: object.id,
        product,
        version,
        digest,
    }
}

fn channel_list_entry(object: Object) -> ChannelListEntry {
    let product = object
        .properties
        .get("product")
        .filter(|value| !value.is_empty())
        .cloned()
        .or_else(|| {
            object
                .id
                .strip_prefix("tenkai:channel:")
                .and_then(|rest| rest.split_once('/'))
                .map(|(product, _)| product.to_string())
        })
        .unwrap_or_default();
    let name = object
        .properties
        .get("channel")
        .or_else(|| object.properties.get("name"))
        .filter(|value| !value.is_empty())
        .cloned()
        .or_else(|| {
            object
                .id
                .strip_prefix("tenkai:channel:")
                .and_then(|rest| rest.split_once('/'))
                .map(|(_, name)| name.to_string())
        })
        .unwrap_or_default();
    ChannelListEntry {
        exposure_grace_ms: crate::exposure::grace_property(&object),
        upgrade_pace_ms: crate::upgrade_pace::configured_ms(&object),
        id: object.id,
        product,
        name,
        head: object
            .properties
            .get("current_release")
            .cloned()
            .unwrap_or_default(),
        hold: None,
    }
}

async fn channel_hold_index(
    ctx: &mut Ctx,
) -> Result<HashMap<String, crate::delivery_hold::DeliveryHold>> {
    let mut holds = HashMap::new();
    for object in ctx.list_kind(crate::delivery_hold::HOLD_KIND).await? {
        let Some(scope) = object.properties.get("scope") else {
            continue;
        };
        if !scope.starts_with("channel:") {
            continue;
        }
        let Some(reason) = object.properties.get("reason") else {
            continue;
        };
        let Some(actor) = object.properties.get("actor") else {
            continue;
        };
        let Some(held_at) = object
            .properties
            .get("held_at")
            .and_then(|value| value.parse().ok())
        else {
            continue;
        };
        holds.insert(
            scope.clone(),
            crate::delivery_hold::DeliveryHold {
                selector: crate::delivery_hold::HoldSelector::read(&object),
                reason: reason.clone(),
                actor: actor.clone(),
                held_at,
            },
        );
    }
    Ok(holds)
}

/// Publish the manifest as an immutable release of its product.
pub async fn publish(
    ctx: &mut Ctx,
    manifest_path: &Path,
    options: &PublishOptions,
) -> Result<String> {
    publish_loaded(ctx, manifest::load(manifest_path)?, options).await
}

/// [`publish`] for a manifest that is not on disk, such as a rendered one.
pub async fn publish_loaded(
    ctx: &mut Ctx,
    loaded: manifest::LoadedManifest,
    options: &PublishOptions,
) -> Result<String> {
    Ok(
        publication::admit(ctx, loaded, options, publication::ResultContract::Message)
            .await?
            .message,
    )
}

pub async fn publish_with_result(
    ctx: &mut Ctx,
    manifest_path: &Path,
    options: &PublishOptions,
) -> Result<PublishResult> {
    publication::admit(
        ctx,
        manifest::load(manifest_path)?,
        options,
        publication::ResultContract::Bounded,
    )
    .await
}

/// Point an isolated first-install channel at a release admitted from a bundle.
///
/// The signed archive is the promotion authority, so this path does not require
/// a connected promoter, canary lock, or model-evaluation replay.
pub(crate) async fn pin_isolated_channel(
    ctx: &mut Ctx,
    product: &str,
    version: &str,
    channel: &str,
) -> Result<()> {
    validate_identifier("product", product)?;
    validate_identifier("version", version)?;
    validate_identifier("channel", channel)?;
    let rid = release_id(product, version);
    if ctx.get(&rid).await?.is_none() {
        bail!("release {product}@{version} is not published");
    }
    if release_is_recalled(ctx, &rid).await? {
        bail!("release {rid} is recalled and cannot admit an upgrade");
    }
    let cid = channel_id(product, channel);
    if let Some(existing) = ctx.get(&cid).await? {
        if existing.kind != KIND_CHANNEL {
            bail!("channel {product}/{channel} has conflicting catalog identity");
        }
        let head = existing
            .properties
            .get("current_release")
            .cloned()
            .unwrap_or_default();
        if !head.is_empty() && head != rid {
            bail!("channel {product}/{channel} no longer points at {rid}");
        }
    } else {
        ctx.create_once(object(
            cid.clone(),
            KIND_CHANNEL,
            format!("{product}/{channel}"),
            HashMap::from([
                ("product".into(), product.into()),
                ("channel".into(), channel.into()),
            ]),
        ))
        .await?;
    }
    let existing_channel = ctx.get(&cid).await?;
    let previous_head = existing_channel
        .as_ref()
        .and_then(|channel| channel.properties.get("current_release"))
        .cloned()
        .unwrap_or_default();
    let head_moved = previous_head != rid;
    let mut channel_properties = HashMap::from([
        ("product".into(), product.into()),
        ("channel".into(), channel.into()),
        ("current_version".into(), version.into()),
        ("current_release".into(), rid.clone()),
    ]);
    if let Some(existing) = existing_channel.as_ref() {
        if let Some(overlay) = existing
            .properties
            .get(crate::health_gate::CHANNEL_HEALTH_GATES_PROPERTY)
        {
            channel_properties.insert(
                crate::health_gate::CHANNEL_HEALTH_GATES_PROPERTY.into(),
                overlay.clone(),
            );
        }
        crate::upgrade_pace::copy_channel_properties(&mut channel_properties, existing);
        crate::exposure::copy_channel_grace(&mut channel_properties, existing);
    }
    if head_moved {
        crate::upgrade_pace::snapshot_on_head_move(&mut channel_properties, crate::now_millis());
    }
    ctx.link(&cid, &rid, REL_PROMOTES).await?;
    ctx.put(object(
        cid,
        KIND_CHANNEL,
        format!("{product}/{channel}"),
        channel_properties,
    ))
    .await?;
    Ok(())
}

/// Message and the channel head this promotion replaced, when it replaced one.
pub(crate) struct PromoteOutcome {
    pub message: String,
    /// `<product>@<version>` the channel headed before this promotion.
    /// None when the channel had no head or already named the promoted release.
    pub replaced_head: Option<String>,
}

/// The previous head as `<product>@<version>`, omitted when the channel had
/// none or already named `promoted_release`.
fn replaced_head_spec(product: &str, channel: &Object, promoted_release: &str) -> Option<String> {
    let current = channel
        .properties
        .get("current_release")
        .filter(|head| !head.is_empty())?;
    if current == promoted_release {
        return None;
    }
    channel
        .properties
        .get("current_version")
        .filter(|version| !version.is_empty())
        .map(|version| format!("{product}@{version}"))
        .or_else(|| current.strip_prefix("tenkai:release:").map(str::to_string))
}

/// Point a channel of the product at an already-published release.
pub async fn promote(
    ctx: &mut Ctx,
    actor: &AuthenticatedRequestContext,
    spec: &str,
    channel: &str,
) -> Result<String> {
    Ok(promote_inner(ctx, actor, spec, channel, None)
        .await?
        .message)
}

/// [`promote`], refused when the channel heads a release other than
/// `expected_head` (`<product>@<version>`), so a compensating promote never
/// overwrites a head another publisher moved (#1158). An empty channel, or
/// one already heading `spec`, is promoted either way.
pub async fn promote_expecting(
    ctx: &mut Ctx,
    actor: &AuthenticatedRequestContext,
    spec: &str,
    channel: &str,
    expected_head: Option<&str>,
) -> Result<String> {
    Ok(
        promote_expecting_outcome(ctx, actor, spec, channel, expected_head)
            .await?
            .message,
    )
}

/// [`promote_expecting`], also naming the head the promotion replaced (#1173).
pub(crate) async fn promote_expecting_outcome(
    ctx: &mut Ctx,
    actor: &AuthenticatedRequestContext,
    spec: &str,
    channel: &str,
    expected_head: Option<&str>,
) -> Result<PromoteOutcome> {
    let Some(expected) = expected_head else {
        return promote_inner(ctx, actor, spec, channel, None).await;
    };
    let Some((product, version)) = expected.split_once('@') else {
        bail!("expected head must be <product>@<version>, got {expected:?}");
    };
    validate_identifier("product", product)?;
    validate_identifier("version", version)?;
    promote_inner(
        ctx,
        actor,
        spec,
        channel,
        Some(&[release_id(product, version)]),
    )
    .await
}

/// Clear the head of `product`'s `channel`, so the channel stops delivering
/// it. Returns the removed head as `<product>@<version>`, or `None` when the
/// channel had no head (a repeat is a no-op). `expected_head` refuses the
/// removal when another release heads the channel by then. Installed
/// instances, delivery holds and promotion history stay.
pub async fn remove_channel_head(
    ctx: &mut Ctx,
    actor: &AuthenticatedRequestContext,
    product: &str,
    channel: &str,
    expected_head: Option<&str>,
) -> Result<Option<String>> {
    actor
        .require_delivery_capability(DeliveryCapability::Publish)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    validate_identifier("product", product)?;
    validate_identifier("channel", channel)?;
    let expected = match expected_head {
        Some(expected) => {
            let Some((expected_product, version)) = expected.split_once('@') else {
                bail!("expected head must be <product>@<version>, got {expected:?}");
            };
            if expected_product != product {
                bail!("expected head {expected} names another product than {product}");
            }
            validate_identifier("version", version)?;
            Some(release_id(product, version))
        }
        None => None,
    };
    let owner = format!(
        "removal:{}:{product}/{channel}:{}",
        actor.principal_id(),
        crate::now_millis()
    );
    let lock = crate::canary::claim_promotion_lock(ctx, product, channel, &owner).await?;
    let result = async {
        let cid = channel_id(product, channel);
        let Some(existing) = ctx.get(&cid).await? else {
            return Ok(None);
        };
        let current = existing
            .properties
            .get("current_release")
            .cloned()
            .unwrap_or_default();
        // An empty channel already holds the requested end state, so a
        // retry after a lost response succeeds even with `expected_head`.
        if current.is_empty() {
            return Ok(None);
        }
        if let Some(expected) = expected.as_deref()
            && current != expected
        {
            bail!(
                "channel {product}/{channel} currently names {current}; refusing to remove {expected}"
            );
        }
        let removed = existing
            .properties
            .get("current_version")
            .map(|version| format!("{product}@{version}"))
            .unwrap_or(current);
        let mut headless = existing;
        headless.properties.remove("current_version");
        headless.properties.remove("current_release");
        crate::canary::fenced_put(ctx, std::slice::from_ref(&lock), headless).await?;
        Ok(Some(removed))
    }
    .await;
    let unlock = crate::canary::release_promotion_lock(ctx, &lock).await;
    crate::canary::finish_locked(result, unlock)
}

/// The manifest digest of the published release `spec`, as `sha256:<hex>`.
pub(crate) async fn release_digest(ctx: &mut Ctx, spec: &str) -> Result<String> {
    let Some((name, version)) = spec.split_once('@') else {
        bail!("expected <product>@<version>, got {spec:?}");
    };
    let release = ctx
        .get(&release_id(name, version))
        .await?
        .with_context(|| format!("release {spec} is not published"))?;
    let digest = release
        .properties
        .get("digest")
        .filter(|digest| !digest.is_empty())
        .with_context(|| format!("release {spec} has no recorded digest"))?;
    Ok(format!("sha256:{digest}"))
}

/// Promote `spec` onto `channel` while holding the promotion lock, only when
/// the current head is empty, already `spec`, or one of `replaceable_heads`.
pub(crate) async fn promote_over_replaceable_heads(
    ctx: &mut Ctx,
    actor: &AuthenticatedRequestContext,
    spec: &str,
    channel: &str,
    replaceable_heads: &[String],
) -> Result<String> {
    Ok(
        promote_inner(ctx, actor, spec, channel, Some(replaceable_heads))
            .await?
            .message,
    )
}

async fn promote_inner(
    ctx: &mut Ctx,
    actor: &AuthenticatedRequestContext,
    spec: &str,
    channel: &str,
    replaceable_heads: Option<&[String]>,
) -> Result<PromoteOutcome> {
    actor
        .require_delivery_capability(DeliveryCapability::Publish)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let Some((name, version)) = spec.split_once('@') else {
        bail!("expected <product>@<version>, got {spec:?}");
    };
    validate_identifier("product", name)?;
    validate_identifier("version", version)?;
    validate_identifier("channel", channel)?;
    let rid = release_id(name, version);
    let Some(release) = ctx.get(&rid).await? else {
        bail!("release {name}@{version} is not published");
    };
    change_set_pin::require_stored_accepted(&release)?;
    crate::model_release_evidence::require_published_model_evaluation(ctx, &release).await?;
    crate::model_runtime::require_classical_registry_attestation(&release)?;
    let owner = format!(
        "promotion:{}:{spec}:{}",
        actor.principal_id(),
        crate::now_millis()
    );
    let name = name.to_string();
    let version = version.to_string();
    let channel = channel.to_string();
    let promotion_name = name.clone();
    let promotion_version = version.clone();
    let promotion_channel = channel.clone();
    let promoted_release = rid.clone();
    let replaceable_heads = replaceable_heads.map(|heads| heads.to_vec());
    let hold_actor = actor.principal_id().to_string();
    let promoted_by = hold_actor.clone();
    let promoted_by_kind = crate::channel_promotion::actor_kind_for(actor).to_string();
    let check_policy = actor.authenticator_id == crate::channel_promotion::POLICY_AUTHENTICATOR;
    let policy_principal = hold_actor.clone();
    crate::canary::guarded_promotion(ctx, actor, &name, &version, &channel, &owner, move |ctx, lock| {
        Box::pin(async move {
            if check_policy {
                crate::channel_promotion::require_soak_still_ready(
                    ctx,
                    &promotion_name,
                    &promotion_channel,
                    &promoted_release,
                    &policy_principal,
                )
                .await?;
            }
            let Some(release) = ctx.get(&promoted_release).await? else {
                anyhow::bail!("release {promotion_name}@{promotion_version} is not published");
            };
            crate::change_set_pin::require_stored_accepted(&release)?;
            crate::model_release_evidence::require_published_model_evaluation(ctx, &release)
                .await?;
            crate::model_runtime::require_classical_registry_attestation(&release)?;
            let cid = channel_id(&promotion_name, &promotion_channel);
            if let Some(replaceable) = replaceable_heads.as_deref() {
                let current = match ctx.get(&cid).await? {
                    Some(channel) => channel
                        .properties
                        .get("current_release")
                        .cloned()
                        .unwrap_or_default(),
                    None => String::new(),
                };
                if current == promoted_release {
                    return Ok(PromoteOutcome {
                        message: format!(
                            "promoted {promotion_name}@{promotion_version} to channel {promotion_channel}"
                        ),
                        replaced_head: None,
                    });
                }
                if !current.is_empty() && !replaceable.contains(&current) {
                    anyhow::bail!(
                        "channel {promotion_name}/{promotion_channel} currently names {current}; refusing to replace it with {promoted_release}"
                    );
                }
            }
            let existing_channel = ctx.get(&cid).await?;
            let previous_head = existing_channel
                .as_ref()
                .and_then(|channel| channel.properties.get("current_release"))
                .cloned()
                .unwrap_or_default();
            let replaced_head = existing_channel.as_ref().and_then(|channel| {
                replaced_head_spec(&promotion_name, channel, &promoted_release)
            });
            let head_moved = previous_head != promoted_release;
            let mut channel_properties = HashMap::from([
                ("product".into(), promotion_name.clone()),
                ("channel".into(), promotion_channel.clone()),
                ("current_version".into(), promotion_version.clone()),
                ("current_release".into(), promoted_release.clone()),
                ("promoted_by".into(), promoted_by.clone()),
                ("promoted_by_kind".into(), promoted_by_kind.clone()),
            ]);
            if let Some(existing) = existing_channel.as_ref() {
                if let Some(overlay) = existing
                    .properties
                    .get(crate::health_gate::CHANNEL_HEALTH_GATES_PROPERTY)
                {
                    channel_properties.insert(
                        crate::health_gate::CHANNEL_HEALTH_GATES_PROPERTY.into(),
                        overlay.clone(),
                    );
                }
                crate::upgrade_pace::copy_channel_properties(&mut channel_properties, existing);
                crate::exposure::copy_channel_grace(&mut channel_properties, existing);
            }
            if head_moved {
                crate::upgrade_pace::snapshot_on_head_move(
                    &mut channel_properties,
                    crate::now_millis(),
                );
            }
            let channel_head = object(
                cid.clone(),
                KIND_CHANNEL,
                format!("{promotion_name}/{promotion_channel}"),
                channel_properties,
            );
            if ctx.get(&cid).await?.is_none() {
                ctx.create_once(object(
                    cid.clone(),
                    KIND_CHANNEL,
                    format!("{promotion_name}/{promotion_channel}"),
                    HashMap::from([
                        ("product".into(), promotion_name.clone()),
                        ("channel".into(), promotion_channel.clone()),
                    ]),
                ))
                .await?;
            }
            // A release with gate flags holds the channel before its head
            // moves, so nothing serves it until a human clears the hold.
            let gate_flags = crate::family_release::stored_gate_flags(&release)?;
            if !gate_flags.is_empty() {
                let scope =
                    crate::delivery_hold::HoldScope::channel(&promotion_name, &promotion_channel);
                if crate::delivery_hold::get(ctx, &scope).await?.is_none() {
                    let reason = crate::family_release::hold_reason(
                        &format!("{promotion_name}@{promotion_version}"),
                        &gate_flags,
                    );
                    crate::delivery_hold::set(ctx, &scope, &reason, &hold_actor).await?;
                }
            }
            ctx.link(&cid, &promoted_release, REL_PROMOTES).await?;
            if check_policy {
                let decision = crate::channel_promotion::committed_decision_object(
                    ctx,
                    &promotion_name,
                    &promotion_channel,
                    &promoted_release,
                )
                .await?;
                crate::canary::fenced_put_objects(
                    ctx,
                    std::slice::from_ref(lock),
                    vec![channel_head, decision],
                )
                .await?;
            } else {
                crate::canary::fenced_put(ctx, std::slice::from_ref(lock), channel_head).await?;
            }
            Ok::<_, anyhow::Error>(PromoteOutcome {
                message: format!(
                    "promoted {promotion_name}@{promotion_version} to channel {promotion_channel}"
                ),
                replaced_head,
            })
        })
    })
    .await
}

/// Persist the durable recall claim for `release_id`.
///
/// When the release object exists, stamp `recalled_at` on it. When it does not,
/// the claim alone makes later lookup and admission fail closed.
pub(crate) async fn persist_recall_claim(
    ctx: &mut Ctx,
    actor: &AuthenticatedRequestContext,
    release_id: &str,
) -> Result<()> {
    persist_recall_claim_with_fence(ctx, actor, release_id, None, &[]).await
}

/// Stamp a recall claim, optionally under an active write lease so a stale
/// assessment cannot persist after another generation has taken over.
pub(crate) async fn persist_recall_claim_with_fence(
    ctx: &mut Ctx,
    actor: &AuthenticatedRequestContext,
    release_id: &str,
    fence: Option<(&str, &str, &str)>,
    extra: &[(String, String)],
) -> Result<()> {
    actor
        .require_delivery_capability(DeliveryCapability::Management)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let claim_id = release_recall_id(release_id);
    let recalled_at = crate::now_millis().to_string();
    let recalled_by = actor.principal_id().to_string();
    let mut properties = HashMap::from([
        ("release_id".into(), release_id.to_string()),
        ("recalled_at".into(), recalled_at.clone()),
        ("recalled_by".into(), recalled_by.clone()),
        (
            "principal_kind".into(),
            actor.principal_kind_name().to_string(),
        ),
    ]);
    for (key, value) in extra {
        properties.insert(key.clone(), value.clone());
    }
    // Instances holding the release at recall time: removal progress counts
    // them as done once they move off it.
    let holders = recalled_holders(ctx, release_id)
        .await?
        .into_iter()
        .map(|(environment, instance)| format!("{environment}/{instance}"))
        .collect::<Vec<_>>();
    properties.insert("holders".into(), holders.join(","));
    let proposed = object(
        claim_id.clone(),
        KIND_RELEASE_RECALL,
        format!("recall {release_id}"),
        properties,
    );
    let claim = match ctx.get(&claim_id).await? {
        Some(existing) => existing,
        None => match fence {
            None => match ctx.create_once(proposed.clone()).await {
                Ok(claim) => claim,
                Err(status) if crate::client::is_unique_conflict(&status) => {
                    ctx.get(&claim_id).await?.ok_or_else(|| {
                        anyhow::anyhow!("release recall claim {claim_id} appeared then vanished")
                    })?
                }
                Err(status) => return Err(status.into()),
            },
            Some((namespace, key, token)) => {
                match ctx
                    .guarded_create(proposed.clone(), namespace, key, token)
                    .await
                {
                    Ok(claim) => claim,
                    Err(error) => ctx.get(&claim_id).await?.ok_or(error)?,
                }
            }
        },
    };
    if claim.kind != KIND_RELEASE_RECALL
        || claim.properties.get("release_id").map(String::as_str) != Some(release_id)
    {
        bail!("release {release_id} has conflicting recall evidence");
    }
    let Some(mut release) = ctx.get(release_id).await? else {
        return Ok(());
    };
    if release.kind != KIND_RELEASE {
        bail!("{release_id} is not a release");
    }
    if release
        .properties
        .get("recalled_at")
        .is_some_and(|value| !value.is_empty())
    {
        return Ok(());
    }
    let recalled_at = claim
        .properties
        .get("recalled_at")
        .cloned()
        .filter(|value| !value.is_empty())
        .unwrap_or(recalled_at);
    let recalled_by = claim
        .properties
        .get("recalled_by")
        .cloned()
        .filter(|value| !value.is_empty())
        .unwrap_or(recalled_by);
    release.properties.insert("recalled_at".into(), recalled_at);
    release.properties.insert("recalled_by".into(), recalled_by);
    match fence {
        None => {
            ctx.put(release).await?;
        }
        Some((namespace, key, token)) => {
            ctx.guarded_update(release, namespace, key, token).await?;
        }
    }
    Ok(())
}

/// Mark a published release recalled. Lookup and planning fail closed afterwards.
/// Removal covers the fleet; use [`recall_with_scope`] to name environments.
pub async fn recall(
    ctx: &mut Ctx,
    actor: &AuthenticatedRequestContext,
    spec: &str,
) -> Result<String> {
    recall_with_scope(ctx, actor, spec, &[]).await
}

/// Recall `spec` and limit removal to `environments`. An empty list covers
/// the fleet, as [`recall`] does. Lookup and planning onto the release stay
/// fail-closed everywhere.
pub async fn recall_with_scope(
    ctx: &mut Ctx,
    actor: &AuthenticatedRequestContext,
    spec: &str,
    environments: &[String],
) -> Result<String> {
    actor
        .require_delivery_capability(DeliveryCapability::Management)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let extra = if environments.is_empty() {
        Vec::new()
    } else {
        let scope = require_named_environments(ctx, environments).await?;
        vec![("removal_scope".into(), scope.join(","))]
    };
    let release = release_for_spec(ctx, spec).await?;
    if release
        .properties
        .get("recalled_at")
        .is_some_and(|value| !value.is_empty())
    {
        return Ok(format!("release {spec} is already recalled"));
    }
    persist_recall_claim_with_fence(ctx, actor, &release.id, None, &extra).await?;
    announce_recall(ctx, &release, spec).await;
    Ok(format!("recalled {spec}"))
}

/// Append environments to a recall's removal scope, or switch it to fleet-wide.
/// The scope never narrows. A retry of the same write is a no-op.
pub async fn widen_recall(
    ctx: &mut Ctx,
    actor: &AuthenticatedRequestContext,
    spec: &str,
    environments: &[String],
    fleet_wide: bool,
    reason: &str,
) -> Result<String> {
    actor
        .require_delivery_capability(DeliveryCapability::Management)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let reason = reason.trim();
    anyhow::ensure!(!reason.is_empty(), "widening a recall requires a reason");
    anyhow::ensure!(
        fleet_wide == environments.is_empty(),
        "widen names environments or switches to fleet-wide, not both"
    );
    let added = if fleet_wide {
        Vec::new()
    } else {
        require_named_environments(ctx, environments).await?
    };
    let release = release_for_spec(ctx, spec).await?;
    let claim_id = release_recall_id(&release.id);
    let Some(mut claim) = ctx
        .get(&claim_id)
        .await?
        .filter(|object| object.kind == KIND_RELEASE_RECALL)
    else {
        bail!("release {spec} has no recall claim to widen");
    };
    let Some(mut scope) = parse_removal_scope(&claim.properties) else {
        return Ok(format!("recall {spec} already covers the fleet"));
    };
    if !fleet_wide && added.iter().all(|name| scope.iter().any(|env| env == name)) {
        return Ok(format!(
            "recall {spec} already covers the named environments"
        ));
    }
    let mut widenings = parse_widenings(&claim.properties);
    widenings.push(RecallWidening {
        widened_at: crate::now_millis(),
        widened_by: actor.principal_id().to_string(),
        principal_kind: actor.principal_kind_name().to_string(),
        reason: reason.to_string(),
        environments: added.clone(),
        fleet_wide,
    });
    if fleet_wide {
        claim.properties.remove("removal_scope");
    } else {
        for name in &added {
            if !scope.iter().any(|env| env == name) {
                scope.push(name.clone());
            }
        }
        scope.sort();
        claim
            .properties
            .insert("removal_scope".into(), scope.join(","));
    }
    claim
        .properties
        .insert("widenings".into(), encode_widenings(&widenings)?);
    ctx.put(claim).await?;
    if fleet_wide {
        Ok(format!("widened recall of {spec} to the fleet"))
    } else {
        Ok(format!("widened recall of {spec} to {}", added.join(", ")))
    }
}

/// Environments the recall of `release_id` removes it from. `None`, for no
/// claim or a claim without `removal_scope`, covers the fleet.
async fn recall_removal_scope(ctx: &mut Ctx, release_id: &str) -> Result<Option<Vec<String>>> {
    Ok(ctx
        .get(&release_recall_id(release_id))
        .await?
        .filter(|object| object.kind == KIND_RELEASE_RECALL)
        .and_then(|claim| parse_removal_scope(&claim.properties)))
}

/// Whether this environment is in the recall's removal scope.
pub(crate) async fn recall_removal_covers(
    ctx: &mut Ctx,
    release_id: &str,
    environment: &str,
) -> Result<bool> {
    Ok(scope_covers(
        recall_removal_scope(ctx, release_id).await?.as_deref(),
        environment,
    ))
}

fn parse_removal_scope(properties: &HashMap<String, String>) -> Option<Vec<String>> {
    let raw = properties.get("removal_scope")?;
    let names: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect();
    if names.is_empty() { None } else { Some(names) }
}

fn scope_covers(scope: Option<&[String]>, environment: &str) -> bool {
    match scope {
        None => true,
        Some(names) => names.iter().any(|name| name == environment),
    }
}

async fn require_named_environments(ctx: &mut Ctx, names: &[String]) -> Result<Vec<String>> {
    let mut unique = names
        .iter()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>();
    unique.sort();
    unique.dedup();
    anyhow::ensure!(
        !unique.is_empty(),
        "recall removal scope requires at least one environment"
    );
    for name in &unique {
        validate_identifier("environment", name)?;
        let Some(object) = ctx.get(&env_id(name)).await? else {
            bail!("environment {name} is not registered");
        };
        anyhow::ensure!(
            object.kind == KIND_ENVIRONMENT,
            "{name} is {}, not {KIND_ENVIRONMENT}",
            object.kind
        );
    }
    Ok(unique)
}

fn parse_widenings(properties: &HashMap<String, String>) -> Vec<RecallWidening> {
    properties
        .get("widenings")
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default()
}

fn encode_widenings(events: &[RecallWidening]) -> Result<String> {
    serde_json::to_string(events).context("encoding recall widenings")
}

fn optional_claim_property(properties: &HashMap<String, String>, key: &str) -> Option<String> {
    properties
        .get(key)
        .cloned()
        .filter(|value| !value.is_empty())
}

/// Read the recorded recall for `spec`, including covering range and remaining
/// deployments. Unpublished or unrecalled releases fail closed.
pub async fn inspect_recall(ctx: &mut Ctx, spec: &str) -> Result<RecallView> {
    let release = release_for_spec(ctx, spec).await?;
    let claim = ctx
        .get(&release_recall_id(&release.id))
        .await?
        .filter(|object| object.kind == KIND_RELEASE_RECALL);
    let range = recall_range::covering_recall_range(ctx, &release.id).await?;
    if claim.is_none() && range.is_none() {
        bail!("release {spec} is not recalled");
    }
    let properties = claim.as_ref().map(|object| &object.properties);
    let claim_share = |key: &str| {
        properties
            .and_then(|properties| properties.get(key))
            .and_then(|value| value.parse::<f64>().ok())
    };
    let claim_count = |key: &str| {
        properties
            .and_then(|properties| properties.get(key))
            .and_then(|value| value.parse::<u32>().ok())
    };
    let current = recalled_holders(ctx, &release.id).await?;
    let deployed = release
        .id
        .strip_prefix("tenkai:release:")
        .unwrap_or(&release.id);
    let failing_instances = properties
        .and_then(|properties| properties.get("failing_instances"))
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let removal_scope = properties.and_then(parse_removal_scope);
    let scope = removal_scope.as_deref();
    let widenings = properties.map(parse_widenings).unwrap_or_default();
    let out_of_scope = current
        .iter()
        .filter(|(environment, _)| !scope_covers(scope, environment))
        .map(|(environment, _)| environment.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(|environment| RecallOutOfScopeHolder {
            environment,
            status: REMOVAL_NOT_IN_SCOPE.to_string(),
        })
        .collect();
    let in_scope: Vec<(String, String)> = current
        .into_iter()
        .filter(|(environment, _)| scope_covers(scope, environment))
        .collect();
    Ok(RecallView {
        release: spec.to_string(),
        recalled_at: properties
            .and_then(|properties| properties.get("recalled_at"))
            .and_then(|value| value.parse().ok()),
        recalled_by: properties
            .and_then(|properties| optional_claim_property(properties, "recalled_by")),
        principal_kind: properties
            .and_then(|properties| optional_claim_property(properties, "principal_kind")),
        reason: properties.and_then(|properties| optional_claim_property(properties, "reason")),
        policy_id: properties
            .and_then(|properties| optional_claim_property(properties, "policy_id")),
        policy_version: properties
            .and_then(|properties| optional_claim_property(properties, "policy_version")),
        failing_instances,
        range: range.as_ref().map(RecallRange::label),
        covers_future: range.as_ref().is_some_and(|range| range.before.is_none()),
        removal_environments: recall_environment_removal(
            properties.and_then(|properties| properties.get("holders")),
            &in_scope,
            scope,
        ),
        removal_progress: in_scope
            .into_iter()
            .map(|(environment, instance)| RecallRemovalProgress {
                environment,
                instance,
                deployed: deployed.to_string(),
                remaining: true,
            })
            .collect(),
        removal_scope,
        widenings,
        out_of_scope,
        healthy_share: claim_share("healthy_share"),
        failing_share: claim_share("failing_share"),
        failing_max_share: claim_share("failing_max_share"),
        failing_max_instances: claim_count("failing_max_instances"),
        failing_instance_count: claim_count("failing_instance_count"),
    })
}

/// Per-environment done/total from the recall-time `holders` snapshot
/// (`env/instance,...`) and the instances still holding the release.
fn recall_environment_removal(
    holders: Option<&String>,
    current: &[(String, String)],
    scope: Option<&[String]>,
) -> Vec<RecallEnvironmentRemoval> {
    let mut instances = std::collections::BTreeMap::<&str, HashMap<&str, bool>>::new();
    for holder in holders.into_iter().flat_map(|value| value.split(',')) {
        if let Some((environment, instance)) = holder.split_once('/')
            && scope_covers(scope, environment)
        {
            instances
                .entry(environment)
                .or_default()
                .insert(instance, false);
        }
    }
    for (environment, instance) in current {
        if scope_covers(scope, environment) {
            instances
                .entry(environment)
                .or_default()
                .insert(instance, true);
        }
    }
    instances
        .into_iter()
        .map(|(environment, instances)| {
            let remaining = instances.values().filter(|remaining| **remaining).count();
            RecallEnvironmentRemoval {
                environment: environment.to_string(),
                done: (instances.len() - remaining) as u32,
                total: instances.len() as u32,
            }
        })
        .collect()
}

/// `(environment, instance)` pairs whose deployed release is `release_id`,
/// sorted.
async fn recalled_holders(ctx: &mut Ctx, release_id: &str) -> Result<Vec<(String, String)>> {
    let mut holders = Vec::new();
    for environment in ctx.list_kind(KIND_ENVIRONMENT).await? {
        if environment.kind != KIND_ENVIRONMENT {
            continue;
        }
        for (key, value) in &environment.properties {
            let Some(instance) = key.strip_prefix("deployed_release.") else {
                continue;
            };
            if value == release_id {
                holders.push((environment.name.clone(), instance.to_string()));
            }
        }
    }
    holders.sort();
    Ok(holders)
}

async fn announce_recall(ctx: &mut Ctx, release: &Object, spec: &str) {
    let Some(store) = ctx.operational_store() else {
        return;
    };
    let Some(product) = release
        .properties
        .get("product")
        .filter(|name| !name.is_empty())
        .cloned()
    else {
        return;
    };
    let mut endpoints = crate::owner::list_product_webhooks(ctx, &product)
        .await
        .unwrap_or_default();
    if let Ok(envs) = ctx.list_kind(KIND_ENVIRONMENT).await {
        for env in envs {
            let subscribed = crate::environment::list_subscriptions(ctx, &env)
                .await
                .ok()
                .is_some_and(|subs| subs.iter().any(|sub| sub.product == product));
            if !subscribed {
                continue;
            }
            let env_hooks = crate::deploy_webhook::configured_endpoints(&env);
            endpoints = crate::owner::union_endpoints(endpoints, env_hooks);
        }
    }
    if endpoints.is_empty() && crate::smtp_digest::installed().is_empty() {
        return;
    }
    crate::operational_events::announce(
        store.as_ref(),
        &endpoints,
        &crate::operational_events::Transition {
            event: crate::deploy_webhook::OperationalEvent::ReleaseRecalled,
            scope: crate::operational_events::HOST_SCOPE,
            resource: spec,
            code: "recalled",
            key: &release.id,
        },
        crate::now_millis(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;

    #[test]
    fn publication_fails_closed_without_signature_configuration() {
        let error =
            verify_publication(&PublishOptions::default(), &"a".repeat(64), &"b".repeat(64))
                .unwrap_err();
        assert!(error.to_string().contains("requires --signature"));
    }

    #[test]
    fn unsigned_development_policy_must_be_explicit() {
        let options = PublishOptions {
            allow_unsigned_development: true,
            ..Default::default()
        };
        let trust = verify_publication(&options, &"a".repeat(64), &"b".repeat(64)).unwrap();
        assert!(matches!(trust, PublicationTrust::UnsignedDevelopment));
        assert_eq!(
            trust.properties().unwrap().get("verification_status"),
            Some(&"unsigned-development".into())
        );
    }

    #[test]
    fn verified_publication_properties_retain_reverification_evidence() {
        let provenance = release_signing::Provenance {
            source_uri: "https://example.com/source".into(),
            revision: "abc123".into(),
            builder: "test-builder".into(),
            built_at_unix_ms: 1,
            materials: std::collections::BTreeMap::new(),
        };
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let mut envelope = release_signing::SignatureEnvelope {
            schema: release_signing::ENVELOPE_SCHEMA.into(),
            key_id: release_signing::key_id(&public_key),
            statement: release_signing::ReleaseStatement {
                manifest_digest: "2".repeat(64),
                artifact_digest: "3".repeat(64),
                provenance: provenance.clone(),
            },
            signature: base64::engine::general_purpose::STANDARD.encode([0_u8; 64]),
        };
        envelope.signature = base64::engine::general_purpose::STANDARD.encode(
            signing_key
                .sign(&envelope.signed_bytes().unwrap())
                .to_bytes(),
        );
        let trust = PublicationTrust::Verified(Box::new(VerifiedPublication {
            evidence: VerificationEvidence {
                signer_identity: "release@example.com".into(),
                signer_key_id: envelope.key_id.clone(),
                signer_public_key: base64::engine::general_purpose::STANDARD.encode(public_key),
                manifest_digest: envelope.statement.manifest_digest.clone(),
                artifact_digest: envelope.statement.artifact_digest.clone(),
                statement_digest: envelope.statement_digest().unwrap(),
                provenance,
            },
            envelope: envelope.clone(),
        }));
        let properties = trust.properties().unwrap();
        assert_eq!(
            properties.get("verification_status"),
            Some(&"verified".into())
        );
        assert_eq!(
            properties.get("signer_identity"),
            Some(&"release@example.com".into())
        );
        assert_eq!(
            serde_json::from_str::<release_signing::SignatureEnvelope>(
                properties.get("signature_envelope").unwrap()
            )
            .unwrap(),
            envelope
        );
        let release = object(
            "tenkai:release:api@1.0.0".into(),
            KIND_RELEASE,
            "api@1.0.0".into(),
            HashMap::from([
                ("product".into(), "api".into()),
                ("version".into(), "1.0.0".into()),
                ("digest".into(), "2".repeat(64)),
                ("artifact_digest".into(), "3".repeat(64)),
            ]),
        );
        let view = trust::verification_view(&release, &properties).unwrap();
        assert_eq!(view.status, "verified");
        assert_eq!(view.signer_identity.as_deref(), Some("release@example.com"));

        let mut substituted = release;
        substituted
            .properties
            .insert("product".into(), "other".into());
        assert!(validate_release_identity(&substituted, "api", "1.0.0").is_err());
    }

    fn test_provenance(now: i64) -> release_provenance::ProvenanceEnvelope {
        release_provenance::ProvenanceEnvelope {
            profile: release_provenance::GOVERNED_SUBJECT_PROFILE.into(),
            issuer: "sekai-chisei".into(),
            issuer_key_id: String::new(),
            subject: "candidate-1".into(),
            content_digest: format!("sha256:{}", "1".repeat(64)),
            decision: "allow".into(),
            receipt_schema: "chisei.governed-subject-receipt/v1".into(),
            receipt_digest: format!("sha256:{}", "2".repeat(64)),
            governed_references: vec![release_provenance::GovernedReference {
                kind: "operation".into(),
                id: "operation-1".into(),
                digest: format!("sha256:{}", "3".repeat(64)),
            }],
            observed_at_unix_ms: now,
            expires_at_unix_ms: now + 60_000,
            signature: base64::engine::general_purpose::STANDARD.encode([0_u8; 64]),
        }
    }

    #[tokio::test]
    async fn publication_persists_replays_and_conflicts_on_provenance() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-provenance-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let manifest_path = root.join("tenkai.toml");
        std::fs::write(
            &manifest_path,
            "[product]\nname = \"api\"\nversion = \"1.0.0\"\n\n[deploy]\ninstall = \"true\"\n",
        )
        .unwrap();
        let provenance_path = root.join("provenance.json");
        let provenance = test_provenance(crate::now_millis());
        let mut provenance = provenance;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]);
        provenance.issuer_key_id = release_signing::key_id(&signing_key.verifying_key().to_bytes());
        provenance.content_digest = release_provenance::release_content_digest(
            &manifest::digest(&std::fs::read_to_string(&manifest_path).unwrap()),
            &manifest::artifact_digest(
                &root,
                &manifest::load(&manifest_path)
                    .unwrap()
                    .manifest
                    .immutable_inputs(),
            )
            .unwrap(),
        )
        .unwrap();
        provenance.signature = base64::engine::general_purpose::STANDARD.encode(
            signing_key
                .sign(&provenance.signed_bytes().unwrap())
                .to_bytes(),
        );
        std::fs::write(
            &provenance_path,
            serde_json::to_vec_pretty(&provenance).unwrap(),
        )
        .unwrap();
        let roots_path = root.join("provenance-trust.toml");
        let roots = release_signing::TrustRoots {
            version: release_signing::TRUST_ROOT_VERSION,
            signers: vec![release_signing::TrustedSigner {
                key_id: provenance.issuer_key_id.clone(),
                identity: provenance.issuer.clone(),
                public_key: base64::engine::general_purpose::STANDARD
                    .encode(signing_key.verifying_key().to_bytes()),
                not_before: None,
                not_after: None,
                ..Default::default()
            }],
        };
        std::fs::write(&roots_path, toml::to_string(&roots).unwrap()).unwrap();

        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let options = PublishOptions {
            allow_unsigned_development: true,
            provenance: vec![provenance_path.clone()],
            provenance_trust_roots: Some(roots_path),
            ..Default::default()
        };
        let first = publish_with_result(&mut ctx, &manifest_path, &options)
            .await
            .unwrap();
        assert_eq!(first.provenance_digests, vec![provenance.digest().unwrap()]);
        let replay = publish_with_result(&mut ctx, &manifest_path, &options)
            .await
            .unwrap();
        assert!(replay.message.contains("already published"));

        let inspected = inspect_release(&mut ctx, "api@1.0.0").await.unwrap();
        assert_eq!(inspected.governance_provenance.len(), 1);
        assert_eq!(
            inspected.governance_provenance[0].envelope_digest,
            provenance.digest().unwrap()
        );

        let mut changed = provenance;
        changed.subject = "candidate-2".into();
        changed.signature = base64::engine::general_purpose::STANDARD.encode(
            signing_key
                .sign(&changed.signed_bytes().unwrap())
                .to_bytes(),
        );
        std::fs::write(
            &provenance_path,
            serde_json::to_vec_pretty(&changed).unwrap(),
        )
        .unwrap();
        let error = publish_with_result(&mut ctx, &manifest_path, &options)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("different immutable provenance"));

        let absent = PublishOptions {
            allow_unsigned_development: true,
            ..Default::default()
        };
        assert!(
            publish_with_result(&mut ctx, &manifest_path, &absent)
                .await
                .unwrap_err()
                .to_string()
                .contains("different immutable provenance")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn expired_provenance_is_allowed_only_for_existing_release_replay() {
        let envelope = test_provenance(1_000);
        assert!(
            validate_provenance_admission(std::slice::from_ref(&envelope), false, 100_000).is_err()
        );
        assert!(validate_provenance_admission(&[envelope], true, 100_000).is_ok());
    }

    #[tokio::test]
    async fn recall_fails_closed_on_lookup() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-recall-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("tenkai.toml"),
            r#"
[product]
name = "api"
version = "1.0.0"

[deploy]
install = "true"
"#,
        )
        .unwrap();
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let options = PublishOptions {
            allow_unsigned_development: true,
            ..Default::default()
        };
        publish(&mut ctx, &root.join("tenkai.toml"), &options)
            .await
            .unwrap();
        let actor = crate::auth_context::test_management_context("recall-test");
        assert!(
            recall(&mut ctx, &actor, "api@1.0.0")
                .await
                .unwrap()
                .contains("recalled")
        );
        let err = crate::catalog::EmbeddedCatalog::new(&mut ctx)
            .lookup_release("tenkai:release:api@1.0.0", "local")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("recalled"), "{err}");
        let claim = ctx
            .get(&release_recall_id("tenkai:release:api@1.0.0"))
            .await
            .unwrap()
            .expect("recall claim");
        assert_eq!(claim.kind, KIND_RELEASE_RECALL);
        assert_eq!(
            claim.properties.get("recalled_by").map(String::as_str),
            Some(actor.principal_id())
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn inspect_recall_names_claim_range_and_remaining_deployments() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-inspect-recall-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("tenkai.toml"),
            r#"
[product]
name = "api"
version = "1.0.0"

[deploy]
install = "true"
"#,
        )
        .unwrap();
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let options = PublishOptions {
            allow_unsigned_development: true,
            ..Default::default()
        };
        publish(&mut ctx, &root.join("tenkai.toml"), &options)
            .await
            .unwrap();
        let missing = inspect_recall(&mut ctx, "api@1.0.0")
            .await
            .unwrap_err()
            .to_string();
        assert!(missing.contains("is not recalled"), "{missing}");
        let actor = crate::auth_context::test_management_context("inspect-recall");
        persist_recall_claim_with_fence(
            &mut ctx,
            &actor,
            &release_id("api", "1.0.0"),
            None,
            &[
                (
                    "policy_id".into(),
                    "tenkai:channel-promotion-policy:api/stable:1".into(),
                ),
                ("policy_version".into(), "1".into()),
                ("reason".into(), "failing share 1.000".into()),
                ("failing_instances".into(), "lab (boom)".into()),
            ],
        )
        .await
        .unwrap();
        record_recall_range(&mut ctx, &actor, "api", "1.0.0", None, "open defect")
            .await
            .unwrap();
        crate::environment::env_add(&mut ctx, "lab", "lab")
            .await
            .unwrap();
        let mut environment = ctx.get(&env_id("lab")).await.unwrap().unwrap();
        environment
            .properties
            .insert("deployed_release.api".into(), release_id("api", "1.0.0"));
        ctx.put(environment).await.unwrap();
        let view = inspect_recall(&mut ctx, "api@1.0.0").await.unwrap();
        assert_eq!(view.recalled_by.as_deref(), Some(actor.principal_id()));
        assert_eq!(
            view.policy_id.as_deref(),
            Some("tenkai:channel-promotion-policy:api/stable:1")
        );
        assert_eq!(view.policy_version.as_deref(), Some("1"));
        assert_eq!(view.reason.as_deref(), Some("failing share 1.000"));
        assert_eq!(view.failing_instances, vec!["lab (boom)".to_string()]);
        assert_eq!(view.range.as_deref(), Some("api [1.0.0, ∞)"));
        assert!(view.covers_future, "{view:?}");
        assert_eq!(view.removal_progress.len(), 1, "{view:?}");
        assert_eq!(view.removal_progress[0].environment, "lab");
        assert!(view.removal_progress[0].remaining);
        // A claim recorded without shares or a holder snapshot (as before
        // typed measures) reads back without shares and counts current holders.
        assert_eq!(view.failing_share, None, "{view:?}");
        assert_eq!(
            view.removal_environments,
            vec![RecallEnvironmentRemoval {
                environment: "lab".into(),
                done: 0,
                total: 1,
            }]
        );
        assert_eq!(view.removal_scope, None, "{view:?}");
        assert!(view.widenings.is_empty(), "{view:?}");
        assert!(view.out_of_scope.is_empty(), "{view:?}");
        let ranges = list_recall_ranges(&mut ctx, "api").await.unwrap();
        assert_eq!(ranges.items.len(), 1);
        assert!(ranges.items[0].covers_future);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn scoped_recall_leaves_unlisted_holders_and_widen_appends() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-recall-scope-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("tenkai.toml"),
            r#"
[product]
name = "api"
version = "1.0.0"

[deploy]
install = "true"
"#,
        )
        .unwrap();
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        publish(
            &mut ctx,
            &root.join("tenkai.toml"),
            &PublishOptions {
                allow_unsigned_development: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        for env in ["stage", "prod"] {
            crate::environment::env_add(&mut ctx, env, env)
                .await
                .unwrap();
            let mut environment = ctx.get(&env_id(env)).await.unwrap().unwrap();
            environment
                .properties
                .insert("deployed_release.api".into(), release_id("api", "1.0.0"));
            ctx.put(environment).await.unwrap();
        }
        let actor = crate::auth_context::test_management_context("recall-scope");
        recall_with_scope(&mut ctx, &actor, "api@1.0.0", &["stage".into()])
            .await
            .unwrap();
        let view = inspect_recall(&mut ctx, "api@1.0.0").await.unwrap();
        assert_eq!(
            view.removal_scope.as_deref(),
            Some(["stage".to_string()].as_slice())
        );
        assert_eq!(
            view.removal_environments,
            vec![RecallEnvironmentRemoval {
                environment: "stage".into(),
                done: 0,
                total: 1,
            }]
        );
        assert_eq!(
            view.out_of_scope,
            vec![RecallOutOfScopeHolder {
                environment: "prod".into(),
                status: REMOVAL_NOT_IN_SCOPE.into(),
            }]
        );
        assert!(view.widenings.is_empty(), "{view:?}");
        let rid = release_id("api", "1.0.0");
        assert!(
            recall_removal_covers(&mut ctx, &rid, "stage")
                .await
                .unwrap()
        );
        assert!(!recall_removal_covers(&mut ctx, &rid, "prod").await.unwrap());

        let first = widen_recall(
            &mut ctx,
            &actor,
            "api@1.0.0",
            &["prod".into()],
            false,
            "roll off prod next",
        )
        .await
        .unwrap();
        assert!(first.contains("prod"), "{first}");
        let view = inspect_recall(&mut ctx, "api@1.0.0").await.unwrap();
        assert_eq!(
            view.removal_scope.as_deref(),
            Some(["prod".to_string(), "stage".to_string()].as_slice())
        );
        assert!(view.out_of_scope.is_empty(), "{view:?}");
        assert_eq!(view.widenings.len(), 1, "{view:?}");
        assert_eq!(view.widenings[0].reason, "roll off prod next");
        assert_eq!(view.widenings[0].environments, vec!["prod".to_string()]);
        assert!(!view.widenings[0].fleet_wide);

        let retry = widen_recall(
            &mut ctx,
            &actor,
            "api@1.0.0",
            &["prod".into()],
            false,
            "roll off prod next",
        )
        .await
        .unwrap();
        assert!(retry.contains("already covers"), "{retry}");
        let view = inspect_recall(&mut ctx, "api@1.0.0").await.unwrap();
        assert_eq!(view.widenings.len(), 1, "{view:?}");

        widen_recall(&mut ctx, &actor, "api@1.0.0", &[], true, "fleet")
            .await
            .unwrap();
        let view = inspect_recall(&mut ctx, "api@1.0.0").await.unwrap();
        assert_eq!(view.removal_scope, None, "{view:?}");
        assert!(view.widenings[1].fleet_wide, "{view:?}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn scoped_recall_plans_roll_off_only_in_scope_environments() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-recall-scope-plan-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        for version in ["1.0.0", "1.1.0"] {
            let product = root.join(format!("product-{version}"));
            std::fs::create_dir_all(&product).unwrap();
            std::fs::write(
                product.join("tenkai.toml"),
                format!(
                    r#"
[product]
name = "api"
version = "{version}"

[deploy]
install = "true"
"#
                ),
            )
            .unwrap();
            let keys = root.join("keys");
            let signature = root.join(format!("signature-{version}.json"));
            let trust = root.join("trust-roots.toml");
            crate::dev_sign::sign_release(&keys, &product.join("tenkai.toml"), &signature, &trust)
                .unwrap();
            publish(
                &mut ctx,
                &product.join("tenkai.toml"),
                &PublishOptions {
                    signature: Some(signature),
                    trust_roots: Some(trust),
                    state_dir: Some(root.join("state")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
        let actor = crate::auth_context::test_management_context("recall-scope-plan");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        for env in ["stage", "prod"] {
            crate::environment::env_add(&mut ctx, env, env)
                .await
                .unwrap();
            crate::environment::subscribe(&mut ctx, env, "api", "stable")
                .await
                .unwrap();
            let mut environment = ctx.get(&env_id(env)).await.unwrap().unwrap();
            environment
                .properties
                .insert("deployed.api".into(), "1.0.0".into());
            environment
                .properties
                .insert("deployed_release.api".into(), release_id("api", "1.0.0"));
            ctx.put(environment).await.unwrap();
        }
        crate::catalog::promote(&mut ctx, &actor, "api@1.1.0", "stable")
            .await
            .unwrap();
        recall_with_scope(&mut ctx, &actor, "api@1.0.0", &["stage".into()])
            .await
            .unwrap();
        let stage = crate::plan::create(&mut ctx, "stage").await.unwrap();
        assert!(
            stage
                .steps
                .iter()
                .any(|step| step.action == crate::plan::Action::Upgrade && step.to == "1.1.0"),
            "{stage:?}"
        );
        let prod = crate::plan::create(&mut ctx, "prod").await.unwrap();
        assert!(
            prod.steps
                .iter()
                .all(|step| step.to != "1.1.0" || step.from.as_deref() != Some("1.0.0")),
            "{prod:?}"
        );
        let rows = crate::environment::status(&mut ctx, "prod").await.unwrap();
        assert_eq!(
            rows.iter()
                .find(|row| row.product == "api")
                .and_then(|row| row.recall.as_deref()),
            Some(REMOVAL_NOT_IN_SCOPE),
            "{rows:?}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn recall_enqueues_release_recalled_on_the_host_outbox() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-recall-announce-{}-{}-{}",
            std::process::id(),
            crate::now_millis(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("tenkai.toml"),
            r#"
[product]
name = "api"
version = "1.0.0"

[deploy]
install = "true"
"#,
        )
        .unwrap();
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        publish(
            &mut ctx,
            &root.join("tenkai.toml"),
            &PublishOptions {
                allow_unsigned_development: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        crate::owner::set_product_webhook(
            &mut ctx,
            "api",
            crate::deploy_webhook::WebhookEndpoint {
                sources: Vec::new(),
                url: "https://hooks.example.test/product".into(),
                secret_env: "TENKAI_WEBHOOK_SECRET".into(),
                events: Vec::new(),
                operational: vec![crate::deploy_webhook::OperationalEvent::ReleaseRecalled],
                feedback: Vec::new(),
            },
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("recall-announce");
        assert!(
            recall(&mut ctx, &actor, "api@1.0.0")
                .await
                .unwrap()
                .contains("recalled")
        );
        let store = ctx.operational_store().unwrap();
        let host = crate::operational_events::deliveries(
            store.as_ref(),
            crate::operational_events::HOST_SCOPE,
            10,
        )
        .unwrap();
        assert!(
            host.iter().any(|row| row.event == "release.recalled"
                && row.url == "https://hooks.example.test/product"),
            "{host:?}"
        );
        let named_env = crate::operational_events::deliveries(store.as_ref(), "api", 10).unwrap();
        assert!(
            named_env.iter().all(|row| row.event != "release.recalled"),
            "{named_env:?}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn recall_claim_fails_closed_before_release_stamp() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-recall-claim-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("tenkai.toml"),
            r#"
[product]
name = "api"
version = "1.0.0"

[deploy]
install = "true"
"#,
        )
        .unwrap();
        let database = root.join("tenkai.db");
        let mut ctx = Ctx::embedded(&database).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let options = PublishOptions {
            allow_unsigned_development: true,
            ..Default::default()
        };
        publish(&mut ctx, &root.join("tenkai.toml"), &options)
            .await
            .unwrap();
        ctx.create_once(object(
            release_recall_id("tenkai:release:api@1.0.0"),
            KIND_RELEASE_RECALL,
            "recall tenkai:release:api@1.0.0".into(),
            HashMap::from([
                ("release_id".into(), "tenkai:release:api@1.0.0".into()),
                ("recalled_at".into(), "1".into()),
                ("recalled_by".into(), "operator".into()),
            ]),
        ))
        .await
        .unwrap();
        let err = crate::catalog::EmbeddedCatalog::new(&mut ctx)
            .lookup_release("tenkai:release:api@1.0.0", "local")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("recalled"), "{err}");
        let _ = std::fs::remove_dir_all(root);
    }

    fn sample_oci_ref(bytes: &[u8]) -> crate::oci_artifact::OciArtifactRef {
        use sha2::{Digest as _, Sha256};
        crate::oci_artifact::OciArtifactRef {
            registry: "ghcr.io".into(),
            repository: "edge/app".into(),
            digest: format!("sha256:{:x}", Sha256::digest(bytes)),
            media_type: "application/vnd.oci.image.layer.v1.tar".into(),
            sbom: None,
        }
    }

    fn write_oci_manifest(
        root: &Path,
        version: &str,
        artifact: &crate::oci_artifact::OciArtifactRef,
    ) {
        std::fs::write(
            root.join("tenkai.toml"),
            format!(
                r#"
[product]
name = "api"
version = "{version}"

[deploy]
install = "true"

[[artifacts]]
registry = "{}"
repository = "{}"
digest = "{}"
media_type = "{}"
{}"#,
                artifact.registry,
                artifact.repository,
                artifact.digest,
                artifact.media_type,
                artifact.sbom.as_ref().map_or(String::new(), |sbom| format!(
                    "sbom = {{ digest = \"{}\", media_type = \"{}\" }}\n",
                    sbom.digest, sbom.media_type
                ))
            ),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn publication_fails_closed_when_artifact_digest_is_unresolvable() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-oci-publish-unresolvable-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let artifact = sample_oci_ref(b"payload-a");
        write_oci_manifest(&root, "1.0.0", &artifact);
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let registry = std::sync::Arc::new(crate::oci_artifact::MemoryArtifactRegistry::new());
        let err = publish(
            &mut ctx,
            &root.join("tenkai.toml"),
            &PublishOptions {
                allow_unsigned_development: true,
                artifact_registry: Some(registry),
                ..Default::default()
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains(&artifact.digest), "{err}");
        assert!(err.contains("unresolvable"), "{err}");
        let _ = std::fs::remove_dir_all(root);
    }

    /// A release can declare an SBOM per artifact (#804): it is stored with
    /// the release, and changing only its digest changes the release identity.
    #[tokio::test]
    async fn publication_stores_a_declared_sbom_and_binds_it_into_the_identity() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-oci-publish-sbom-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let sbom = |byte: &str| crate::oci_artifact::SbomRef {
            digest: format!("sha256:{}", byte.repeat(32)),
            media_type: "application/spdx+json".into(),
        };
        let mut first = sample_oci_ref(b"payload-a");
        first.sbom = Some(sbom("aa"));
        let mut second = first.clone();
        second.sbom = Some(sbom("bb"));
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let registry = std::sync::Arc::new(crate::oci_artifact::MemoryArtifactRegistry::new());
        registry.put(&first, b"payload-a".to_vec()).unwrap();
        let mut digests = Vec::new();
        for (version, artifact) in [("1.0.0", &first), ("1.0.1", &second)] {
            write_oci_manifest(&root, version, artifact);
            publish(
                &mut ctx,
                &root.join("tenkai.toml"),
                &PublishOptions {
                    allow_unsigned_development: true,
                    artifact_registry: Some(registry.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let release = ctx.get(&release_id("api", version)).await.unwrap().unwrap();
            let stored: Vec<crate::oci_artifact::OciArtifactRef> =
                serde_json::from_str(&release.properties["oci_artifacts"]).unwrap();
            assert_eq!(stored, vec![artifact.clone()]);
            digests.push(release.properties["artifact_digest"].clone());
        }
        assert_ne!(digests[0], digests[1]);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn publication_binds_release_identity_to_declared_artifact_digest() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-oci-publish-identity-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let first = sample_oci_ref(b"payload-a");
        let second = sample_oci_ref(b"payload-b");
        write_oci_manifest(&root, "1.0.0", &first);
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let registry = std::sync::Arc::new(crate::oci_artifact::MemoryArtifactRegistry::new());
        registry.put(&first, b"payload-a".to_vec()).unwrap();
        registry.put(&second, b"payload-b".to_vec()).unwrap();
        publish(
            &mut ctx,
            &root.join("tenkai.toml"),
            &PublishOptions {
                allow_unsigned_development: true,
                artifact_registry: Some(registry.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let first_release = ctx.get(&release_id("api", "1.0.0")).await.unwrap().unwrap();
        let first_digest = first_release
            .properties
            .get("artifact_digest")
            .cloned()
            .unwrap();
        assert!(
            first_release
                .properties
                .get("oci_artifacts")
                .is_some_and(|value| value.contains(&first.digest)),
            "{first_release:?}"
        );
        write_oci_manifest(&root, "1.0.1", &second);
        publish(
            &mut ctx,
            &root.join("tenkai.toml"),
            &PublishOptions {
                allow_unsigned_development: true,
                artifact_registry: Some(registry),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let second_digest = ctx
            .get(&release_id("api", "1.0.1"))
            .await
            .unwrap()
            .unwrap()
            .properties
            .get("artifact_digest")
            .cloned()
            .unwrap();
        assert_ne!(first_digest, second_digest);
        let _ = std::fs::remove_dir_all(root);
    }

    /// #1062: planning asks the environment mirror for each digest. Absent
    /// there refuses the plan, naming digest and mirror; an environment the
    /// planner cannot reach records `unverifiable` and the plan stands.
    #[tokio::test]
    async fn planning_checks_artifact_digests_against_the_environment_mirror() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-oci-plan-availability-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let store = root.join("oci");
        std::fs::create_dir_all(&store).unwrap();
        let _store = crate::host_env::overlay::set([("TENKAI_OCI_STORE", Some(store.as_os_str()))]);
        let origin = sample_oci_ref(b"payload-a");
        write_oci_manifest(&root, "1.0.0", &origin);
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let publication = std::sync::Arc::new(crate::oci_artifact::MemoryArtifactRegistry::new());
        publication.put(&origin, b"payload-a".to_vec()).unwrap();
        publish(
            &mut ctx,
            &root.join("tenkai.toml"),
            &PublishOptions {
                allow_unsigned_development: true,
                artifact_registry: Some(publication),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("oci-artifacts");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        crate::plan::env_add(&mut ctx, "local", "fixture")
            .await
            .unwrap();
        crate::plan::subscribe(&mut ctx, "local", "api", "stable")
            .await
            .unwrap();
        crate::environment::set_artifact_mirror(&mut ctx, "local", "ghcr.io", "mirror.internal")
            .await
            .unwrap();

        let refused = crate::plan::create(&mut ctx, "local")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains(&origin.digest) && refused.contains("mirror.internal"),
            "{refused}"
        );

        let mirrored = crate::oci_artifact::OciArtifactRef {
            registry: "mirror.internal".into(),
            ..origin.clone()
        };
        crate::oci_artifact::FilesystemArtifactRegistry::new(store.clone())
            .put(&mirrored, b"payload-a".to_vec())
            .unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        let checked = |plan: &crate::plan::Plan| {
            plan.artifact_availability
                .iter()
                .map(|result| (result.digest.clone(), result.registry.clone(), result.state))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            checked(&plan),
            [(
                origin.digest.clone(),
                "mirror.internal".to_string(),
                crate::plan::ArtifactState::Available
            )]
        );

        std::fs::remove_dir_all(&store).unwrap();
        crate::connectivity::set_connectivity_class(
            &mut ctx,
            "local",
            crate::connectivity::ConnectivityClass::Isolated,
        )
        .await
        .unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert_eq!(
            checked(&plan),
            [(
                origin.digest.clone(),
                "mirror.internal".to_string(),
                crate::plan::ArtifactState::Unverifiable
            )]
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn apply_pulls_digest_bound_artifacts_from_the_environment_mirror_only() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-oci-apply-mirror-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let origin = sample_oci_ref(b"payload-a");
        write_oci_manifest(&root, "1.0.0", &origin);
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let registry = std::sync::Arc::new(crate::oci_artifact::MemoryArtifactRegistry::new());
        registry.put(&origin, b"payload-a".to_vec()).unwrap();
        publish(
            &mut ctx,
            &root.join("tenkai.toml"),
            &PublishOptions {
                allow_unsigned_development: true,
                artifact_registry: Some(registry.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("oci-artifacts");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        crate::plan::env_add(&mut ctx, "local", "fixture")
            .await
            .unwrap();
        crate::plan::subscribe(&mut ctx, "local", "api", "stable")
            .await
            .unwrap();
        let software = std::sync::Arc::new(crate::software_executor::FakeSoftwareExecutor::new());
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        let missing_mirror = crate::apply::execute_with_options(
            &mut ctx,
            &plan.id,
            crate::apply::ExecutionOptions {
                rollback_hold: true,
                skip_gates: false,
                emergency_reason: None,
                authorization: crate::apply::ExecutionAuthorization::LocalDevelopment {
                    reason: "oci artifact apply",
                },
                software_executors: crate::software_executor::SoftwareExecutors::with_default(
                    software.clone(),
                ),
                model_runtime_executor: None,
                worker_lifecycle: None,
                artifact_registry: Some(registry.clone()),
                delivery_adapter: None,
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            missing_mirror.contains("origin pull is refused"),
            "{missing_mirror}"
        );
        assert!(
            missing_mirror.contains(&origin.digest) || missing_mirror.contains("ghcr.io"),
            "{missing_mirror}"
        );

        crate::environment::set_artifact_mirror(&mut ctx, "local", "ghcr.io", "mirror.internal")
            .await
            .unwrap();
        let mirrored = crate::oci_artifact::OciArtifactRef {
            registry: "mirror.internal".into(),
            ..origin.clone()
        };
        let mirror_only = std::sync::Arc::new(crate::oci_artifact::MemoryArtifactRegistry::new());
        mirror_only.put(&mirrored, b"payload-a".to_vec()).unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        assert!(
            !plan.steps.is_empty(),
            "expected a deploy step after mirror configuration, got {plan:?}"
        );
        let outcomes = crate::apply::execute_with_options(
            &mut ctx,
            &plan.id,
            crate::apply::ExecutionOptions {
                rollback_hold: true,
                skip_gates: false,
                emergency_reason: None,
                authorization: crate::apply::ExecutionAuthorization::LocalDevelopment {
                    reason: "oci artifact apply",
                },
                software_executors: crate::software_executor::SoftwareExecutors::with_default(
                    software,
                ),
                model_runtime_executor: None,
                worker_lifecycle: None,
                artifact_registry: Some(mirror_only),
                delivery_adapter: None,
            },
        )
        .await
        .unwrap();
        assert!(
            outcomes.iter().all(|outcome| {
                matches!(
                    outcome.classified_status(),
                    Ok(crate::apply::StepOutcomeStatus::Succeeded)
                )
            }),
            "{outcomes:?}"
        );
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(
            env.properties.get("deployed.api").map(String::as_str),
            Some("1.0.0")
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn offline_bundle_layers_import_then_apply_without_origin() {
        use crate::offline_bundle::{BundleEnvelope, BundleStatement, import_artifact_layers};
        use crate::release_signing::{TrustRoots, TrustedSigner};
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use ed25519_dalek::SigningKey;
        use sha2::{Digest as _, Sha256};

        let root = std::env::temp_dir().join(format!(
            "tenkai-oci-offline-apply-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let origin_ref = sample_oci_ref(b"payload-a");
        write_oci_manifest(&root, "1.0.0", &origin_ref);
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let origin = std::sync::Arc::new(crate::oci_artifact::MemoryArtifactRegistry::new());
        origin.put(&origin_ref, b"payload-a".to_vec()).unwrap();
        publish(
            &mut ctx,
            &root.join("tenkai.toml"),
            &PublishOptions {
                allow_unsigned_development: true,
                artifact_registry: Some(origin.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let actor = crate::auth_context::test_management_context("oci-offline");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        crate::plan::env_add(&mut ctx, "local", "fixture")
            .await
            .unwrap();
        crate::plan::subscribe(&mut ctx, "local", "api", "stable")
            .await
            .unwrap();
        crate::environment::set_artifact_mirror(&mut ctx, "local", "ghcr.io", "mirror.internal")
            .await
            .unwrap();

        let exporter = SigningKey::from_bytes(&[11; 32]);
        let mut payloads = std::collections::BTreeMap::new();
        let plan_bytes = br#"{"plan":"offline-1"}"#.to_vec();
        let approval_bytes = br#"{"approval":"offline-1"}"#.to_vec();
        payloads.insert(
            "plans/offline-1.json".into(),
            ("application/json".into(), plan_bytes.clone()),
        );
        payloads.insert(
            "approvals/offline-1.json".into(),
            ("application/json".into(), approval_bytes.clone()),
        );
        payloads.insert(
            "releases/api@1.0.0/payload.bin".into(),
            ("application/octet-stream".into(), b"release".to_vec()),
        );
        crate::offline_bundle::insert_artifact_layers(
            &mut payloads,
            std::slice::from_ref(&origin_ref),
            origin.as_ref(),
        )
        .unwrap();
        let envelope = BundleEnvelope::create(
            BundleStatement {
                tenant_id: "tenant-1".into(),
                environment_id: "airgap-1".into(),
                plan_id: "offline-1".into(),
                plan_digest: format!("sha256:{:x}", Sha256::digest(&plan_bytes)),
                approval_digest: format!("sha256:{:x}", Sha256::digest(&approval_bytes)),
                release_ids: vec!["api@1.0.0".into()],
                exporter_identity: "exporter".into(),
                issued_at_unix_ms: 1_000,
                expires_at_unix_ms: 10_000,
                entries: Vec::new(),
            },
            payloads,
            &exporter,
        )
        .unwrap();
        let roots = TrustRoots {
            version: 1,
            signers: vec![TrustedSigner {
                key_id: crate::release_signing::key_id(&exporter.verifying_key().to_bytes()),
                identity: "exporter".into(),
                public_key: STANDARD.encode(exporter.verifying_key().to_bytes()),
                not_before: None,
                not_after: None,
                ..Default::default()
            }],
        };
        let verified = envelope
            .verify(&roots, "tenant-1", "airgap-1", 2_000)
            .unwrap();
        let mirror = std::sync::Arc::new(crate::oci_artifact::MemoryArtifactRegistry::new());
        let mut mirrors = std::collections::BTreeMap::new();
        mirrors.insert("ghcr.io".into(), "mirror.internal".into());
        import_artifact_layers(&verified, None, Some(mirror.as_ref()), &mirrors).unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        let software = std::sync::Arc::new(crate::software_executor::FakeSoftwareExecutor::new());
        let outcomes = crate::apply::execute_with_options(
            &mut ctx,
            &plan.id,
            crate::apply::ExecutionOptions {
                rollback_hold: true,
                skip_gates: false,
                emergency_reason: None,
                authorization: crate::apply::ExecutionAuthorization::LocalDevelopment {
                    reason: "offline artifact apply",
                },
                software_executors: crate::software_executor::SoftwareExecutors::with_default(
                    software,
                ),
                model_runtime_executor: None,
                worker_lifecycle: None,
                artifact_registry: Some(mirror),
                delivery_adapter: None,
            },
        )
        .await
        .unwrap();
        assert!(
            outcomes.iter().all(|outcome| {
                matches!(
                    outcome.classified_status(),
                    Ok(crate::apply::StepOutcomeStatus::Succeeded)
                )
            }),
            "{outcomes:?}"
        );
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(
            env.properties.get("deployed.api").map(String::as_str),
            Some("1.0.0")
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// Delta N-1 -> N carries only new layers, imports and applies offline;
    /// collection keeps N-1 (the previous deployment), so the rollback to it
    /// applies from the local store alone, and only unkept content goes (#635).
    #[tokio::test]
    async fn delta_bundle_applies_offline_and_rollback_survives_collection() {
        use crate::oci_artifact::{ArtifactRegistry as _, FilesystemArtifactRegistry};
        use crate::offline_bundle::{
            BundleEnvelope, BundleStatement, DELTA_BASE_SCHEMA, OfflineDeltaBase,
            import_artifact_layers, insert_artifact_layers, insert_artifact_layers_delta,
            preflight_delta_base,
        };
        use crate::release_signing::{TrustRoots, TrustedSigner};
        use base64::engine::general_purpose::STANDARD;
        use ed25519_dalek::SigningKey;

        let root = std::env::temp_dir().join(format!(
            "tenkai-offline-delta-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let (a, b, c, d) = (
            sample_oci_ref(b"shared-a"),
            sample_oci_ref(b"only-1.0-b"),
            sample_oci_ref(b"new-1.1-c"),
            sample_oci_ref(b"old-0.9-d"),
        );
        let origin = std::sync::Arc::new(crate::oci_artifact::MemoryArtifactRegistry::new());
        for (layer, bytes) in [
            (&a, &b"shared-a"[..]),
            (&b, b"only-1.0-b"),
            (&c, b"new-1.1-c"),
            (&d, b"old-0.9-d"),
        ] {
            origin.put(layer, bytes.to_vec()).unwrap();
        }
        let mut ctx = Ctx::embedded(root.join("tenkai.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        for (version, layers) in [
            ("0.9.0", vec![&d]),
            ("1.0.0", vec![&a, &b]),
            ("1.1.0", vec![&a, &c]),
        ] {
            let dir = root.join(version);
            std::fs::create_dir_all(&dir).unwrap();
            let artifacts: String = layers
                .iter()
                .map(|layer| {
                    format!(
                        "\n[[artifacts]]\nregistry = \"{}\"\nrepository = \"{}\"\ndigest = \"{}\"\nmedia_type = \"{}\"\n",
                        layer.registry, layer.repository, layer.digest, layer.media_type
                    )
                })
                .collect();
            std::fs::write(
                dir.join("tenkai.toml"),
                format!(
                    "[product]\nname = \"api\"\nversion = \"{version}\"\n\n[deploy]\ninstall = \"true\"\n{artifacts}"
                ),
            )
            .unwrap();
            publish(
                &mut ctx,
                &dir.join("tenkai.toml"),
                &PublishOptions {
                    allow_unsigned_development: true,
                    artifact_registry: Some(origin.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
        let actor = crate::auth_context::test_management_context("offline-delta");
        crate::catalog::promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        crate::plan::env_add(&mut ctx, "local", "fixture")
            .await
            .unwrap();
        crate::plan::subscribe(&mut ctx, "local", "api", "stable")
            .await
            .unwrap();
        crate::environment::set_artifact_mirror(&mut ctx, "local", "ghcr.io", "mirror.internal")
            .await
            .unwrap();
        let mut mirrors = std::collections::BTreeMap::new();
        mirrors.insert("ghcr.io".to_string(), "mirror.internal".to_string());
        let oci_root = root.join("oci");
        let store = std::sync::Arc::new(FilesystemArtifactRegistry::new(oci_root.clone()));
        let exporter = SigningKey::from_bytes(&[12; 32]);
        let roots = TrustRoots {
            version: 1,
            signers: vec![TrustedSigner {
                key_id: crate::release_signing::key_id(&exporter.verifying_key().to_bytes()),
                identity: "exporter".into(),
                public_key: STANDARD.encode(exporter.verifying_key().to_bytes()),
                not_before: None,
                not_after: None,
                ..Default::default()
            }],
        };
        let bundle = |mut payloads: std::collections::BTreeMap<String, (String, Vec<u8>)>| {
            use sha2::{Digest as _, Sha256};
            let (plan, approval) = (br#"{"plan":"offline-1"}"#, br#"{"approval":"offline-1"}"#);
            for (path, bytes) in [
                ("plans/offline-1.json", &plan[..]),
                ("approvals/offline-1.json", &approval[..]),
                ("releases/api@1.1.0/payload.bin", b"release"),
            ] {
                payloads.insert(path.into(), ("application/json".into(), bytes.to_vec()));
            }
            BundleEnvelope::create(
                BundleStatement {
                    tenant_id: "tenant-1".into(),
                    environment_id: "airgap-1".into(),
                    plan_id: "offline-1".into(),
                    plan_digest: format!("sha256:{:x}", Sha256::digest(plan)),
                    approval_digest: format!("sha256:{:x}", Sha256::digest(approval)),
                    release_ids: vec!["api@1.1.0".into()],
                    exporter_identity: "exporter".into(),
                    issued_at_unix_ms: 1_000,
                    expires_at_unix_ms: 10_000,
                    entries: Vec::new(),
                },
                payloads,
                &exporter,
            )
            .unwrap()
            .verify(&roots, "tenant-1", "airgap-1", 2_000)
            .unwrap()
        };
        let apply = async |ctx: &mut Ctx, plan_id: &str| {
            let outcomes = crate::apply::execute_with_options(
                ctx,
                plan_id,
                crate::apply::ExecutionOptions {
                    rollback_hold: true,
                    skip_gates: false,
                    emergency_reason: None,
                    authorization: crate::apply::ExecutionAuthorization::LocalDevelopment {
                        reason: "offline delta apply",
                    },
                    software_executors: crate::software_executor::SoftwareExecutors::with_default(
                        std::sync::Arc::new(crate::software_executor::FakeSoftwareExecutor::new()),
                    ),
                    model_runtime_executor: None,
                    worker_lifecycle: None,
                    artifact_registry: Some(store.clone()),
                    delivery_adapter: None,
                },
            )
            .await
            .unwrap();
            assert!(
                outcomes.iter().all(|outcome| matches!(
                    outcome.classified_status(),
                    Ok(crate::apply::StepOutcomeStatus::Succeeded)
                )),
                "{outcomes:?}"
            );
        };

        // N-1 arrives as a full bundle; content of an older release is held too.
        let mut full = std::collections::BTreeMap::new();
        insert_artifact_layers(&mut full, &[a.clone(), b.clone()], origin.as_ref()).unwrap();
        import_artifact_layers(&bundle(full), None, Some(store.as_ref()), &mirrors).unwrap();
        let old = crate::oci_artifact::pull_reference(&d, &mirrors).unwrap();
        store.store(&old, b"old-0.9-d".to_vec()).unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        apply(&mut ctx, &plan.id).await;

        // N arrives as a delta that carries only the layer N-1 lacks.
        let base = OfflineDeltaBase {
            schema: DELTA_BASE_SCHEMA.into(),
            base_release: "api@1.0.0".into(),
            layers: vec![a.digest.clone()],
            weights: Vec::new(),
        };
        let mut delta = std::collections::BTreeMap::new();
        insert_artifact_layers_delta(
            &mut delta,
            &[a.clone(), c.clone()],
            origin.as_ref(),
            None,
            &base,
        )
        .unwrap();
        assert!(!delta.contains_key(&a.layer_entry_path().unwrap()));
        assert!(delta.contains_key(&c.layer_entry_path().unwrap()));
        let delta = bundle(delta);

        // Against a site without the base, the delta is refused, naming it.
        let empty = FilesystemArtifactRegistry::new(root.join("empty-oci"));
        let refused = preflight_delta_base(&delta, Some(&empty), &mirrors, None)
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("api@1.0.0") && refused.contains(&a.digest),
            "{refused}"
        );

        preflight_delta_base(&delta, Some(store.as_ref()), &mirrors, None).unwrap();
        let imported =
            import_artifact_layers(&delta, None, Some(store.as_ref()), &mirrors).unwrap();
        assert_eq!(
            imported
                .iter()
                .map(|layer| &layer.digest)
                .collect::<Vec<_>>(),
            vec![&c.digest]
        );
        crate::catalog::promote(&mut ctx, &actor, "api@1.1.0", "stable")
            .await
            .unwrap();
        let plan = crate::plan::create(&mut ctx, "local").await.unwrap();
        apply(&mut ctx, &plan.id).await;

        // N is deployed and N-1 is the previous deployment: only 0.9.0 goes.
        let dry = crate::content_inventory::collect(&mut ctx, Some(&oci_root), None, false)
            .await
            .unwrap();
        assert_eq!(
            dry.collected
                .iter()
                .map(|item| &item.digest)
                .collect::<Vec<_>>(),
            vec![&d.digest]
        );
        assert!(
            store.stored(&old).unwrap().is_some(),
            "a dry run removed content"
        );
        let collected = crate::content_inventory::collect(&mut ctx, Some(&oci_root), None, true)
            .await
            .unwrap();
        assert!(
            collected
                .kept
                .iter()
                .any(|kept| kept.ends_with("api@1.0.0 previous local")),
            "{:?}",
            collected.kept
        );
        assert!(store.stored(&old).unwrap().is_none());

        // Roll back to N-1 with no media and no origin: only the local store.
        let step = crate::plan::rollback_step(&mut ctx, "local", "api")
            .await
            .unwrap();
        let rollback = crate::plan::create_from_steps(&mut ctx, "local", vec![step])
            .await
            .unwrap();
        apply(&mut ctx, &rollback.id).await;
        let env = crate::environment::environment(&mut ctx, "local")
            .await
            .unwrap();
        assert_eq!(
            env.properties.get("deployed.api").map(String::as_str),
            Some("1.0.0")
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// Clearing one channel head (#1174) leaves other channels, the release,
    /// a delivery hold, and the health-gate overlay; a stale `expected_head`
    /// is refused; a repeat is a no-op; the emptied channel takes a promote.
    #[tokio::test]
    async fn remove_channel_head_clears_one_head_and_keeps_the_rest() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-catalog-remove-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut ctx = Ctx::embedded(root.join("state.db")).unwrap();
        crate::ontology::register(&mut ctx).await.unwrap();
        let options = PublishOptions {
            allow_unsigned_development: true,
            ..Default::default()
        };
        for version in ["1.0.0", "1.1.0"] {
            std::fs::write(
                root.join("tenkai.toml"),
                format!(
                    "[product]\nname = \"api\"\nversion = \"{version}\"\n\n[deploy]\ninstall = \"true\"\n"
                ),
            )
            .unwrap();
            publish(&mut ctx, &root.join("tenkai.toml"), &options)
                .await
                .unwrap();
        }
        let actor = crate::auth_context::test_management_context("channel-remove");
        promote(&mut ctx, &actor, "api@1.0.0", "stable")
            .await
            .unwrap();
        promote(&mut ctx, &actor, "api@1.0.0", "beta")
            .await
            .unwrap();
        let overlay = crate::health_gate::HealthGateSpec {
            slo: vec![crate::manifest::SloGate {
                name: "error_rate".into(),
                query: "error_rate".into(),
                op: crate::manifest::SloComparator::Lte,
                threshold: 0.01,
            }],
            bake_window_seconds: 5,
            on_fail: Some(crate::manifest::GateFailPolicy::Halt),
        };
        crate::health_gate::set_channel_health_gates(&mut ctx, "api", "stable", &overlay)
            .await
            .unwrap();
        let scope = crate::delivery_hold::HoldScope::channel("api", "stable");
        let hold = crate::delivery_hold::set(&mut ctx, &scope, "pause", "carol")
            .await
            .unwrap();

        let denied = remove_channel_head(&mut ctx, &actor, "api", "stable", Some("api@1.1.0"))
            .await
            .unwrap_err()
            .to_string();
        assert!(denied.contains("refusing to remove"), "{denied}");

        let removed = remove_channel_head(&mut ctx, &actor, "api", "stable", Some("api@1.0.0"))
            .await
            .unwrap();
        assert_eq!(removed.as_deref(), Some("api@1.0.0"));
        let repeat = remove_channel_head(&mut ctx, &actor, "api", "stable", Some("api@1.0.0"))
            .await
            .unwrap();
        assert_eq!(repeat, None);

        let channels = list_channels(&mut ctx).await.unwrap();
        let stable = channels
            .iter()
            .find(|channel| channel.name == "stable")
            .expect("stable stays listed");
        assert!(stable.head.is_empty(), "{stable:?}");
        assert_eq!(stable.hold.as_ref(), Some(&hold));
        let beta = channels
            .iter()
            .find(|channel| channel.name == "beta")
            .expect("beta");
        assert_eq!(beta.head, crate::ontology::release_id("api", "1.0.0"));
        let stored = ctx
            .get(&channel_id("api", "stable"))
            .await
            .unwrap()
            .expect("channel object stays");
        assert!(
            stored
                .properties
                .contains_key(crate::health_gate::CHANNEL_HEALTH_GATES_PROPERTY),
            "{stored:?}"
        );
        assert!(
            ctx.get(&release_id("api", "1.0.0"))
                .await
                .unwrap()
                .is_some(),
            "release stays published"
        );

        promote(&mut ctx, &actor, "api@1.1.0", "stable")
            .await
            .unwrap();
        let channels = list_channels(&mut ctx).await.unwrap();
        let stable = channels
            .iter()
            .find(|channel| channel.name == "stable")
            .unwrap();
        assert_eq!(stable.head, crate::ontology::release_id("api", "1.1.0"));
        let _ = std::fs::remove_dir_all(root);
    }
}
