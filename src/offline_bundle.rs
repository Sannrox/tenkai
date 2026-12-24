//! Self-verifying delivery bundles and signed receipts for disconnected runtimes.
//!
//! The JSON envelope is the transport archive. Integrity and signatures bind a
//! canonical binary statement, so JSON field order never affects identity.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::oci_artifact::{self, ArtifactRegistry, OciArtifactRef};
use crate::release_signing::TrustRoots;
use crate::runtime_delivery::{RuntimeCompletion, RuntimeStepReceipt};

pub const BUNDLE_SCHEMA: &str = "tenkai.offline-bundle.v1";
pub const RECEIPT_SCHEMA: &str = "tenkai.offline-receipt.v1";
pub const LAYER_INSTRUCTION_SCHEMA: &str = "tenkai.offline-artifact-layers.v1";
pub const LAYER_INSTRUCTION_PATH: &str = "oci-layers/mirrors.json";
pub const LAYER_INSTRUCTION_MEDIA: &str = "application/vnd.tenkai.offline-artifact-layers.v1+json";
/// Signed index of image blobs too large for an archive entry, carried in
/// the companion chunk store (#684). A layer instruction whose path is this
/// entry names such a blob; an older Tenkai refuses it, since the path is
/// not the blob's own entry.
pub const IMAGE_CHUNKS_PATH: &str = "chunks/images.json";
pub const IMAGE_CHUNKS_SCHEMA: &str = "tenkai.offline-image-chunks.v1";
pub const IMAGE_CHUNKS_MEDIA: &str = "application/vnd.tenkai.offline-image-chunks.v1+json";
/// Signed list of the content a delta bundle relies on but does not carry,
/// because its named base release brought it (#635). A layer instruction
/// whose path is this entry names such a layer; an older Tenkai refuses
/// it, since the path is not the layer's own entry.
pub const DELTA_BASE_PATH: &str = "delta/base.json";
pub const DELTA_BASE_SCHEMA: &str = "tenkai.offline-delta-base.v1";
pub const DELTA_BASE_MEDIA: &str = "application/vnd.tenkai.offline-delta-base.v1+json";
pub const STACK_MANIFEST_SCHEMA: &str = "tenkai.offline-stack.v1";
pub const STACK_MANIFEST_PATH: &str = "stack/manifest.json";
pub const STACK_MANIFEST_MEDIA: &str = "application/vnd.tenkai.offline-stack.v1+json";
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 1024;

const BUNDLE_DOMAIN: &[u8] = b"TENKAI-OFFLINE-BUNDLE-V1\0";
const RECEIPT_DOMAIN: &[u8] = b"TENKAI-OFFLINE-RECEIPT-V1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleEnvelope {
    pub schema: String,
    pub key_id: String,
    pub statement: BundleStatement,
    pub entries: Vec<BundleEntry>,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleStatement {
    pub tenant_id: String,
    pub environment_id: String,
    pub plan_id: String,
    pub plan_digest: String,
    pub approval_digest: String,
    pub release_ids: Vec<String>,
    pub exporter_identity: String,
    pub issued_at_unix_ms: i64,
    pub expires_at_unix_ms: i64,
    pub entries: Vec<EntryDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryDescriptor {
    pub path: String,
    pub media_type: String,
    pub digest: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleEntry {
    pub path: String,
    pub content_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptEnvelope {
    pub schema: String,
    pub key_id: String,
    pub statement: ReceiptStatement,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptStatement {
    pub bundle_digest: String,
    pub tenant_id: String,
    pub environment_id: String,
    pub runtime_id: String,
    pub plan_id: String,
    pub plan_digest: String,
    pub generation: u64,
    pub succeeded: bool,
    pub detail: String,
    pub completed_at_unix_ms: i64,
    pub receipts: Vec<OfflineStepReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineStepReceipt {
    pub receipt_id: String,
    pub step_id: String,
    pub attempt: u32,
    pub succeeded: bool,
    pub result_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundle {
    digest: String,
    signer_identity: String,
    statement: BundleStatement,
    entries: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReceipt {
    signer_identity: String,
    statement: ReceiptStatement,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptTrustScope {
    pub tenant_id: String,
    pub environment_id: String,
    pub runtime_id: String,
    pub key_id: String,
}

fn validate_text(name: &str, value: &str, max: usize) -> Result<()> {
    if value.is_empty()
        || value != value.trim()
        || value.len() > max
        || value.contains('\0')
        || value.chars().any(char::is_control)
    {
        bail!("{name} is empty, non-canonical, contains control characters, or is too long");
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<()> {
    validate_text("bundle entry path", path, 512)?;
    let candidate = Path::new(path);
    if candidate.is_absolute()
        || path.contains('\\')
        || candidate
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        bail!("bundle entry path {path:?} is not a canonical relative path");
    }
    Ok(())
}

fn signing_key_id(key: &SigningKey) -> String {
    crate::signature_verification::key_id(&key.verifying_key().to_bytes())
}

impl BundleStatement {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut output = BUNDLE_DOMAIN.to_vec();
        for value in [
            self.tenant_id.as_bytes(),
            self.environment_id.as_bytes(),
            self.plan_id.as_bytes(),
            self.plan_digest.as_bytes(),
            self.approval_digest.as_bytes(),
            self.exporter_identity.as_bytes(),
        ] {
            crate::signature_verification::push_len_prefixed(&mut output, value);
        }
        output.extend_from_slice(&self.issued_at_unix_ms.to_be_bytes());
        output.extend_from_slice(&self.expires_at_unix_ms.to_be_bytes());
        output.extend_from_slice(&(self.release_ids.len() as u64).to_be_bytes());
        for release in &self.release_ids {
            crate::signature_verification::push_len_prefixed(&mut output, release.as_bytes());
        }
        output.extend_from_slice(&(self.entries.len() as u64).to_be_bytes());
        for entry in &self.entries {
            for value in [
                entry.path.as_bytes(),
                entry.media_type.as_bytes(),
                entry.digest.as_bytes(),
            ] {
                crate::signature_verification::push_len_prefixed(&mut output, value);
            }
            output.extend_from_slice(&entry.size.to_be_bytes());
        }
        Ok(output)
    }

    fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("tenant identity", self.tenant_id.as_str()),
            ("environment identity", self.environment_id.as_str()),
            ("plan identity", self.plan_id.as_str()),
            ("exporter identity", self.exporter_identity.as_str()),
        ] {
            validate_text(name, value, 256)?;
        }
        crate::signature_verification::validate_prefixed_digest("plan digest", &self.plan_digest)?;
        crate::signature_verification::validate_prefixed_digest(
            "approval digest",
            &self.approval_digest,
        )?;
        if self.issued_at_unix_ms <= 0 || self.expires_at_unix_ms <= self.issued_at_unix_ms {
            bail!("bundle validity interval is invalid");
        }
        // Hosts-only archives (#1013) carry entries with an empty release set.
        if self.entries.is_empty() {
            bail!("bundle must contain entries");
        }
        if self.entries.len() > MAX_ENTRIES {
            bail!("bundle exceeds the {MAX_ENTRIES} entry limit");
        }
        let mut releases = BTreeSet::new();
        for release in &self.release_ids {
            validate_text("release identity", release, 256)?;
            if release.contains('/') || release.contains('\\') {
                bail!("release identity cannot contain path separators");
            }
            if !releases.insert(release) {
                bail!("bundle contains duplicate release identity {release}");
            }
        }
        let mut paths = BTreeSet::new();
        let mut previous = None;
        let mut total = 0_u64;
        for entry in &self.entries {
            validate_path(&entry.path)?;
            validate_text("entry media type", &entry.media_type, 128)?;
            crate::signature_verification::validate_prefixed_digest("entry digest", &entry.digest)?;
            if entry.size > MAX_ENTRY_BYTES {
                bail!("bundle entry {} exceeds the byte limit", entry.path);
            }
            total = total
                .checked_add(entry.size)
                .ok_or_else(|| anyhow::anyhow!("bundle size overflow"))?;
            if total > MAX_ARCHIVE_BYTES {
                bail!("bundle payloads exceed the archive byte limit");
            }
            if !paths.insert(&entry.path) {
                bail!("bundle contains duplicate entry path {}", entry.path);
            }
            if previous.is_some_and(|path: &str| path >= entry.path.as_str()) {
                bail!("bundle entry descriptors must be sorted by path");
            }
            previous = Some(&entry.path);
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String> {
        Ok(format!(
            "sha256:{:x}",
            Sha256::digest(self.canonical_bytes()?)
        ))
    }
}

impl BundleEnvelope {
    pub fn create(
        statement: BundleStatement,
        payloads: BTreeMap<String, (String, Vec<u8>)>,
        signing_key: &SigningKey,
    ) -> Result<Self> {
        Self::create_with(
            statement,
            payloads,
            &crate::signer::LabSigner::from_seed(signing_key.to_bytes()),
        )
    }

    /// Sign a bundle with any [`crate::signer::ContentSigner`].
    pub fn create_with(
        mut statement: BundleStatement,
        payloads: BTreeMap<String, (String, Vec<u8>)>,
        signer: &dyn crate::signer::ContentSigner,
    ) -> Result<Self> {
        statement.entries = payloads
            .iter()
            .map(|(path, (media_type, content))| EntryDescriptor {
                path: path.clone(),
                media_type: media_type.clone(),
                digest: format!("sha256:{:x}", Sha256::digest(content)),
                size: content.len() as u64,
            })
            .collect();
        let signature = signer.sign(&statement.canonical_bytes()?)?;
        Ok(Self {
            schema: BUNDLE_SCHEMA.into(),
            key_id: signer.key_id().to_string(),
            statement,
            entries: payloads
                .into_iter()
                .map(|(path, (_, content))| BundleEntry {
                    path,
                    content_base64: STANDARD.encode(content),
                })
                .collect(),
            signature: STANDARD.encode(signature),
        })
    }

    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&Self::read_archive(path)?)
    }

    /// The archive's bytes, refused above the encoded archive limit.
    pub fn read_archive(path: &Path) -> Result<Vec<u8>> {
        let size = std::fs::metadata(path)
            .with_context(|| format!("reading bundle metadata {}", path.display()))?
            .len();
        let encoded_limit = MAX_ARCHIVE_BYTES.saturating_mul(4) / 3 + 4 * 1024 * 1024;
        if size > encoded_limit {
            bail!("offline bundle exceeds the encoded archive byte limit");
        }
        std::fs::read(path).with_context(|| format!("reading offline bundle {}", path.display()))
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        serde_json::from_slice(raw).context("parsing offline bundle")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        crate::atomic_state::write_file(path, &serde_json::to_vec_pretty(self)?, None)
            .with_context(|| format!("atomically replacing offline bundle {}", path.display()))
    }

    pub fn verify(
        &self,
        roots: &TrustRoots,
        tenant_id: &str,
        environment_id: &str,
        now_unix_ms: i64,
    ) -> Result<VerifiedBundle> {
        if self.schema != BUNDLE_SCHEMA {
            bail!("unsupported offline bundle schema {}", self.schema);
        }
        if self.statement.tenant_id != tenant_id || self.statement.environment_id != environment_id
        {
            bail!("offline bundle is outside the configured tenant or environment scope");
        }
        if now_unix_ms < self.statement.issued_at_unix_ms
            || now_unix_ms >= self.statement.expires_at_unix_ms
        {
            bail!("offline bundle is outside its validity interval");
        }
        roots.validate(crate::signature_verification::TrustRootKind::Release)?;
        // The exporter must have been valid when it issued the bundle
        // (ADR 0042); the bundle's own expiry bounds freshness above.
        let signer =
            roots.resolve_signed_at(&self.key_id, self.statement.issued_at_unix_ms, now_unix_ms)?;
        if self.statement.exporter_identity != signer.identity {
            bail!("bundle exporter identity does not match its trusted signing identity");
        }
        crate::signature_verification::verify_strict(
            &signer.verifying_key,
            "offline bundle signature",
            &self.signature,
            &self.statement.canonical_bytes()?,
        )?;
        let expected = self
            .statement
            .entries
            .iter()
            .map(|entry| (entry.path.as_str(), entry))
            .collect::<BTreeMap<_, _>>();
        if self.entries.len() != expected.len() {
            bail!("offline bundle entry set does not match its signed index");
        }
        let mut entries = BTreeMap::new();
        for entry in &self.entries {
            validate_path(&entry.path)?;
            let descriptor = expected
                .get(entry.path.as_str())
                .with_context(|| format!("unsigned or unexpected bundle entry {}", entry.path))?;
            if entries.contains_key(&entry.path) {
                bail!("offline bundle contains duplicate entry {}", entry.path);
            }
            let content = STANDARD
                .decode(&entry.content_base64)
                .with_context(|| format!("decoding bundle entry {}", entry.path))?;
            if content.len() as u64 != descriptor.size
                || format!("sha256:{:x}", Sha256::digest(&content)) != descriptor.digest
            {
                bail!(
                    "bundle entry {} does not match its signed digest and size",
                    entry.path
                );
            }
            entries.insert(entry.path.clone(), content);
        }
        let plan_path = format!("plans/{}.json", self.statement.plan_id);
        let plan = entries
            .get(&plan_path)
            .with_context(|| format!("bundle is missing canonical plan entry {plan_path}"))?;
        if format!("sha256:{:x}", Sha256::digest(plan)) != self.statement.plan_digest {
            bail!("canonical plan entry does not match the signed plan digest");
        }
        let approval_path = format!("approvals/{}.json", self.statement.plan_id);
        let approval = entries.get(&approval_path).with_context(|| {
            format!("bundle is missing canonical approval entry {approval_path}")
        })?;
        if format!("sha256:{:x}", Sha256::digest(approval)) != self.statement.approval_digest {
            bail!("canonical approval entry does not match the signed approval digest");
        }
        for release in &self.statement.release_ids {
            let prefix = format!("releases/{release}/");
            if !entries.keys().any(|path| path.starts_with(&prefix)) {
                bail!("bundle is missing content for signed release identity {release}");
            }
        }
        Ok(VerifiedBundle {
            digest: self.statement.digest()?,
            signer_identity: signer.identity,
            statement: self.statement.clone(),
            entries,
        })
    }
}

impl VerifiedBundle {
    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn signer_identity(&self) -> &str {
        &self.signer_identity
    }

    pub fn statement(&self) -> &BundleStatement {
        &self.statement
    }

    pub fn entry(&self, path: &str) -> Option<&[u8]> {
        self.entries.get(path).map(Vec::as_slice)
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineArtifactLayerManifest {
    pub schema: String,
    pub layers: Vec<OfflineArtifactLayer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineArtifactLayer {
    pub path: String,
    pub registry: String,
    pub repository: String,
    pub digest: String,
    pub media_type: String,
}

/// Fetch digest-bound layers from a live registry and add signed bundle entries.
/// Identical digests share one payload entry.
pub fn insert_artifact_layers(
    payloads: &mut BTreeMap<String, (String, Vec<u8>)>,
    artifacts: &[OciArtifactRef],
    registry: &dyn ArtifactRegistry,
) -> Result<()> {
    insert_artifact_layers_chunked(payloads, artifacts, registry, None)
}

/// [`insert_artifact_layers`], with blobs larger than an archive entry may
/// hold written to the companion chunk store at `chunks = (dir, chunk size)`
/// and indexed in [`IMAGE_CHUNKS_PATH`] (#684). Without `chunks`, such a blob
/// fails the archive limit as before.
pub fn insert_artifact_layers_chunked(
    payloads: &mut BTreeMap<String, (String, Vec<u8>)>,
    artifacts: &[OciArtifactRef],
    registry: &dyn ArtifactRegistry,
    chunks: Option<(&Path, u64)>,
) -> Result<()> {
    insert_layers(payloads, artifacts, registry, chunks, None)
}

/// Content a delta bundle relies on but does not carry (#635): the layers
/// and model weights, by digest, that its base release brought to the site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineDeltaBase {
    pub schema: String,
    /// `<product>@<version>` of the release the site must already hold.
    pub base_release: String,
    pub layers: Vec<String>,
    pub weights: Vec<String>,
}

/// [`insert_artifact_layers_chunked`] for a delta bundle: layers `base`
/// lists are neither fetched nor carried, and their instructions point at
/// [`DELTA_BASE_PATH`], which is written from `base` with only the layers
/// an instruction names. `base` may be the base release's whole inventory. Weights `base` lists
/// are the caller's to leave out of the chunk store.
pub fn insert_artifact_layers_delta(
    payloads: &mut BTreeMap<String, (String, Vec<u8>)>,
    artifacts: &[OciArtifactRef],
    registry: &dyn ArtifactRegistry,
    chunks: Option<(&Path, u64)>,
    base: &OfflineDeltaBase,
) -> Result<()> {
    if base.schema != DELTA_BASE_SCHEMA {
        bail!("unsupported offline delta base schema {}", base.schema);
    }
    base_release_parts(&base.base_release)?;
    insert_layers(payloads, artifacts, registry, chunks, Some(base))?;
    // Only the base layers an instruction names are listed; blobs behind a
    // reused base manifest are verified through it at import.
    let named: BTreeSet<String> = match payloads.get(LAYER_INSTRUCTION_PATH) {
        Some((_, raw)) => serde_json::from_slice::<OfflineArtifactLayerManifest>(raw)?
            .layers
            .into_iter()
            .filter(|layer| layer.path == DELTA_BASE_PATH)
            .map(|layer| layer.digest)
            .collect(),
        None => BTreeSet::new(),
    };
    let listed = OfflineDeltaBase {
        layers: named.into_iter().collect(),
        ..base.clone()
    };
    payloads.insert(
        DELTA_BASE_PATH.into(),
        (DELTA_BASE_MEDIA.into(), serde_json::to_vec(&listed)?),
    );
    Ok(())
}

fn insert_layers(
    payloads: &mut BTreeMap<String, (String, Vec<u8>)>,
    artifacts: &[OciArtifactRef],
    registry: &dyn ArtifactRegistry,
    chunks: Option<(&Path, u64)>,
    base: Option<&OfflineDeltaBase>,
) -> Result<()> {
    if artifacts.is_empty() {
        return Ok(());
    }
    let in_base = |digest: &str| base.is_some_and(|base| base.layers.iter().any(|d| d == digest));
    let mut chunked: Vec<crate::offline_chunk_store::OfflineChunkArtifact> = Vec::new();
    oci_artifact::validate_all(artifacts)?;
    // An image manifest travels with the blobs it references (#627).
    let artifacts = &oci_artifact::image_closure_except(artifacts, registry, |artifact| {
        in_base(&artifact.digest)
    })?;
    let mut layers = Vec::with_capacity(artifacts.len());
    let mut seen_paths = BTreeSet::new();
    for artifact in artifacts {
        if in_base(&artifact.digest) {
            artifact.validate()?;
            layers.push(OfflineArtifactLayer {
                path: DELTA_BASE_PATH.into(),
                registry: artifact.registry.clone(),
                repository: artifact.repository.clone(),
                digest: artifact.digest.clone(),
                media_type: artifact.media_type.clone(),
            });
            continue;
        }
        let path = artifact.layer_entry_path()?;
        if seen_paths.insert(path.clone()) {
            // One streamed read per blob (#851): a layer over the entry
            // limit goes straight into the chunk store, hashed on the way,
            // and only entries the archive holds are buffered.
            let unresolvable = format!(
                "artifact digest {} is unresolvable for offline export at {}/{}",
                artifact.digest, artifact.registry, artifact.repository
            );
            let (size, mut reader) = registry
                .open(artifact)
                .context(unresolvable.clone())?
                .ok_or_else(|| anyhow::anyhow!(unresolvable))?;
            match chunks {
                Some((dir, chunk_size)) if size > MAX_ENTRY_BYTES => {
                    let exported = crate::offline_chunk_store::export_chunks(
                        &mut reader,
                        size,
                        &artifact.media_type,
                        dir,
                        chunk_size,
                    )?;
                    if exported.digest != artifact.digest {
                        bail!(
                            "artifact digest {} does not match fetched bytes {}",
                            artifact.digest,
                            exported.digest
                        );
                    }
                    chunked.push(exported);
                }
                _ => {
                    let mut bytes = Vec::new();
                    reader.read_to_end(&mut bytes)?;
                    let actual = format!("sha256:{:x}", Sha256::digest(&bytes));
                    if actual != artifact.digest {
                        bail!(
                            "artifact digest {} does not match fetched bytes {actual}",
                            artifact.digest
                        );
                    }
                    payloads.insert(path.clone(), (artifact.media_type.clone(), bytes));
                }
            }
        }
        let path = if chunked.iter().any(|blob| blob.digest == artifact.digest) {
            IMAGE_CHUNKS_PATH.to_string()
        } else {
            path
        };
        layers.push(OfflineArtifactLayer {
            path,
            registry: artifact.registry.clone(),
            repository: artifact.repository.clone(),
            digest: artifact.digest.clone(),
            media_type: artifact.media_type.clone(),
        });
    }
    let manifest = OfflineArtifactLayerManifest {
        schema: LAYER_INSTRUCTION_SCHEMA.into(),
        layers,
    };
    payloads.insert(
        LAYER_INSTRUCTION_PATH.into(),
        (
            LAYER_INSTRUCTION_MEDIA.into(),
            serde_json::to_vec(&manifest)?,
        ),
    );
    if !chunked.is_empty() {
        let index = crate::offline_chunk_store::OfflineChunkManifest {
            schema: IMAGE_CHUNKS_SCHEMA.into(),
            artifacts: chunked,
        };
        payloads.insert(
            IMAGE_CHUNKS_PATH.into(),
            (IMAGE_CHUNKS_MEDIA.into(), serde_json::to_vec(&index)?),
        );
    }
    Ok(())
}

/// The signed index of chunked image blobs, by digest; empty when the
/// bundle carries none.
fn image_chunk_index(
    bundle: &VerifiedBundle,
) -> Result<BTreeMap<String, crate::offline_chunk_store::OfflineChunkArtifact>> {
    let Some(raw) = bundle.entry(IMAGE_CHUNKS_PATH) else {
        return Ok(BTreeMap::new());
    };
    let index: crate::offline_chunk_store::OfflineChunkManifest =
        serde_json::from_slice(raw).context("parsing offline image chunk index")?;
    if index.schema != IMAGE_CHUNKS_SCHEMA {
        bail!("unsupported offline image chunk schema {}", index.schema);
    }
    Ok(index
        .artifacts
        .into_iter()
        .map(|artifact| (artifact.digest.clone(), artifact))
        .collect())
}

/// Every chunked image layer the bundle names, checked against its signed
/// chunks beside the archive, without storing anything. Errors name the
/// image and the layer.
pub fn preflight_image_chunks(bundle: &VerifiedBundle, bundle_path: Option<&Path>) -> Result<()> {
    for (reference, artifact) in chunked_layers(bundle)? {
        let path = bundle_path.context(
            "a bundle with chunked image layers requires the archive path to verify them",
        )?;
        let chunk_dir = crate::offline_chunk_store::chunk_dir_beside(path)?;
        crate::offline_chunk_store::preflight_chunked_artifact(&artifact, &chunk_dir)
            .with_context(|| {
                format!(
                    "image {}/{} layer {} failed verification",
                    reference.registry, reference.repository, reference.digest
                )
            })?;
    }
    Ok(())
}

/// The mirror references the chunked layers would be stored under.
pub fn plan_chunked_layers(
    bundle: &VerifiedBundle,
    mirrors: &BTreeMap<String, String>,
) -> Result<Vec<OciArtifactRef>> {
    chunked_layers(bundle)?
        .iter()
        .map(|(reference, _)| oci_artifact::pull_reference(reference, mirrors))
        .collect()
}

/// The layer instructions that point at [`IMAGE_CHUNKS_PATH`], each with
/// its signed chunk list; every indexed blob must be named by one.
fn chunked_layers(
    bundle: &VerifiedBundle,
) -> Result<
    Vec<(
        OciArtifactRef,
        crate::offline_chunk_store::OfflineChunkArtifact,
    )>,
> {
    let index = image_chunk_index(bundle)?;
    let Some(raw) = bundle.entry(LAYER_INSTRUCTION_PATH) else {
        if !index.is_empty() {
            bail!("bundle indexes chunked image layers without layer instructions");
        }
        return Ok(Vec::new());
    };
    let manifest: OfflineArtifactLayerManifest =
        serde_json::from_slice(raw).context("parsing offline artifact layer instructions")?;
    let mut layers = Vec::new();
    let mut named = BTreeSet::new();
    for layer in manifest
        .layers
        .iter()
        .filter(|layer| layer.path == IMAGE_CHUNKS_PATH)
    {
        let reference = OciArtifactRef {
            registry: layer.registry.clone(),
            repository: layer.repository.clone(),
            digest: layer.digest.clone(),
            media_type: layer.media_type.clone(),
            sbom: None,
        };
        reference.validate()?;
        let Some(artifact) = index.get(&layer.digest) else {
            bail!(
                "bundle is missing chunked layer {} of image {}/{}",
                layer.digest,
                layer.registry,
                layer.repository
            );
        };
        named.insert(layer.digest.clone());
        layers.push((reference, artifact.clone()));
    }
    if let Some(unnamed) = index.keys().find(|digest| !named.contains(*digest)) {
        bail!("offline image chunk index lists layer {unnamed} no instruction names");
    }
    Ok(layers)
}

/// Verify signed layer entries and load them onto the environment mirror.
/// Missing mirrors refuse origin pull. Replay of matching bytes is a no-op.
/// Every layer the bundle's layer instructions name, checked against the
/// bundle bytes and rewritten onto `mirrors`, without storing anything.
pub fn plan_artifact_layers<'a>(
    bundle: &'a VerifiedBundle,
    mirrors: &BTreeMap<String, String>,
) -> Result<Vec<(OciArtifactRef, &'a [u8])>> {
    let Some(raw) = bundle.entry(LAYER_INSTRUCTION_PATH) else {
        return Ok(Vec::new());
    };
    let manifest: OfflineArtifactLayerManifest =
        serde_json::from_slice(raw).context("parsing offline artifact layer instructions")?;
    if manifest.schema != LAYER_INSTRUCTION_SCHEMA {
        bail!(
            "unsupported offline artifact layer schema {}",
            manifest.schema
        );
    }
    let mut planned = Vec::with_capacity(manifest.layers.len());
    // Chunked layers are planned by `chunked_layers`, from the chunk store;
    // a delta's base layers are already held (`preflight_delta_base`).
    for layer in manifest
        .layers
        .iter()
        .filter(|layer| layer.path != IMAGE_CHUNKS_PATH && layer.path != DELTA_BASE_PATH)
    {
        let reference = OciArtifactRef {
            registry: layer.registry.clone(),
            repository: layer.repository.clone(),
            digest: layer.digest.clone(),
            media_type: layer.media_type.clone(),
            sbom: None,
        };
        reference.validate()?;
        if layer.path != reference.layer_entry_path()? {
            bail!(
                "offline layer path {} does not match artifact digest {}",
                layer.path,
                layer.digest
            );
        }
        let Some(bytes) = bundle.entry(&layer.path) else {
            bail!(
                "bundle is missing artifact layer for digest {}",
                layer.digest
            );
        };
        let actual = format!("sha256:{:x}", Sha256::digest(bytes));
        if actual != layer.digest {
            bail!(
                "artifact digest {} does not match bundle layer {actual}",
                layer.digest
            );
        }
        planned.push((oci_artifact::pull_reference(&reference, mirrors)?, bytes));
    }
    Ok(planned)
}

/// Load the bundle's layers onto the environment mirror: inline entries,
/// and chunked layers streamed from the chunk store beside `bundle_path`.
/// Every chunked layer is verified before any layer is stored.
pub fn import_artifact_layers(
    bundle: &VerifiedBundle,
    bundle_path: Option<&Path>,
    dest: Option<&dyn ArtifactRegistry>,
    mirrors: &BTreeMap<String, String>,
) -> Result<Vec<OciArtifactRef>> {
    import_artifact_layers_reporting(bundle, bundle_path, dest, mirrors, None)
}

/// [`import_artifact_layers`], reporting each layer's bytes to `progress`
/// (#821).
pub fn import_artifact_layers_reporting(
    bundle: &VerifiedBundle,
    bundle_path: Option<&Path>,
    dest: Option<&dyn ArtifactRegistry>,
    mirrors: &BTreeMap<String, String>,
    progress: Option<&crate::import_progress::ImportProgress>,
) -> Result<Vec<OciArtifactRef>> {
    let planned = plan_artifact_layers(bundle, mirrors)?;
    preflight_image_closure(bundle)?;
    // A delta's base layers are not carried; they must already be here.
    preflight_delta_layers(bundle, dest, mirrors)?;
    // Every mirror is resolved, and every chunked layer verified, before
    // anything is stored.
    let chunked = chunked_layers(bundle)?
        .into_iter()
        .map(|(reference, artifact)| {
            Ok((
                oci_artifact::pull_reference(&reference, mirrors)?,
                reference,
                artifact,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    if planned.is_empty() && chunked.is_empty() {
        return Ok(Vec::new());
    }
    preflight_image_chunks(bundle, bundle_path)?;
    let Some(dest) = dest else {
        bail!("TENKAI_OCI_STORE is required to import offline artifact layers");
    };
    let mut pulled = Vec::with_capacity(planned.len() + chunked.len());
    for (pull, bytes) in planned {
        let total = bytes.len() as u64;
        if let Some(progress) = progress {
            progress.report(&pull.digest, "layer", 0, total);
        }
        dest.store(&pull, bytes.to_vec())?;
        dest.verify(&pull)?;
        if let Some(progress) = progress {
            progress.report(&pull.digest, "layer", total, total);
        }
        pulled.push(pull);
    }
    if let Some(path) = bundle_path.filter(|_| !chunked.is_empty()) {
        let chunk_dir = crate::offline_chunk_store::chunk_dir_beside(path)?;
        for (pull, reference, artifact) in chunked {
            let reader = crate::offline_chunk_store::chunk_reader(&artifact, &chunk_dir)?;
            let mut reader: Box<dyn std::io::Read + '_> = match progress {
                Some(progress) => Box::new(crate::import_progress::Counted {
                    inner: reader,
                    progress,
                    digest: &artifact.digest,
                    kind: "layer",
                    done: 0,
                    total: artifact.size,
                }),
                None => reader,
            };
            dest.store_reader(&pull, &mut reader).with_context(|| {
                format!(
                    "importing layer {} of image {}/{}",
                    reference.digest, reference.registry, reference.repository
                )
            })?;
            dest.verify(&pull)?;
            // A layer already in the store returns without reading the
            // chunks, so completion is recorded here, not by the reader.
            if let Some(progress) = progress {
                progress.report(&artifact.digest, "layer", artifact.size, artifact.size);
            }
            pulled.push(pull);
        }
    }
    Ok(pulled)
}

/// `(product, version)` of a delta base release named `<product>@<version>`.
pub fn base_release_parts(release: &str) -> Result<(&str, &str)> {
    validate_text("delta base release", release, 256)?;
    match release.split_once('@') {
        Some((product, version)) if !product.is_empty() && !version.is_empty() => {
            Ok((product, version))
        }
        _ => bail!("offline delta base release {release} is not <product>@<version>"),
    }
}

/// The signed delta base when the bundle is a delta, checked against its
/// layer instructions: every instruction pointing at [`DELTA_BASE_PATH`]
/// is listed, and every listed layer is named by an instruction.
pub fn delta_base(
    bundle: &VerifiedBundle,
) -> Result<Option<(OfflineDeltaBase, Vec<OciArtifactRef>)>> {
    let instructions: Vec<OfflineArtifactLayer> = match bundle.entry(LAYER_INSTRUCTION_PATH) {
        Some(raw) => {
            serde_json::from_slice::<OfflineArtifactLayerManifest>(raw)
                .context("parsing offline artifact layer instructions")?
                .layers
        }
        None => Vec::new(),
    };
    let from_base: Vec<OciArtifactRef> = instructions
        .into_iter()
        .filter(|layer| layer.path == DELTA_BASE_PATH)
        .map(|layer| OciArtifactRef {
            registry: layer.registry,
            repository: layer.repository,
            digest: layer.digest,
            media_type: layer.media_type,
            sbom: None,
        })
        .collect();
    let Some(raw) = bundle.entry(DELTA_BASE_PATH) else {
        if let Some(layer) = from_base.first() {
            bail!(
                "layer {} points at {DELTA_BASE_PATH}, which the bundle does not carry",
                layer.digest
            );
        }
        return Ok(None);
    };
    let base: OfflineDeltaBase =
        serde_json::from_slice(raw).context("parsing offline delta base")?;
    if base.schema != DELTA_BASE_SCHEMA {
        bail!("unsupported offline delta base schema {}", base.schema);
    }
    base_release_parts(&base.base_release)?;
    for layer in &from_base {
        layer.validate()?;
        if !base.layers.contains(&layer.digest) {
            bail!(
                "layer {} points at {DELTA_BASE_PATH}, which does not list it",
                layer.digest
            );
        }
    }
    if let Some(unnamed) = base
        .layers
        .iter()
        .find(|digest| !from_base.iter().any(|layer| &layer.digest == *digest))
    {
        bail!("offline delta base lists layer {unnamed} no instruction names");
    }
    Ok(Some((base, from_base)))
}

/// Refuse a delta bundle, before anything is stored, unless this site
/// holds every layer (under `mirrors`, in `store`) and weight (in `cache`)
/// it relies on. Bytes are verified against their digests, so damaged base
/// content refuses as missing content does. Errors name the base release
/// and the digest.
pub fn preflight_delta_base(
    bundle: &VerifiedBundle,
    store: Option<&dyn ArtifactRegistry>,
    mirrors: &BTreeMap<String, String>,
    cache: Option<&crate::model_runtime::WeightCache>,
) -> Result<()> {
    let Some((base, _)) = delta_base(bundle)? else {
        return Ok(());
    };
    preflight_delta_layers(bundle, store, mirrors)?;
    let release = &base.base_release;
    if !base.weights.is_empty() {
        let cache = cache.with_context(|| {
            format!(
                "TENKAI_WEIGHT_CACHE is required to check the weights of base release {release}"
            )
        })?;
        for digest in &base.weights {
            let held = cache.verify_cached(digest).with_context(|| {
                format!("base release {release} weight {digest} is damaged here")
            })?;
            if !held {
                bail!(
                    "base release {release} weight {digest} is not held here; import the base release first"
                );
            }
        }
    }
    Ok(())
}

/// The layer half of [`preflight_delta_base`]: every base layer, and the
/// blobs base image manifests reference, held in `store` under `mirrors`.
fn preflight_delta_layers(
    bundle: &VerifiedBundle,
    store: Option<&dyn ArtifactRegistry>,
    mirrors: &BTreeMap<String, String>,
) -> Result<()> {
    let Some((base, layers)) = delta_base(bundle)? else {
        return Ok(());
    };
    let release = &base.base_release;
    if !layers.is_empty() {
        let store = store.with_context(|| {
            format!("TENKAI_OCI_STORE is required to check the layers of base release {release}")
        })?;
        // A base image manifest needs the blobs it references held too.
        let mut pending: Vec<OciArtifactRef> = layers.clone();
        let mut checked = BTreeSet::new();
        while let Some(layer) = pending.pop() {
            let pull = oci_artifact::pull_reference(&layer, mirrors)?;
            if !checked.insert(pull.identity_key()) {
                continue;
            }
            store.verify(&pull).with_context(|| {
                format!(
                    "base release {release} layer {} of {}/{} is not held here; import the base release first",
                    layer.digest, layer.registry, layer.repository
                )
            })?;
            if oci_artifact::is_manifest_media_type(&layer.media_type) {
                for (digest, media_type) in
                    oci_artifact::referenced_blobs(&layer.media_type, &store.fetch(&pull)?)?
                {
                    pending.push(OciArtifactRef {
                        digest,
                        media_type,
                        ..layer.clone()
                    });
                }
            }
        }
    }
    Ok(())
}

/// Required first-install contents inside `tenkai.offline-bundle.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OfflineStackManifest {
    pub schema: String,
    pub images: Vec<String>,
    pub weights: Vec<String>,
    pub schemas: Vec<String>,
    pub hub: Vec<String>,
}

/// Insert the signed stack completeness index used by first-install preflight.
pub fn insert_stack_manifest(
    payloads: &mut BTreeMap<String, (String, Vec<u8>)>,
    manifest: OfflineStackManifest,
) -> Result<()> {
    if manifest.schema != STACK_MANIFEST_SCHEMA {
        bail!("unsupported offline stack schema {}", manifest.schema);
    }
    payloads.insert(
        STACK_MANIFEST_PATH.into(),
        (STACK_MANIFEST_MEDIA.into(), serde_json::to_vec(&manifest)?),
    );
    Ok(())
}

/// Carry a signed key revocation list in a bundle. Importers apply it before
/// trusting the bundle ([`crate::key_revocation::import_from_bundle`]).
pub fn insert_key_revocations(
    payloads: &mut BTreeMap<String, (String, Vec<u8>)>,
    list: &crate::key_revocation::RevocationList,
) -> Result<()> {
    payloads.insert(
        crate::key_revocation::BUNDLE_ENTRY.into(),
        ("application/json".into(), serde_json::to_vec(list)?),
    );
    Ok(())
}

/// Parse the stack completeness index when present.
pub fn stack_manifest(bundle: &VerifiedBundle) -> Result<Option<OfflineStackManifest>> {
    let Some(raw) = bundle.entry(STACK_MANIFEST_PATH) else {
        return Ok(None);
    };
    let manifest: OfflineStackManifest =
        serde_json::from_slice(raw).context("parsing offline stack manifest")?;
    if manifest.schema != STACK_MANIFEST_SCHEMA {
        bail!("unsupported offline stack schema {}", manifest.schema);
    }
    Ok(Some(manifest))
}

/// Refuse a first-install bundle that is missing a required image, weight,
/// schema, or hub entry. Does not write the OCI store, weight cache, or graph.
pub fn preflight_full_stack(bundle: &VerifiedBundle, bundle_path: Option<&Path>) -> Result<()> {
    let Some(manifest) = stack_manifest(bundle)? else {
        bail!("first-install offline bundle requires {STACK_MANIFEST_PATH}");
    };
    // A delta's base content is checked by `preflight_delta_base`.
    let base = delta_base(bundle)?.map(|(base, _)| base);
    if manifest.images.is_empty()
        || manifest.weights.is_empty()
        || manifest.schemas.is_empty()
        || manifest.hub.is_empty()
    {
        bail!("offline stack manifest must name images, weights, schemas, and the hub");
    }
    let layers = layer_instruction_index(bundle)?;
    for digest in layers.keys() {
        if !manifest.images.iter().any(|image| image == digest) {
            bail!("offline stack manifest does not name required image {digest}");
        }
    }
    for digest in &manifest.images {
        let Some(layer) = layers.get(digest) else {
            bail!("bundle is missing a required image {digest}");
        };
        if layer.path == IMAGE_CHUNKS_PATH || layer.path == DELTA_BASE_PATH {
            // Verified from the chunk store by `preflight_image_chunks`, or
            // held here as base content.
            continue;
        }
        if layer.path != layer.reference.layer_entry_path()? {
            bail!(
                "offline layer path {} does not match artifact digest {}",
                layer.path,
                digest
            );
        }
        layer.reference.validate()?;
        let Some(bytes) = bundle.entry(&layer.path) else {
            bail!("bundle is missing artifact layer for digest {digest}");
        };
        let actual = format!("sha256:{:x}", Sha256::digest(bytes));
        if actual != *digest {
            bail!("artifact digest {digest} does not match bundle layer {actual}");
        }
    }
    preflight_image_closure(bundle)?;
    preflight_image_chunks(bundle, bundle_path)?;
    let carried: Vec<String> = manifest
        .weights
        .iter()
        .filter(|digest| {
            !base
                .as_ref()
                .is_some_and(|base| base.weights.contains(digest))
        })
        .cloned()
        .collect();
    if !carried.is_empty() {
        crate::offline_chunk_store::preflight_weight_chunks(bundle, bundle_path, &carried)?;
    }
    for path in manifest.schemas.iter().chain(manifest.hub.iter()) {
        if bundle.entry(path).is_none() {
            let kind = if manifest.schemas.iter().any(|schema| schema == path) {
                "schema"
            } else {
                "hub"
            };
            bail!("bundle is missing a required {kind} {path}");
        }
    }
    match crate::host_env::var("TENKAI_OCI_STORE") {
        Ok(path) if !path.is_empty() => {}
        _ => bail!("TENKAI_OCI_STORE is required to import offline artifact layers"),
    }
    match crate::host_env::var_os("TENKAI_WEIGHT_CACHE") {
        Some(path) if !path.is_empty() => {}
        _ => bail!("TENKAI_WEIGHT_CACHE is required to import chunked weights"),
    }
    Ok(())
}

struct IndexedLayer {
    path: String,
    reference: OciArtifactRef,
}

/// Every image manifest or index the bundle carries must come with the
/// blobs it references, in the same repository, so a registry serving the
/// store can hand out the whole image (#627). Missing ones are named.
fn preflight_image_closure(bundle: &VerifiedBundle) -> Result<()> {
    let Some(raw) = bundle.entry(LAYER_INSTRUCTION_PATH) else {
        return Ok(());
    };
    let instructions: OfflineArtifactLayerManifest =
        serde_json::from_slice(raw).context("parsing offline artifact layer instructions")?;
    let carried: BTreeSet<(&str, &str, &str)> = instructions
        .layers
        .iter()
        .map(|layer| {
            (
                layer.registry.as_str(),
                layer.repository.as_str(),
                layer.digest.as_str(),
            )
        })
        .collect();
    for layer in &instructions.layers {
        // A base manifest's closure was checked when the base was imported.
        if !oci_artifact::is_manifest_media_type(&layer.media_type) || layer.path == DELTA_BASE_PATH
        {
            continue;
        }
        let entry = (layer.path != IMAGE_CHUNKS_PATH)
            .then(|| bundle.entry(&layer.path))
            .flatten();
        let Some(bytes) = entry else {
            bail!(
                "image manifest {} of {}/{} must travel as a bundle entry",
                layer.digest,
                layer.registry,
                layer.repository
            );
        };
        for (digest, _) in oci_artifact::referenced_blobs(&layer.media_type, bytes)? {
            if !carried.contains(&(
                layer.registry.as_str(),
                layer.repository.as_str(),
                digest.as_str(),
            )) {
                bail!(
                    "image {}/{}@{} references {digest}, which the bundle does not carry",
                    layer.registry,
                    layer.repository,
                    layer.digest
                );
            }
        }
    }
    Ok(())
}

fn layer_instruction_index(bundle: &VerifiedBundle) -> Result<BTreeMap<String, IndexedLayer>> {
    let Some(raw) = bundle.entry(LAYER_INSTRUCTION_PATH) else {
        bail!("bundle is missing a required image instruction list");
    };
    let manifest: OfflineArtifactLayerManifest =
        serde_json::from_slice(raw).context("parsing offline artifact layer instructions")?;
    if manifest.schema != LAYER_INSTRUCTION_SCHEMA {
        bail!(
            "unsupported offline artifact layer schema {}",
            manifest.schema
        );
    }
    let mut index = BTreeMap::new();
    for layer in manifest.layers {
        index.insert(
            layer.digest.clone(),
            IndexedLayer {
                path: layer.path,
                reference: OciArtifactRef {
                    registry: layer.registry,
                    repository: layer.repository,
                    digest: layer.digest,
                    media_type: layer.media_type,
                    sbom: None,
                },
            },
        );
    }
    Ok(index)
}

impl ReceiptStatement {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut output = RECEIPT_DOMAIN.to_vec();
        for value in [
            self.bundle_digest.as_bytes(),
            self.tenant_id.as_bytes(),
            self.environment_id.as_bytes(),
            self.runtime_id.as_bytes(),
            self.plan_id.as_bytes(),
            self.plan_digest.as_bytes(),
        ] {
            crate::signature_verification::push_len_prefixed(&mut output, value);
        }
        output.extend_from_slice(&self.generation.to_be_bytes());
        output.push(u8::from(self.succeeded));
        crate::signature_verification::push_len_prefixed(&mut output, self.detail.as_bytes());
        output.extend_from_slice(&self.completed_at_unix_ms.to_be_bytes());
        output.extend_from_slice(&(self.receipts.len() as u64).to_be_bytes());
        for receipt in &self.receipts {
            for value in [
                receipt.receipt_id.as_bytes(),
                receipt.step_id.as_bytes(),
                receipt.result_digest.as_bytes(),
            ] {
                crate::signature_verification::push_len_prefixed(&mut output, value);
            }
            output.extend_from_slice(&receipt.attempt.to_be_bytes());
            output.push(u8::from(receipt.succeeded));
        }
        Ok(output)
    }

    pub fn digest(&self) -> Result<String> {
        Ok(format!(
            "sha256:{:x}",
            Sha256::digest(self.canonical_bytes()?)
        ))
    }

    fn validate(&self) -> Result<()> {
        crate::signature_verification::validate_prefixed_digest(
            "bundle digest",
            &self.bundle_digest,
        )?;
        crate::signature_verification::validate_prefixed_digest("plan digest", &self.plan_digest)?;
        for (name, value) in [
            ("tenant identity", self.tenant_id.as_str()),
            ("environment identity", self.environment_id.as_str()),
            ("runtime identity", self.runtime_id.as_str()),
            ("plan identity", self.plan_id.as_str()),
        ] {
            validate_text(name, value, 256)?;
        }
        validate_text("receipt detail", &self.detail, 2048)?;
        if self.generation == 0 || self.completed_at_unix_ms <= 0 || self.receipts.is_empty() {
            bail!("offline receipt has invalid generation, completion time, or step set");
        }
        let mut ids = BTreeSet::new();
        let mut steps = BTreeSet::new();
        for receipt in &self.receipts {
            validate_text("receipt identity", &receipt.receipt_id, 256)?;
            validate_text("receipt step identity", &receipt.step_id, 256)?;
            crate::signature_verification::validate_prefixed_digest(
                "receipt result digest",
                &receipt.result_digest,
            )?;
            if receipt.attempt == 0
                || receipt.receipt_id
                    != offline_receipt_id(
                        &self.environment_id,
                        &self.plan_id,
                        &receipt.step_id,
                        receipt.attempt,
                    )
            {
                bail!("offline receipt identity does not match its step mutation identity");
            }
            if !ids.insert(&receipt.receipt_id) || !steps.insert(&receipt.step_id) {
                bail!("offline receipt contains duplicate receipt or step identity");
            }
        }
        if self.succeeded && self.receipts.iter().any(|receipt| !receipt.succeeded) {
            bail!("successful offline completion contains a failed step receipt");
        }
        Ok(())
    }
}

impl ReceiptEnvelope {
    pub fn create(statement: ReceiptStatement, signing_key: &SigningKey) -> Result<Self> {
        let signature = signing_key.sign(&statement.canonical_bytes()?);
        Ok(Self {
            schema: RECEIPT_SCHEMA.into(),
            key_id: signing_key_id(signing_key),
            statement,
            signature: STANDARD.encode(signature.to_bytes()),
        })
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path)
            .with_context(|| format!("reading offline receipt {}", path.display()))?;
        serde_json::from_slice(&raw).context("parsing offline receipt")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating receipt directory {}", parent.display()))?;
        }
        crate::atomic_state::write_file(path, &bytes, None)
            .with_context(|| format!("writing offline receipt {}", path.display()))?;
        Ok(())
    }

    pub fn verify(
        &self,
        roots: &TrustRoots,
        scope: &ReceiptTrustScope,
        bundle: &VerifiedBundle,
        now_unix_ms: i64,
    ) -> Result<VerifiedReceipt> {
        if self.schema != RECEIPT_SCHEMA {
            bail!("unsupported offline receipt schema {}", self.schema);
        }
        if self.statement.tenant_id != scope.tenant_id
            || self.statement.environment_id != scope.environment_id
            || self.statement.runtime_id != scope.runtime_id
            || self.key_id != scope.key_id
        {
            bail!("offline receipt signer is outside its configured runtime trust scope");
        }
        if self.statement.bundle_digest != bundle.digest
            || self.statement.tenant_id != bundle.statement.tenant_id
            || self.statement.environment_id != bundle.statement.environment_id
            || self.statement.plan_id != bundle.statement.plan_id
            || self.statement.plan_digest != bundle.statement.plan_digest
        {
            bail!("offline receipt does not bind to the verified bundle");
        }
        if self.statement.completed_at_unix_ms < bundle.statement.issued_at_unix_ms
            || self.statement.completed_at_unix_ms >= bundle.statement.expires_at_unix_ms
            || self.statement.completed_at_unix_ms > now_unix_ms
        {
            bail!("offline receipt completion time is invalid");
        }
        roots.validate(crate::signature_verification::TrustRootKind::Release)?;
        let signer = roots.resolve_signed_at(
            &self.key_id,
            self.statement.completed_at_unix_ms,
            now_unix_ms,
        )?;
        crate::signature_verification::verify_strict(
            &signer.verifying_key,
            "offline receipt signature",
            &self.signature,
            &self.statement.canonical_bytes()?,
        )?;
        Ok(VerifiedReceipt {
            signer_identity: signer.identity,
            statement: self.statement.clone(),
        })
    }
}

impl VerifiedReceipt {
    pub fn signer_identity(&self) -> &str {
        &self.signer_identity
    }

    pub fn statement(&self) -> &ReceiptStatement {
        &self.statement
    }

    /// Adapt a verified offline receipt to the same application completion
    /// contract used by connected runtimes.
    pub fn runtime_completion(&self) -> RuntimeCompletion {
        RuntimeCompletion {
            plan_id: self.statement.plan_id.clone(),
            generation: self.statement.generation,
            succeeded: self.statement.succeeded,
            detail: self.statement.detail.clone(),
            receipts: self
                .statement
                .receipts
                .iter()
                .map(|receipt| RuntimeStepReceipt {
                    step_id: receipt.step_id.clone(),
                    succeeded: receipt.succeeded,
                    detail: format!(
                        "offline receipt {} result {}",
                        receipt.receipt_id, receipt.result_digest
                    ),
                    wraps: Vec::new(),
                    provision: None,
                })
                .collect(),
        }
    }
}

/// Match the connected runtime's stable mutation identity.
pub fn offline_receipt_id(
    environment_id: &str,
    plan_id: &str,
    step_id: &str,
    attempt: u32,
) -> String {
    let mut digest = Sha256::new();
    for value in [
        environment_id.as_bytes(),
        plan_id.as_bytes(),
        step_id.as_bytes(),
        &attempt.to_be_bytes(),
    ] {
        digest.update((value.len() as u64).to_be_bytes());
        digest.update(value);
    }
    format!("{:x}", digest.finalize())
}

/// Import through the same lifecycle operation as connected runtime completion.
/// Replaying the same terminal result is idempotent; a conflicting result fails.
pub async fn import_receipt(
    store: &impl crate::storage::OperationalStore,
    reconciler: &crate::reconciler::Reconciler,
    receipt: &VerifiedReceipt,
) -> Result<()> {
    use crate::storage::{OfflineImportRecord, OfflineStepImportRecord};

    let completion = receipt.runtime_completion();
    let mut ctx = reconciler.ctx_clone();
    crate::runtime_delivery::validate_runtime_completion(
        &mut ctx,
        &receipt.statement.environment_id,
        &completion,
    )
    .await?;
    let record = OfflineImportRecord {
        bundle_digest: receipt.statement.bundle_digest.clone(),
        environment_id: receipt.statement.environment_id.clone(),
        plan_id: receipt.statement.plan_id.clone(),
        receipt_json: serde_json::to_string(&receipt.statement)?,
    };
    let steps = receipt
        .statement
        .receipts
        .iter()
        .map(|step| OfflineStepImportRecord {
            receipt_id: step.receipt_id.clone(),
            environment_id: receipt.statement.environment_id.clone(),
            plan_id: receipt.statement.plan_id.clone(),
            step_id: step.step_id.clone(),
            attempt: step.attempt,
            result_digest: step.result_digest.clone(),
            succeeded: step.succeeded,
        })
        .collect::<Vec<_>>();
    store.record_offline_import(&record, &steps)?;
    crate::runtime_delivery::complete_runtime_work(
        &mut ctx,
        &receipt.statement.environment_id,
        &completion,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release_signing::TrustedSigner;

    fn digest(value: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(value))
    }

    fn roots(key: &SigningKey, identity: &str) -> TrustRoots {
        TrustRoots {
            version: 1,
            signers: vec![TrustedSigner {
                key_id: signing_key_id(key),
                identity: identity.into(),
                public_key: STANDARD.encode(key.verifying_key().to_bytes()),
                not_before: None,
                not_after: None,
                ..Default::default()
            }],
        }
    }

    fn bundle(key: &SigningKey) -> BundleEnvelope {
        let mut payloads = BTreeMap::new();
        let approval = br#"{"approval":"plan-1"}"#.to_vec();
        payloads.insert(
            "approvals/plan-1.json".into(),
            ("application/json".into(), approval.clone()),
        );
        let plan = br#"{"plan":"plan-1"}"#.to_vec();
        payloads.insert(
            "plans/plan-1.json".into(),
            ("application/json".into(), plan.clone()),
        );
        payloads.insert(
            "releases/app@1.0.0/payload.bin".into(),
            (
                "application/octet-stream".into(),
                b"immutable payload".to_vec(),
            ),
        );
        BundleEnvelope::create(
            BundleStatement {
                tenant_id: "tenant-1".into(),
                environment_id: "airgap-1".into(),
                plan_id: "plan-1".into(),
                plan_digest: digest(&plan),
                approval_digest: digest(&approval),
                release_ids: vec!["app@1.0.0".into()],
                exporter_identity: "exporter".into(),
                issued_at_unix_ms: 1_000,
                expires_at_unix_ms: 10_000,
                entries: Vec::new(),
            },
            payloads,
            key,
        )
        .unwrap()
    }

    #[test]
    fn network_isolated_bundle_execution_and_receipt_round_trip() {
        let exporter = SigningKey::from_bytes(&[7; 32]);
        let runtime = SigningKey::from_bytes(&[9; 32]);
        let verified = bundle(&exporter)
            .verify(&roots(&exporter, "exporter"), "tenant-1", "airgap-1", 2_000)
            .unwrap();
        assert_eq!(
            verified.entries["releases/app@1.0.0/payload.bin"],
            b"immutable payload"
        );

        let receipt = ReceiptEnvelope::create(
            ReceiptStatement {
                bundle_digest: verified.digest.clone(),
                tenant_id: "tenant-1".into(),
                environment_id: "airgap-1".into(),
                runtime_id: "runtime-1".into(),
                plan_id: "plan-1".into(),
                plan_digest: verified.statement.plan_digest.clone(),
                generation: 1,
                succeeded: true,
                detail: "offline execution completed".into(),
                completed_at_unix_ms: 3_000,
                receipts: vec![OfflineStepReceipt {
                    receipt_id: offline_receipt_id("airgap-1", "plan-1", "step-1", 1),
                    step_id: "step-1".into(),
                    attempt: 1,
                    succeeded: true,
                    result_digest: digest(b"installed"),
                }],
            },
            &runtime,
        )
        .unwrap();
        let scope = ReceiptTrustScope {
            tenant_id: "tenant-1".into(),
            environment_id: "airgap-1".into(),
            runtime_id: "runtime-1".into(),
            key_id: signing_key_id(&runtime),
        };
        let imported = receipt
            .verify(&roots(&runtime, "airgap runtime"), &scope, &verified, 4_000)
            .unwrap();
        assert!(imported.runtime_completion().succeeded);
    }

    #[test]
    fn every_changed_signed_input_fails_verification() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let roots = roots(&key, "exporter");
        let original = bundle(&key);
        for mutate in [
            |bundle: &mut BundleEnvelope| bundle.statement.plan_digest = digest(b"changed plan"),
            |bundle: &mut BundleEnvelope| {
                bundle.statement.approval_digest = digest(b"changed approval")
            },
            |bundle: &mut BundleEnvelope| bundle.statement.release_ids[0] = "app@2.0.0".into(),
            |bundle: &mut BundleEnvelope| {
                bundle.entries[0].content_base64 = STANDARD.encode(b"changed artifact")
            },
        ] {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert!(
                changed
                    .verify(&roots, "tenant-1", "airgap-1", 2_000)
                    .is_err()
            );
        }
    }

    #[test]
    fn signed_root_cannot_claim_different_plan_or_approval_payloads() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let roots = roots(&key, "exporter");
        for change in [
            |statement: &mut BundleStatement| statement.plan_digest = digest(b"other plan"),
            |statement: &mut BundleStatement| statement.approval_digest = digest(b"other approval"),
        ] {
            let mut archive = bundle(&key);
            change(&mut archive.statement);
            archive.signature = STANDARD.encode(
                key.sign(&archive.statement.canonical_bytes().unwrap())
                    .to_bytes(),
            );
            assert!(
                archive
                    .verify(&roots, "tenant-1", "airgap-1", 2_000)
                    .is_err()
            );
        }
    }

    #[test]
    fn rejects_scope_replay_expiry_and_unsafe_paths() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let roots = roots(&key, "exporter");
        let archive = bundle(&key);
        assert!(
            archive
                .verify(&roots, "other-tenant", "airgap-1", 2_000)
                .is_err()
        );
        assert!(
            archive
                .verify(&roots, "tenant-1", "airgap-1", 10_000)
                .is_err()
        );

        let mut unsafe_archive = archive;
        unsafe_archive.statement.entries[0].path = "../escape".into();
        assert!(
            unsafe_archive
                .verify(&roots, "tenant-1", "airgap-1", 2_000)
                .is_err()
        );
    }

    #[test]
    fn binds_claimed_identities_to_explicit_signer_scopes() {
        let exporter = SigningKey::from_bytes(&[7; 32]);
        let mut archive = bundle(&exporter);
        archive.statement.exporter_identity = "impersonated exporter".into();
        archive.signature = STANDARD.encode(
            exporter
                .sign(&archive.statement.canonical_bytes().unwrap())
                .to_bytes(),
        );
        assert!(
            archive
                .verify(&roots(&exporter, "exporter"), "tenant-1", "airgap-1", 2_000)
                .is_err()
        );

        let verified = bundle(&exporter)
            .verify(&roots(&exporter, "exporter"), "tenant-1", "airgap-1", 2_000)
            .unwrap();
        let runtime = SigningKey::from_bytes(&[9; 32]);
        let receipt = ReceiptEnvelope::create(
            ReceiptStatement {
                bundle_digest: verified.digest.clone(),
                tenant_id: "tenant-1".into(),
                environment_id: "airgap-1".into(),
                runtime_id: "runtime-1".into(),
                plan_id: "plan-1".into(),
                plan_digest: verified.statement.plan_digest.clone(),
                generation: 1,
                succeeded: true,
                detail: "completed".into(),
                completed_at_unix_ms: 3_000,
                receipts: vec![OfflineStepReceipt {
                    receipt_id: offline_receipt_id("airgap-1", "plan-1", "step-1", 1),
                    step_id: "step-1".into(),
                    attempt: 1,
                    succeeded: true,
                    result_digest: digest(b"installed"),
                }],
            },
            &runtime,
        )
        .unwrap();
        let wrong_scope = ReceiptTrustScope {
            tenant_id: "tenant-1".into(),
            environment_id: "other-environment".into(),
            runtime_id: "runtime-1".into(),
            key_id: signing_key_id(&runtime),
        };
        assert!(
            receipt
                .verify(&roots(&runtime, "runtime"), &wrong_scope, &verified, 4_000)
                .is_err()
        );
    }

    #[test]
    fn bundle_and_receipt_trust_roots_bind_key_ids_to_public_keys() {
        let exporter = SigningKey::from_bytes(&[7; 32]);
        let mismatched_key_id = format!("sha256:{}", "a".repeat(64));
        let mismatched_roots = TrustRoots {
            version: 1,
            signers: vec![TrustedSigner {
                key_id: mismatched_key_id.clone(),
                identity: "exporter".into(),
                public_key: STANDARD.encode(exporter.verifying_key().to_bytes()),
                not_before: None,
                not_after: None,
                ..Default::default()
            }],
        };
        let mut archive = bundle(&exporter);
        archive.key_id = mismatched_key_id.clone();
        let error = archive
            .verify(&mismatched_roots, "tenant-1", "airgap-1", 2_000)
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not match its public key"));

        let verified = bundle(&exporter)
            .verify(&roots(&exporter, "exporter"), "tenant-1", "airgap-1", 2_000)
            .unwrap();
        let runtime = SigningKey::from_bytes(&[9; 32]);
        let mut receipt = ReceiptEnvelope::create(
            ReceiptStatement {
                bundle_digest: verified.digest.clone(),
                tenant_id: "tenant-1".into(),
                environment_id: "airgap-1".into(),
                runtime_id: "runtime-1".into(),
                plan_id: "plan-1".into(),
                plan_digest: verified.statement.plan_digest.clone(),
                generation: 1,
                succeeded: true,
                detail: "completed".into(),
                completed_at_unix_ms: 3_000,
                receipts: vec![OfflineStepReceipt {
                    receipt_id: offline_receipt_id("airgap-1", "plan-1", "step-1", 1),
                    step_id: "step-1".into(),
                    attempt: 1,
                    succeeded: true,
                    result_digest: digest(b"installed"),
                }],
            },
            &runtime,
        )
        .unwrap();
        receipt.key_id = mismatched_key_id.clone();
        let runtime_roots = TrustRoots {
            version: 1,
            signers: vec![TrustedSigner {
                key_id: mismatched_key_id.clone(),
                identity: "runtime".into(),
                public_key: STANDARD.encode(runtime.verifying_key().to_bytes()),
                not_before: None,
                not_after: None,
                ..Default::default()
            }],
        };
        let scope = ReceiptTrustScope {
            tenant_id: "tenant-1".into(),
            environment_id: "airgap-1".into(),
            runtime_id: "runtime-1".into(),
            key_id: mismatched_key_id,
        };
        let error = receipt
            .verify(&runtime_roots, &scope, &verified, 4_000)
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not match its public key"));
    }

    #[test]
    fn save_replaces_an_archive_without_leaving_temporary_files() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let directory =
            std::env::temp_dir().join(format!("tenkai-bundle-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("delivery.json");
        std::fs::write(&path, b"old archive").unwrap();
        let archive = bundle(&key);
        archive.save(&path).unwrap();
        assert_eq!(BundleEnvelope::load(&path).unwrap(), archive);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
        std::fs::remove_dir_all(directory).unwrap();
    }

    fn sample_artifact(bytes: &[u8]) -> OciArtifactRef {
        OciArtifactRef {
            registry: "ghcr.io".into(),
            repository: "edge/app".into(),
            digest: digest(bytes),
            media_type: "application/vnd.oci.image.layer.v1.tar".into(),
            sbom: None,
        }
    }

    fn layered_bundle(key: &SigningKey, artifact: &OciArtifactRef, bytes: &[u8]) -> BundleEnvelope {
        let stored = [(artifact.clone(), bytes.to_vec())];
        let payloads = layered_payloads(&stored, std::slice::from_ref(artifact));
        bundle_of(key, payloads)
    }

    /// Bundle payloads exporting `listed` from an origin holding `stored`.
    fn layered_payloads(
        stored: &[(OciArtifactRef, Vec<u8>)],
        listed: &[OciArtifactRef],
    ) -> BTreeMap<String, (String, Vec<u8>)> {
        let origin = crate::oci_artifact::MemoryArtifactRegistry::new();
        for (artifact, bytes) in stored {
            origin.put(artifact, bytes.clone()).unwrap();
        }
        let mut payloads = BTreeMap::new();
        payloads.insert(
            "approvals/plan-1.json".into(),
            (
                "application/json".into(),
                br#"{"approval":"plan-1"}"#.to_vec(),
            ),
        );
        payloads.insert(
            "plans/plan-1.json".into(),
            ("application/json".into(), br#"{"plan":"plan-1"}"#.to_vec()),
        );
        payloads.insert(
            "releases/app@1.0.0/payload.bin".into(),
            (
                "application/octet-stream".into(),
                b"immutable payload".to_vec(),
            ),
        );
        insert_artifact_layers(&mut payloads, listed, &origin).unwrap();
        payloads
    }

    fn bundle_of(
        key: &SigningKey,
        payloads: BTreeMap<String, (String, Vec<u8>)>,
    ) -> BundleEnvelope {
        BundleEnvelope::create(
            BundleStatement {
                tenant_id: "tenant-1".into(),
                environment_id: "airgap-1".into(),
                plan_id: "plan-1".into(),
                plan_digest: digest(br#"{"plan":"plan-1"}"#),
                approval_digest: digest(br#"{"approval":"plan-1"}"#),
                release_ids: vec!["app@1.0.0".into()],
                exporter_identity: "exporter".into(),
                issued_at_unix_ms: 1_000,
                expires_at_unix_ms: 10_000,
                entries: Vec::new(),
            },
            payloads,
            key,
        )
        .unwrap()
    }

    /// A bundle whose layer is larger than an archive entry may hold, its
    /// blob in the chunk store beside `archive` (#684).
    fn chunked_layer_bundle(
        key: &SigningKey,
        artifact: &OciArtifactRef,
        bytes: &[u8],
        archive: &Path,
    ) -> BundleEnvelope {
        let origin = crate::oci_artifact::MemoryArtifactRegistry::new();
        origin.put(artifact, bytes.to_vec()).unwrap();
        let mut payloads = BTreeMap::new();
        let approval = br#"{"approval":"plan-1"}"#.to_vec();
        payloads.insert(
            "approvals/plan-1.json".into(),
            ("application/json".into(), approval.clone()),
        );
        let plan = br#"{"plan":"plan-1"}"#.to_vec();
        payloads.insert(
            "plans/plan-1.json".into(),
            ("application/json".into(), plan.clone()),
        );
        payloads.insert(
            "releases/app@1.0.0/payload.bin".into(),
            (
                "application/octet-stream".into(),
                b"immutable payload".to_vec(),
            ),
        );
        let chunks = crate::offline_chunk_store::chunk_dir_beside(archive).unwrap();
        insert_artifact_layers_chunked(
            &mut payloads,
            std::slice::from_ref(artifact),
            &origin,
            Some((&chunks, 16 * 1024 * 1024)),
        )
        .unwrap();
        assert!(!payloads.contains_key(&artifact.layer_entry_path().unwrap()));
        assert!(payloads.contains_key(IMAGE_CHUNKS_PATH));
        BundleEnvelope::create(
            BundleStatement {
                tenant_id: "tenant-1".into(),
                environment_id: "airgap-1".into(),
                plan_id: "plan-1".into(),
                plan_digest: digest(&plan),
                approval_digest: digest(&approval),
                release_ids: vec!["app@1.0.0".into()],
                exporter_identity: "exporter".into(),
                issued_at_unix_ms: 1_000,
                expires_at_unix_ms: 10_000,
                entries: Vec::new(),
            },
            payloads,
            key,
        )
        .unwrap()
    }

    /// A layer over the entry limit streams from the store into the chunk
    /// store without being buffered (#851), so its digest is checked on the
    /// way: a stored blob whose bytes changed is refused, never chunked.
    #[test]
    fn a_streamed_layer_whose_stored_bytes_changed_is_refused() {
        let dir = std::env::temp_dir().join(format!(
            "tenkai-streamed-layer-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let mut bytes: Vec<u8> = (0..MAX_ENTRY_BYTES + 1)
            .map(|index| (index % 251) as u8)
            .collect();
        let artifact = sample_artifact(&bytes);
        let store = crate::oci_artifact::FilesystemArtifactRegistry::new(dir.join("store"));
        store.put(&artifact, bytes.clone()).unwrap();
        let chunk_dir = dir.join("chunks");
        let layers = |payloads: &mut BTreeMap<String, (String, Vec<u8>)>| {
            insert_artifact_layers_chunked(
                payloads,
                std::slice::from_ref(&artifact),
                &store,
                Some((&chunk_dir, 16 * 1024 * 1024)),
            )
        };

        let mut payloads = BTreeMap::new();
        layers(&mut payloads).unwrap();
        assert!(payloads.contains_key(IMAGE_CHUNKS_PATH));
        assert!(!payloads.contains_key(&artifact.layer_entry_path().unwrap()));

        bytes[0] ^= 0xff;
        let blob = std::fs::read_dir(dir.join("store/ghcr.io/edge/app"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        std::fs::write(&blob, &bytes).unwrap();
        let error = format!("{:#}", layers(&mut BTreeMap::new()).unwrap_err());
        assert!(error.contains("does not match fetched bytes"), "{error}");
        assert!(error.contains(&artifact.digest), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_layer_over_the_entry_limit_travels_in_chunks_and_is_verified_before_import() {
        let dir = std::env::temp_dir().join(format!(
            "tenkai-chunked-layer-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("bundle.json");
        let bytes: Vec<u8> = (0..MAX_ENTRY_BYTES + 1)
            .map(|index| (index % 251) as u8)
            .collect();
        let artifact = sample_artifact(&bytes);
        let key = SigningKey::from_bytes(&[7; 32]);
        let bundle = chunked_layer_bundle(&key, &artifact, &bytes, &archive);
        let verified = bundle
            .verify(&roots(&key, "exporter"), "tenant-1", "airgap-1", 2_000)
            .unwrap();
        let mut mirrors = BTreeMap::new();
        mirrors.insert("ghcr.io".into(), "mirror.internal".into());
        preflight_image_chunks(&verified, Some(&archive)).unwrap();

        // A tampered chunk is refused before any layer is stored, naming
        // the image and the layer.
        let chunk_dir = crate::offline_chunk_store::chunk_dir_beside(&archive).unwrap();
        let first = std::fs::read_dir(&chunk_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.is_file())
            .unwrap();
        let original = std::fs::read(&first).unwrap();
        let mut tampered = original.clone();
        tampered[0] ^= 0xff;
        std::fs::write(&first, &tampered).unwrap();
        let store = dir.join("store");
        let dest = crate::oci_artifact::FilesystemArtifactRegistry::new(store.clone());
        let error = format!(
            "{:#}",
            import_artifact_layers(&verified, Some(&archive), Some(&dest), &mirrors).unwrap_err()
        );
        assert!(error.contains("edge/app"), "{error}");
        assert!(error.contains(&artifact.digest), "{error}");
        assert!(!store.exists(), "nothing stored before the refusal");

        // A missing chunk is refused the same way.
        std::fs::remove_file(&first).unwrap();
        let error = format!(
            "{:#}",
            import_artifact_layers(&verified, Some(&archive), Some(&dest), &mirrors).unwrap_err()
        );
        assert!(error.contains(&artifact.digest), "{error}");
        assert!(!store.exists());

        // Intact, it imports onto the mirror and verifies.
        std::fs::write(&first, &original).unwrap();
        let pulled =
            import_artifact_layers(&verified, Some(&archive), Some(&dest), &mirrors).unwrap();
        assert_eq!(pulled.len(), 1);
        assert_eq!(pulled[0].registry, "mirror.internal");
        assert_eq!(dest.stored(&pulled[0]).unwrap(), Some(true));
        // Importing again is a no-op that still reports the layer complete.
        let progress_file = dir.join("progress.json");
        let progress = crate::import_progress::ImportProgress::new(progress_file.clone());
        import_artifact_layers_reporting(
            &verified,
            Some(&archive),
            Some(&dest),
            &mirrors,
            Some(&progress),
        )
        .unwrap();
        let reported = crate::import_progress::read(&progress_file);
        assert_eq!(reported.len(), 1, "{reported:?}");
        assert_eq!(reported[0].digest, artifact.digest);
        let size = bytes.len() as u64;
        assert_eq!(
            (reported[0].bytes_done, reported[0].bytes_total),
            (size, size)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tampered_layer_fails_import_with_the_digest_named() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let artifact = sample_artifact(b"layer-a");
        let mut archive = layered_bundle(&key, &artifact, b"layer-a");
        let path = artifact.layer_entry_path().unwrap();
        let entry = archive
            .entries
            .iter_mut()
            .find(|entry| entry.path == path)
            .expect("layer entry");
        entry.content_base64 = STANDARD.encode(b"tampered-layer");
        for descriptor in &mut archive.statement.entries {
            if descriptor.path == path {
                descriptor.digest = digest(b"tampered-layer");
                descriptor.size = b"tampered-layer".len() as u64;
            }
        }
        archive.signature = STANDARD.encode(
            key.sign(&archive.statement.canonical_bytes().unwrap())
                .to_bytes(),
        );
        let verified = archive
            .verify(&roots(&key, "exporter"), "tenant-1", "airgap-1", 2_000)
            .unwrap();
        let dest = crate::oci_artifact::MemoryArtifactRegistry::new();
        let mut mirrors = BTreeMap::new();
        mirrors.insert("ghcr.io".into(), "mirror.internal".into());
        let err = import_artifact_layers(&verified, None, Some(&dest), &mirrors)
            .unwrap_err()
            .to_string();
        assert!(err.contains(&artifact.digest), "{err}");
    }

    #[test]
    fn layer_import_is_idempotent_and_refuses_a_missing_mirror() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let artifact = sample_artifact(b"layer-a");
        let verified = layered_bundle(&key, &artifact, b"layer-a")
            .verify(&roots(&key, "exporter"), "tenant-1", "airgap-1", 2_000)
            .unwrap();
        let dest = crate::oci_artifact::MemoryArtifactRegistry::new();
        let missing = import_artifact_layers(&verified, None, Some(&dest), &BTreeMap::new())
            .unwrap_err()
            .to_string();
        assert!(missing.contains("origin pull is refused"), "{missing}");
        assert!(missing.contains("ghcr.io"), "{missing}");

        let mut mirrors = BTreeMap::new();
        mirrors.insert("ghcr.io".into(), "mirror.internal".into());
        let first = import_artifact_layers(&verified, None, Some(&dest), &mirrors).unwrap();
        let replay = import_artifact_layers(&verified, None, Some(&dest), &mirrors).unwrap();
        assert_eq!(first, replay);
        assert_eq!(first[0].digest, artifact.digest);
        assert_eq!(first[0].registry, "mirror.internal");
        dest.verify(&first[0]).unwrap();
    }

    #[test]
    fn an_image_manifest_imports_only_with_every_blob_it_references() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let config = sample_artifact(b"config");
        let layer = sample_artifact(b"layer-a");
        let manifest_bytes = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"digest": config.digest, "mediaType": config.media_type},
            "layers": [{"digest": layer.digest, "mediaType": layer.media_type}],
        })
        .to_string()
        .into_bytes();
        let manifest = OciArtifactRef {
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            ..sample_artifact(&manifest_bytes)
        };
        let mut mirrors = BTreeMap::new();
        mirrors.insert("ghcr.io".into(), "seed.site:5443".into());
        let import = |payloads| {
            let verified = bundle_of(&key, payloads)
                .verify(&roots(&key, "exporter"), "tenant-1", "airgap-1", 2_000)
                .unwrap();
            let dest = crate::oci_artifact::MemoryArtifactRegistry::new();
            import_artifact_layers(&verified, None, Some(&dest), &mirrors)
                .map(|pulled| pulled.len())
        };
        // Export follows the manifest to its config and layer.
        let stored = [
            (manifest.clone(), manifest_bytes),
            (config, b"config".to_vec()),
            (layer.clone(), b"layer-a".to_vec()),
        ];
        let payloads = layered_payloads(&stored, std::slice::from_ref(&manifest));
        assert_eq!(import(payloads.clone()).unwrap(), 3);

        // A bundle without the layer is refused, naming it.
        let mut without_layer = payloads;
        without_layer.remove(&layer.layer_entry_path().unwrap());
        let (_, raw) = without_layer.get_mut(LAYER_INSTRUCTION_PATH).unwrap();
        let mut instructions: OfflineArtifactLayerManifest = serde_json::from_slice(raw).unwrap();
        instructions
            .layers
            .retain(|entry| entry.digest != layer.digest);
        *raw = serde_json::to_vec(&instructions).unwrap();
        let refused = import(without_layer).unwrap_err().to_string();
        assert!(refused.contains(&layer.digest), "{refused}");
    }

    #[test]
    fn missing_layer_entry_fails_import_with_the_digest_named() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let artifact = sample_artifact(b"layer-a");
        let mut archive = layered_bundle(&key, &artifact, b"layer-a");
        let path = artifact.layer_entry_path().unwrap();
        archive.entries.retain(|entry| entry.path != path);
        archive.statement.entries.retain(|entry| entry.path != path);
        archive.signature = STANDARD.encode(
            key.sign(&archive.statement.canonical_bytes().unwrap())
                .to_bytes(),
        );
        let verified = archive
            .verify(&roots(&key, "exporter"), "tenant-1", "airgap-1", 2_000)
            .unwrap();
        let dest = crate::oci_artifact::MemoryArtifactRegistry::new();
        let mut mirrors = BTreeMap::new();
        mirrors.insert("ghcr.io".into(), "mirror.internal".into());
        let err = import_artifact_layers(&verified, None, Some(&dest), &mirrors)
            .unwrap_err()
            .to_string();
        assert!(err.contains(&artifact.digest), "{err}");
        assert!(err.contains("missing"), "{err}");
    }

    #[test]
    fn missing_stack_schema_is_refused_before_layer_import() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let artifact = sample_artifact(b"layer-a");
        let origin = crate::oci_artifact::MemoryArtifactRegistry::new();
        origin.put(&artifact, b"layer-a".to_vec()).unwrap();
        let mut payloads = BTreeMap::new();
        let plan = br#"{"plan":"plan-1"}"#.to_vec();
        let approval = br#"{"approval":"plan-1"}"#.to_vec();
        payloads.insert(
            "plans/plan-1.json".into(),
            ("application/json".into(), plan.clone()),
        );
        payloads.insert(
            "approvals/plan-1.json".into(),
            ("application/json".into(), approval.clone()),
        );
        payloads.insert(
            "releases/app@1.0.0/payload.bin".into(),
            ("application/octet-stream".into(), b"release".to_vec()),
        );
        payloads.insert(
            "hub/tenkai-server".into(),
            ("application/octet-stream".into(), b"hub-bin".to_vec()),
        );
        insert_artifact_layers(&mut payloads, std::slice::from_ref(&artifact), &origin).unwrap();
        let weight = b"weight-bytes";
        let tmp = std::env::temp_dir().join(format!("tenkai-stack-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let archive_path = tmp.join("delivery.json");
        let source = tmp.join("weight.bin");
        std::fs::write(&source, weight).unwrap();
        let chunks = crate::offline_chunk_store::chunk_dir_beside(&archive_path).unwrap();
        let artifact_chunks =
            crate::offline_chunk_store::export_weight_chunks(&source, &chunks, 64).unwrap();
        crate::offline_chunk_store::insert_chunk_manifest(
            &mut payloads,
            vec![artifact_chunks.clone()],
        )
        .unwrap();
        insert_stack_manifest(
            &mut payloads,
            OfflineStackManifest {
                schema: STACK_MANIFEST_SCHEMA.into(),
                images: vec![artifact.digest.clone()],
                weights: vec![artifact_chunks.digest],
                schemas: vec!["schemas/missing.json".into()],
                hub: vec!["hub/tenkai-server".into()],
            },
        )
        .unwrap();
        let envelope = BundleEnvelope::create(
            BundleStatement {
                tenant_id: "tenant-1".into(),
                environment_id: "airgap-1".into(),
                plan_id: "plan-1".into(),
                plan_digest: digest(&plan),
                approval_digest: digest(&approval),
                release_ids: vec!["app@1.0.0".into()],
                exporter_identity: "exporter".into(),
                issued_at_unix_ms: 1_000,
                expires_at_unix_ms: 10_000,
                entries: Vec::new(),
            },
            payloads,
            &key,
        )
        .unwrap();
        envelope.save(&archive_path).unwrap();
        let verified = envelope
            .verify(&roots(&key, "exporter"), "tenant-1", "airgap-1", 2_000)
            .unwrap();
        let err = preflight_full_stack(&verified, Some(&archive_path))
            .unwrap_err()
            .to_string();
        assert!(err.contains("schema"), "{err}");
        std::fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn unnamed_chunk_artifact_is_refused_before_import() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let artifact = sample_artifact(b"layer-a");
        let origin = crate::oci_artifact::MemoryArtifactRegistry::new();
        origin.put(&artifact, b"layer-a".to_vec()).unwrap();
        let mut payloads = BTreeMap::new();
        let plan = br#"{"plan":"plan-1"}"#.to_vec();
        let approval = br#"{"approval":"plan-1"}"#.to_vec();
        payloads.insert(
            "plans/plan-1.json".into(),
            ("application/json".into(), plan.clone()),
        );
        payloads.insert(
            "approvals/plan-1.json".into(),
            ("application/json".into(), approval.clone()),
        );
        payloads.insert(
            "releases/app@1.0.0/payload.bin".into(),
            ("application/octet-stream".into(), b"release".to_vec()),
        );
        payloads.insert(
            "schemas/edge.json".into(),
            ("application/json".into(), b"{}".to_vec()),
        );
        payloads.insert(
            "hub/tenkai-server".into(),
            ("application/octet-stream".into(), b"hub-bin".to_vec()),
        );
        insert_artifact_layers(&mut payloads, std::slice::from_ref(&artifact), &origin).unwrap();
        let weight = b"weight-bytes";
        let tmp = std::env::temp_dir().join(format!("tenkai-stack-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let archive_path = tmp.join("delivery.json");
        let source = tmp.join("weight.bin");
        std::fs::write(&source, weight).unwrap();
        let chunks = crate::offline_chunk_store::chunk_dir_beside(&archive_path).unwrap();
        let artifact_chunks =
            crate::offline_chunk_store::export_weight_chunks(&source, &chunks, 64).unwrap();
        crate::offline_chunk_store::insert_chunk_manifest(
            &mut payloads,
            vec![
                artifact_chunks.clone(),
                crate::offline_chunk_store::OfflineChunkArtifact {
                    digest: digest(b"extra-weight"),
                    size: 1,
                    media_type: "application/octet-stream".into(),
                    chunks: Vec::new(),
                },
            ],
        )
        .unwrap();
        insert_stack_manifest(
            &mut payloads,
            OfflineStackManifest {
                schema: STACK_MANIFEST_SCHEMA.into(),
                images: vec![artifact.digest.clone()],
                weights: vec![artifact_chunks.digest],
                schemas: vec!["schemas/edge.json".into()],
                hub: vec!["hub/tenkai-server".into()],
            },
        )
        .unwrap();
        let envelope = BundleEnvelope::create(
            BundleStatement {
                tenant_id: "tenant-1".into(),
                environment_id: "airgap-1".into(),
                plan_id: "plan-1".into(),
                plan_digest: digest(&plan),
                approval_digest: digest(&approval),
                release_ids: vec!["app@1.0.0".into()],
                exporter_identity: "exporter".into(),
                issued_at_unix_ms: 1_000,
                expires_at_unix_ms: 10_000,
                entries: Vec::new(),
            },
            payloads,
            &key,
        )
        .unwrap();
        envelope.save(&archive_path).unwrap();
        let verified = envelope
            .verify(&roots(&key, "exporter"), "tenant-1", "airgap-1", 2_000)
            .unwrap();
        let err = preflight_full_stack(&verified, Some(&archive_path))
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not name required weight"), "{err}");
        std::fs::remove_dir_all(tmp).unwrap();
    }

    fn digest_for(bytes: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(bytes))
    }

    fn image_manifest(config: &str, layers: &[&str]) -> (OciArtifactRef, Vec<u8>) {
        let media = "application/vnd.oci.image.manifest.v1+json";
        let body = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": media,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": 1},
            "layers": layers.iter().map(|layer| serde_json::json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": layer,
                "size": 1
            })).collect::<Vec<_>>(),
        })
        .to_string()
        .into_bytes();
        (
            OciArtifactRef {
                registry: "ghcr.io".into(),
                repository: "edge/app".into(),
                digest: digest_for(&body),
                media_type: media.into(),
                sbom: None,
            },
            body,
        )
    }

    fn blob_ref(digest: &str, media_type: &str) -> OciArtifactRef {
        OciArtifactRef {
            registry: "ghcr.io".into(),
            repository: "edge/app".into(),
            digest: digest.into(),
            media_type: media_type.into(),
            sbom: None,
        }
    }

    #[test]
    fn a_delta_for_an_image_update_does_not_need_reused_layers() {
        let registry = crate::oci_artifact::MemoryArtifactRegistry::new();
        let (config0, layer_a, config1, layer_b) = (
            digest_for(b"config-0"),
            digest_for(b"layer-a"),
            digest_for(b"config-1"),
            digest_for(b"layer-b"),
        );
        let (manifest0, bytes0) = image_manifest(&config0, &[&layer_a]);
        let (manifest1, bytes1) = image_manifest(&config1, &[&layer_a, &layer_b]);
        registry.put(&manifest0, bytes0).unwrap();
        registry.put(&manifest1, bytes1).unwrap();
        registry
            .put(
                &blob_ref(&config1, "application/vnd.oci.image.config.v1+json"),
                b"config-1".to_vec(),
            )
            .unwrap();
        registry
            .put(
                &blob_ref(&layer_b, "application/vnd.oci.image.layer.v1.tar"),
                b"layer-b".to_vec(),
            )
            .unwrap();
        let base = OfflineDeltaBase {
            schema: DELTA_BASE_SCHEMA.into(),
            base_release: "app@1.0.0".into(),
            layers: vec![manifest0.digest.clone(), config0.clone(), layer_a.clone()],
            weights: Vec::new(),
        };
        let mut payloads = BTreeMap::new();
        insert_artifact_layers_delta(
            &mut payloads,
            std::slice::from_ref(&manifest1),
            &registry,
            None,
            &base,
        )
        .unwrap();
        assert!(
            !payloads.contains_key(
                &blob_ref(&layer_a, "application/vnd.oci.image.layer.v1.tar")
                    .layer_entry_path()
                    .unwrap()
            )
        );
        assert!(payloads.contains_key(&manifest1.layer_entry_path().unwrap()));
        assert!(
            payloads.contains_key(
                &blob_ref(&layer_b, "application/vnd.oci.image.layer.v1.tar")
                    .layer_entry_path()
                    .unwrap()
            )
        );
        let listed: OfflineDeltaBase =
            serde_json::from_slice(&payloads.get(DELTA_BASE_PATH).unwrap().1).unwrap();
        assert!(listed.layers.contains(&layer_a), "{listed:?}");
    }
}
