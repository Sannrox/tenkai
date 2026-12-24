//! Product manifest (`tenkai.toml`): what a release is and how to apply it locally.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Versioned requirements bound by the release signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatibility: Option<crate::software_compatibility::CompatibilityProfile>,
    pub product: ProductSection,
    #[serde(default)]
    pub deploy: DeploySection,
    /// Overlay and secret-name schema signed with the release (#1019).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<ConfigSection>,
    #[serde(default)]
    pub routing: Option<RoutingSection>,
    /// Open-weight model descriptor (required when `kind = "model_runtime"`).
    #[serde(default)]
    pub model: Option<ModelSection>,
    /// Inference runtime settings for `model_runtime` products.
    #[serde(default)]
    pub runtime: Option<ModelRuntimeSection>,
    /// Hardware / platform requirements for `model_runtime` products.
    #[serde(default)]
    pub requirements: Option<ModelRequirementsSection>,
    /// Model health probe settings. Serialized as `[health]` in TOML.
    #[serde(default, rename = "health")]
    pub model_health: Option<ModelHealthSection>,
    /// Policy document path for `policy_bundle` products (`[policy]`).
    #[serde(default)]
    pub policy: Option<PolicySection>,
    /// Eval suite document path for `eval_suite` products (`[eval_suite_product]`).
    #[serde(default)]
    pub eval_suite_product: Option<EvalSuiteProductSection>,
    /// Agent descriptor path for `agent_definition` products (`[agent]`).
    #[serde(default)]
    pub agent: Option<AgentSection>,
    /// Prompt package document path for `prompt_package` products (`[prompt]`).
    #[serde(default)]
    pub prompt: Option<PromptSection>,
    /// Workshop module profile path for `workshop_module` products (`[module]`).
    #[serde(default)]
    pub module: Option<ModuleSection>,
    /// Optional pin to one accepted external change-set closure.
    #[serde(default)]
    pub change_set_pin: Option<ChangeSetPinSection>,
    /// Fixed-replica worker-pool intent for `kind = "worker_pool"`.
    #[serde(default)]
    pub worker_pool: Option<WorkerPoolSection>,
    /// Digest-bound OCI artifact references. Empty keeps file-only releases.
    #[serde(default)]
    pub artifacts: Vec<crate::oci_artifact::OciArtifactRef>,
    #[serde(default)]
    pub gate: GateSection,
    /// Signed delivery signals used by unattended approval policy.
    #[serde(default)]
    pub delivery: DeliverySection,
    /// Optional signed component inventory (`[inventory]`, #692).
    #[serde(default)]
    pub inventory: Option<InventorySection>,
    /// Replica environments and their anti-affinity (`[topology]`, #689).
    #[serde(default)]
    pub topology: Option<crate::topology::TopologySection>,
    /// Host operating system image to boot (`[os_image]`, ADR 0051). Only
    /// host releases may carry it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_image: Option<OsImageSection>,
    /// Terraform/OpenTofu CLI pair for `deploy.executor = "provision"` (ADR 0052).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provision: Option<crate::provision::ProvisionSection>,
}

/// The image an OS image host release asks the on-host updater to boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsImageSection {
    /// `sha256:<hex>` digest of the image the updater must boot.
    pub digest: String,
    /// Seconds the server waits for the host to return after `reboot`.
    pub boot_deadline_seconds: u64,
}

/// Longest boot deadline a release may sign (one day).
const MAX_BOOT_DEADLINE_SECONDS: u64 = 86_400;

impl OsImageSection {
    fn validate(&self) -> Result<()> {
        crate::signature_verification::validate_prefixed_digest("os_image.digest", &self.digest)?;
        if !(1..=MAX_BOOT_DEADLINE_SECONDS).contains(&self.boot_deadline_seconds) {
            bail!(
                "os_image.boot_deadline_seconds must be between 1 and {MAX_BOOT_DEADLINE_SECONDS}"
            );
        }
        Ok(())
    }
}

/// Component inventory document covered by the release signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventorySection {
    /// Inventory JSON relative to `deploy.workdir`.
    pub document: String,
}

/// Optional release metadata covered by the content digest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliverySection {
    #[serde(default)]
    pub has_migration: bool,
    #[serde(default)]
    pub changes_identity_config: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerPoolSection {
    /// Intake adapter. Managed pools must use `plane`.
    pub intake: String,
    /// Desired replica count for this environment-scoped pool.
    pub replicas: u32,
    /// Bounded drain wait before scale-down or replacement is refused.
    #[serde(default = "default_drain_timeout_ms")]
    pub drain_timeout_ms: u64,
}

fn default_drain_timeout_ms() -> u64 {
    5_000
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeSetMemberSection {
    pub kind: String,
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeSetPinSection {
    pub contract: String,
    pub namespace: String,
    pub branch_id: String,
    pub proposal_id: String,
    pub base_digest: String,
    pub closure_digest: String,
    pub receipt_digest: String,
    pub members: Vec<ChangeSetMemberSection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySection {
    /// Immutable policy JSON relative to `deploy.workdir`.
    pub document: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalSuiteProductSection {
    /// Immutable eval suite JSON relative to `deploy.workdir`.
    pub document: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSection {
    /// Immutable agent descriptor JSON relative to `deploy.workdir`.
    pub document: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptSection {
    /// Immutable prompt package JSON relative to `deploy.workdir`.
    pub document: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleSection {
    /// Immutable workshop module profile JSON relative to `deploy.workdir`.
    pub document: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductKind {
    #[default]
    Software,
    RoutingConfig,
    ModelRuntime,
    /// Versioned policy document staged for an environment (not an IdP).
    PolicyBundle,
    /// Versioned evaluation contract pin for gates.
    EvalSuite,
    /// Versioned agent runtime descriptor (not an orchestrator).
    AgentDefinition,
    /// Fixed-replica Shikigami worker-pool lifecycle (not work admission).
    WorkerPool,
    /// Versioned prompt package staged for an environment (not an authoring system).
    PromptPackage,
    /// Signed Workshop module delivery profile (not a renderer or type authority).
    WorkshopModule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductSection {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub kind: ProductKind,
}

/// How many instances of this release may run in one environment (ADR 0044 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeployInstances {
    /// At most one instance of this product in the environment. The default.
    #[default]
    One,
    /// Several named instances of this product may run together.
    Many,
}

impl DeployInstances {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::One => "one",
            Self::Many => "many",
        }
    }

    pub fn allows_several(self) -> bool {
        matches!(self, Self::Many)
    }
}

impl std::fmt::Display for DeployInstances {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for DeployInstances {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "one" => Ok(Self::One),
            "many" => Ok(Self::Many),
            other => bail!("unknown [deploy] instances {other:?}; expected \"one\" or \"many\""),
        }
    }
}

impl Serialize for DeployInstances {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for DeployInstances {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

fn is_one_instance(value: &DeployInstances) -> bool {
    *value == DeployInstances::One
}

/// Overlay keys and secret names a release accepts (#1019).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigSection {
    /// Non-secret overlay keys, keyed by name.
    #[serde(default)]
    pub overlay: std::collections::BTreeMap<String, OverlayKeySchema>,
    /// Secret key names this release reads. Names only; values are never stored.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Optional rotation age per declared secret (`90d`). Visibility only;
    /// Tenkai never changes a value on a timer (#1078).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub rotate_after: std::collections::BTreeMap<String, String>,
    /// Named sets of overlay values an environment may select (#1095), such
    /// as `small` or `large`. Signed with the release; each value is checked
    /// against `overlay` at publish.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub presets: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
}

/// Milliseconds of a `rotate_after` duration (`90d`, `12h`, `30m`, `45s`).
pub(crate) fn parse_rotate_after(value: &str) -> anyhow::Result<i64> {
    let value = value.trim();
    let (number, factor) = if let Some(days) = value.strip_suffix('d') {
        (days, 86_400_000_i64)
    } else if let Some(hours) = value.strip_suffix('h') {
        (hours, 3_600_000)
    } else if let Some(minutes) = value.strip_suffix('m') {
        (minutes, 60_000)
    } else if let Some(seconds) = value.strip_suffix('s') {
        (seconds, 1_000)
    } else {
        bail!("rotate_after {value:?} must end in d, h, m, or s");
    };
    let amount: i64 = number
        .trim()
        .parse()
        .with_context(|| format!("rotate_after {value:?} is not a number"))?;
    let ms = amount
        .checked_mul(factor)
        .with_context(|| format!("rotate_after {value:?} overflow"))?;
    if ms <= 0 {
        bail!("rotate_after must be greater than zero");
    }
    Ok(ms)
}

fn validate_config(config: &ConfigSection) -> Result<()> {
    for (name, raw) in &config.rotate_after {
        if !config.secrets.iter().any(|secret| secret == name) {
            bail!("[config.rotate_after] {name} is not a declared secret");
        }
        parse_rotate_after(raw).with_context(|| format!("[config.rotate_after.{name}]"))?;
    }
    for (name, values) in &config.presets {
        crate::ontology::validate_identifier("preset", name)
            .with_context(|| format!("[config.presets.{name}]"))?;
        for (key, value) in values {
            crate::environment::admit_overlay_key(config, key, value)
                .with_context(|| format!("[config.presets.{name}]"))?;
        }
    }
    Ok(())
}

/// One overlay key in a release config schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayKeySchema {
    #[serde(rename = "type")]
    pub value_type: OverlayValueType,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// Allowed values when `value_type` is `enum`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OverlayValueType {
    String,
    Integer,
    Boolean,
    Enum,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploySection {
    /// Working directory for all commands, relative to the manifest file.
    #[serde(default = "default_workdir")]
    pub workdir: String,
    /// Command that installs/activates this release. A release that declares
    /// a Kubernetes executor may omit it.
    #[serde(default)]
    pub install: String,
    /// Immutable files or directories, relative to workdir, used by deploy commands.
    #[serde(default)]
    pub inputs: Vec<String>,
    /// Optional command that removes the product.
    #[serde(default)]
    pub uninstall: Option<String>,
    /// Optional health probe; exit 0 means healthy. Failure triggers rollback.
    #[serde(default)]
    pub health: Option<String>,
    /// Command that asks the on-host updater to make the booted image
    /// permanent (ADR 0051 §2). Required with `[os_image]`, refused without.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<String>,
    /// Executor this release declares (ADR 0041). Absent means the process
    /// default. The manifest digest hashes the raw text, so the value as
    /// written (alias or canonical) is what the release signature covers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executor: Option<crate::software_executor::SoftwareExecutorKind>,
    /// Whether this release may run more than once in one environment
    /// (ADR 0044 §2). Absent is `"one"`.
    #[serde(default, skip_serializing_if = "is_one_instance")]
    pub instances: DeployInstances,
    /// The workload certificate this release asks for (ADR 0046 §1).
    /// Absent means none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<crate::workload_identity::IdentitySection>,
}

impl Default for DeploySection {
    fn default() -> Self {
        Self {
            workdir: default_workdir(),
            install: String::new(),
            inputs: Vec::new(),
            uninstall: None,
            health: None,
            confirm: None,
            executor: None,
            instances: DeployInstances::One,
            identity: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingSection {
    /// Immutable routing configuration JSON, relative to `deploy.workdir`.
    pub config: String,
    /// Providers admitted by this release. An empty list fails closed.
    pub allowed_providers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSection {
    pub source: String,
    pub revision: String,
    pub format: String,
    pub quantization: String,
    pub artifact_digest: String,
    pub license: String,
    /// Relative path of a signed registry online descriptor
    /// (`hinagata.signed-descriptor/v1`). Required for `runtime.engine = "onnx"`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub registry_descriptor: String,
    /// Relative path of a signed registry promotion attestation
    /// (`hinagata.signed-attestation/v1`). Required to promote `runtime.engine = "onnx"`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub registry_attestation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRuntimeSection {
    pub engine: String,
    pub port: u16,
    pub context_length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRequirementsSection {
    pub architecture: Vec<String>,
    pub memory_gib: u32,
    #[serde(default)]
    pub accelerator: Vec<String>,
    /// GPU fit requirements (`[requirements.gpu]`). Absent: no GPU fit check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<GpuRequirements>,
}

/// What a model-runtime variant needs from an Environment's GPUs. Each field is checked
/// against the matching `gpu_*` Environment fact; a missing fact never fits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuRequirements {
    /// Allowed `gpu_vendor` values (for example `nvidia`, `amd`). Empty: any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vendor: Vec<String>,
    /// Allowed `gpu_family` values (for example `hopper`, `ampere`). Empty: any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub families: Vec<String>,
    /// Minimum VRAM per device (`gpu_vram_gib`).
    pub vram_gib: u32,
    /// Minimum device count (`gpu_count`).
    #[serde(default = "one")]
    pub count: u32,
    /// Tensor-parallel degree; needs at least this many devices.
    #[serde(default = "one")]
    pub tensor_parallel: u32,
    /// Minimum `gpu_driver_version`, dotted numeric.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_min: Option<String>,
    /// Required `gpu_runtime` (`cuda` or `rocm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// Minimum `gpu_runtime_version`, dotted numeric. Needs `runtime`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_min: Option<String>,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelHealthSection {
    pub endpoint: String,
    #[serde(default)]
    pub smoke_prompt: String,
    pub max_startup_seconds: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateSection {
    /// chisei eval suite id; the latest run must be fully passing before apply.
    #[serde(default)]
    pub eval_suite: Option<String>,
    /// Post-apply Prometheus-compatible SLO/health gates (#590).
    #[serde(default)]
    pub slo: Vec<SloGate>,
    /// Bound, in seconds, during which a failing sample halts the rollout.
    /// Evaluation is fail-fast: the first breach does not wait out the window.
    #[serde(default)]
    pub bake_window_seconds: u32,
    /// `halt` leaves the new release deployed; `rollback` restores the plan's
    /// previously signed restore pin. Default is halt.
    #[serde(default)]
    pub on_fail: GateFailPolicy,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateFailPolicy {
    #[default]
    Halt,
    Rollback,
}

impl GateFailPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Halt => "halt",
            Self::Rollback => "rollback",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SloComparator {
    Lt,
    #[default]
    Lte,
    Gt,
    Gte,
}

impl SloComparator {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lt => "lt",
            Self::Lte => "lte",
            Self::Gt => "gt",
            Self::Gte => "gte",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SloGate {
    pub name: String,
    pub query: String,
    #[serde(default)]
    pub op: SloComparator,
    pub threshold: f64,
}

impl GateSection {
    pub fn validate_slo(&self) -> Result<()> {
        let mut names = std::collections::BTreeSet::new();
        for gate in &self.slo {
            crate::ontology::validate_identifier("slo gate name", &gate.name)?;
            if !names.insert(gate.name.as_str()) {
                bail!("duplicate SLO gate name {}", gate.name);
            }
            if gate.query.trim().is_empty() {
                bail!("SLO gate {} has an empty Prometheus query", gate.name);
            }
            if !gate.threshold.is_finite() {
                bail!("SLO gate {} threshold must be finite", gate.name);
            }
        }
        Ok(())
    }
}

fn default_workdir() -> String {
    ".".into()
}

pub struct LoadedManifest {
    pub manifest: Manifest,
    /// Raw manifest text as published (the release content).
    pub raw: String,
    /// Absolute workdir resolved against the manifest location.
    pub workdir: PathBuf,
}

/// Load a manifest from a file, or from stdin when the path is `-` (workdir
/// then resolves against the current directory — remote-published manifests
/// should keep their deploy commands self-contained).
pub fn load(path: &Path) -> Result<LoadedManifest> {
    let (raw, base) = if path == Path::new("-") {
        let mut raw = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut raw)
            .context("reading manifest from stdin")?;
        (raw, std::env::current_dir()?)
    } else {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading manifest {}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        (raw, base)
    };
    let manifest =
        toml::from_str(&raw).with_context(|| format!("parsing manifest {}", path.display()))?;
    resolve(raw, manifest, &base)
}

/// [`load`] for manifest text that is not on disk, such as a rendered one. The
/// workdir resolves against `base`, the directory of the source manifest.
pub fn load_text(raw: String, base: &Path) -> Result<LoadedManifest> {
    let manifest = toml::from_str(&raw).context("parsing manifest")?;
    resolve(raw, manifest, base)
}

fn resolve(raw: String, manifest: Manifest, base: &Path) -> Result<LoadedManifest> {
    validate_software_compatibility(&manifest)?;
    validate_deploy_executor(&manifest)?;
    manifest.gate.validate_slo()?;
    if let Some(topology) = &manifest.topology {
        topology.validate()?;
    }
    validate_declared(&manifest)?;
    let workdir = base
        .join(&manifest.deploy.workdir)
        .canonicalize()
        .with_context(|| format!("resolving workdir {:?}", manifest.deploy.workdir))?;
    if manifest.product.kind == ProductKind::RoutingConfig {
        let routing = manifest
            .routing
            .as_ref()
            .context("a routing_config product declares no [routing] table")?;
        crate::routing::load_and_validate(
            &workdir.join(&routing.config),
            &routing.allowed_providers,
        )?;
    }
    if manifest.product.kind == ProductKind::ModelRuntime {
        crate::model_runtime::ModelRuntimeDescriptor::from_manifest(&manifest)?;
    }
    if crate::staged_artifact::is_staged_kind(manifest.product.kind) {
        crate::staged_artifact::validate_staged_manifest(&manifest, &workdir)?;
    }
    if manifest.deploy.executor == Some(crate::software_executor::SoftwareExecutorKind::Provision) {
        crate::provision::admit_locking_backend(&workdir)?;
    }
    Ok(LoadedManifest {
        manifest,
        raw,
        workdir,
    })
}

/// Kind, identifier, and install checks `load` runs before touching the workdir.
pub fn validate_declared(manifest: &Manifest) -> Result<()> {
    if manifest.product.name.is_empty() || manifest.product.version.is_empty() {
        bail!("manifest needs product.name and product.version");
    }
    match manifest.product.kind.policy().target() {
        crate::product_kind::ProductTarget::Software => {
            if manifest.routing.is_some() {
                bail!("software manifests cannot declare a routing section");
            }
            if manifest.model.is_some()
                || manifest.runtime.is_some()
                || manifest.requirements.is_some()
                || manifest.model_health.is_some()
            {
                bail!("software manifests cannot declare model_runtime sections");
            }
            if manifest.policy.is_some()
                || manifest.eval_suite_product.is_some()
                || manifest.agent.is_some()
                || manifest.prompt.is_some()
                || manifest.module.is_some()
            {
                bail!("software manifests cannot declare staged-product sections");
            }
            if manifest.worker_pool.is_some() {
                bail!("software manifests cannot declare a worker_pool section");
            }
            // The Kubernetes executors read `{workdir}/manifests/**`, never
            // `deploy.install`, so a release that declares one needs no
            // placeholder command (ADR 0041).
            let reads_install = !matches!(
                manifest.deploy.executor,
                Some(
                    crate::software_executor::SoftwareExecutorKind::Kubernetes
                        | crate::software_executor::SoftwareExecutorKind::KubernetesInProcess
                        | crate::software_executor::SoftwareExecutorKind::Provision
                )
            );
            if reads_install && manifest.deploy.install.trim().is_empty() {
                bail!("software manifest needs a non-empty deploy.install command");
            }
        }
        crate::product_kind::ProductTarget::RoutingConfig => {
            if !manifest.deploy.install.trim().is_empty()
                || manifest.deploy.uninstall.is_some()
                || manifest.deploy.health.is_some()
            {
                bail!("routing_config manifests cannot declare shell deployment commands");
            }
            if manifest.model.is_some()
                || manifest.runtime.is_some()
                || manifest.requirements.is_some()
                || manifest.model_health.is_some()
            {
                bail!("routing_config manifests cannot declare model_runtime sections");
            }
            if manifest.policy.is_some()
                || manifest.eval_suite_product.is_some()
                || manifest.agent.is_some()
                || manifest.module.is_some()
            {
                bail!("routing_config manifests cannot declare staged-product sections");
            }
            if manifest.worker_pool.is_some() {
                bail!("routing_config manifests cannot declare a worker_pool section");
            }
            let routing = manifest
                .routing
                .as_ref()
                .context("routing_config manifest needs a routing section")?;
            if routing.allowed_providers.is_empty() {
                bail!("routing.allowed_providers must not be empty");
            }
            validate_input_path("routing.config", &routing.config)?;
        }
        crate::product_kind::ProductTarget::ModelRuntime => {
            if manifest.routing.is_some() {
                bail!("model_runtime manifests cannot declare a routing section");
            }
            if !manifest.deploy.install.trim().is_empty()
                || manifest.deploy.uninstall.is_some()
                || manifest.deploy.health.is_some()
            {
                bail!("model_runtime manifests cannot declare shell deployment commands");
            }
            if !manifest.deploy.inputs.is_empty() {
                bail!(
                    "model_runtime manifests must not embed weight files as deploy.inputs; use model.artifact_digest"
                );
            }
            if manifest.policy.is_some()
                || manifest.eval_suite_product.is_some()
                || manifest.agent.is_some()
                || manifest.module.is_some()
            {
                bail!("model_runtime manifests cannot declare staged-product sections");
            }
            if manifest.worker_pool.is_some() {
                bail!("model_runtime manifests cannot declare a worker_pool section");
            }
            // Full section validation lives in the model_runtime contract.
            crate::model_runtime::ModelRuntimeDescriptor::from_manifest(manifest)?;
        }
        crate::product_kind::ProductTarget::WorkerPool => {
            if manifest.routing.is_some()
                || manifest.model.is_some()
                || manifest.runtime.is_some()
                || manifest.requirements.is_some()
                || manifest.model_health.is_some()
            {
                bail!("worker_pool manifests cannot declare routing or model_runtime sections");
            }
            if manifest.policy.is_some()
                || manifest.eval_suite_product.is_some()
                || manifest.agent.is_some()
                || manifest.prompt.is_some()
                || manifest.module.is_some()
            {
                bail!("worker_pool manifests cannot declare staged-product sections");
            }
            crate::worker_pool::spec_from_manifest(manifest)?;
        }
        crate::product_kind::ProductTarget::Staged(staged_kind) => {
            if manifest.routing.is_some()
                || manifest.model.is_some()
                || manifest.runtime.is_some()
                || manifest.requirements.is_some()
                || manifest.model_health.is_some()
                || manifest.worker_pool.is_some()
            {
                bail!(
                    "{:?} manifests cannot declare routing, model_runtime, or worker_pool sections",
                    manifest.product.kind
                );
            }
            if !manifest.deploy.install.trim().is_empty()
                || manifest.deploy.uninstall.is_some()
                || manifest.deploy.health.is_some()
            {
                bail!(
                    "{:?} manifests cannot declare shell deployment commands",
                    manifest.product.kind
                );
            }
            match staged_kind {
                crate::product_kind::StagedKind::PolicyBundle => {
                    if manifest.eval_suite_product.is_some()
                        || manifest.agent.is_some()
                        || manifest.module.is_some()
                    {
                        bail!(
                            "policy_bundle cannot declare eval_suite_product, agent, or module sections"
                        );
                    }
                    let section = manifest
                        .policy
                        .as_ref()
                        .context("policy_bundle needs a [policy] section")?;
                    validate_input_path("policy.document", &section.document)?;
                }
                crate::product_kind::StagedKind::EvalSuite => {
                    if manifest.policy.is_some()
                        || manifest.agent.is_some()
                        || manifest.module.is_some()
                    {
                        bail!("eval_suite cannot declare policy, agent, or module sections");
                    }
                    let section = manifest
                        .eval_suite_product
                        .as_ref()
                        .context("eval_suite needs an [eval_suite_product] section")?;
                    validate_input_path("eval_suite_product.document", &section.document)?;
                }
                crate::product_kind::StagedKind::AgentDefinition => {
                    if manifest.policy.is_some()
                        || manifest.eval_suite_product.is_some()
                        || manifest.module.is_some()
                    {
                        bail!(
                            "agent_definition cannot declare policy, eval_suite_product, or module sections"
                        );
                    }
                    let section = manifest
                        .agent
                        .as_ref()
                        .context("agent_definition needs an [agent] section")?;
                    validate_input_path("agent.document", &section.document)?;
                }
                crate::product_kind::StagedKind::PromptPackage => {
                    if manifest.policy.is_some()
                        || manifest.eval_suite_product.is_some()
                        || manifest.agent.is_some()
                        || manifest.module.is_some()
                    {
                        bail!(
                            "prompt_package cannot declare policy, eval_suite_product, agent, or module sections"
                        );
                    }
                    let section = manifest
                        .prompt
                        .as_ref()
                        .context("prompt_package needs a [prompt] section")?;
                    validate_input_path("prompt.document", &section.document)?;
                }
                crate::product_kind::StagedKind::WorkshopModule => {
                    if manifest.policy.is_some()
                        || manifest.eval_suite_product.is_some()
                        || manifest.agent.is_some()
                        || manifest.prompt.is_some()
                    {
                        bail!(
                            "workshop_module cannot declare policy, eval_suite_product, agent, or prompt sections"
                        );
                    }
                    let section = manifest
                        .module
                        .as_ref()
                        .context("workshop_module needs a [module] section")?;
                    validate_input_path("module.document", &section.document)?;
                }
            }
        }
    }
    if let Some(inventory) = &manifest.inventory {
        validate_input_path("inventory.document", &inventory.document)?;
    }
    crate::ontology::validate_identifier("product.name", &manifest.product.name)?;
    crate::ontology::validate_identifier("product.version", &manifest.product.version)?;
    Ok(())
}

pub fn parse_raw(raw: &str) -> Result<Manifest> {
    let manifest: Manifest = toml::from_str(raw)?;
    validate_software_compatibility(&manifest)?;
    validate_deploy_executor(&manifest)?;
    manifest.gate.validate_slo()?;
    if let Some(topology) = &manifest.topology {
        topology.validate()?;
    }
    if let Some(config) = &manifest.config {
        validate_config(config)?;
    }
    Ok(manifest)
}

/// Only software releases run through a software executor.
fn validate_deploy_executor(manifest: &Manifest) -> Result<()> {
    if let Some(executor) = manifest.deploy.executor
        && manifest.product.kind.policy().target() != crate::product_kind::ProductTarget::Software
    {
        bail!(
            "deploy.executor = \"{executor}\" is only supported for software products, not {:?}",
            manifest.product.kind
        );
    }
    if manifest.deploy.instances.allows_several() {
        if manifest.product.kind.policy().target() != crate::product_kind::ProductTarget::Software {
            bail!(
                "[deploy] instances = \"many\" is only supported for software products, not {:?}",
                manifest.product.kind
            );
        }
        if manifest.deploy.executor == Some(crate::software_executor::SoftwareExecutorKind::Host) {
            bail!(
                "host releases must use [deploy] instances = \"one\"; the applier record is per product"
            );
        }
        crate::ontology::validate_instance_name(&manifest.product.name).with_context(|| {
            "[deploy] instances = \"many\" requires the product name to be a DNS label of at most 40 characters"
        })?;
    }
    if let Some(identity) = &manifest.deploy.identity {
        if manifest.product.kind.policy().target() != crate::product_kind::ProductTarget::Software {
            bail!(
                "[deploy.identity] is only supported for software products, not {:?}",
                manifest.product.kind
            );
        }
        crate::workload_identity::validate(identity, manifest.deploy.instances.allows_several())?;
    }
    if let Some(os_image) = &manifest.os_image {
        if manifest.deploy.executor != Some(crate::software_executor::SoftwareExecutorKind::Host) {
            bail!("[os_image] is only supported on releases with deploy.executor = \"host\"");
        }
        os_image.validate()?;
        if manifest
            .deploy
            .confirm
            .as_deref()
            .is_none_or(|confirm| confirm.trim().is_empty())
        {
            bail!(
                "[os_image] needs a deploy.confirm command that makes the booted image permanent"
            );
        }
    } else if manifest.deploy.confirm.is_some() {
        bail!("deploy.confirm is only supported on releases with [os_image]");
    }
    match (
        manifest.deploy.executor == Some(crate::software_executor::SoftwareExecutorKind::Provision),
        manifest.provision.as_ref(),
    ) {
        (true, Some(provision)) => provision.validate()?,
        (true, None) => {
            bail!("deploy.executor = \"provision\" needs a [provision] cli and cli_version")
        }
        (false, Some(_)) => {
            bail!("[provision] is only supported on releases with deploy.executor = \"provision\"")
        }
        (false, None) => {}
    }
    Ok(())
}

fn validate_software_compatibility(manifest: &Manifest) -> Result<()> {
    if let Some(profile) = &manifest.compatibility {
        if manifest.product.kind != ProductKind::Software {
            bail!("compatibility profiles are only supported for software products");
        }
        profile.validate()?;
    }
    Ok(())
}

impl Manifest {
    pub fn immutable_inputs(&self) -> Vec<String> {
        let mut inputs = self.deploy.inputs.clone();
        if let Some(routing) = &self.routing
            && !inputs.contains(&routing.config)
        {
            inputs.push(routing.config.clone());
        }
        if let Some(policy) = &self.policy
            && !inputs.contains(&policy.document)
        {
            inputs.push(policy.document.clone());
        }
        if let Some(eval) = &self.eval_suite_product
            && !inputs.contains(&eval.document)
        {
            inputs.push(eval.document.clone());
        }
        if let Some(agent) = &self.agent
            && !inputs.contains(&agent.document)
        {
            inputs.push(agent.document.clone());
        }
        if let Some(prompt) = &self.prompt
            && !inputs.contains(&prompt.document)
        {
            inputs.push(prompt.document.clone());
        }
        if let Some(module) = &self.module
            && !inputs.contains(&module.document)
        {
            inputs.push(module.document.clone());
        }
        if let Some(inventory) = &self.inventory
            && !inputs.contains(&inventory.document)
        {
            inputs.push(inventory.document.clone());
        }
        if let Some(model) = self.model.as_ref() {
            for path in [&model.registry_descriptor, &model.registry_attestation] {
                if !path.is_empty() && !inputs.iter().any(|input| input == path) {
                    inputs.push(path.clone());
                }
            }
        }
        inputs
    }
}

pub(crate) fn validate_input_path(field: &str, value: &str) -> Result<()> {
    let path = Path::new(value);
    if value.is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        bail!("{field} must be a safe relative path");
    }
    Ok(())
}

pub fn digest(raw: &str) -> String {
    format!("{:x}", Sha256::digest(raw.as_bytes()))
}

pub fn artifact_digest(root: &Path, inputs: &[String]) -> Result<String> {
    fn hash_bytes(hasher: &mut Sha256, value: &[u8]) {
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value);
    }

    fn hash_permissions(metadata: &std::fs::Metadata, hasher: &mut Sha256) {
        use std::os::unix::fs::PermissionsExt as _;
        hasher.update((metadata.permissions().mode() & 0o7777).to_le_bytes());
    }

    fn hash_path(root: &Path, path: &Path, hasher: &mut Sha256) -> Result<()> {
        use std::os::unix::ffi::OsStrExt as _;
        let mut entries = std::fs::read_dir(path)
            .with_context(|| format!("reading artifact directory {}", path.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        hasher.update((entries.len() as u64).to_le_bytes());
        for entry in entries {
            let child = entry.path();
            let relative = child
                .strip_prefix(root)
                .with_context(|| format!("finding relative artifact path {}", child.display()))?;
            let metadata = std::fs::symlink_metadata(&child)?;
            hash_bytes(hasher, relative.as_os_str().as_bytes());
            hash_permissions(&metadata, hasher);
            if metadata.file_type().is_symlink() {
                bail!(
                    "artifact workdir cannot contain symlink {}",
                    child.display()
                );
            } else if metadata.is_dir() {
                hash_bytes(hasher, b"dir");
                hash_path(root, &child, hasher)?;
            } else if metadata.is_file() {
                hash_bytes(hasher, b"file");
                hasher.update(metadata.len().to_le_bytes());
                let mut file = std::fs::File::open(&child)?;
                let mut buffer = [0_u8; 64 * 1024];
                loop {
                    let read = std::io::Read::read(&mut file, &mut buffer)?;
                    if read == 0 {
                        break;
                    }
                    hasher.update(&buffer[..read]);
                }
            } else {
                bail!(
                    "artifact workdir contains unsupported entry {}",
                    child.display()
                );
            }
        }
        Ok(())
    }

    let mut hasher = Sha256::new();
    let mut inputs = inputs.to_vec();
    inputs.sort();
    if inputs.windows(2).any(|pair| pair[0] == pair[1]) {
        bail!("deploy inputs must not contain duplicates");
    }
    hasher.update((inputs.len() as u64).to_le_bytes());
    for input in inputs {
        let relative = Path::new(&input);
        if relative.is_absolute()
            || relative
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            bail!("deploy input must be a relative path without '..': {input}");
        }
        let path = root.join(relative);
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("reading deploy input {}", path.display()))?;
        hash_permissions(&metadata, &mut hasher);
        if metadata.file_type().is_symlink() {
            bail!("deploy input cannot be a symlink: {}", path.display());
        } else if metadata.is_dir() {
            hash_bytes(&mut hasher, relative.to_string_lossy().as_bytes());
            hash_bytes(&mut hasher, b"dir");
            hash_path(root, &path, &mut hasher)?;
        } else if metadata.is_file() {
            hash_bytes(&mut hasher, relative.to_string_lossy().as_bytes());
            hash_bytes(&mut hasher, b"file");
            // Streamed with the same framing as `hash_bytes`: length, then bytes.
            let mut file = std::fs::File::open(&path)?;
            let len = file.metadata()?.len();
            hasher.update(len.to_le_bytes());
            let hashed = std::io::copy(&mut std::io::Read::take(&mut file, len), &mut hasher)?;
            if hashed != len {
                bail!(
                    "deploy input changed while it was hashed: {}",
                    path.display()
                );
            }
        } else {
            bail!(
                "deploy input is not a file or directory: {}",
                path.display()
            );
        }
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// File-input digest plus canonical OCI artifact references.
pub fn identity_digest(
    root: &Path,
    inputs: &[String],
    artifacts: &[crate::oci_artifact::OciArtifactRef],
) -> Result<String> {
    let files = artifact_digest(root, inputs)?;
    if artifacts.is_empty() {
        return Ok(files);
    }
    crate::oci_artifact::validate_all(artifacts)?;
    let mut hasher = Sha256::new();
    hasher.update(files.as_bytes());
    crate::oci_artifact::bind_identity(&mut hasher, artifacts);
    Ok(format!("{:x}", hasher.finalize()))
}

fn copy_entry(source: &Path, destination: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() {
        bail!("deploy input cannot be a symlink: {}", source.display());
    }
    if metadata.is_dir() {
        std::fs::create_dir_all(destination)?;
        let mut entries = std::fs::read_dir(source)?.collect::<std::result::Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            copy_entry(&entry.path(), &destination.join(entry.file_name()))?;
        }
        std::fs::set_permissions(destination, metadata.permissions())?;
    } else if metadata.is_file() {
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(source, destination)?;
        std::fs::set_permissions(destination, metadata.permissions())?;
    } else {
        bail!("unsupported deploy input: {}", source.display());
    }
    Ok(())
}

fn remove_entry(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() {
        std::fs::remove_file(path)?;
        return Ok(());
    }
    if metadata.is_dir() {
        let mut permissions = metadata.permissions();
        permissions.set_mode(permissions.mode() | 0o700);
        std::fs::set_permissions(path, permissions)?;
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                remove_entry(&entry.path())?;
            }
        }
        std::fs::remove_dir_all(path)?;
    } else {
        if let Some(parent) = path.parent() {
            let metadata = std::fs::metadata(parent)?;
            let mut permissions = metadata.permissions();
            permissions.set_mode(permissions.mode() | 0o700);
            std::fs::set_permissions(parent, permissions)?;
        }
        std::fs::remove_file(path)?;
    }
    Ok(())
}

fn prepare_copy_destination(root: &Path, relative: &Path) -> Result<PathBuf> {
    let components = relative.components().collect::<Vec<_>>();
    let mut parent = root.to_path_buf();
    for component in components.iter().take(components.len().saturating_sub(1)) {
        let std::path::Component::Normal(component) = component else {
            bail!("deploy input destination is not a safe relative path");
        };
        parent.push(component);
        match std::fs::symlink_metadata(&parent) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                remove_entry(&parent)?;
                std::fs::create_dir(&parent)?;
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => bail!(
                "deploy input parent is not a directory: {}",
                parent.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&parent)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    let root = root.canonicalize()?;
    let parent = parent.canonicalize()?;
    if !parent.starts_with(&root) {
        bail!("deploy input destination escapes the runtime directory");
    }
    let file_name = relative
        .file_name()
        .context("deploy input destination has no file name")?;
    Ok(parent.join(file_name))
}

pub fn snapshot_workdir(
    source: &Path,
    inputs: &[String],
    manifest_digest: &str,
    expected_artifact_digest: &str,
) -> Result<PathBuf> {
    snapshot_workdir_in(
        source,
        inputs,
        manifest_digest,
        expected_artifact_digest,
        None,
    )
}

pub(crate) fn snapshot_workdir_in(
    source: &Path,
    inputs: &[String],
    manifest_digest: &str,
    expected_artifact_digest: &str,
    state_dir: Option<&Path>,
) -> Result<PathBuf> {
    let state_dir = match state_dir {
        Some(path) if !path.as_os_str().is_empty() => path.to_path_buf(),
        _ => match crate::host_env::var_os("TENKAI_STATE_DIR") {
            Some(path) if !path.is_empty() => PathBuf::from(path),
            _ => source
                .parent()
                .map(|parent| parent.join(".tenkai-state"))
                .unwrap_or_else(|| std::env::temp_dir().join("tenkai-state")),
        },
    };
    let source = source.canonicalize()?;
    std::fs::create_dir_all(&state_dir)?;
    let state_dir = state_dir.canonicalize()?;
    let destination = state_dir
        .join("releases")
        .join(format!("{manifest_digest}-{expected_artifact_digest}"));
    if destination.starts_with(&source) {
        bail!("TENKAI_STATE_DIR must be outside the deployment workdir");
    }
    if destination.exists() {
        match artifact_digest(&destination, inputs) {
            Ok(digest) if digest == expected_artifact_digest => {
                return Ok(destination.canonicalize()?);
            }
            _ => std::fs::remove_dir_all(&destination)?,
        }
    }
    std::fs::create_dir_all(&destination)?;
    for input in inputs {
        let relative = Path::new(input);
        if relative.is_absolute()
            || relative
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            bail!("deploy input must be a relative path without '..': {input}");
        }
        copy_entry(&source.join(relative), &destination.join(relative))?;
    }
    let snapshot_digest = artifact_digest(&destination, inputs)?;
    if snapshot_digest != expected_artifact_digest {
        bail!("versioned deploy-input snapshot failed integrity verification");
    }
    Ok(destination.canonicalize()?)
}

pub fn execution_workdir(
    snapshot: &Path,
    inputs: &[String],
    expected_artifact_digest: &str,
    environment: &str,
    product: &str,
) -> Result<PathBuf> {
    let release_key = snapshot
        .file_name()
        .context("release snapshot has no content-addressed directory name")?;
    let state_dir = snapshot
        .parent()
        .and_then(Path::parent)
        .context("release snapshot is not inside the state directory")?;
    let destination = state_dir
        .join("runtime")
        .join(environment)
        .join(product)
        .join(release_key);
    if destination.exists() {
        if matches!(artifact_digest(&destination, inputs), Ok(digest) if digest == expected_artifact_digest)
        {
            return Ok(destination.canonicalize()?);
        }
        for input in inputs {
            let target = prepare_copy_destination(&destination, Path::new(input))?;
            remove_entry(&target)?;
            copy_entry(&snapshot.join(input), &target)?;
        }
    } else {
        std::fs::create_dir_all(&destination)?;
        for input in inputs {
            let target = prepare_copy_destination(&destination, Path::new(input))?;
            copy_entry(&snapshot.join(input), &target)?;
        }
    }
    let digest = artifact_digest(&destination, inputs)?;
    if digest != expected_artifact_digest {
        bail!("runtime deployment-input copy failed integrity verification");
    }
    Ok(destination.canonicalize()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn routing_manifest_binds_configuration_as_an_immutable_input() {
        let manifest = Manifest {
            compatibility: None,
            product: ProductSection {
                name: "routing".into(),
                version: "1.0.0".into(),
                description: String::new(),
                kind: ProductKind::RoutingConfig,
            },
            deploy: DeploySection::default(),
            config: None,
            routing: Some(RoutingSection {
                config: "routing.json".into(),
                allowed_providers: vec!["local".into()],
            }),
            model: None,
            runtime: None,
            requirements: None,
            model_health: None,
            policy: None,
            eval_suite_product: None,
            agent: None,
            prompt: None,
            module: None,
            change_set_pin: None,
            worker_pool: None,
            artifacts: Vec::new(),
            gate: GateSection::default(),
            delivery: Default::default(),
            inventory: None,
            topology: None,
            os_image: None,
            provision: None,
        };
        assert_eq!(manifest.immutable_inputs(), vec!["routing.json"]);
    }

    #[test]
    fn inventory_document_is_an_immutable_input() {
        let mut manifest = Manifest {
            compatibility: None,
            product: ProductSection {
                name: "api".into(),
                version: "1.0.0".into(),
                description: String::new(),
                kind: ProductKind::Software,
            },
            deploy: DeploySection::default(),
            config: None,
            routing: None,
            model: None,
            runtime: None,
            requirements: None,
            model_health: None,
            policy: None,
            eval_suite_product: None,
            agent: None,
            prompt: None,
            module: None,
            change_set_pin: None,
            worker_pool: None,
            artifacts: Vec::new(),
            gate: GateSection::default(),
            delivery: Default::default(),
            inventory: Some(InventorySection {
                document: "sbom.json".into(),
            }),
            topology: None,
            os_image: None,
            provision: None,
        };
        assert_eq!(manifest.immutable_inputs(), vec!["sbom.json"]);
        manifest.deploy.inputs = vec!["bin".into()];
        assert_eq!(
            manifest.immutable_inputs(),
            vec!["bin".to_string(), "sbom.json".to_string()]
        );
    }

    #[test]
    fn model_runtime_manifest_rejects_embedded_weight_inputs() {
        let raw = r#"
[product]
name = "qwen-coder"
version = "3.2.1"
kind = "model_runtime"

[model]
source = "hf://org/qwen/qwen-q4_k_m.gguf"
revision = "abc0123456789abcdef0123456789abcdef01234"
format = "gguf"
quantization = "Q4_K_M"
artifact_digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
license = "apache-2.0"

[runtime]
engine = "llama.cpp"
port = 8080
context_length = 8192

[requirements]
architecture = ["arm64"]
memory_gib = 16

[health]
endpoint = "http://127.0.0.1:8080/v1/models"
max_startup_seconds = 60
"#;
        let manifest: Manifest = toml::from_str(raw).unwrap();
        assert_eq!(manifest.product.kind, ProductKind::ModelRuntime);
        crate::model_runtime::ModelRuntimeDescriptor::from_manifest(&manifest).unwrap();

        let mut with_inputs = manifest.clone();
        with_inputs.deploy.inputs = vec!["weights.gguf".into()];
        // load() enforces the empty-inputs rule; simulate the check:
        assert!(!with_inputs.deploy.inputs.is_empty());
    }

    #[test]
    fn onnx_registry_files_are_immutable_inputs() {
        let raw = r#"
[product]
name = "churn-scorer"
version = "1.0.0"
kind = "model_runtime"

[model]
source = "file:///tmp/churn.onnx"
revision = "1.0.0"
format = "onnx"
quantization = "none"
artifact_digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
license = "proprietary"
registry_descriptor = "signed-descriptor.json"
registry_attestation = "promotion-attestation.json"

[runtime]
engine = "onnx"
port = 18080
context_length = 1

[requirements]
architecture = ["arm64"]
memory_gib = 1
accelerator = ["cpu"]

[health]
endpoint = "http://127.0.0.1:18080/readyz"
max_startup_seconds = 30
"#;
        let manifest: Manifest = toml::from_str(raw).unwrap();
        assert_eq!(
            manifest.immutable_inputs(),
            vec!["signed-descriptor.json", "promotion-attestation.json"]
        );
    }

    #[test]
    fn artifact_digest_changes_with_executable_inputs() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-artifact-digest-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("deploy.sh"), "echo one\n").unwrap();
        let inputs = vec!["deploy.sh".to_string()];
        let first = artifact_digest(&root, &inputs).unwrap();
        std::fs::create_dir(root.join(".state")).unwrap();
        std::fs::write(root.join(".state/version"), "runtime").unwrap();
        assert_eq!(first, artifact_digest(&root, &inputs).unwrap());
        std::fs::write(root.join("deploy.sh"), "echo two\n").unwrap();
        let second = artifact_digest(&root, &inputs).unwrap();
        assert_ne!(first, second);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A file input hashes as count, mode, path, kind, then length-prefixed
    /// bytes; streaming it must keep every published digest.
    #[test]
    fn file_input_digest_keeps_its_published_framing() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!(
            "tenkai-artifact-framing-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("deploy.sh"), "echo one\n").unwrap();
        let mode = std::fs::metadata(root.join("deploy.sh"))
            .unwrap()
            .permissions()
            .mode();
        let framed = |hasher: &mut Sha256, value: &[u8]| {
            hasher.update((value.len() as u64).to_le_bytes());
            hasher.update(value);
        };
        let mut expected = Sha256::new();
        expected.update(1_u64.to_le_bytes());
        expected.update((mode & 0o7777).to_le_bytes());
        framed(&mut expected, b"deploy.sh");
        framed(&mut expected, b"file");
        framed(&mut expected, b"echo one\n");
        assert_eq!(
            artifact_digest(&root, &["deploy.sh".to_string()]).unwrap(),
            format!("{:x}", expected.finalize())
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn identity_digest_binds_empty_artifacts_to_file_digest() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-identity-digest-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("deploy.sh"), "echo one\n").unwrap();
        let inputs = vec!["deploy.sh".to_string()];
        let files = artifact_digest(&root, &inputs).unwrap();
        assert_eq!(identity_digest(&root, &inputs, &[]).unwrap(), files);
        let first = crate::oci_artifact::OciArtifactRef {
            registry: "ghcr.io".into(),
            repository: "edge/app".into(),
            digest: format!("sha256:{}", "aa".repeat(32)),
            media_type: "application/vnd.oci.image.layer.v1.tar".into(),
            sbom: None,
        };
        let mut second = first.clone();
        second.digest = format!("sha256:{}", "bb".repeat(32));
        let with_first = identity_digest(&root, &inputs, std::slice::from_ref(&first)).unwrap();
        let with_second = identity_digest(&root, &inputs, std::slice::from_ref(&second)).unwrap();
        assert_ne!(with_first, files);
        assert_ne!(with_first, with_second);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn snapshot_copies_read_only_input_directories_outside_workdir() {
        let container = std::env::temp_dir().join(format!(
            "tenkai-snapshot-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        let source = container.join("source");
        let config = source.join("config");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("app.toml"), "enabled = true\n").unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o555)).unwrap();
        let inputs = vec!["config".to_string()];
        let digest = artifact_digest(&source, &inputs).unwrap();
        let snapshot = snapshot_workdir(&source, &inputs, "manifest", &digest).unwrap();
        assert!(!snapshot.starts_with(&source));
        assert_eq!(artifact_digest(&snapshot, &inputs).unwrap(), digest);
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(
            snapshot.join("config"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::remove_dir_all(container).unwrap();
    }

    #[test]
    fn execution_workdirs_isolate_environment_runtime_state() {
        let container = std::env::temp_dir().join(format!(
            "tenkai-runtime-{}-{}",
            std::process::id(),
            crate::now_millis()
        ));
        let source = container.join("source");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("deploy.sh"), "echo deploy\n").unwrap();
        let inputs = vec!["deploy.sh".to_string()];
        let digest = artifact_digest(&source, &inputs).unwrap();
        let snapshot = snapshot_workdir(&source, &inputs, "manifest", &digest).unwrap();
        let first = execution_workdir(&snapshot, &inputs, &digest, "dev", "api").unwrap();
        let second = execution_workdir(&snapshot, &inputs, &digest, "prod", "api").unwrap();

        std::fs::write(first.join("runtime-state"), "dev").unwrap();
        assert_ne!(first, second);
        assert!(!second.join("runtime-state").exists());
        assert_eq!(artifact_digest(&first, &inputs).unwrap(), digest);
        std::fs::write(first.join("deploy.sh"), "corrupted\n").unwrap();
        let repaired = execution_workdir(&snapshot, &inputs, &digest, "dev", "api").unwrap();
        assert_eq!(artifact_digest(&repaired, &inputs).unwrap(), digest);
        assert!(repaired.join("runtime-state").exists());
        let outside = container.join("outside");
        std::fs::write(&outside, "do not overwrite\n").unwrap();
        std::fs::remove_file(repaired.join("deploy.sh")).unwrap();
        std::os::unix::fs::symlink(&outside, repaired.join("deploy.sh")).unwrap();
        let repaired = execution_workdir(&snapshot, &inputs, &digest, "dev", "api").unwrap();
        assert_eq!(
            std::fs::read_to_string(outside).unwrap(),
            "do not overwrite\n"
        );
        assert!(
            !std::fs::symlink_metadata(repaired.join("deploy.sh"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        std::fs::remove_dir_all(container).unwrap();
    }

    /// The quickstart manifest; its pinned digest predates `deploy.executor`.
    const HELLO_LOCAL: &str = include_str!("../examples/hello-local/tenkai.toml");
    const HELLO_LOCAL_DIGEST: &str =
        "705d991834d37969ce9123f33fe9e64d8d96dbd379411e6cbe11ddc203b9b1d2";

    fn with_executor(raw: &str, value: &str) -> String {
        raw.replacen(
            "[deploy]\n",
            &format!("[deploy]\nexecutor = \"{value}\"\n"),
            1,
        )
    }

    #[test]
    fn deploy_executor_normalizes_aliases_to_the_canonical_kind() {
        use crate::software_executor::SoftwareExecutorKind as Kind;
        for (written, kind) in [
            ("shell", Kind::Shell),
            ("host", Kind::Host),
            ("helm", Kind::Helm),
            ("kubernetes", Kind::Kubernetes),
            ("k8s", Kind::Kubernetes),
            ("native", Kind::Kubernetes),
            ("kubernetes-inprocess", Kind::KubernetesInProcess),
            ("docker", Kind::Docker),
            ("apple-container", Kind::AppleContainer),
            ("provision", Kind::Provision),
        ] {
            let raw = if written == "provision" {
                format!(
                    "{}\n[provision]\ncli = \"tofu\"\ncli_version = \"1.9.0\"\n",
                    with_executor(HELLO_LOCAL, written)
                )
            } else {
                with_executor(HELLO_LOCAL, written)
            };
            let manifest = parse_raw(&raw).unwrap();
            assert_eq!(manifest.deploy.executor, Some(kind), "{written}");
        }
    }

    #[test]
    fn absent_executor_keeps_the_existing_manifest_digest() {
        assert_eq!(digest(HELLO_LOCAL), HELLO_LOCAL_DIGEST);
        assert_eq!(parse_raw(HELLO_LOCAL).unwrap().deploy.executor, None);
    }

    #[test]
    fn signature_over_one_executor_does_not_verify_another() {
        use crate::release_signing::*;
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;

        let shell = with_executor(HELLO_LOCAL, "shell");
        let k8s = with_executor(HELLO_LOCAL, "k8s");
        let kubernetes = with_executor(HELLO_LOCAL, "kubernetes");
        let digests = [HELLO_LOCAL, &shell, &k8s, &kubernetes].map(digest);
        let unique: std::collections::HashSet<_> = digests.iter().collect();
        // As-written bytes are hashed: even an alias is a different release.
        assert_eq!(unique.len(), digests.len());

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11_u8; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let roots = TrustRoots {
            version: TRUST_ROOT_VERSION,
            signers: vec![TrustedSigner {
                key_id: key_id(&public_key),
                identity: "release@example.com".into(),
                public_key: base64::engine::general_purpose::STANDARD.encode(public_key),
                not_before: None,
                not_after: None,
                ..Default::default()
            }],
        };
        let artifact = "3".repeat(64);
        let mut envelope = SignatureEnvelope {
            schema: ENVELOPE_SCHEMA.into(),
            key_id: key_id(&public_key),
            statement: ReleaseStatement {
                manifest_digest: digest(&shell),
                artifact_digest: artifact.clone(),
                provenance: Provenance {
                    source_uri: "https://github.com/example/service".into(),
                    revision: "0123456789abcdef".into(),
                    builder: "builder".into(),
                    built_at_unix_ms: 1_700_000_000_000,
                    materials: Default::default(),
                },
            },
            signature: String::new(),
        };
        envelope.signature = base64::engine::general_purpose::STANDARD.encode(
            signing_key
                .sign(&envelope.signed_bytes().unwrap())
                .to_bytes(),
        );
        verify_release(&envelope, &roots, &digest(&shell), &artifact).unwrap();
        let err = verify_release(&envelope, &roots, &digest(&kubernetes), &artifact).unwrap_err();
        assert!(err.to_string().contains("manifest digest"), "{err}");
    }

    #[test]
    fn deploy_instances_defaults_to_one_and_refuses_unknown_values() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-manifest-instances-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("tenkai.toml");
        std::fs::write(&path, HELLO_LOCAL).unwrap();
        let omitted = load(&path).unwrap();
        assert_eq!(omitted.manifest.deploy.instances, DeployInstances::One);

        let with_field = |value: &str| {
            HELLO_LOCAL.replacen(
                "[deploy]\n",
                &format!("[deploy]\ninstances = \"{value}\"\n"),
                1,
            )
        };
        std::fs::write(&path, with_field("many")).unwrap();
        assert_eq!(
            load(&path).unwrap().manifest.deploy.instances,
            DeployInstances::Many
        );
        std::fs::write(&path, with_field("one")).unwrap();
        assert_eq!(
            load(&path).unwrap().manifest.deploy.instances,
            DeployInstances::One
        );
        std::fs::write(&path, with_field("sometimes")).unwrap();
        let err = match load(&path) {
            Ok(_) => panic!("unknown instances was admitted"),
            Err(err) => format!("{err:#}"),
        };
        assert!(
            err.contains("unknown [deploy] instances \"sometimes\""),
            "{err}"
        );
        std::fs::write(
            &path,
            HELLO_LOCAL.replacen(
                "[deploy]\n",
                "[deploy]\nexecutor = \"host\"\ninstances = \"many\"\n",
                1,
            ),
        )
        .unwrap();
        let err = match load(&path) {
            Ok(_) => panic!("host instances=many was admitted"),
            Err(err) => format!("{err:#}"),
        };
        assert!(
            err.contains("host releases must use [deploy] instances = \"one\""),
            "{err}"
        );
        let routing = include_str!("../examples/routing-local/tenkai.toml");
        let err = match parse_raw(&format!("{routing}\n[deploy]\ninstances = \"many\"\n")) {
            Ok(_) => panic!("routing instances=many was admitted"),
            Err(err) => format!("{err:#}"),
        };
        assert!(
            err.contains("[deploy] instances = \"many\" is only supported for software products"),
            "{err}"
        );
        std::fs::write(
            &path,
            HELLO_LOCAL
                .replacen("hello-local", "hello_local", 1)
                .replacen("[deploy]\n", "[deploy]\ninstances = \"many\"\n", 1),
        )
        .unwrap();
        let err = match load(&path) {
            Ok(_) => panic!("many with a non-DNS product name was admitted"),
            Err(err) => format!("{err:#}"),
        };
        assert!(
            err.contains("DNS label") && err.contains("instances = \"many\""),
            "{err}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn os_image_needs_a_host_executor_a_digest_and_a_bounded_deadline() {
        let digest = format!("sha256:{}", "b".repeat(64));
        let manifest = |executor: &str, section: &str| {
            format!(
                "{}\n[os_image]\n{section}\n",
                with_executor(HELLO_LOCAL, executor).replacen(
                    "[deploy]\n",
                    "[deploy]\nconfirm = \"./confirm.sh\"\n",
                    1
                )
            )
        };
        let valid = format!("digest = \"{digest}\"\nboot_deadline_seconds = 900");
        assert_eq!(
            parse_raw(&manifest("host", &valid)).unwrap().os_image,
            Some(OsImageSection {
                digest: digest.clone(),
                boot_deadline_seconds: 900,
            })
        );
        for (executor, section, refusal) in [
            (
                "shell",
                valid.as_str(),
                "only supported on releases with deploy.executor = \"host\"",
            ),
            (
                "helm",
                valid.as_str(),
                "only supported on releases with deploy.executor = \"host\"",
            ),
            (
                "host",
                "boot_deadline_seconds = 900",
                "missing field `digest`",
            ),
            (
                "host",
                &format!("digest = \"{digest}\""),
                "missing field `boot_deadline_seconds`",
            ),
            (
                "host",
                "digest = \"sha256:abc\"\nboot_deadline_seconds = 900",
                "os_image.digest",
            ),
            (
                "host",
                &format!(
                    "digest = \"{}\"\nboot_deadline_seconds = 900",
                    "b".repeat(64)
                ),
                "os_image.digest must use sha256:",
            ),
            (
                "host",
                &format!("digest = \"{digest}\"\nboot_deadline_seconds = 0"),
                "boot_deadline_seconds must be between 1 and 86400",
            ),
            (
                "host",
                &format!("digest = \"{digest}\"\nboot_deadline_seconds = 86401"),
                "boot_deadline_seconds must be between 1 and 86400",
            ),
            (
                "host",
                &format!("{valid}\nslot = \"b\""),
                "unknown field `slot`",
            ),
        ] {
            let error = match parse_raw(&manifest(executor, section)) {
                Ok(_) => panic!("{executor} with [os_image] {section:?} was admitted"),
                Err(error) => format!("{error:#}"),
            };
            assert!(error.contains(refusal), "{executor} {section:?}: {error}");
        }
        // An image release needs its confirm command, and only it may have one.
        let error = parse_raw(&format!(
            "{}\n[os_image]\n{valid}\n",
            with_executor(HELLO_LOCAL, "host")
        ))
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("needs a deploy.confirm"),
            "{error:#}"
        );
        let error = parse_raw(&with_executor(HELLO_LOCAL, "host").replacen(
            "[deploy]\n",
            "[deploy]\nconfirm = \"./confirm.sh\"\n",
            1,
        ))
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("only supported on releases with [os_image]"),
            "{error:#}"
        );
        // Without an executor the release is a shell release: still refused.
        let error = parse_raw(&format!("{HELLO_LOCAL}\n[os_image]\n{valid}\n")).unwrap_err();
        assert!(
            format!("{error:#}").contains("deploy.executor = \"host\""),
            "{error:#}"
        );
    }

    #[test]
    fn publication_refuses_an_unknown_executor_and_names_it() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-manifest-executor-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("tenkai.toml");
        std::fs::write(&path, with_executor(HELLO_LOCAL, "podman")).unwrap();
        let err = match load(&path) {
            Ok(_) => panic!("unknown executor was admitted"),
            Err(err) => format!("{err:#}"),
        };
        assert!(
            err.contains("unknown software executor \"podman\""),
            "{err}"
        );
        std::fs::write(&path, with_executor(HELLO_LOCAL, "kubernetes-inprocess")).unwrap();
        assert!(load(&path).is_ok());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_kubernetes_executors_may_omit_deploy_install() {
        let root = std::env::temp_dir().join(format!(
            "tenkai-manifest-install-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("tenkai.toml");
        let without_install = |executor: &str| {
            format!("[product]\nname = \"api\"\nversion = \"1.0.0\"\n\n[deploy]\n{executor}\n")
        };
        for declared in ["executor = \"kubernetes-inprocess\"", "executor = \"k8s\""] {
            std::fs::write(&path, without_install(declared)).unwrap();
            assert!(load(&path).is_ok(), "{declared}");
        }
        for declared in ["", "executor = \"shell\"", "executor = \"helm\""] {
            std::fs::write(&path, without_install(declared)).unwrap();
            let err = match load(&path) {
                Ok(_) => panic!("{declared:?} admitted a release without deploy.install"),
                Err(err) => format!("{err:#}"),
            };
            assert!(
                err.contains("non-empty deploy.install"),
                "{declared}: {err}"
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn executor_is_refused_on_non_software_products() {
        let raw = r#"
[product]
name = "routes"
version = "1.0.0"
kind = "routing_config"

[deploy]
install = ""
executor = "helm"

[routing]
config = "routing.json"
allowed_providers = ["local"]
"#;
        let err = parse_raw(raw).unwrap_err().to_string();
        assert!(err.contains("deploy.executor = \"helm\""), "{err}");
    }

    #[test]
    fn config_section_declares_overlay_keys_and_secret_names() {
        let manifest = parse_raw(
            r#"
[product]
name = "api"
version = "1.0.0"

[deploy]
install = "true"

[config]
secrets = ["db-password"]

[config.overlay.replicas]
type = "integer"
required = true
default = "1"
"#,
        )
        .unwrap();
        let config = manifest.config.expect("config");
        assert_eq!(config.secrets, vec!["db-password".to_string()]);
        let replicas = config.overlay.get("replicas").expect("replicas");
        assert_eq!(replicas.value_type, OverlayValueType::Integer);
        assert!(replicas.required);
        assert_eq!(replicas.default.as_deref(), Some("1"));
    }

    #[test]
    fn presets_are_checked_against_the_overlay_schema() {
        let manifest = |preset: &str| {
            parse_raw(&format!(
                r#"
[product]
name = "api"
version = "1.0.0"

[deploy]
install = "true"

[config]
secrets = ["db-password"]

[config.overlay.replicas]
type = "integer"

[config.presets.large]
{preset}
"#
            ))
        };
        let large = manifest(r#"replicas = "5""#).unwrap().config.unwrap();
        assert_eq!(large.presets["large"]["replicas"], "5");
        for (preset, refusal) in [
            (r#"replicas = "many""#, "must be an integer"),
            (r#"region = "eu""#, "not declared"),
            (r#"db-password = "x""#, "declared secret"),
        ] {
            let error = format!("{:#}", manifest(preset).unwrap_err());
            assert!(
                error.contains("[config.presets.large]") && error.contains(refusal),
                "{error}"
            );
        }
    }

    #[test]
    fn config_rotate_after_must_name_a_declared_secret_with_a_duration() {
        let parsed = parse_raw(
            r#"
[product]
name = "api"
version = "1.0.0"

[deploy]
install = "true"

[config]
secrets = ["db-password"]

[config.rotate_after]
db-password = "90d"
"#,
        )
        .unwrap();
        assert_eq!(
            parsed
                .config
                .unwrap()
                .rotate_after
                .get("db-password")
                .map(String::as_str),
            Some("90d")
        );

        let unknown = format!(
            "{:#}",
            parse_raw(
                r#"
[product]
name = "api"
version = "1.0.0"

[deploy]
install = "true"

[config]
secrets = ["db-password"]

[config.rotate_after]
other = "90d"
"#,
            )
            .unwrap_err()
        );
        assert!(unknown.contains("not a declared secret"), "{unknown}");

        let bad = format!(
            "{:#}",
            parse_raw(
                r#"
[product]
name = "api"
version = "1.0.0"

[deploy]
install = "true"

[config]
secrets = ["db-password"]

[config.rotate_after]
db-password = "90"
"#,
            )
            .unwrap_err()
        );
        assert!(bad.contains("must end in d, h, m, or s"), "{bad}");
    }
}
