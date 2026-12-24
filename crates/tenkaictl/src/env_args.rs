use std::path::PathBuf;

use clap::{Subcommand, ValueEnum};

/// Fence and reason for a configuration change. Both are required with
/// `--target remote`; the embedded target does not use them.
#[derive(clap::Args, Debug, Default, Clone)]
pub(crate) struct RemoteChange {
    /// Current fencing generation; required with --target remote.
    #[arg(long)]
    pub(crate) generation: Option<u64>,
    /// Why the change is made, recorded in the audit; required with --target remote.
    #[arg(long)]
    pub(crate) reason: Option<String>,
}

#[derive(Subcommand)]
pub(crate) enum EnvCommand {
    /// Record or inspect software compatibility preflight evidence.
    Compatibility {
        #[command(subcommand)]
        command: CompatibilityCommand,
    },
    /// Register an environment.
    Add {
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        /// Connectivity class to set on registration (connected, intermittent, isolated).
        #[arg(long)]
        connectivity: Option<String>,
        /// Let releases reach this environment without a person approving each
        /// plan. Creates a signing key that can approve only here, trusts it,
        /// and sets an automatic approval policy. Run it on the Tenkai host,
        /// as the user Tenkai runs as.
        #[arg(long)]
        auto_approve: bool,
        /// Also approve releases that declare a migration. Rolling back the
        /// software does not undo a migration.
        #[arg(long, requires = "auto_approve")]
        approve_migrations: bool,
        /// Why the environment is registered; required with --target remote.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Register a non-promotable preview environment from a branch pin.
    Preview {
        name: String,
        /// Content-addressed `tenkai.branch_pin.v1` document.
        #[arg(long)]
        pin: PathBuf,
        /// RFC 3339 expiry. Teardown never deletes a non-preview environment.
        #[arg(long)]
        expires_at: String,
        #[arg(long, default_value = "")]
        description: String,
        /// Why the preview is registered; required with --target remote.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Record branch close and tear down a preview environment.
    ClosePreview { env: String },
    /// List registered environments with compact delivery summaries.
    List {
        /// Show environments matching this selector now (`key=value`, `key!=value`, `key in (a,b)`).
        #[arg(long)]
        selector: Option<String>,
    },
    /// Inspect one environment: subscriptions, deployed versions, lease/fence, latest plan.
    Inspect { env: String },
    /// List recorded deployment attempts newest first.
    History {
        env: String,
        /// Instance name. Unnamed instances equal the product.
        #[arg(long)]
        product: Option<String>,
        /// Page size (1-100). Default 50.
        #[arg(long)]
        limit: Option<u32>,
        /// Exclusive cursor from the previous page.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Show dependency holds, providers, and remaining-dependent impact.
    Dependencies {
        env: String,
        /// text (default), json, or Graphviz dot.
        #[arg(long, value_enum, default_value_t = DependencyFormat::Text)]
        format: DependencyFormat,
    },
    /// Retire an environment after its active apply has been unlocked.
    Retire {
        env: String,
        #[arg(long)]
        reason: String,
    },
    /// Subscribe an environment to a product channel, e.g. `subscribe local hello=stable`.
    Subscribe {
        env: String,
        spec: String,
        /// Named instance of the product. Defaults to the product name.
        #[arg(long)]
        instance: Option<String>,
        /// Current fencing generation; required with --target remote.
        #[arg(long)]
        generation: Option<u64>,
    },
    /// Remove a product from an environment's desired state. The next
    /// approved plan removes its deployed release. Refused while another
    /// subscribed instance depends on it.
    Unsubscribe {
        env: String,
        product: String,
        /// Named instance of the product. Defaults to the product name.
        #[arg(long)]
        instance: Option<String>,
        /// The recorded version to remove; required while one is recorded.
        #[arg(long)]
        version: Option<String>,
        /// Current fencing generation; required with --target remote.
        #[arg(long)]
        generation: Option<u64>,
    },
    /// Remove an abandoned apply lease after verifying no apply is running.
    Unlock { env: String },
    /// Record manually reconciled deployment state; omit --deployed after cleanup.
    Reconcile {
        env: String,
        product: String,
        /// Named instance; required when the product has more than one.
        #[arg(long)]
        instance: Option<String>,
        /// The version verified on the target.
        #[arg(long)]
        deployed: Option<String>,
        /// Current fencing generation; required with --target remote.
        #[arg(long)]
        generation: Option<u64>,
    },
    /// Manage recurring maintenance windows.
    Maintenance {
        #[command(subcommand)]
        command: MaintenanceCommand,
    },
    /// Set the environment connectivity class (connected, intermittent, isolated).
    Connectivity { env: String, class: String },
    /// Declare, bind, or delete cluster namespaces (#1096).
    ClusterNamespace {
        #[command(subcommand)]
        command: ClusterNamespaceCommand,
    },
    /// Bind a dependent instance's contract to a provider instance.
    Bind {
        env: String,
        dependent: String,
        /// `<contract>=<provider-instance>`
        spec: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Remove one environment binding.
    Unbind {
        env: String,
        dependent: String,
        contract: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Manage environment capability / inventory facts (architecture, memory, …).
    Facts {
        #[command(subcommand)]
        command: FactsCommand,
    },
    /// Manage operator grouping labels. Facts stay host inventory.
    Labels {
        #[command(subcommand)]
        command: LabelsCommand,
    },
    /// Record observed type and runtime digests for workshop-module admission.
    Observe {
        env: String,
        #[arg(long)]
        type_digest: String,
        #[arg(long)]
        runtime_digest: String,
    },
    /// Manage planning constraints (version pins/ranges, required facts).
    Constraints {
        #[command(subcommand)]
        command: ConstraintsCommand,
    },
    /// Manage non-secret product overlays that can force a same-version re-apply.
    Overlay {
        #[command(subcommand)]
        command: OverlayCommand,
    },
    /// Manage environment-scoped OCI artifact mirrors. Origin pull is refused.
    ArtifactMirror {
        #[command(subcommand)]
        command: ArtifactMirrorCommand,
    },
    /// Manage the environment-scoped cluster config file path. Never credential bytes.
    ClusterConfig {
        #[command(subcommand)]
        command: ClusterConfigCommand,
    },
    /// Manage the environment-scoped Docker secret-file directory. Never secret bytes.
    DockerSecrets {
        #[command(subcommand)]
        command: DockerSecretsCommand,
    },
    /// Manage the environment-scoped plan approval policy file path. Never key bytes.
    ApprovalPolicy {
        #[command(subcommand)]
        command: ApprovalPolicyCommand,
    },
    /// Require attested runner enrollment and renewal (#675).
    RunnerAttestation {
        #[command(subcommand)]
        command: RunnerAttestationCommand,
    },
    /// Declare or clear environment criticality (#694).
    Criticality {
        #[command(subcommand)]
        command: CriticalityCommand,
    },
    /// Manage signed post-deploy webhook endpoints. Never secret bytes.
    Webhooks {
        #[command(subcommand)]
        command: WebhooksCommand,
    },
    /// Name the environment owner contact for display, audit, and notifications.
    Owner {
        #[command(subcommand)]
        command: OwnerCommand,
    },
    /// Pause delivery to an environment. The reconciler still plans.
    Hold {
        env: String,
        /// Current fencing generation; required with --target remote.
        #[arg(long)]
        generation: Option<u64>,
        #[command(subcommand)]
        action: HoldAction,
    },
    /// Plan an explicit retry of a held failed target.
    Retry {
        env: String,
        product: String,
        #[arg(long)]
        reason: String,
        /// Current fencing generation; required with --target remote.
        #[arg(long)]
        generation: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DependencyFormat {
    Text,
    Json,
    Dot,
}

#[derive(Subcommand)]
pub(crate) enum ArtifactMirrorCommand {
    /// List origin registry → mirror host mappings.
    List { env: String },
    /// Set one mapping, e.g. `set edge ghcr.io=mirror.internal`.
    Set { env: String, spec: String },
    /// Clear the mirror for one origin registry.
    Clear { env: String, registry: String },
}

#[derive(Subcommand)]
pub(crate) enum ClusterNamespaceCommand {
    /// Declare or replace a cluster namespace. Does not create it in the cluster.
    Set {
        env: String,
        name: String,
        /// `key=value` label. Repeatable.
        #[arg(long = "label", value_name = "KEY=VALUE")]
        labels: Vec<String>,
        /// `key=value` annotation. Repeatable.
        #[arg(long = "annotation", value_name = "KEY=VALUE")]
        annotations: Vec<String>,
        /// `resource=quantity` ResourceQuota hard entry. Repeatable.
        #[arg(long = "quota", value_name = "RESOURCE=QUANTITY")]
        quota: Vec<String>,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Drop a declaration. The namespace stays in the cluster.
    Clear {
        env: String,
        name: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Queue an approved delete of the cluster namespace.
    Delete {
        env: String,
        name: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Bind an instance to a declared cluster namespace.
    Bind {
        env: String,
        instance: String,
        name: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Restore the default cluster namespace (the environment name).
    Unbind {
        env: String,
        instance: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// List declared cluster namespaces and the instances in them.
    List { env: String },
}

#[derive(Subcommand)]
pub(crate) enum ClusterConfigCommand {
    /// Show the stored kubeconfig file path (never file contents).
    Show { env: String },
    /// Set the environment-scoped kubeconfig file path.
    Set { env: String, path: PathBuf },
    /// Clear the stored kubeconfig file path.
    Clear { env: String },
}

#[derive(Subcommand)]
pub(crate) enum DockerSecretsCommand {
    /// Show the stored secret-file directory path (never file contents).
    Show { env: String },
    /// Set the environment-scoped secret-file directory.
    Set { env: String, path: PathBuf },
    /// Clear the stored secret-file directory path.
    Clear { env: String },
}

/// Set, clear, or show an environment or channel delivery hold. The actor is
/// the authenticated management principal. Schedule and cancel are
/// environment-only dated freezes. Threshold is environment-only.
#[derive(Subcommand, Clone)]
pub(crate) enum HoldAction {
    /// Pause new execution; in-flight applies finish.
    Set {
        #[arg(long)]
        reason: String,
    },
    /// Resume execution on the next reconcile tick.
    Clear,
    /// Show the active hold, freezes, threshold, and set/clear history.
    Show,
    /// Record a dated freeze. `--from` defaults to now; `--until` is required.
    Schedule {
        name: String,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        until: String,
        #[arg(long)]
        reason: String,
    },
    /// Cancel a freeze. An operator hold is unchanged.
    Cancel { name: String },
    /// Hold automatically when more than `--count` failed targets fall in `--window`.
    Threshold {
        #[arg(long)]
        count: u32,
        #[arg(long)]
        window: String,
    },
    /// Remove the failure threshold. An active hold is unchanged.
    ThresholdClear,
}

#[derive(Subcommand)]
pub(crate) enum OwnerCommand {
    /// Show the owner contact and notification URLs.
    Show { env: String },
    /// Set the owner contact string.
    Set {
        env: String,
        contact: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Clear the owner contact. Webhooks stay.
    Clear {
        env: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
}

#[derive(Subcommand)]
pub(crate) enum WebhooksCommand {
    /// List configured webhook URLs and secret-env names (never secret bytes).
    List { env: String },
    /// Add or replace one endpoint, keyed by URL.
    Set {
        env: String,
        #[arg(long)]
        url: String,
        /// Process environment variable that holds the HMAC secret.
        #[arg(long)]
        secret_env: String,
        /// Comma-separated events. Default: every apply outcome. Mix apply, operational, and `feedback.observation`.
        #[arg(long)]
        events: Option<String>,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Clear one URL, or every webhook on the environment.
    Clear {
        env: String,
        #[arg(long)]
        url: Option<String>,
        #[command(flatten)]
        remote: RemoteChange,
    },
}

#[derive(Subcommand)]
pub(crate) enum ApprovalPolicyCommand {
    /// Show the effective plan approval policy (never key bytes).
    Show { env: String },
    /// Set the environment-scoped plan approval policy file. With
    /// --target remote the path is on the server host.
    Set {
        env: String,
        path: PathBuf,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Clear the stored plan approval policy path.
    Clear {
        env: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
}

#[derive(Subcommand)]
pub(crate) enum RunnerAttestationCommand {
    /// Show the stored runner attestation policy.
    Show { env: String },
    /// Require runner attestation: every enrollment and certificate renewal
    /// carries host evidence signed with the runner key, at most
    /// --max-age-ms old, that matches the operator-declared facts.
    Set {
        env: String,
        #[arg(long)]
        max_age_ms: u64,
        /// Refuse a file runner key; the runner must generate its key in a
        /// hardware store (TPM 2.0 on Linux).
        #[arg(long)]
        require_hardware_key: bool,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Stop requiring runner attestation.
    Clear {
        env: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
}

#[derive(Subcommand)]
pub(crate) enum CriticalityCommand {
    /// Show declared, derived, and effective criticality.
    Show { env: String },
    /// Declare environment criticality. Derived values stay.
    Set {
        env: String,
        #[arg(long)]
        level: String,
        #[arg(long)]
        owner: String,
        /// Why this criticality is declared; also the remote audit reason.
        #[arg(long)]
        reason: String,
        /// Current fencing generation; required with --target remote.
        #[arg(long)]
        generation: Option<u64>,
    },
    /// Clear declared environment criticality. Derived values stay.
    Clear {
        env: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
}

#[derive(Subcommand)]
pub(crate) enum OverlayCommand {
    /// List environment values and overlays, optionally for one product.
    List {
        env: String,
        product: Option<String>,
    },
    /// Set one product overlay, e.g. `set prod api region=eu`, or with no
    /// product an environment value every release declaring the key reads,
    /// e.g. `set prod domain=example.org`. A product overlay wins over an
    /// environment value.
    Set {
        env: String,
        /// The product, or `<key>=<value>` for an environment value.
        #[arg(value_name = "PRODUCT")]
        subject: String,
        #[arg(value_name = "KEY=VALUE")]
        spec: Option<String>,
    },
    /// Clear one overlay key, every overlay for the product, or with
    /// `--value` one environment value.
    Clear {
        env: String,
        #[arg(required_unless_present = "value", conflicts_with = "value")]
        product: Option<String>,
        key: Option<String>,
        /// Clear this environment value instead of a product overlay.
        #[arg(long, value_name = "KEY")]
        value: Option<String>,
    },
    /// Select a preset the release declares, e.g. `preset prod api medium`;
    /// overrides apply on top. `--clear` removes the selection.
    Preset {
        env: String,
        product: String,
        #[arg(required_unless_present = "clear", conflicts_with = "clear")]
        name: Option<String>,
        #[arg(long)]
        clear: bool,
    },
    /// Propose the overrides that remain against the subscribed channel
    /// head: keys it no longer declares and keys equal to the preset value
    /// are dropped. Prints commands; changes nothing.
    Rebase { env: String, product: String },
}

#[derive(Subcommand)]
pub(crate) enum LabelsCommand {
    /// List labels for an environment.
    List { env: String },
    /// Set a label, e.g. `set prod tier=canary`.
    Set {
        env: String,
        spec: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Clear one label key.
    Clear {
        env: String,
        key: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Recorded label changes, oldest first.
    History { env: String },
}

#[derive(Subcommand)]
pub(crate) enum FactsCommand {
    /// List capability facts for an environment.
    List { env: String },
    /// Set a fact, e.g. `set prod architecture=arm64`.
    Set {
        env: String,
        spec: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Clear one fact key.
    Clear {
        env: String,
        key: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Probe local hardware inventory (dry-run by default).
    Probe {
        env: String,
        /// Write probed facts via the normal fact API.
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum ConstraintsCommand {
    /// List constraints for an environment.
    List { env: String },
    /// Set a constraint: `set <env> version_pin <product> <version>`,
    /// `version_range <product> <min>..<max>`, or `require_fact <key> <value|*>`.
    Set {
        env: String,
        kind: String,
        name: String,
        value: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Clear a constraint.
    Clear {
        env: String,
        kind: String,
        name: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
}
#[derive(Subcommand)]
pub(crate) enum MaintenanceCommand {
    /// Create or replace a named recurring window.
    Set {
        env: String,
        identity: String,
        #[arg(long)]
        timezone: String,
        #[arg(long)]
        weekdays: String,
        #[arg(long)]
        start: String,
        #[arg(long)]
        duration_minutes: u32,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// List recurring windows for an environment.
    List { env: String },
    /// Remove a named recurring window.
    Remove {
        env: String,
        identity: String,
        #[command(flatten)]
        remote: RemoteChange,
    },
    /// Replace an invalid configuration with an empty governed schedule.
    Repair { env: String },
}

/// What the operator observed for a release whose profile Tenkai stores.
#[derive(clap::Args)]
pub(crate) struct ReleaseObservation {
    /// Published release to observe, as product@version.
    #[arg(long)]
    pub(crate) release: Option<String>,
    /// Contract offered by a provider Tenkai does not install, as name=version.
    #[arg(long = "contract", value_name = "NAME=VERSION", value_parser = parse_contract, requires = "release", conflicts_with = "evidence")]
    pub(crate) contracts: Vec<(String, String)>,
    /// Capability the environment has.
    #[arg(long = "capability", requires = "release", conflicts_with = "evidence")]
    pub(crate) capabilities: Vec<String>,
    /// Data schema version in the environment.
    #[arg(long, requires = "release", conflicts_with = "evidence")]
    pub(crate) schema_version: Option<u64>,
    /// Data migration state in the environment.
    #[arg(long, value_enum, requires = "release", conflicts_with = "evidence")]
    pub(crate) migration: Option<ObservedMigration>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum ObservedMigration {
    Stable,
    Pending,
}

fn parse_contract(raw: &str) -> Result<(String, String), String> {
    let (name, version) = raw
        .split_once('=')
        .ok_or_else(|| format!("expected <name>=<version>, got {raw:?}"))?;
    tenkai::software_compatibility::validate_contract(name, version)
        .map_err(|error| error.to_string())?;
    Ok((name.to_owned(), version.to_owned()))
}

#[derive(Subcommand)]
pub(crate) enum CompatibilityCommand {
    /// Record a compatibility observation for one environment. Name a
    /// published release to derive it from the signed manifest, or pass a
    /// complete observation JSON document.
    #[command(group(clap::ArgGroup::new("source").required(true).args(["evidence", "release"])))]
    Record {
        env: String,
        evidence: Option<PathBuf>,
        #[command(flatten)]
        release: ReleaseObservation,
    },
    /// Print the compatibility report for product@version; fail if blocked.
    Check { env: String, release: String },
}
