//! Pull-only environment runtime for one configured Tenkai environment.

use std::collections::BTreeMap;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use reqwest::StatusCode;
use tokio::io::AsyncReadExt as _;
use tokio::process::Command;

mod debug_stream;

use crate::inventory::{self, RUNTIME_INVENTORY_SOURCE};
use crate::plan::{Plan, Step};
use crate::runtime_delivery::{RuntimeCompletion, RuntimeStepReceipt};
use crate::runtime_delivery::{RuntimeHeartbeat, RuntimeInventoryReport, RuntimeWork};

/// `base_url` without a trailing `/`, when credentials may be sent to it:
/// HTTPS, or HTTP on loopback.
fn protected_base_url(base_url: String) -> Result<String> {
    let base_url = base_url.trim_end_matches('/').to_owned();
    let parsed = url::Url::parse(&base_url)?;
    let protected = parsed.scheme() == "https"
        || (parsed.scheme() == "http"
            && parsed.host().is_some_and(|host| match host {
                url::Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
                url::Host::Ipv4(address) => address.is_loopback(),
                url::Host::Ipv6(address) => address.is_loopback(),
            }));
    anyhow::ensure!(
        protected,
        "runtime credentials require HTTPS or an HTTP loopback URL"
    );
    Ok(base_url)
}

/// Where an enrolled runtime keeps its sealing key: the certificate
/// directory, else beside its credential file.
pub fn sealing_dir(certificate_dir: Option<&Path>, credential_file: &Path) -> PathBuf {
    certificate_dir
        .map(PathBuf::from)
        .or_else(|| credential_file.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// The agent's own credential (#630): the one kept in `credential_file`, or,
/// on first start, the one the server issues for the enrollment token, written
/// there (owner-only) before it is used. `enrollment_token` is read only when
/// there is no credential yet, so a removed bootstrap secret does not block a
/// restart. The token is spent on the server when redeemed, so a crash
/// before the write needs a new token.
///
/// With `certificate_dir` (#674), enrollment also gets a runner certificate:
/// the agent generates its key there (owner-only, or in a hardware store
/// when `TENKAI_RUNTIME_KEY_STORE=hardware`, #785), sends only a CSR, and
/// writes the issued `cert.pem` and the runner `ca.pem` beside it.
///
/// A server that requires runner attestation (#675) answers
/// `attestation_missing` (HTTP 428) without spending the token; the agent
/// then signs host evidence (the checks of `preflight`, when given, and its
/// probed facts) with its runner key and enrolls again.
pub async fn enrolled_credential(
    base_url: &str,
    environment: &str,
    enrollment_token: impl FnOnce() -> Result<Option<String>>,
    credential_file: &std::path::Path,
    certificate_dir: Option<&std::path::Path>,
    preflight: Option<&std::path::Path>,
) -> Result<String> {
    match std::fs::read_to_string(credential_file) {
        Ok(stored) => {
            let stored = stored.trim().to_owned();
            anyhow::ensure!(
                stored.starts_with(crate::runtime_credentials::CREDENTIAL_PREFIX),
                "{} does not hold a runtime credential",
                credential_file.display()
            );
            return Ok(stored);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", credential_file.display()));
        }
    }
    let token = enrollment_token()?.with_context(|| {
        format!(
            "{} does not exist; an enrollment token is required to create it",
            credential_file.display()
        )
    })?;
    let base_url = protected_base_url(base_url.to_owned())?;
    // Certificate files without a credential are left by an enrollment that
    // stopped before saving its credential: they belong to no runner now.
    if let Some(dir) = certificate_dir {
        for name in [RUNNER_CERT, RUNNER_CA] {
            crate::atomic_state::remove_if_exists(&dir.join(name))?;
        }
    }
    let csr = certificate_dir
        .map(|dir| crate::runner_key::RunnerKey::open_or_generate(dir)?.csr())
        .transpose()?;
    let sealing_dir = sealing_dir(certificate_dir, credential_file);
    let sealing = crate::sealing_key::SealingKey::open_or_generate(&sealing_dir)?;
    // No redirects: the token goes only to the protected URL checked above.
    let client = crate::outbound_tls::client()?
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let url = format!("{base_url}/v1/runtime/environments/{environment}/enroll");
    let mut request = crate::runtime_delivery::RuntimeEnrollRequest {
        token,
        csr,
        attestation: None,
        sealing_public_key: Some(sealing.to_wire()),
    };
    let mut attempts = 0;
    let enrolled: crate::runtime_delivery::RuntimeEnrolled = loop {
        attempts += 1;
        anyhow::ensure!(attempts <= 4, "runtime enrollment retry loop exhausted");
        let response = client.post(&url).json(&request).send().await?;
        let status = response.status();
        if status == reqwest::StatusCode::PRECONDITION_REQUIRED {
            if request.attestation.is_some() {
                let detail = response.text().await.unwrap_or_default();
                bail!("runtime enrollment refused: {status} {detail}");
            }
            let (Some(dir), Some(csr)) = (certificate_dir, &request.csr) else {
                bail!("the server requires runner attestation, which needs --certificate-dir");
            };
            crate::runner_attestation::check_challenge(&response.text().await.unwrap_or_default())?;
            request.attestation = Some(host_attestation(dir, environment, csr, preflight)?);
            continue;
        }
        if status.is_success() {
            break response.json().await?;
        }
        let detail = response.text().await.unwrap_or_default();
        if request.sealing_public_key.is_some()
            && unknown_field_rejected(status, &detail, "sealing_public_key")
        {
            // An older replica (`deny_unknown_fields`) during a rolling
            // deploy: omit the additive field and retry. The token is unspent.
            request.sealing_public_key = None;
            continue;
        }
        bail!("runtime enrollment refused: {status} {detail}");
    };
    if let Some(dir) = certificate_dir {
        let (Some(certificate), Some(ca)) = (&enrolled.certificate, &enrolled.ca) else {
            bail!("the server returned no runner certificate for the CSR");
        };
        write_owner_only(&dir.join(RUNNER_CERT), certificate)?;
        write_owner_only(&dir.join(RUNNER_CA), ca)?;
    }
    write_owner_only(credential_file, &enrolled.credential)?;
    eprintln!(
        "enrolled runtime credential {} for {}",
        enrolled.credential_id, enrolled.environment
    );
    eprintln!(
        "sealing key fingerprint {} (sealed_secrets)",
        sealing.fingerprint()
    );
    Ok(enrolled.credential)
}

/// File names in a runner certificate directory (#674).
const RUNNER_CERT: &str = "cert.pem";
const RUNNER_CA: &str = "ca.pem";

/// A CSR over the agent's own key in `dir`, generating the key (kept
/// owner-only, never sent) when there is none yet.
#[cfg(test)]
fn runner_csr(dir: &std::path::Path) -> Result<String> {
    crate::runner_key::RunnerKey::open_or_generate(dir)?.csr()
}

/// Host evidence for `environment`, signed as `schema` with the runner key
/// in `dir` for the key of `csr` (#675).
fn host_attestation(
    dir: &std::path::Path,
    environment: &str,
    csr: &str,
    preflight: Option<&std::path::Path>,
) -> Result<crate::runner_attestation::RunnerAttestation> {
    let key = crate::runner_key::RunnerKey::open(dir)?
        .with_context(|| format!("reading the runner key in {}", dir.display()))?;
    key.sign_attestation(host_evidence(environment, preflight)?, csr)
}

/// This host's evidence for `environment` now: the checks of the preflight
/// config at `preflight` (none without one) and the probed inventory facts.
fn host_evidence(
    environment: &str,
    preflight: Option<&std::path::Path>,
) -> Result<crate::runner_attestation::HostEvidence> {
    let checked_at = crate::now_millis();
    let checks = match preflight {
        Some(path) => crate::host_preflight::run_checks(
            &crate::host_preflight::PreflightConfig::load(path)?,
            checked_at,
        ),
        None => Vec::new(),
    };
    Ok(crate::runner_attestation::HostEvidence {
        environment: environment.into(),
        checks,
        facts: inventory::facts_map(&inventory::probe_local_inventory()?),
        checked_at,
    })
}

/// The agent's runner certificate from `dir` as a client identity with the
/// certificate's expiry (unix seconds), when enrollment issued one (#674).
pub fn runner_identity(
    dir: &std::path::Path,
) -> Result<Option<(crate::runner_key::ClientAuth, i64)>> {
    let Some(key) = crate::runner_key::RunnerKey::open(dir)? else {
        return Ok(None);
    };
    key.tls_identity(dir)
}

/// Replace `path` with `contents`, owner-only, in one rename: a reader sees
/// the old file or the new one, never a partial one.
fn replace_file(path: &std::path::Path, contents: &str) -> Result<()> {
    crate::atomic_state::write_file(path, contents.as_bytes(), Some(0o600))
        .with_context(|| format!("writing {}", path.display()))
}

/// Write `secret` to `path` readable by the owner only, replacing nothing:
/// a temporary file beside it is synced and linked into place, and the
/// directory is synced so the new name survives a host crash.
fn write_owner_only(path: &std::path::Path, secret: &str) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    // Unique per attempt: a leftover from a crash never blocks a retry.
    let temporary = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .with_context(|| format!("creating {}", temporary.display()))?;
    let written = file
        .write_all(secret.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::hard_link(&temporary, path));
    let _ = std::fs::remove_file(&temporary);
    written.with_context(|| format!("writing {}", path.display()))?;
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    };
    std::fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .with_context(|| format!("syncing {}", directory.display()))
}

/// How a runtime applies a claimed step.
#[derive(Clone)]
pub enum StepExecutor {
    /// An operator program, run through `tenkai-runtime-guard`.
    Program(PathBuf),
    /// Tenkai's own executors (ADR 0048).
    Builtin(std::sync::Arc<crate::runtime_builtin::BuiltinConfig>),
}

impl From<PathBuf> for StepExecutor {
    fn from(program: PathBuf) -> Self {
        Self::Program(program)
    }
}

/// A step of the claimed plan that did not succeed.
struct Unfinished<'a> {
    step: &'a Step,
    /// The instance that failed: the step's own, or the one that held it back.
    failed: &'a str,
    /// Nothing runs after this step.
    stops: bool,
}

/// What did not succeed in one claimed plan, and what that holds back (ADR
/// 0068).
#[derive(Default)]
pub(crate) struct StepFailures<'a> {
    unfinished: Vec<Unfinished<'a>>,
    /// The instances held back, by the instance that failed.
    skipped: BTreeMap<&'a str, Vec<&'a str>>,
}

impl<'a> StepFailures<'a> {
    fn is_empty(&self) -> bool {
        self.unfinished.is_empty()
    }

    /// Note that `step` ran and failed.
    pub(crate) fn failed(&mut self, step: &'a Step, stops: bool) {
        self.unfinished.push(Unfinished {
            step,
            failed: step.instance_name(),
            stops: stops || step.is_strictly_ordered(),
        });
    }

    /// Whether `step` must not run, given the `step_needs` of its work. A
    /// step the server names no needs for runs only while nothing failed. So
    /// does one the plan itself orders strictly, whatever the server says.
    pub(crate) fn hold_back(
        &mut self,
        step: &'a Step,
        needs: &BTreeMap<String, Vec<String>>,
    ) -> bool {
        let needs = needs.get(&step.id).filter(|_| !step.is_strictly_ordered());
        let Some(failed) = self
            .unfinished
            .iter()
            .find(|earlier| {
                earlier.stops || needs.is_none_or(|needs| needs.contains(&earlier.step.id))
            })
            .map(|earlier| earlier.failed)
        else {
            return false;
        };
        self.unfinished.push(Unfinished {
            step,
            failed,
            stops: step.is_strictly_ordered(),
        });
        self.skipped
            .entry(failed)
            .or_default()
            .push(step.instance_name());
        true
    }

    /// The plan's detail. It names what was held back, because the receipt
    /// of a skipped step cannot
    /// ([`crate::terminal_outcome::RUNTIME_SKIPPED_DETAIL`]).
    fn plan_detail(&self) -> String {
        if self.is_empty() {
            return "environment runtime completed every step".into();
        }
        crate::terminal_outcome::runtime_failed_detail(&self.skipped)
    }
}

/// How often a runtime looks for workload certificates to renew. A
/// certificate is due with a third of its lifetime left, so a minute is
/// far inside that.
const RENEWAL_PASS_INTERVAL_MS: i64 = 60_000;

/// How long an unchanged certificate report goes unsent. Sending it again
/// stamps a fresh observation, which the issuer take-up gate needs after a
/// deployment (ADR 0046 §7).
const CERTIFICATE_REPORT_REFRESH_SECS: i64 = 300;

/// The digest of a certificate report the server stored, and when it was
/// observed, in Unix seconds.
type ReportSent = (Vec<u8>, i64);

#[derive(Clone)]
pub struct RuntimeClient {
    base_url: String,
    environment: String,
    instance_id: String,
    token: String,
    executor: StepExecutor,
    http: reqwest::Client,
    /// Where the runner certificate lives, when the agent has one (#674).
    certificate_dir: Option<PathBuf>,
    /// The runner key kept with the certificate directory (#674, #785).
    runner_key: Option<crate::runner_key::RunnerKey>,
    /// A client presenting the runner certificate, and the certificate's
    /// expiry (unix seconds). Replaced on renewal.
    certified: std::sync::Arc<std::sync::RwLock<Option<(reqwest::Client, i64)>>>,
    /// When true, probe local inventory and POST to the hub each poll (#136).
    inventory_report: bool,
    /// Where the agent keeps its own versions, to run its own release (#685).
    home: Option<std::sync::Arc<crate::runtime_self_upgrade::Home>>,
    /// Set once the agent switched to a new version of itself: it stops so
    /// the supervisor starts that version.
    restart: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// When the last workload certificate renewal pass ran (Unix millis),
    /// so a fast poll does not list the target every time. In memory only:
    /// what is due is read from the target, and a restart just runs a pass.
    renewal_pass_at: std::sync::Arc<std::sync::atomic::AtomicI64>,
    /// Digest of the last certificate report the server stored and when,
    /// so an unchanged one is not sent again until it is
    /// [`CERTIFICATE_REPORT_REFRESH_SECS`] old. In memory only: the server
    /// admits a repeated report as a no-op, so a restart just sends it again.
    certificates_reported: std::sync::Arc<std::sync::Mutex<Option<ReportSent>>>,
    /// The last pull's server admits the take-up fields of a certificate
    /// report; an older one refuses them, so they are left out.
    server_observations: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The last pull's server admits instance health observations (#1057).
    server_instance_health: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Next idle health duty to try, so a slow early instance cannot starve
    /// later ones across polls.
    health_duty_cursor: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// The last pull's server admits debug session close reports (#1557).
    server_debug_sessions: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The last pull's server relays debug session streams (#1558).
    server_debug_stream: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Debug sessions this instance holds, and closes not yet reported. In
    /// memory only: a restarted agent is a new instance that owns none, and
    /// the server ends a session nobody reports at its bound anyway.
    debug_sessions: std::sync::Arc<std::sync::Mutex<HeldDebugSessions>>,
    /// Each listed debug session as of the last pull, for the instance and
    /// deployed release it reads (#1559). Apart from `debug_sessions`
    /// because stream tasks hold it.
    debug_targets: DebugTargets,
    /// The host preflight config whose checks runner attestation carries.
    preflight: Option<PathBuf>,
    /// Local approval policy and trust roots, installed on this host
    /// (ADR 0045 §4). Absent: sealed steps are refused with a named reason.
    local_policy: Option<crate::host_apply::HostApprovalPolicy>,
}

/// How often one binary of the agent's own release is asked for before the
/// step fails: a dropped connection must not fail an upgrade.
const SELF_RELEASE_ATTEMPTS: u32 = 3;

impl RuntimeClient {
    pub fn new(
        base_url: impl Into<String>,
        environment: impl Into<String>,
        token: impl Into<String>,
        executor: impl Into<StepExecutor>,
    ) -> Result<Self> {
        Self::new_with_options(base_url, environment, token, executor, true)
    }

    pub fn new_with_options(
        base_url: impl Into<String>,
        environment: impl Into<String>,
        token: impl Into<String>,
        executor: impl Into<StepExecutor>,
        inventory_report: bool,
    ) -> Result<Self> {
        let executor = executor.into();
        let base_url = protected_base_url(base_url.into())?;
        let environment = environment.into();
        let token = token.into();
        anyhow::ensure!(!environment.is_empty(), "runtime environment is required");
        anyhow::ensure!(!token.is_empty(), "runtime token is required");
        if let StepExecutor::Program(program) = &executor {
            anyhow::ensure!(
                program.is_absolute(),
                "runtime executor path must be absolute"
            );
        }
        Ok(Self {
            base_url,
            environment,
            instance_id: uuid::Uuid::new_v4().to_string(),
            token,
            executor,
            http: crate::outbound_tls::client()?
                .timeout(Duration::from_secs(10))
                .build()?,
            inventory_report,
            certificate_dir: None,
            runner_key: None,
            certified: Default::default(),
            home: None,
            restart: Default::default(),
            renewal_pass_at: Default::default(),
            certificates_reported: Default::default(),
            server_observations: Default::default(),
            server_instance_health: Default::default(),
            health_duty_cursor: Default::default(),
            server_debug_sessions: Default::default(),
            server_debug_stream: Default::default(),
            debug_sessions: Default::default(),
            debug_targets: Default::default(),
            preflight: None,
            local_policy: None,
        })
    }

    /// Run the checks of the preflight config at `path` for runner
    /// attestation (#675).
    pub fn with_preflight(mut self, path: PathBuf) -> Self {
        self.preflight = Some(path);
        self
    }

    /// Verify sealed steps against this host-owned approval policy
    /// (ADR 0045 §4). Without it, those steps are refused.
    pub fn with_local_policy(mut self, policy: crate::host_apply::HostApprovalPolicy) -> Self {
        self.local_policy = Some(policy);
        self
    }

    /// Run the agent's own releases with versions kept under `home` (#685).
    /// A switch not yet reported keeps the instance identity that claimed it.
    pub fn with_home(mut self, home: crate::runtime_self_upgrade::Home) -> Result<Self> {
        if let Some(pending) = home.pending()? {
            self.instance_id = pending.instance_id;
        }
        self.home = Some(std::sync::Arc::new(home));
        Ok(self)
    }

    /// Present the runner certificate kept in `dir` on every request (#674).
    /// The certificate is renewed ahead of expiry; with a certificate
    /// directory the agent never falls back to its bearer for work, so its
    /// lease identity stays the runner's.
    pub fn with_certificate_dir(mut self, dir: PathBuf) -> Result<Self> {
        let key = crate::runner_key::RunnerKey::open_or_generate(&dir)?;
        let loaded = key.tls_identity(&dir)?;
        self.certificate_dir = Some(dir);
        self.runner_key = Some(key);
        if let Some((identity, not_after)) = loaded {
            self.install_identity(identity, not_after)?;
        }
        Ok(self)
    }

    fn install_identity(
        &self,
        identity: crate::runner_key::ClientAuth,
        not_after: i64,
    ) -> Result<()> {
        let client = match identity {
            crate::runner_key::ClientAuth::Pem(identity) => crate::outbound_tls::client()?
                .timeout(Duration::from_secs(10))
                .identity(identity)
                .build()?,
            #[expect(
                clippy::disallowed_methods,
                reason = "the preconfigured rustls config already carries the outbound trust"
            )]
            crate::runner_key::ClientAuth::Rustls(resolver) => {
                let mut config = crate::outbound_tls::OutboundTrust::from_env()?
                    .rustls_client_config_with_auth(Some(resolver))?;
                // reqwest is built without the http2 feature, so advertise HTTP/1.1 only.
                config.alpn_protocols = vec![b"http/1.1".to_vec()];
                reqwest::Client::builder()
                    .use_preconfigured_tls(config)
                    .timeout(Duration::from_secs(10))
                    .build()?
            }
        };
        *self
            .certified
            .write()
            .map_err(|_| anyhow::anyhow!("runner certificate lock poisoned"))? =
            Some((client, not_after));
        Ok(())
    }

    /// The certified client while its certificate is valid for another
    /// minute, if any.
    fn certified_client(&self) -> Option<reqwest::Client> {
        let now = crate::now_millis() / 1_000;
        self.certified
            .read()
            .ok()?
            .as_ref()
            .filter(|(_, not_after)| now + 60 < *not_after)
            .map(|(client, _)| client.clone())
    }

    /// The client for work: the certified one when the agent has a
    /// certificate directory (refusing while it holds no valid certificate),
    /// else the bearer one.
    fn client(&self) -> Result<reqwest::Client> {
        if self.certificate_dir.is_none() {
            return Ok(self.http.clone());
        }
        self.certified_client()
            .context("the runner certificate is missing or expired; renewing it first")
    }

    /// Renew the runner certificate once a third of its lifetime is left, or
    /// it has expired: with the current certificate while it is valid, else
    /// with the enrolled bearer. The key stays the same and never leaves the
    /// host.
    async fn renew_certificate_if_due(&self) -> Result<()> {
        let Some(dir) = &self.certificate_dir else {
            return Ok(());
        };
        let now = crate::now_millis() / 1_000;
        let due = self
            .certified
            .read()
            .map_err(|_| anyhow::anyhow!("runner certificate lock poisoned"))?
            .as_ref()
            .is_none_or(|(_, not_after)| {
                *not_after - now < crate::runner_ca::RUNNER_CERTIFICATE_TTL_SECS / 3
            });
        if !due {
            return Ok(());
        }
        let client = self.certified_client().unwrap_or_else(|| self.http.clone());
        let key = self
            .runner_key
            .as_ref()
            .context("the runner key is missing from the certificate directory")?;
        let csr = key.csr()?;
        let mut sealing_public_key =
            Some(crate::sealing_key::SealingKey::open_or_generate(dir)?.to_wire());
        let send = |attestation: Option<crate::runner_attestation::RunnerAttestation>,
                    sealing_public_key: Option<String>| {
            client
                .post(format!(
                    "{}/v1/runtime/environments/{}/certificate",
                    self.base_url, self.environment
                ))
                .bearer_auth(&self.token)
                .header("x-tenkai-runtime-instance", &self.instance_id)
                .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
                .json(&crate::runtime_delivery::RuntimeCertificateRequest {
                    csr: csr.clone(),
                    attestation,
                    sealing_public_key,
                })
                .send()
        };
        // Evidence only when this server asks for it on this request (#675),
        // in a schema it names (#849): a server of an earlier release, during
        // a rolling deploy or after a rollback, refuses the unknown field and
        // names no schemas, so it gets v1. The same retry drops
        // `sealing_public_key` when that replica predates it.
        let mut attestation = None;
        let mut attempts = 0;
        let renewed: crate::runtime_delivery::RuntimeCertificate = loop {
            attempts += 1;
            anyhow::ensure!(
                attempts <= 4,
                "runner certificate renewal retry loop exhausted"
            );
            let response = send(attestation.clone(), sealing_public_key.clone()).await?;
            let status = response.status();
            if status == reqwest::StatusCode::PRECONDITION_REQUIRED {
                if attestation.is_some() {
                    let detail = response.text().await.unwrap_or_default();
                    bail!("renewing the runner certificate returned {status}: {detail}");
                }
                crate::runner_attestation::check_challenge(
                    &response.text().await.unwrap_or_default(),
                )?;
                let evidence = host_evidence(&self.environment, self.preflight.as_deref())?;
                attestation = Some(key.sign_attestation(evidence, &csr)?);
                continue;
            }
            if status.is_success() {
                break decode_response(response, "renewing the runner certificate").await?;
            }
            let detail = response.text().await.unwrap_or_default();
            if sealing_public_key.is_some()
                && unknown_field_rejected(status, &detail, "sealing_public_key")
            {
                sealing_public_key = None;
                continue;
            }
            bail!("renewing the runner certificate returned {status}: {detail}");
        };
        replace_file(&dir.join(RUNNER_CA), &renewed.ca)?;
        replace_file(&dir.join(RUNNER_CERT), &renewed.certificate)?;
        let (identity, not_after) = key
            .tls_identity(dir)?
            .context("the renewed runner certificate did not load")?;
        self.install_identity(identity, not_after)
    }

    /// Whether the agent switched to a new version of itself and must stop.
    pub fn restart_requested(&self) -> bool {
        self.restart.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub async fn run_once(&self) -> Result<bool> {
        // First, and without the server: a debug session ends at its bound
        // on this clock even while the server is unreachable (#1557).
        self.end_due_debug_sessions().await;
        if let Err(error) = self.renew_certificate_if_due().await {
            eprintln!("runner certificate renewal failed (retrying next poll): {error:#}");
        }
        // Before anything that needs the server, so certificates renew while
        // it is unreachable (ADR 0046 §3).
        self.renew_workload_identities().await;
        // Refresh admitted inventory facts before work pull (#136). Failures are
        // visible but non-fatal so temporary probe issues do not stop delivery.
        if let Err(error) = self.report_inventory().await {
            eprintln!("runtime inventory report failed (continuing): {error:#}");
        }
        self.report_host_records_or_warn().await;
        if self.report_switch().await? {
            return Ok(true);
        }
        let work = self.pull().await?;
        self.debug_sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .hold(&work.debug_sessions, crate::now_millis());
        *self
            .debug_targets
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = work
            .debug_sessions
            .iter()
            .map(|session| (session.id.clone(), session.clone()))
            .collect();
        self.stream_debug_sessions();
        // Again after a pull: the pull is what tells this agent the server
        // admits close reports, so one held back while it was unreachable
        // goes out on the poll that reaches it.
        self.end_due_debug_sessions().await;
        if let Some(request) = &work.issuer_candidate
            && let Err(error) = self.offer_issuer_candidate(request).await
        {
            eprintln!("identity issuer candidate failed (retrying next poll): {error:#}");
        }
        for proof in &work.issuer_proofs {
            if let Err(error) = self.trust_issuer_proof(proof) {
                eprintln!("trusting an identity issuer failed (retrying next poll): {error:#}");
            }
        }
        let approvals = work.approvals;
        let duties = work.health_observations;
        let step_needs = work.step_needs;
        let (Some(plan), Some(claim)) = (work.plan, work.claim) else {
            if let Err(error) = self.observe_instance_health(&duties).await {
                eprintln!("instance health observation failed (retrying): {error:#}");
            }
            return Ok(false);
        };
        if let Some(completion_json) = claim.completion_json {
            let completion: RuntimeCompletion = serde_json::from_str(&completion_json)
                .context("decoding durable runtime completion for replay")?;
            anyhow::ensure!(
                completion.plan_id == plan.id && completion.generation == claim.generation,
                "durable runtime completion does not match its claim"
            );
            self.complete(completion).await?;
            return Ok(true);
        }
        validate_plan(&plan, &self.environment)?;
        // A plan whose reboot this runner started continues at the verify
        // that settles it, once the host booted again (ADR 0051 §3).
        let resumed = claim
            .progress_json
            .as_deref()
            .map(|json| resume_point(&plan, json))
            .transpose()?;

        if !self.heartbeat(&plan.id, claim.generation).await? {
            bail!("runtime claim was fenced before local approval");
        }
        for step in &plan.steps {
            match crate::runtime_local_approval::decide_step(
                self.local_policy.as_ref(),
                &plan,
                step,
                &approvals,
                crate::now_millis(),
            )? {
                crate::runtime_local_approval::StepDecision::Allowed => {}
                crate::runtime_local_approval::StepDecision::Wait(reason) => {
                    eprintln!(
                        "runtime local approval pending for step {} (continuing): {reason}",
                        step.id
                    );
                    return Ok(true);
                }
                crate::runtime_local_approval::StepDecision::Refuse(reason) => {
                    let receipts = plan
                        .steps
                        .iter()
                        .map(|later| RuntimeStepReceipt {
                            step_id: later.id.clone(),
                            succeeded: false,
                            detail: if later.id == step.id {
                                reason.clone()
                            } else {
                                crate::terminal_outcome::RUNTIME_SKIPPED_DETAIL.into()
                            },
                            wraps: Vec::new(),
                            provision: None,
                        })
                        .collect();
                    self.complete(RuntimeCompletion {
                        plan_id: plan.id,
                        generation: claim.generation,
                        succeeded: false,
                        detail: "environment runtime reported a failed step".into(),
                        receipts,
                    })
                    .await?;
                    return Ok(true);
                }
            }
        }

        // A unit an earlier holder left running stops before anything of
        // this plan runs.
        if let StepExecutor::Builtin(config) = &self.executor {
            crate::runtime_builtin::fence_host_units(self, config, &plan.id, claim.generation)
                .await?;
        }
        let (start, mut receipts) = match resumed {
            Some((verify, receipts)) => (verify, receipts),
            None => (0, Vec::with_capacity(plan.steps.len())),
        };
        let mut failures = StepFailures::default();
        for (index, step) in plan.steps.iter().enumerate().skip(start) {
            if failures.hold_back(step, &step_needs) {
                receipts.push(RuntimeStepReceipt {
                    step_id: step.id.clone(),
                    succeeded: false,
                    detail: crate::terminal_outcome::RUNTIME_SKIPPED_DETAIL.into(),
                    wraps: Vec::new(),
                    provision: None,
                });
                continue;
            }
            if !self.heartbeat(&plan.id, claim.generation).await? {
                bail!("runtime claim was fenced before step {}", step.id);
            }
            let mut stops = false;
            let reboots = step
                .host
                .is_some_and(|host| host.action == crate::plan::HostAction::Reboot);
            let receipt = if reboots {
                match self
                    .record_progress(&plan.id, claim.generation, step, &receipts)
                    .await?
                {
                    Ok(()) => {
                        let receipt = self
                            .execute_step(&plan, claim.generation, step, &approvals)
                            .await?;
                        // The applier left the boot to verify: the host is
                        // going down, and this plan continues after it.
                        if !receipt.succeeded && self.awaits_boot(&plan, step)? {
                            eprintln!(
                                "runtime step {} awaits the boot: {}",
                                step.id, receipt.detail
                            );
                            return Ok(true);
                        }
                        receipt
                    }
                    Err(detail) => RuntimeStepReceipt {
                        step_id: step.id.clone(),
                        succeeded: false,
                        detail,
                        wraps: Vec::new(),
                        provision: None,
                    },
                }
            } else if step.product == crate::runtime_self_upgrade::SELF_PRODUCT {
                let last = index + 1 == plan.steps.len();
                match self
                    .switch_self(&plan.id, claim.generation, step, last, &receipts)
                    .await?
                {
                    Some(receipt) => receipt,
                    // Switched: the new version reports this plan.
                    None => return Ok(true),
                }
            } else {
                let receipt = match self
                    .execute_step(&plan, claim.generation, step, &approvals)
                    .await
                {
                    Ok(receipt) => receipt,
                    // An error would hide the steps that ran and failed
                    // before this one, so it is reported beside them.
                    Err(error) if !failures.is_empty() => {
                        stops = true;
                        RuntimeStepReceipt {
                            step_id: step.id.clone(),
                            succeeded: false,
                            detail: format!("{error:#}"),
                            wraps: Vec::new(),
                            provision: None,
                        }
                    }
                    Err(error) => return Err(error),
                };
                // A verify that left the reboot unsettled, such as one the
                // applier refused because the host has not rebooted yet,
                // runs again on the next claim.
                if start > 0
                    && index == start
                    && !receipt.succeeded
                    && self.awaits_boot(&plan, &plan.steps[index - 1])?
                {
                    eprintln!(
                        "runtime step {} waits for the boot: {}",
                        step.id, receipt.detail
                    );
                    return Ok(true);
                }
                receipt
            };
            if !receipt.succeeded {
                eprintln!(
                    "runtime step {} failed: {}",
                    receipt.step_id, receipt.detail
                );
                // Whoever interrupted a deployment command stopped the plan.
                stops |= crate::terminal_outcome::names_interruption(&receipt.detail);
                failures.failed(step, stops);
            }
            // The resumed verify settles the reboot before it.
            if start > 0 && index == start {
                receipts.push(crate::runtime_progress::settled_reboot(
                    &plan.steps[index - 1],
                    &receipt,
                ));
            }
            receipts.push(receipt);
        }
        self.complete(RuntimeCompletion {
            succeeded: failures.is_empty(),
            detail: failures.plan_detail(),
            plan_id: plan.id,
            generation: claim.generation,
            receipts,
        })
        .await?;
        // The next plan is made from what this one left on the host.
        self.report_host_records_or_warn().await;
        Ok(true)
    }

    /// Run the agent's own step (#685): stage the release's binaries and
    /// switch to them. `None` once switched; the plan is then reported by the
    /// new version. A receipt when there is nothing to switch or it fails.
    async fn switch_self(
        &self,
        plan_id: &str,
        generation: u64,
        step: &Step,
        last: bool,
        receipts: &[RuntimeStepReceipt],
    ) -> Result<Option<RuntimeStepReceipt>> {
        let receipt = |succeeded: bool, detail: String| {
            Some(RuntimeStepReceipt {
                step_id: step.id.clone(),
                succeeded,
                detail,
                wraps: Vec::new(),
                provision: None,
            })
        };
        if !last {
            return Ok(receipt(
                false,
                "the runtime agent's own release must be the plan's last step".into(),
            ));
        }
        let Some(home) = &self.home else {
            return Ok(receipt(
                false,
                "TENKAI_RUNTIME_HOME is not set; the runtime agent cannot switch its own version"
                    .into(),
            ));
        };
        // Pulled from the server, into a directory only this agent writes:
        // an agent on another host has no access to the server's files.
        let download = match self
            .while_claimed(
                plan_id,
                generation,
                self.download_self_release(home, plan_id, generation, &step.id),
            )
            .await
        {
            Ok(download) => download,
            Err(error) => {
                return Ok(receipt(
                    false,
                    format!("fetching the runtime agent release: {error:#}"),
                ));
            }
        };
        // Its bytes and modes must be the signed release's before anything is
        // staged, run or switched; staging checks its own copy again.
        let expected = step.artifact_digest.clone();
        let staging = {
            let home = home.clone();
            tokio::task::spawn_blocking(move || {
                let source = download.path();
                crate::runtime_self_upgrade::verify_release(source, &expected)
                    .and_then(|()| home.stage(source, &expected))
            })
            .await
            .context("staging the runtime agent")?
        };
        let staged = match staging {
            Ok(staged) => staged,
            Err(error) => {
                return Ok(receipt(
                    false,
                    format!("staging the runtime agent: {error:#}"),
                ));
            }
        };
        let Some(current) = home.current()? else {
            return Ok(receipt(
                false,
                "the runtime agent has no current version; run `tenkai-runtime install` first"
                    .into(),
            ));
        };
        // A restart of the running version still restarts: the switch below
        // repoints `current` at itself and the restarted agent reports it.
        if current == staged && step.action != crate::plan::Action::Restart {
            return Ok(receipt(
                true,
                format!("runtime agent already runs version {staged}"),
            ));
        }
        // Staging can take a while: switch only while the claim still holds,
        // so a runtime that has taken over is never raced.
        if !self.heartbeat(plan_id, generation).await? {
            bail!("runtime claim was fenced before switching to version {staged}");
        }
        home.write_pending(&crate::runtime_self_upgrade::Pending {
            plan_id: plan_id.into(),
            generation,
            step_id: step.id.clone(),
            instance_id: self.instance_id.clone(),
            receipts: receipts.to_vec(),
            from: current,
            to: staged.clone(),
            reverted: false,
        })?;
        if let Err(error) = home.switch(&staged) {
            home.clear_pending()?;
            return Ok(receipt(
                false,
                format!("switching the runtime agent: {error:#}"),
            ));
        }
        self.restart
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(None)
    }

    /// Report a switch of the agent's own version, once the version it left
    /// for is running, or the previous one after a revert (#685). True when
    /// there was one to report.
    async fn report_switch(&self) -> Result<bool> {
        let Some(home) = &self.home else {
            return Ok(false);
        };
        let Some(pending) = home.pending()? else {
            return Ok(false);
        };
        // A revert interrupted by a crash is finished before anything is
        // reported.
        home.finish_revert(&pending)?;
        let current = home.current()?;
        // Prepared but never switched (a crash between the two): resume the
        // switch under the claim, or drop it once the claim is gone. The
        // new version was never started, so this is no failure to report.
        if !pending.reverted
            && pending.from != pending.to
            && current.as_deref() == Some(pending.from.as_str())
        {
            if self.renewable(&pending.plan_id, pending.generation).await? {
                home.switch(&pending.to)?;
                self.restart
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            } else {
                home.clear_pending()?;
            }
            return Ok(true);
        }
        let (succeeded, detail) = if !pending.reverted && current.as_deref() == Some(&pending.to) {
            (
                true,
                format!("runtime agent now runs version {}", pending.to),
            )
        } else {
            (
                false,
                format!(
                    "runtime agent version {} did not start; running version {} again",
                    pending.to, pending.from
                ),
            )
        };
        // Lost or refused meanwhile, the claim is taken again and the plan
        // runs again; its own step then finds the version already current. A
        // refusal must not keep this report, or the agent would never pull
        // the work that recovers it; a transport failure retries.
        if self.renewable(&pending.plan_id, pending.generation).await? {
            let mut receipts = pending.receipts.clone();
            receipts.push(RuntimeStepReceipt {
                step_id: pending.step_id.clone(),
                succeeded,
                detail,
                wraps: Vec::new(),
                provision: None,
            });
            let all = receipts.iter().all(|receipt| receipt.succeeded);
            self.complete(RuntimeCompletion {
                plan_id: pending.plan_id.clone(),
                generation: pending.generation,
                succeeded: all,
                detail: if all {
                    "environment runtime completed every step".into()
                } else {
                    "environment runtime reported a failed step".into()
                },
                receipts,
            })
            .await?;
        }
        home.clear_pending()?;
        Ok(true)
    }

    pub async fn run(&self, interval: Duration) -> Result<()> {
        anyhow::ensure!(
            !interval.is_zero(),
            "poll interval must be greater than zero"
        );
        // Renewal also ticks on its own, so a long plan does not hold
        // workload certificates past their expiry.
        let renew = async {
            let mut tick = tokio::time::interval(Duration::from_millis(
                RENEWAL_PASS_INTERVAL_MS.unsigned_abs(),
            ));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                self.renew_workload_identities().await;
            }
        };
        tokio::select! {
            polled = self.poll(interval) => polled,
            never = renew => never,
        }
    }

    /// Poll for work every `interval`, backing off on failure, until a
    /// restart is requested.
    async fn poll(&self, interval: Duration) -> Result<()> {
        let mut consecutive_failures = 0_u32;
        loop {
            let delay = match self.run_once().await {
                Ok(_) if self.restart_requested() => return Ok(()),
                Ok(_) => {
                    consecutive_failures = 0;
                    interval
                }
                Err(error) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    eprintln!("runtime poll failed; retrying: {error:#}");
                    let exponent = consecutive_failures.saturating_sub(1).min(6);
                    Duration::from_secs(1_u64 << exponent).min(Duration::from_secs(60))
                }
            };
            tokio::time::sleep(delay).await;
        }
    }

    async fn pull(&self) -> Result<RuntimeWork> {
        let mut request = self
            .client()?
            .get(format!(
                "{}/v1/runtime/environments/{}/work",
                self.base_url, self.environment
            ))
            .bearer_auth(&self.token)
            .header("x-tenkai-runtime-instance", &self.instance_id)
            .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"));
        // A server that predates the header ignores it and offers no
        // optional work; one that knows a name offers that work only with it.
        let mut capabilities = vec![
            crate::runtime_delivery::INSTANCE_HEALTH_CAPABILITY,
            crate::runtime_delivery::DEBUG_SESSION_CAPABILITY,
            crate::runtime_delivery::DEBUG_ELEVATION_CAPABILITY,
            crate::runtime_delivery::INDEPENDENT_STEPS_CAPABILITY,
        ];
        if self.workload_identity() {
            capabilities.extend([
                crate::runtime_delivery::WORKLOAD_IDENTITY_CAPABILITY,
                crate::runtime_delivery::PEER_GRANTS_CAPABILITY,
                crate::runtime_delivery::ISSUER_ROTATION_CAPABILITY,
                crate::runtime_delivery::ISSUER_TAKE_UP_CAPABILITY,
                crate::runtime_delivery::ISSUER_REMOVAL_CAPABILITY,
            ]);
        }
        if self.runs_os_images() {
            capabilities.push(crate::runtime_delivery::OS_IMAGE_CAPABILITY);
        }
        request = request.header("x-tenkai-runtime-capabilities", capabilities.join(","));
        // What this runtime can run, so the server refuses a plan it could
        // not apply (ADR 0057). An operator program's executors are its own
        // business, so that mode names none and planning reads `unknown`.
        if let StepExecutor::Builtin(config) = &self.executor {
            request = request.header(
                crate::runtime_delivery::EXECUTORS_HEADER,
                config.executors.installed_names(),
            );
            request = request.header(
                crate::runtime_delivery::ENGINES_HEADER,
                crate::model_runtime::installed_engine_names(),
            );
        }
        let response = request.send().await?;
        // What the server admits is read on every pull, so a server rolled
        // back to an older version is followed within one poll.
        let names = response
            .headers()
            .get(crate::runtime_delivery::SERVER_CAPABILITIES_HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        let names_capability =
            |capability: &str| names.split(',').any(|name| name.trim() == capability);
        self.server_observations.store(
            names_capability(crate::runtime_delivery::CERTIFICATE_OBSERVATIONS_CAPABILITY),
            std::sync::atomic::Ordering::SeqCst,
        );
        self.server_instance_health.store(
            names_capability(crate::runtime_delivery::INSTANCE_HEALTH_CAPABILITY),
            std::sync::atomic::Ordering::SeqCst,
        );
        self.server_debug_sessions.store(
            names_capability(crate::runtime_delivery::DEBUG_SESSION_CAPABILITY),
            std::sync::atomic::Ordering::SeqCst,
        );
        self.server_debug_stream.store(
            names_capability(crate::runtime_delivery::DEBUG_STREAM_CAPABILITY),
            std::sync::atomic::Ordering::SeqCst,
        );
        decode_response(response, "pulling runtime work").await
    }

    /// Renew the workload certificates of this environment that are due, at
    /// most once per [`RENEWAL_PASS_INTERVAL_MS`]. Never fails the poll: an
    /// instance that could not be renewed is logged and retried next pass.
    async fn renew_workload_identities(&self) {
        let StepExecutor::Builtin(config) = &self.executor else {
            return;
        };
        // Claim the pass, so the poll and the ticker in [`Self::run`] never
        // run two at once.
        let now = crate::now_millis();
        let last = self
            .renewal_pass_at
            .load(std::sync::atomic::Ordering::SeqCst);
        if (last != 0 && now.saturating_sub(last) < RENEWAL_PASS_INTERVAL_MS)
            || self
                .renewal_pass_at
                .compare_exchange(
                    last,
                    now,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                )
                .is_err()
        {
            return;
        }
        let config = std::sync::Arc::clone(config);
        let environment = self.environment.clone();
        let pass = tokio::task::spawn_blocking(move || {
            crate::runtime_builtin::renew_and_audit(&config, &environment, now / 1000)
        })
        .await;
        match pass {
            Ok(Ok(reports)) => {
                if let Err(error) = self.report_certificates(reports, now / 1000).await {
                    eprintln!("workload certificate report failed (retrying): {error:#}");
                }
            }
            Ok(Err(error)) => {
                eprintln!("workload certificate renewal failed (retrying): {error:#}")
            }
            Err(error) => eprintln!("workload certificate renewal panicked (retrying): {error}"),
        }
    }

    /// Send the certificate state of the last pass to the server, in
    /// batches the server admits, unless the server already stored exactly
    /// this state. A state sent is stamped with when it was observed, so the
    /// server keeps the later of two observations however they arrive.
    async fn report_certificates(
        &self,
        mut certificates: Vec<crate::certificate_reports::CertificateReport>,
        observed_at: i64,
    ) -> Result<()> {
        if certificates.is_empty() {
            return Ok(());
        }
        let observations = self
            .server_observations
            .load(std::sync::atomic::Ordering::SeqCst);
        if !observations {
            for certificate in &mut certificates {
                certificate.trust.clear();
                certificate.restart_pending = false;
            }
        }
        let digest =
            <sha2::Sha256 as sha2::Digest>::digest(serde_json::to_vec(&certificates)?).to_vec();
        if self
            .certificates_reported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|(sent, at)| {
                *sent == digest && observed_at < at + CERTIFICATE_REPORT_REFRESH_SECS
            })
        {
            return Ok(());
        }
        if observations {
            for certificate in &mut certificates {
                certificate.observed_at = observed_at;
            }
        }
        for batch in certificates.chunks(crate::certificate_reports::MAX_REPORTS) {
            let report = crate::runtime_delivery::RuntimeCertificatesReport {
                certificates: batch.to_vec(),
            };
            let response = self
                .client()?
                .post(format!(
                    "{}/v1/runtime/environments/{}/certificates",
                    self.base_url, self.environment
                ))
                .bearer_auth(&self.token)
                .header("x-tenkai-runtime-instance", &self.instance_id)
                .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
                .json(&report)
                .send()
                .await?;
            if matches!(
                response.status(),
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            ) {
                bail!(
                    "the server does not accept workload certificate reports; upgrade the server"
                );
            }
            let _: crate::runtime_delivery::RuntimeCertificatesResponse =
                decode_response(response, "reporting workload certificates").await?;
        }
        *self
            .certificates_reported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((digest, observed_at));
        Ok(())
    }

    /// Re-run each idle duty's `deploy.health` and POST the observations.
    /// Never fails the poll: a probe or report that could not run is logged
    /// and retried next poll.
    async fn observe_instance_health(
        &self,
        duties: &[crate::runtime_delivery::HealthObservationDuty],
    ) -> Result<()> {
        if duties.is_empty()
            || !self
                .server_instance_health
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Ok(());
        }
        let deadline = tokio::time::Instant::now() + HEALTH_PROBE_TIMEOUT;
        let start = self
            .health_duty_cursor
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut visited = 0;
        for offset in 0..duties.len() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining < Duration::from_millis(50) {
                break;
            }
            visited += 1;
            let duty = &duties[(start + offset) % duties.len()];
            let Some((command, workdir, version)) = self.local_health_probe(duty) else {
                continue;
            };
            let (exit_ok, stdout) = probe_health(
                &command,
                &workdir,
                &self.environment,
                &duty.product,
                &duty.instance,
                &version,
                remaining,
            )
            .await;
            let observation = crate::instance_health::from_probe(
                &self.environment,
                &duty.instance,
                &duty.artifact_digest,
                crate::now_millis(),
                exit_ok,
                &stdout,
            );
            if let Err(error) = self.report_health(vec![observation]).await {
                eprintln!(
                    "reporting instance health of {} failed (retrying): {error:#}",
                    duty.instance
                );
            }
        }
        if visited > 0 {
            self.health_duty_cursor
                .fetch_add(visited, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }

    fn local_health_probe(
        &self,
        duty: &crate::runtime_delivery::HealthObservationDuty,
    ) -> Option<(String, PathBuf, String)> {
        match &self.executor {
            StepExecutor::Builtin(config) => config.local_health_probe(
                &self.environment,
                &duty.product,
                &duty.artifact_digest,
                &duty.release_digest,
            ),
            StepExecutor::Program(_) => None,
        }
    }

    /// End the debug sessions due on this clock, then report every close
    /// the server has not recorded yet. A report that fails stays for the
    /// next poll; a server that does not hold the session drops it.
    async fn end_due_debug_sessions(&self) {
        let closed = {
            let mut held = self
                .debug_sessions
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            held.close_due(crate::now_millis());
            held.closed.clone()
        };
        if closed.is_empty()
            || !self
                .server_debug_sessions
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        for (id, closed_at) in closed {
            match self.report_debug_session_close(&id, closed_at).await {
                Ok(()) => {
                    self.debug_sessions
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .closed
                        .remove(&id);
                }
                Err(error) => {
                    eprintln!(
                        "reporting the close of debug session {id} failed (retrying): {error:#}"
                    );
                }
            }
        }
    }

    /// Open the stream of every held session that has none, when the server
    /// relays them. A stream ends with its session here.
    fn stream_debug_sessions(&self) {
        if !self
            .server_debug_stream
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        let Ok(client) = self.client() else {
            return;
        };
        let mut held = self
            .debug_sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        for id in held.unstreamed() {
            let end = debug_stream::StreamEnd {
                client: client.clone(),
                session_url: format!(
                    "{}/v1/runtime/environments/{}/debug-sessions/{id}",
                    self.base_url, self.environment
                ),
                token: self.token.clone(),
                instance: self.instance_id.clone(),
                environment: self.environment.clone(),
                session: id.clone(),
                targets: self.debug_targets.clone(),
                builtin: match &self.executor {
                    StepExecutor::Builtin(config) => Some(config.clone()),
                    StepExecutor::Program(_) => None,
                },
            };
            let stream = tokio::spawn(end.run()).abort_handle();
            held.streams.insert(id, stream);
        }
    }

    async fn report_debug_session_close(&self, id: &str, closed_at: i64) -> Result<()> {
        let response = self
            .client()?
            .post(format!(
                "{}/v1/runtime/environments/{}/debug-sessions/{id}/close",
                self.base_url, self.environment
            ))
            .bearer_auth(&self.token)
            .header("x-tenkai-runtime-instance", &self.instance_id)
            .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
            .json(&crate::runtime_delivery::RuntimeDebugSessionClose { closed_at })
            .send()
            .await?;
        // The server no longer holds the session for this instance: nothing
        // is left to report.
        if response.status() == StatusCode::CONFLICT {
            return Ok(());
        }
        let _: crate::runtime_delivery::RuntimeDebugSessionCloseResponse =
            decode_response(response, "reporting a debug session close").await?;
        Ok(())
    }

    async fn report_health(
        &self,
        observations: Vec<crate::instance_health::HealthObservation>,
    ) -> Result<()> {
        if observations.is_empty() {
            return Ok(());
        }
        for batch in observations.chunks(crate::instance_health::MAX_REPORTS) {
            let report = crate::runtime_delivery::RuntimeHealthReport {
                observations: batch.to_vec(),
            };
            let response = self
                .client()?
                .post(format!(
                    "{}/v1/runtime/environments/{}/health",
                    self.base_url, self.environment
                ))
                .bearer_auth(&self.token)
                .header("x-tenkai-runtime-instance", &self.instance_id)
                .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
                .json(&report)
                .send()
                .await?;
            if matches!(
                response.status(),
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            ) {
                eprintln!(
                    "the server does not accept instance health observations; continuing with apply-time health"
                );
                return Ok(());
            }
            let _: crate::runtime_delivery::RuntimeHealthResponse =
                decode_response(response, "reporting instance health").await?;
        }
        Ok(())
    }
}

const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Each listed debug session, by id.
type DebugTargets = std::sync::Arc<
    std::sync::Mutex<
        std::collections::BTreeMap<String, crate::runtime_delivery::RuntimeDebugSession>,
    >,
>;

/// The debug sessions one runtime instance holds (#1557).
#[derive(Debug, Default)]
struct HeldDebugSessions {
    /// Open sessions and the deadline, on this clock, each ends at.
    open: std::collections::BTreeMap<String, i64>,
    /// Sessions closed here and when, until the server records the close.
    closed: std::collections::BTreeMap<String, i64>,
    /// The stream task of each open session that has one (#1558).
    streams: std::collections::BTreeMap<String, tokio::task::AbortHandle>,
}

impl Drop for HeldDebugSessions {
    fn drop(&mut self) {
        for stream in self.streams.values() {
            stream.abort();
        }
    }
}

impl HeldDebugSessions {
    /// End every open session whose deadline has passed.
    fn close_due(&mut self, now: i64) {
        let due: Vec<String> = self
            .open
            .iter()
            .filter(|(_, deadline)| now >= **deadline)
            .map(|(id, _)| id.clone())
            .collect();
        for id in due {
            self.open.remove(&id);
            self.closed.insert(id, now);
        }
        self.end_streams();
    }

    /// Open sessions without a stream task.
    fn unstreamed(&self) -> Vec<String> {
        self.open
            .keys()
            .filter(|id| !self.streams.contains_key(*id))
            .cloned()
            .collect()
    }

    /// Abort the stream of every session no longer open.
    fn end_streams(&mut self) {
        let open = &self.open;
        self.streams.retain(|id, stream| {
            let keep = open.contains_key(id);
            if !keep {
                stream.abort();
            }
            keep
        });
    }

    /// Take the server's list: hold new sessions and end those it no longer
    /// lists, since the server closed them. A deadline never lies further
    /// than the longest bound from now, so a clock behind the server's
    /// cannot stretch a session.
    fn hold(&mut self, sessions: &[crate::runtime_delivery::RuntimeDebugSession], now: i64) {
        self.open
            .retain(|id, _| sessions.iter().any(|session| &session.id == id));
        for session in sessions {
            if self.closed.contains_key(&session.id) {
                continue;
            }
            let deadline = session
                .not_after
                .min(now.saturating_add(crate::approval_policy::DEBUG_SESSION_BOUND_MS));
            self.open.entry(session.id.clone()).or_insert(deadline);
        }
        self.end_streams();
    }
}

/// Run `command` with `/bin/sh -c` from the verified workdir, cap stdout
/// while reading (later bytes discarded), and treat a timeout or spawn
/// failure as a failed probe. Overflow of the cap is a truncated warning,
/// not a failed exit.
#[expect(unsafe_code, reason = "killing a process group has no std API")]
async fn probe_health(
    command: &str,
    workdir: &Path,
    environment: &str,
    product: &str,
    instance: &str,
    version: &str,
    timeout: Duration,
) -> (bool, Vec<u8>) {
    if !workdir.is_dir() {
        return (false, Vec::new());
    }
    let mut child = Command::new(crate::fenced_mutation::DEPLOY_SHELL);
    child
        .arg("-c")
        .arg(command)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .current_dir(workdir)
        .env_clear();
    for (key, value) in crate::fenced_mutation::deploy_child_environment(
        environment,
        product,
        instance,
        version,
        None,
    ) {
        child.env(key, value);
    }
    child.as_std_mut().process_group(0);
    let mut spawned = match child.spawn() {
        Ok(spawned) => spawned,
        Err(_) => return (false, Vec::new()),
    };
    let process_group = spawned.id().map(|id| -(id as i32));
    let Some(mut stdout) = spawned.stdout.take() else {
        return (false, Vec::new());
    };
    let cap = crate::instance_health::MAX_STDOUT_BYTES.saturating_add(1);
    let collect = async {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            match stdout.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() < cap {
                        let take = n.min(cap.saturating_sub(buf.len()));
                        buf.extend_from_slice(&chunk[..take]);
                    }
                }
                Err(_) => break,
            }
        }
        buf
    };
    match tokio::time::timeout(timeout, async {
        let buf = collect.await;
        match spawned.wait().await {
            Ok(status) => (status.success(), buf),
            Err(_) => (false, buf),
        }
    })
    .await
    {
        Ok(result) => result,
        Err(_) => {
            if let Some(process_group) = process_group {
                unsafe {
                    libc::kill(process_group, libc::SIGKILL);
                }
            }
            (false, Vec::new())
        }
    }
}

impl RuntimeClient {
    /// Whether this runtime runs identity issuer steps (ADR 0046 §2): only
    /// the built-in executor with a sealing key opens the issuer key.
    /// Whether this runtime runs OS image plans: a built-in runtime with a
    /// host applier, which can tell a started reboot from a failed one.
    fn runs_os_images(&self) -> bool {
        matches!(&self.executor, StepExecutor::Builtin(config) if config.executors.host().is_ok())
    }

    /// Whether the host's OS image record still awaits the boot of `plan`'s
    /// `reboot` step: started, and no `verify` settled it. Unreadable counts
    /// as not awaiting, so the step ends as it reported, failed.
    fn awaits_boot(&self, plan: &Plan, reboot: &Step) -> Result<bool> {
        let StepExecutor::Builtin(config) = &self.executor else {
            return Ok(false);
        };
        let Ok(host) = config.executors.host() else {
            return Ok(false);
        };
        let instance = crate::host_apply::instance_key(
            &format!("sha256:{}", plan.executable_digest()?),
            &reboot.id,
            crate::plan::HostAction::Reboot,
        );
        Ok(match host.awaiting_boot() {
            Ok(awaiting) => awaiting.is_some_and(|awaiting| awaiting.instance == instance),
            Err(error) => {
                eprintln!("reading the host's OS image record failed: {error:#}");
                false
            }
        })
    }

    /// Have the server record that `step`, a `reboot`, starts after
    /// `receipts` (ADR 0051 §3), before anything of it runs. `Err` is why
    /// the server refused, which fails the step unrun; the outer error is
    /// a fenced claim or a transport failure, which retries the plan.
    async fn record_progress(
        &self,
        plan_id: &str,
        generation: u64,
        step: &Step,
        receipts: &[RuntimeStepReceipt],
    ) -> Result<Result<(), String>> {
        let response = self
            .client()?
            .post(format!(
                "{}/v1/runtime/environments/{}/progress",
                self.base_url, self.environment
            ))
            .bearer_auth(&self.token)
            .header("x-tenkai-runtime-instance", &self.instance_id)
            .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
            .header(
                "x-tenkai-runtime-capabilities",
                crate::runtime_delivery::OS_IMAGE_CAPABILITY,
            )
            .json(&crate::runtime_progress::RuntimeProgressReport {
                plan_id: plan_id.into(),
                generation,
                awaiting_boot: step.id.clone(),
                receipts: receipts.to_vec(),
            })
            .send()
            .await?;
        let status = response.status();
        if status.is_success() {
            return Ok(Ok(()));
        }
        if status == StatusCode::CONFLICT {
            bail!("runtime claim was fenced before step {}", step.id);
        }
        let body = response.text().await.unwrap_or_default();
        if status.is_client_error() {
            return Ok(Err(format!(
                "host reboot step {} did not run: the server did not record that it awaits the boot ({status}): {}",
                step.id,
                body.trim()
            )));
        }
        bail!(
            "recording that step {} awaits the boot failed ({status}): {}",
            step.id,
            body.trim()
        )
    }

    fn workload_identity(&self) -> bool {
        matches!(&self.executor, StepExecutor::Builtin(config) if config.sealing_dir.is_some())
    }

    /// Trust the issuers `proof` shows once this runtime's own local policy
    /// approves its rotation plan (ADR 0046 §7), so every bundle this
    /// runtime issues carries them, and renew from an issuer the server
    /// recorded as issuing. Already trusted: nothing to do.
    fn trust_issuer_proof(&self, proof: &crate::identity_issuer::IssuerProof) -> Result<()> {
        let StepExecutor::Builtin(config) = &self.executor else {
            return Ok(());
        };
        let Some(dir) = config.sealing_dir.as_deref() else {
            return Ok(());
        };
        let proven = crate::identity_issuer::verify_proof(
            self.local_policy.as_ref(),
            &self.environment,
            proof,
            crate::now_millis(),
        )?;
        let issuing = match &proven {
            crate::identity_issuer::Proven::Removed(removed) => {
                // No bundle this runtime writes carries it again; the
                // renewal pass replaces those that still do.
                return crate::identity_issuer::cache_removed(dir, &self.environment, removed);
            }
            crate::identity_issuer::Proven::Next(_) => None,
            crate::identity_issuer::Proven::Issued { issuing, .. } => Some(issuing),
        };
        for key in proven.trusted().into_iter().chain(issuing) {
            if !crate::identity_issuer::trusts(dir, &self.environment, &key.fingerprint)? {
                crate::identity_issuer::cache_trusted(dir, &self.environment, key)?;
            }
        }
        // Kept for the host applier, which checks the plan itself.
        crate::identity_issuer::cache_proof(dir, &self.environment, proof)?;
        // The server hands out an issue plan only once it recorded the
        // step, so the next issuer now issues: renew from it if this
        // runtime can open it.
        let Some(issuing) = issuing else {
            return Ok(());
        };
        let behind = crate::identity_issuer::cached_verified(dir, &self.environment)?
            .is_none_or(|cached| cached.generation < issuing.generation);
        if behind
            && issuing
                .open(
                    &self.environment,
                    &crate::sealed_secret::SealedOpener::load(dir)?,
                )
                .is_ok()
        {
            crate::identity_issuer::cache_verified(dir, &self.environment, issuing)?;
        }
        Ok(())
    }

    /// Generate an identity issuer candidate sealed to this runtime's own
    /// key only, and upload it (ADR 0046 §2). It never seals to a key the
    /// server names, so a server cannot read the issuer; other runtimes get
    /// it through approved re-wraps. The key exists unsealed only in this
    /// call. If another runtime's candidate was kept first, the server
    /// returns it and this key is dropped; a crash before the upload loses
    /// only this key, and the next poll generates another.
    async fn offer_issuer_candidate(
        &self,
        request: &crate::identity_issuer::CandidateRequest,
    ) -> Result<()> {
        let StepExecutor::Builtin(config) = &self.executor else {
            bail!("only a built-in runtime generates an issuer candidate");
        };
        let dir = config
            .sealing_dir
            .as_deref()
            .context("this runtime has no sealing key")?;
        let own = crate::sealing_key::SealingKey::open_or_generate(dir)?;
        let candidate = crate::identity_issuer::generate(
            &self.environment,
            request.generation,
            own.public(),
            crate::now_millis() / 1000,
        )?;
        let response = self
            .client()?
            .post(format!(
                "{}/v1/runtime/environments/{}/identity-issuer/candidate",
                self.base_url, self.environment
            ))
            .bearer_auth(&self.token)
            .header("x-tenkai-runtime-instance", &self.instance_id)
            .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
            .json(&candidate)
            .send()
            .await?;
        let kept: crate::identity_issuer::IssuerKey =
            decode_response(response, "uploading the identity issuer candidate").await?;
        if kept.fingerprint != candidate.fingerprint {
            eprintln!(
                "identity issuer generation {} already has candidate {}; dropped this one",
                kept.generation, kept.fingerprint
            );
        }
        Ok(())
    }

    /// Probe local admitted inventory and POST to the hub (#136).
    ///
    /// No-op when `inventory_report` is disabled. Never invents unknown keys.
    pub async fn report_inventory(&self) -> Result<()> {
        if !self.inventory_report {
            return Ok(());
        }
        let facts = inventory::probe_local_inventory()?;
        if facts.is_empty() {
            return Ok(());
        }
        let report = RuntimeInventoryReport {
            facts: inventory::facts_map(&facts),
            source: RUNTIME_INVENTORY_SOURCE.into(),
        };
        let response = self
            .client()?
            .post(format!(
                "{}/v1/runtime/environments/{}/inventory",
                self.base_url, self.environment
            ))
            .bearer_auth(&self.token)
            .header("x-tenkai-runtime-instance", &self.instance_id)
            .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
            .json(&report)
            .send()
            .await?;
        if !response.status().is_success() {
            let status = response.status();
            let detail = response.text().await.unwrap_or_default();
            bail!("reporting runtime inventory returned {status}: {detail}");
        }
        Ok(())
    }

    /// [`Self::report_host_records`], whose failure leaves the server
    /// planning from the records it last stored: visible, and retried next
    /// poll.
    async fn report_host_records_or_warn(&self) {
        if let Err(error) = self.report_host_records().await {
            eprintln!("host applied-state report failed (continuing): {error:#}");
        }
    }

    /// Report every applied-state record this host's applier keeps for the
    /// environment, so the server plans host steps from them (ADR 0048 §2).
    /// Only a built-in runtime with a host applier reports.
    pub async fn report_host_records(&self) -> Result<()> {
        let StepExecutor::Builtin(config) = &self.executor else {
            return Ok(());
        };
        let Ok(host) = config.executors.host() else {
            return Ok(());
        };
        let mut records = host.applied_states(&self.environment)?;
        // The host-wide OS image record goes under the product it names,
        // when it is this environment's (ADR 0051 §2). A product record of
        // the same product wins: a report carries one record per product.
        // An unreadable image record keeps only itself out of the report;
        // the applier refuses image steps against it either way.
        let image = host.os_image_record().unwrap_or_else(|error| {
            eprintln!("OS image record not reported: {error:#}");
            None
        });
        if let Some(image) = image
            && image.environment == self.environment
            && !records.iter().any(|record| record.product == image.product)
        {
            records.push(image);
        }
        let report = crate::runtime_delivery::RuntimeHostRecordsReport { records };
        let response = self
            .client()?
            .post(format!(
                "{}/v1/runtime/environments/{}/host-records",
                self.base_url, self.environment
            ))
            .bearer_auth(&self.token)
            .header("x-tenkai-runtime-instance", &self.instance_id)
            .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
            .json(&report)
            .send()
            .await?;
        let status = response.status();
        if matches!(
            status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            bail!("the server does not accept host applied-state records; upgrade the server");
        }
        let _: crate::runtime_delivery::RuntimeHostRecordsResponse =
            decode_response(response, "reporting host applied-state records").await?;
        Ok(())
    }

    /// Run `work` while renewing the plan's claim every 30 seconds; stop it
    /// once the claim is fenced (#685).
    async fn while_claimed<T>(
        &self,
        plan_id: &str,
        generation: u64,
        work: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        tokio::pin!(work);
        let mut renew = tokio::time::interval(Duration::from_secs(30));
        renew.tick().await;
        loop {
            tokio::select! {
                done = &mut work => return done,
                _ = renew.tick() => {
                    if !self.heartbeat(plan_id, generation).await? {
                        bail!("runtime claim was fenced while fetching the runtime agent");
                    }
                }
            }
        }
    }

    /// Download the agent's own release for `step_id` into a fresh private
    /// directory under the home, each binary with the mode the server
    /// reports (#685). A binary whose transfer is interrupted is fetched
    /// again from the start, up to `SELF_RELEASE_ATTEMPTS` times (#1699).
    async fn download_self_release(
        &self,
        home: &crate::runtime_self_upgrade::Home,
        plan_id: &str,
        generation: u64,
        step_id: &str,
    ) -> Result<crate::runtime_self_upgrade::Download> {
        let download = home.download_dir()?;
        let dir = download.path();
        for name in crate::runtime_self_upgrade::BINARIES {
            let mut attempt = 1;
            let (bytes, mode) = loop {
                match self
                    .fetch_self_binary(plan_id, generation, step_id, name)
                    .await
                {
                    Ok(binary) => break binary,
                    Err(error) if attempt < SELF_RELEASE_ATTEMPTS && interrupted(&error) => {
                        eprintln!("fetching {name} was interrupted (retrying): {error:#}");
                        attempt += 1;
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    Err(error) => return Err(error),
                }
            };
            let written = (|| -> std::io::Result<()> {
                use std::io::Write as _;
                use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
                let path = dir.join(name);
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            })();
            written.with_context(|| format!("writing {name}"))?;
        }
        Ok(download)
    }

    /// One attempt at the binary `name` of the agent's own release: its
    /// complete bytes and file mode.
    async fn fetch_self_binary(
        &self,
        plan_id: &str,
        generation: u64,
        step_id: &str,
        name: &str,
    ) -> Result<(Vec<u8>, u32)> {
        let response = self
            .client()?
            .post(format!(
                "{}/v1/runtime/environments/{}/self-release",
                self.base_url, self.environment
            ))
            .timeout(Duration::from_secs(300))
            .bearer_auth(&self.token)
            .header("x-tenkai-runtime-instance", &self.instance_id)
            .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
            .json(&crate::runtime_delivery::RuntimeSelfReleaseFile {
                plan_id: plan_id.into(),
                generation,
                step_id: step_id.into(),
                name: name.into(),
            })
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            bail!("the server refused {name}: {status}");
        }
        let mode = response
            .headers()
            .get("x-tenkai-file-mode")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| u32::from_str_radix(value, 8).ok())
            .filter(|mode| *mode <= 0o7777);
        let Some(mode) = mode else {
            bail!("the server sent {name} without a file mode");
        };
        Ok((response.bytes().await?.into(), mode))
    }

    /// Whether the claim still holds: `false` when the server refuses the
    /// renewal for any client-side reason (fenced, withdrawn admission or
    /// placement), an error only when it could not answer.
    async fn renewable(&self, plan_id: &str, generation: u64) -> Result<bool> {
        let response = self
            .client()?
            .post(format!(
                "{}/v1/runtime/environments/{}/heartbeat",
                self.base_url, self.environment
            ))
            .bearer_auth(&self.token)
            .header("x-tenkai-runtime-instance", &self.instance_id)
            .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
            .json(&RuntimeHeartbeat {
                plan_id: plan_id.into(),
                generation,
            })
            .send()
            .await?;
        let status = response.status();
        if status.is_client_error() {
            eprintln!(
                "runtime agent switch report for plan {plan_id} refused ({status}); continuing"
            );
            return Ok(false);
        }
        let _: crate::storage::RuntimeClaim =
            decode_response(response, "renewing runtime claim").await?;
        Ok(true)
    }

    pub(crate) fn environment(&self) -> &str {
        &self.environment
    }

    /// The release package for `step`, or with `restore` its restore pin,
    /// for built-in mode (ADR 0048 §3). The inner `Err` is the server's
    /// refusal, worded for the step's receipt.
    pub(crate) async fn fetch_release(
        &self,
        plan_id: &str,
        generation: u64,
        step: &Step,
        restore: bool,
    ) -> Result<Result<crate::runtime_delivery::RuntimeRelease, String>> {
        let response = self
            .client()?
            .post(format!(
                "{}/v1/runtime/environments/{}/release",
                self.base_url, self.environment
            ))
            .timeout(Duration::from_secs(300))
            .bearer_auth(&self.token)
            .header("x-tenkai-runtime-instance", &self.instance_id)
            .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
            .json(&crate::runtime_delivery::RuntimeReleaseRequest {
                plan_id: plan_id.into(),
                generation,
                step_id: step.id.clone(),
                restore,
                removal: !restore
                    && step.action == crate::plan::Action::Remove
                    && step.host.is_none(),
            })
            .send()
            .await?;
        let status = response.status();
        if matches!(
            status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Ok(Err(
                "the server does not hand releases to a runtime in built-in mode; upgrade the server"
                    .into(),
            ));
        }
        if status == StatusCode::CONFLICT {
            bail!("runtime claim was fenced before step {}", step.id);
        }
        // Only a refusal of this step fails it. Credential, attestation and
        // availability errors leave the claim to be retried.
        if status == StatusCode::PRECONDITION_FAILED {
            let detail = response.text().await.unwrap_or_default();
            return Ok(Err(crate::software_executor::sanitize_diagnostic_text(
                &format!("the server refused the release: {detail}"),
            )));
        }
        decode_response(response, "fetching the release")
            .await
            .map(Ok)
    }

    pub(crate) async fn heartbeat(&self, plan_id: &str, generation: u64) -> Result<bool> {
        // A long plan outlives a certificate's renewal window: renew here too.
        if let Err(error) = self.renew_certificate_if_due().await {
            eprintln!("runner certificate renewal failed (retrying): {error:#}");
        }
        let response = self
            .client()?
            .post(format!(
                "{}/v1/runtime/environments/{}/heartbeat",
                self.base_url, self.environment
            ))
            .bearer_auth(&self.token)
            .header("x-tenkai-runtime-instance", &self.instance_id)
            .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
            .json(&RuntimeHeartbeat {
                plan_id: plan_id.into(),
                generation,
            })
            .send()
            .await?;
        if response.status() == StatusCode::CONFLICT {
            return Ok(false);
        }
        let _: crate::storage::RuntimeClaim =
            decode_response(response, "renewing runtime claim").await?;
        Ok(true)
    }

    async fn execute_step(
        &self,
        plan: &Plan,
        generation: u64,
        step: &Step,
        approvals: &[crate::plan_approval::ApprovalEnvelope],
    ) -> Result<RuntimeStepReceipt> {
        match &self.executor {
            StepExecutor::Program(program) => {
                self.execute_program_step(program, &plan.id, generation, step)
                    .await
            }
            StepExecutor::Builtin(config) => {
                crate::runtime_builtin::execute_step(
                    self, config, plan, generation, step, approvals,
                )
                .await
            }
        }
    }

    async fn execute_program_step(
        &self,
        program: &std::path::Path,
        plan_id: &str,
        generation: u64,
        step: &Step,
    ) -> Result<RuntimeStepReceipt> {
        // A sealed value is never handed to a command or program (ADR 0048
        // §4), nor is the identity issuer key (ADR 0046 §2). Cluster-namespace
        // and provision steps run on the built-in executors.
        if !step.sealed.is_empty()
            || step.issuer.is_some()
            || step.is_cluster_namespace()
            || step.provision.is_some()
        {
            let detail = if step.is_cluster_namespace() {
                format!(
                    "step {} manages a cluster namespace; operator executor programs never receive it (run the runtime in built-in mode)",
                    step.id
                )
            } else if step.provision.is_some() {
                format!(
                    "step {} prepares or applies a provision saved plan; operator executor programs never receive it (run the runtime in built-in mode)",
                    step.id
                )
            } else {
                format!(
                    "step {} writes sealed secrets; operator executor programs never receive them (run the runtime in built-in mode)",
                    step.id
                )
            };
            return Ok(RuntimeStepReceipt {
                step_id: step.id.clone(),
                succeeded: false,
                detail,
                wraps: Vec::new(),
                provision: None,
            });
        }
        let guard = std::env::current_exe().ok().and_then(|path| {
            path.parent()
                .map(|parent| parent.join("tenkai-runtime-guard"))
        });
        let Some(guard) = guard else {
            return Ok(RuntimeStepReceipt {
                step_id: step.id.clone(),
                succeeded: false,
                detail: "runtime guard could not be located".into(),
                wraps: Vec::new(),
                provision: None,
            });
        };
        let mut command = Command::new(guard);
        command
            .arg("--executor")
            .arg(program)
            .arg("--action")
            .arg(step.action.to_string())
            .arg("--product")
            .arg(&step.product)
            .arg("--target-version")
            .arg(&step.to)
            .arg("--release-digest")
            .arg(&step.release_digest)
            .arg("--artifact-digest")
            .arg(&step.artifact_digest)
            .arg("--workdir")
            .arg(&step.workdir)
            .arg("--idempotency-key")
            .arg(format!("{}:{}", plan_id, step.id))
            .kill_on_drop(true)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command.as_std_mut().process_group(0);
        let child = command.spawn();
        let status = match child {
            Ok(mut child) => {
                // Keeping this pipe open is the guard's parent-liveness fence.
                // The kernel closes it even when this runtime is killed.
                let _control_pipe = child.stdin.take();
                let mut heartbeat = tokio::time::interval(Duration::from_secs(30));
                heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        status = child.wait() => break status,
                        _ = heartbeat.tick() => {
                            match self.heartbeat(plan_id, generation).await {
                                Ok(true) => {}
                                Ok(false) => {
                                    terminate_process_group(&mut child).await;
                                    break Err(std::io::Error::other("runtime claim was fenced"));
                                }
                                Err(error) => {
                                    terminate_process_group(&mut child).await;
                                    return Err(error).context("runtime heartbeat outcome is ambiguous");
                                }
                            }
                        }
                    }
                }
            }
            Err(error) => Err(error),
        };
        match status {
            Ok(status) if status.success() => Ok(RuntimeStepReceipt {
                step_id: step.id.clone(),
                succeeded: true,
                detail: "executor completed successfully".into(),
                wraps: Vec::new(),
                provision: None,
            }),
            Ok(_) => Ok(RuntimeStepReceipt {
                step_id: step.id.clone(),
                succeeded: false,
                detail: "executor returned a non-success status".into(),
                wraps: Vec::new(),
                provision: None,
            }),
            Err(_) => Ok(RuntimeStepReceipt {
                step_id: step.id.clone(),
                succeeded: false,
                detail: "executor could not be started".into(),
                wraps: Vec::new(),
                provision: None,
            }),
        }
    }

    async fn complete(&self, completion: RuntimeCompletion) -> Result<()> {
        let response = self
            .client()?
            .post(format!(
                "{}/v1/runtime/environments/{}/complete",
                self.base_url, self.environment
            ))
            .bearer_auth(&self.token)
            .header("x-tenkai-runtime-instance", &self.instance_id)
            .header("x-tenkai-runtime-version", env!("CARGO_PKG_VERSION"))
            .json(&completion)
            .send()
            .await?;
        if !response.status().is_success() {
            let status = response.status();
            let detail = response.text().await.unwrap_or_default();
            bail!("reporting runtime completion returned {status}: {detail}");
        }
        Ok(())
    }
}

#[expect(unsafe_code, reason = "killing a process group has no std API")]
async fn terminate_process_group(child: &mut tokio::process::Child) {
    if let Some(process_id) = child.id() {
        // The executor is the process-group leader. A negative PID fences its
        // complete command tree before another runtime may claim the plan.
        unsafe {
            libc::kill(-(process_id as i32), libc::SIGKILL);
        }
    }
    let _ = child.wait().await;
}

/// An older replica refused an additive JSON field (`deny_unknown_fields`).
fn unknown_field_rejected(status: StatusCode, body: &str, field: &str) -> bool {
    matches!(
        status,
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
    ) && body.contains("unknown field")
        && body.contains(field)
}

/// Whether the connection broke before the whole response arrived, so asking
/// again can succeed. A server's refusal is an answer, and a timeout already
/// waited long enough.
fn interrupted(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<reqwest::Error>()
        .is_some_and(|error| !error.is_timeout())
}

async fn decode_response<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    operation: &str,
) -> Result<T> {
    let status = response.status();
    if !status.is_success() {
        let detail = response.text().await.unwrap_or_default();
        bail!("{operation} returned {status}: {detail}");
    }
    response
        .json()
        .await
        .with_context(|| format!("decoding response while {operation}"))
}

/// Where a plan resumes from the progress its claim carries: the index of
/// the `verify` after the awaited `reboot`, and the receipts before it.
fn resume_point(plan: &Plan, progress_json: &str) -> Result<(usize, Vec<RuntimeStepReceipt>)> {
    let progress: crate::runtime_progress::RuntimeProgress =
        serde_json::from_str(progress_json).context("decoding the plan's recorded progress")?;
    let reboot =
        crate::runtime_progress::awaiting_index(plan, &progress.awaiting_boot, &progress.receipts)
            .context("the plan's recorded progress does not match it")?;
    Ok((reboot + 1, progress.receipts))
}

fn validate_plan(plan: &Plan, environment: &str) -> Result<()> {
    anyhow::ensure!(
        plan.environment == environment,
        "server returned work for a different environment"
    );
    anyhow::ensure!(
        plan.format_version == crate::plan::PLAN_FORMAT_VERSION,
        "server returned an unsupported plan format"
    );
    let digest = plan.executable_digest()?;
    let object = plan.to_object()?;
    anyhow::ensure!(
        object.properties.get("content_digest") == Some(&digest),
        "runtime plan failed immutable-content validation"
    );
    let mut step_ids = std::collections::HashSet::new();
    anyhow::ensure!(
        plan.steps.iter().all(|step| {
            // An identity issuer step names no release (ADR 0046 §2).
            !step.id.is_empty()
                && (step.issuer.is_some()
                    || (!step.release_digest.is_empty() && !step.artifact_digest.is_empty()))
                && step_ids.insert(step.id.as_str())
        }),
        "runtime plan contains malformed or duplicate steps"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(product: &str, host: bool) -> Step {
        let mut step: Step = serde_json::from_value(serde_json::json!({
            "id": product, "order": 0, "product": product, "action": "install", "from": null,
            "to": "1.0.0", "release_id": product, "release_digest": "", "artifact_digest": "",
            "workdir": "", "restore": null,
        }))
        .unwrap();
        step.host = host.then_some(crate::plan::HostStep {
            action: crate::plan::HostAction::Install,
            expected_generation: 0,
        });
        step
    }

    #[test]
    fn an_interruption_a_host_step_and_missing_needs_hold_back_every_later_step() {
        let store = step("store", false);
        let host = step("host", true);
        let other = step("other", false);
        // Needs that would let every step run.
        let free = [&store, &host, &other]
            .map(|step| (step.id.clone(), Vec::new()))
            .into();
        let held = |failed: &Step, stops, later: &Step, needs: &BTreeMap<String, Vec<String>>| {
            let mut failures = StepFailures::default();
            failures.failed(failed, stops);
            failures.hold_back(later, needs)
        };

        assert!(!held(&store, false, &other, &free));
        assert!(held(&store, true, &other, &free));
        // The plan itself orders a host step, whatever the server says.
        assert!(held(&host, false, &other, &free));
        assert!(held(&store, false, &host, &free));
        // An older server names no needs.
        assert!(held(&store, false, &other, &BTreeMap::new()));
    }

    #[test]
    fn unknown_sealing_field_is_a_retryable_old_replica() {
        assert!(unknown_field_rejected(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Failed to deserialize the JSON body into the target type: unknown field `sealing_public_key`, expected one of `token`, `csr`, `attestation`",
            "sealing_public_key",
        ));
        assert!(!unknown_field_rejected(
            StatusCode::BAD_REQUEST,
            "the sealing public key is not an uncompressed P-256 point",
            "sealing_public_key",
        ));
    }

    #[tokio::test]
    async fn the_credential_file_is_kept_owner_only_and_never_replaced() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "tenkai-runtime-credential-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("credential");
        let missing =
            enrolled_credential("http://127.0.0.1:9", "prod", || Ok(None), &file, None, None)
                .await
                .unwrap_err()
                .to_string();
        assert!(
            missing.contains("enrollment token is required"),
            "{missing}"
        );

        write_owner_only(&file, "tkr_first").unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_owner_only(&file, "tkr_second").is_err());
        // A kept credential is used without contacting the server.
        let kept = enrolled_credential(
            "http://127.0.0.1:9",
            "prod",
            || anyhow::bail!("not read when a credential is kept"),
            &file,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(kept, "tkr_first");
        std::fs::write(&file, "not a credential").unwrap();
        assert!(
            enrolled_credential("http://127.0.0.1:9", "prod", || Ok(None), &file, None, None)
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn credentials_require_a_protected_transport() {
        let executor = PathBuf::from("/usr/bin/true");
        assert!(
            RuntimeClient::new("http://example.test", "prod", "secret", executor.clone()).is_err()
        );
        assert!(RuntimeClient::new("http://127.0.0.1:8080", "prod", "secret", executor).is_ok());
    }

    /// The runner key is generated once, owner-only, and only a CSR leaves
    /// the host; the stored certificate and key load as a client identity
    /// (#674).
    #[test]
    fn the_runner_key_stays_on_the_host_and_the_certificate_loads() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("tenkai-runner-cert-{}", uuid::Uuid::new_v4()));
        assert!(runner_identity(&dir).unwrap().is_none());
        let csr = runner_csr(&dir).unwrap();
        assert!(csr.contains("CERTIFICATE REQUEST") && !csr.contains("PRIVATE KEY"));
        let key = dir.join(crate::runner_key::RUNNER_KEY);
        assert_eq!(
            std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let first = std::fs::read(&key).unwrap();
        runner_csr(&dir).unwrap();
        assert_eq!(std::fs::read(&key).unwrap(), first, "the key was replaced");

        let (cert, ca_key) = crate::runner_ca::RunnerCa::generate("runner CA").unwrap();
        let ca = crate::runner_ca::RunnerCa::from_pem(&cert, &ca_key).unwrap();
        let issued = ca
            .issue(
                &csr,
                &crate::runner_ca::RunnerIdentity {
                    environment: "prod".into(),
                    runner_id: format!("sha256:{}", "cd".repeat(32)),
                },
                crate::now_millis() / 1_000,
            )
            .unwrap();
        write_owner_only(&dir.join(RUNNER_CERT), &issued).unwrap();
        let (_, not_after) = runner_identity(&dir).unwrap().unwrap();
        assert!(not_after > crate::now_millis() / 1_000);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Renewal sends evidence only after a 428 on that request (#675), as
    /// v2 when the 428 names it. A 428 that names no schemas comes from a
    /// server that verifies only the removed v1, so renewal stops with a
    /// reason (#940); a server without attestation still renews.
    #[tokio::test]
    async fn an_agent_that_attested_renews_against_a_server_without_attestation() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let (cert, ca_key) = crate::runner_ca::RunnerCa::generate("runner CA").unwrap();
        let ca = Arc::new(crate::runner_ca::RunnerCa::from_pem(&cert, &ca_key).unwrap());
        // True: the server requires attestation; false: an earlier release.
        let requires = Arc::new(AtomicBool::new(true));
        // The 428 body: this release's challenge, or an earlier one's.
        let challenge = Arc::new(std::sync::Mutex::new(
            serde_json::to_string(&crate::runner_attestation::AttestationChallenge::new(
                &crate::runner_attestation::AttestationRefusal::Missing,
            ))
            .unwrap(),
        ));
        let attested = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let app = {
            let (ca, requires, challenge, attested) = (
                ca.clone(),
                requires.clone(),
                challenge.clone(),
                attested.clone(),
            );
            axum::Router::new().route(
                "/v1/runtime/environments/prod/certificate",
                axum::routing::post(move |body: axum::body::Bytes| {
                    let (ca, requires, challenge, attested) =
                        (ca.clone(), requires.clone(), challenge.clone(), attested.clone());
                    async move {
                        use axum::http::StatusCode;
                        let raw: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        if !requires.load(Ordering::SeqCst)
                            && raw.get("sealing_public_key").is_some()
                        {
                            return (
                                StatusCode::UNPROCESSABLE_ENTITY,
                                "unknown field `sealing_public_key`".into(),
                            );
                        }
                        let schema = raw
                            .get("attestation")
                            .map(|attestation| attestation["schema"].as_str().unwrap().to_owned());
                        match (requires.load(Ordering::SeqCst), schema) {
                            (true, None) => {
                                let body = challenge.lock().unwrap().clone();
                                return (StatusCode::PRECONDITION_REQUIRED, body);
                            }
                            (false, Some(_)) => {
                                return (StatusCode::BAD_REQUEST, "unknown field `attestation`".into());
                            }
                            (true, Some(schema)) => attested.lock().unwrap().push(schema),
                            (false, None) => {}
                        }
                        let csr = raw["csr"].as_str().unwrap();
                        let certificate = ca
                            .issue(
                                csr,
                                &crate::runner_ca::RunnerIdentity {
                                    environment: "prod".into(),
                                    runner_id: format!("sha256:{}", "cd".repeat(32)),
                                },
                                crate::now_millis() / 1_000,
                            )
                            .unwrap();
                        let body = serde_json::json!({"certificate": certificate, "ca": ca.trust_bundle()});
                        (StatusCode::OK, body.to_string())
                    }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let dir =
            std::env::temp_dir().join(format!("tenkai-attest-renew-{}", uuid::Uuid::new_v4()));
        let client = RuntimeClient::new(
            format!("http://{address}"),
            "prod",
            "tkc_bearer",
            PathBuf::from("/bin/true"),
        )
        .unwrap()
        .with_certificate_dir(dir.clone())
        .unwrap();
        client.renew_certificate_if_due().await.unwrap();
        // Rolled back to a server that requires attestation but names no
        // schemas: refused with a reason. Then to one without attestation.
        *challenge.lock().unwrap() =
            r#"{"error":"runner attestation required: attestation_missing"}"#.into();
        *client.certified.write().unwrap() = None;
        let error = client.renew_certificate_if_due().await.unwrap_err();
        assert!(
            format!("{error:#}").contains("upgrade the server"),
            "{error:#}"
        );
        requires.store(false, Ordering::SeqCst);
        *client.certified.write().unwrap() = None;
        client.renew_certificate_if_due().await.unwrap();
        assert_eq!(
            *attested.lock().unwrap(),
            [crate::runner_attestation::ATTESTATION_SCHEMA],
            "attested after the 428 that named v2"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A runtime sends the take-up fields of a certificate report only
    /// while the server's last work response says it admits them: an older
    /// server, or one rolled back, gets the shape it decodes.
    #[tokio::test]
    async fn certificate_reports_keep_to_what_the_server_admits() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let admits = Arc::new(AtomicBool::new(false));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let app = {
            let (admits, bodies) = (admits.clone(), bodies.clone());
            axum::Router::new()
                .route(
                    "/v1/runtime/environments/prod/work",
                    axum::routing::get(move || {
                        let admits = admits.clone();
                        async move {
                            let mut response = axum::response::IntoResponse::into_response(
                                axum::Json(serde_json::json!({
                                    "environment": "prod", "plan": null, "claim": null
                                })),
                            );
                            if admits.load(Ordering::SeqCst) {
                                response.headers_mut().insert(
                                    crate::runtime_delivery::SERVER_CAPABILITIES_HEADER,
                                    axum::http::HeaderValue::from_static(
                                        crate::runtime_delivery::CERTIFICATE_OBSERVATIONS_CAPABILITY,
                                    ),
                                );
                            }
                            response
                        }
                    }),
                )
                .route(
                    "/v1/runtime/environments/prod/certificates",
                    axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                        let bodies = bodies.clone();
                        async move {
                            bodies.lock().unwrap().push(body);
                            axum::Json(serde_json::json!({ "stored": [] }))
                        }
                    }),
                )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = RuntimeClient::new(
            format!("http://{address}"),
            "prod",
            "tkc_bearer",
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        let report = crate::certificate_reports::CertificateReport {
            schema: crate::certificate_reports::CERTIFICATE_REPORT_SCHEMA.into(),
            environment: "prod".into(),
            instance: "api".into(),
            not_before: 1_000,
            not_after: 2_000,
            last_renewal: None,
            trust: vec![format!("sha256:{}", "ab".repeat(32))],
            restart_pending: true,
            observed_at: 0,
        };
        for admitted in [false, true] {
            admits.store(admitted, Ordering::SeqCst);
            client.pull().await.unwrap();
            client
                .report_certificates(vec![report.clone()], 1_500)
                .await
                .unwrap();
        }
        let sent = bodies.lock().unwrap();
        let fields = |body: &serde_json::Value| {
            let report = &body["certificates"][0];
            ["trust", "restart_pending", "observed_at"].map(|field| report.get(field).is_some())
        };
        assert_eq!(sent.len(), 2, "the new shape is sent at once: {sent:?}");
        assert_eq!(fields(&sent[0]), [false; 3]);
        assert_eq!(fields(&sent[1]), [true; 3]);
    }

    /// A server whose first `cut` responses end early, as when its kernel
    /// refuses a write under load. Returns its URL and the request count.
    async fn self_release_server(
        cut: usize,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::AsyncWriteExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"}") {
                    assert_ne!(stream.read_buf(&mut request).await.unwrap(), 0);
                }
                let seen = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body: &[u8] = if seen < cut {
                    b"half"
                } else {
                    b"half and half"
                };
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nx-tenkai-file-mode: 755\r\nconnection: close\r\ncontent-length: 13\r\n\r\n",
                    )
                    .await
                    .unwrap();
                stream.write_all(body).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        (url, requests)
    }

    /// A download that ends early is fetched again from the start; one that
    /// never completes fails and leaves nothing behind to stage (#1699).
    #[tokio::test]
    async fn an_interrupted_self_release_download_is_fetched_again() {
        use std::os::unix::fs::PermissionsExt as _;
        let root =
            std::env::temp_dir().join(format!("tenkai-self-release-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let home = crate::runtime_self_upgrade::Home::new(&root);
        let client = |url: String| {
            RuntimeClient::new(url, "prod", "tkc_bearer", PathBuf::from("/bin/true")).unwrap()
        };

        let (url, _) = self_release_server(1).await;
        let download = client(url)
            .download_self_release(&home, "plan", 1, "step")
            .await
            .unwrap();
        for name in crate::runtime_self_upgrade::BINARIES {
            let path = download.path().join(name);
            assert_eq!(std::fs::read(&path).unwrap(), b"half and half");
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, 0o755);
        }
        drop(download);

        let (url, requests) = self_release_server(usize::MAX).await;
        let failed = client(url)
            .download_self_release(&home, "plan", 1, "step")
            .await;
        assert!(failed.is_err());
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            SELF_RELEASE_ATTEMPTS as usize
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn idle_work_posts_a_failed_health_probe() {
        let bodies = std::sync::Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let digest = "ab".repeat(32);
        let manifest = "[product]\nname = \"api\"\nversion = \"1.0.0\"\n\n[deploy]\ninstall = \"true\"\nhealth = \"false\"\n";
        let release_digest = crate::manifest::digest(manifest);
        let app = {
            let bodies = bodies.clone();
            let digest = digest.clone();
            let release_digest = release_digest.clone();
            axum::Router::new()
                .route(
                    "/v1/runtime/environments/prod/work",
                    axum::routing::get(move || {
                        let digest = digest.clone();
                        let release_digest = release_digest.clone();
                        async move {
                            let mut response = axum::response::IntoResponse::into_response(
                                axum::Json(serde_json::json!({
                                    "environment": "prod",
                                    "plan": null,
                                    "claim": null,
                                    "health_observations": [{
                                        "instance": "api",
                                        "product": "api",
                                        "artifact_digest": digest,
                                        "release_digest": release_digest
                                    }]
                                })),
                            );
                            response.headers_mut().insert(
                                crate::runtime_delivery::SERVER_CAPABILITIES_HEADER,
                                axum::http::HeaderValue::from_static(
                                    crate::runtime_delivery::SERVER_RUNTIME_CAPABILITIES,
                                ),
                            );
                            response
                        }
                    }),
                )
                .route(
                    "/v1/runtime/environments/prod/health",
                    axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                        let bodies = bodies.clone();
                        async move {
                            bodies.lock().unwrap().push(body);
                            axum::Json(serde_json::json!({ "stored": ["api"] }))
                        }
                    }),
                )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let root = std::env::temp_dir().join(format!(
            "tenkai-health-probe-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let work_root = root.join("work");
        let placed = work_root.join("prod").join("api").join(&digest);
        std::fs::create_dir_all(&placed).unwrap();
        std::fs::write(
            work_root
                .join("prod")
                .join("api")
                .join(format!("{release_digest}.manifest")),
            manifest,
        )
        .unwrap();
        std::fs::write(
            work_root
                .join("prod")
                .join("api")
                .join(format!("{release_digest}.artifact")),
            &digest,
        )
        .unwrap();
        let client = RuntimeClient::new_with_options(
            format!("http://{address}"),
            "prod",
            "tkc_bearer",
            StepExecutor::Builtin(std::sync::Arc::new(crate::runtime_builtin::BuiltinConfig {
                executors: crate::software_executor::SoftwareExecutors::default(),
                release_roots: crate::release_signing::TrustRoots {
                    version: crate::release_signing::TRUST_ROOT_VERSION,
                    signers: Vec::new(),
                },
                cluster_config: None,
                secret_dir: None,
                sealing_dir: None,
                work_root,
            })),
            false,
        )
        .unwrap();
        assert!(!client.run_once().await.unwrap());
        let sent = bodies.lock().unwrap();
        assert_eq!(sent.len(), 1, "{sent:?}");
        let observation = &sent[0]["observations"][0];
        assert_eq!(observation["instance"], "api");
        assert_eq!(observation["state"], "failing");
        assert_eq!(observation["environment"], "prod");
    }

    #[tokio::test]
    async fn health_probe_caps_stdout_while_reading() {
        let (ok, stdout) = probe_health(
            "head -c 1048576 /dev/zero",
            &std::env::temp_dir(),
            "prod",
            "api",
            "api",
            "1.2.3",
            HEALTH_PROBE_TIMEOUT,
        )
        .await;
        assert!(ok);
        assert_eq!(stdout.len(), crate::instance_health::MAX_STDOUT_BYTES + 1);
    }

    /// #1557: a held session ends at its bound on the runtime's clock while
    /// the server is unreachable, and the close is reported on reconnect.
    #[tokio::test]
    async fn a_debug_session_ends_at_its_bound_while_the_server_is_down() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let down = std::sync::Arc::new(AtomicBool::new(false));
        let closes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let not_after = crate::now_millis() + 300;
        let app = {
            let (down, closes) = (down.clone(), closes.clone());
            let (down_close, closes_close) = (down.clone(), closes.clone());
            axum::Router::new()
                .route(
                    "/v1/runtime/environments/prod/work",
                    axum::routing::get(move || {
                        let (down, closes) = (down.clone(), closes.clone());
                        async move {
                            if down.load(Ordering::SeqCst) {
                                return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
                            }
                            // A real server stops listing a session past its bound.
                            let sessions = if closes.lock().unwrap().is_empty() {
                                serde_json::json!([{
                                    "id": "s1", "instance": "api",
                                    "mode": "read", "not_after": not_after,
                                }])
                            } else {
                                serde_json::json!([])
                            };
                            let mut response = axum::Json(serde_json::json!({
                                "environment": "prod", "plan": null, "claim": null,
                                "debug_sessions": sessions,
                            }))
                            .into_response();
                            response.headers_mut().insert(
                                crate::runtime_delivery::SERVER_CAPABILITIES_HEADER,
                                axum::http::HeaderValue::from_static(
                                    crate::runtime_delivery::SERVER_RUNTIME_CAPABILITIES,
                                ),
                            );
                            response
                        }
                    }),
                )
                .route(
                    "/v1/runtime/environments/prod/debug-sessions/s1/close",
                    axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                        let (down, closes) = (down_close.clone(), closes_close.clone());
                        async move {
                            if down.load(Ordering::SeqCst) {
                                return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
                            }
                            closes.lock().unwrap().push(body);
                            axum::Json(serde_json::json!({ "recorded": true })).into_response()
                        }
                    }),
                )
        };
        use axum::response::IntoResponse as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = RuntimeClient::new_with_options(
            format!("http://{address}"),
            "prod",
            "tkc_bearer",
            PathBuf::from("/bin/true"),
            false,
        )
        .unwrap();
        let held = |client: &RuntimeClient| {
            let held = client.debug_sessions.lock().unwrap();
            (held.open.len(), held.closed.len())
        };

        client.run_once().await.unwrap();
        assert_eq!(held(&client), (1, 0));
        down.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(client.run_once().await.is_err(), "the server is down");
        assert_eq!(held(&client), (0, 1), "ended without the server");
        assert!(closes.lock().unwrap().is_empty());

        down.store(false, Ordering::SeqCst);
        client.run_once().await.unwrap();
        assert_eq!(held(&client), (0, 0));
        let sent = closes.lock().unwrap();
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert!(sent[0]["closed_at"].as_i64().unwrap() >= not_after);
    }
}
