//! Environment-scoped, pull-only Tenkai runtime.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result};
use clap::Parser;
use tenkai::runtime_agent::{RuntimeClient, StepExecutor};

#[derive(Parser)]
#[command(name = "tenkai-runtime", version, about = "Tenkai environment runtime")]
struct Cli {
    #[command(subcommand)]
    command: Option<HomeCommand>,
    #[arg(long, env = "TENKAI_SERVER_URL")]
    server_url: Option<String>,
    #[arg(long, env = "TENKAI_RUNTIME_ENVIRONMENT")]
    environment: Option<String>,
    /// How claimed steps are applied: the absolute path of an operator
    /// program, or `builtin` for Tenkai's own executors (ADR 0048).
    #[arg(long, env = "TENKAI_RUNTIME_EXECUTOR")]
    executor: Option<String>,
    /// Release signers a `builtin` runtime trusts (release trust-root TOML),
    /// installed on this host and owner-only. Required in built-in mode.
    #[arg(long, env = "TENKAI_RUNTIME_RELEASE_TRUST_ROOTS")]
    release_trust_roots: Option<PathBuf>,
    /// Where a `builtin` runtime places verified releases. Required in
    /// built-in mode.
    #[arg(long, env = "TENKAI_RUNTIME_WORK_DIR")]
    work_dir: Option<PathBuf>,
    /// Cluster configuration file for the Kubernetes executors in built-in
    /// mode. Without it, Kubernetes releases are refused.
    #[arg(long, env = "TENKAI_RUNTIME_CLUSTER_CONFIG")]
    cluster_config: Option<PathBuf>,
    /// Directory of Docker env files for the Docker executor in built-in mode.
    #[arg(long, env = "TENKAI_RUNTIME_SECRET_DIR")]
    secret_dir: Option<PathBuf>,
    /// Where the agent keeps its own versions, so Tenkai can upgrade and
    /// roll it back as a release of `tenkai-runtime` (#685). The supervisor
    /// runs `<home>/current/tenkai-runtime`.
    #[arg(long, env = "TENKAI_RUNTIME_HOME", global = true)]
    home: Option<PathBuf>,
    #[arg(long, default_value_t = 10)]
    poll_interval: u64,
    #[arg(long)]
    once: bool,
    /// Disable inventory fact reports to the hub (#136). Also honors
    /// `TENKAI_RUNTIME_INVENTORY=0|false|off|no`.
    #[arg(long, default_value_t = false)]
    no_inventory_report: bool,
    /// Where the agent keeps its own credential (#630). Created on first
    /// start from a single-use enrollment token
    /// (`TENKAI_RUNTIME_ENROLLMENT_TOKEN`, from `tenkaictl runtime enroll`).
    /// Without it, `TENKAI_RUNTIME_TOKEN` is used as before.
    #[arg(long, env = "TENKAI_RUNTIME_CREDENTIAL_FILE")]
    credential_file: Option<PathBuf>,
    /// Where the agent keeps its runner certificate (#674): enrollment
    /// generates the key here, sends a CSR, and stores the issued
    /// certificate, which the agent then presents on every request. Needs a
    /// server with a runner CA and `--credential-file`.
    #[arg(long, env = "TENKAI_RUNTIME_CERTIFICATE_DIR")]
    certificate_dir: Option<PathBuf>,
    /// Host preflight config (`tenkai.preflight` TOML) whose checks the
    /// agent runs and signs when the server requires runner attestation
    /// (#675). Without it, attestation carries only the probed host facts.
    #[arg(long, env = "TENKAI_RUNTIME_PREFLIGHT_CONFIG")]
    preflight_config: Option<PathBuf>,
    /// Local approval policy the runtime verifies sealed steps against
    /// (ADR 0045 §4). Installed on this host, outside the server's reach.
    /// Without it, a sealed step is refused with a named reason.
    #[arg(long, env = "TENKAI_RUNTIME_APPROVAL_POLICY")]
    approval_policy: Option<PathBuf>,
}

/// Manage the agent's own versions under `--home`.
#[derive(clap::Subcommand)]
enum HomeCommand {
    /// Make this binary and its guard the first version under the home.
    Install,
    /// Switch back to the version a pending switch came from: the
    /// supervisor's hook when a new version does not start.
    Revert,
    /// Run before every start, from a version known to run: counts the
    /// starts of a switch not yet reported and reverts it after a few.
    Prestart,
    /// Print the runtime protocol this version speaks, as JSON. A running
    /// agent asks a new version before switching to it.
    Protocol,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(HomeCommand::Protocol) = &cli.command {
        println!(
            "{}",
            tenkai::runtime_self_upgrade::Protocol::this().to_json()?
        );
        return Ok(());
    }
    if let Some(command) = &cli.command {
        let home = tenkai::runtime_self_upgrade::Home::new(
            cli.home
                .clone()
                .context("--home or TENKAI_RUNTIME_HOME is required")?,
        );
        match command {
            HomeCommand::Install => println!("installed runtime agent {}", home.install_running()?),
            HomeCommand::Revert => match home.revert()? {
                Some(version) => println!("reverted the runtime agent to {version}"),
                None => println!("no runtime agent switch to revert"),
            },
            HomeCommand::Prestart => {
                if let Some(version) = home.prestart()? {
                    println!("reverted the runtime agent to {version}");
                }
            }
            HomeCommand::Protocol => unreachable!("answered above"),
        }
        return Ok(());
    }
    let server_url = cli
        .server_url
        .context("--server-url or TENKAI_SERVER_URL is required")?;
    let environment = cli
        .environment
        .context("--environment or TENKAI_RUNTIME_ENVIRONMENT is required")?;
    let executor = cli
        .executor
        .context("--executor or TENKAI_RUNTIME_EXECUTOR is required")?;
    tenkai::key_revocation::load_configured()?;
    let executor = if executor == tenkai::runtime_builtin::BUILTIN {
        tenkai_executor::install();
        let executors = tenkai::software_executor::SoftwareExecutors::try_from_process()?;
        let roots = cli.release_trust_roots.context(
            "built-in mode needs --release-trust-roots or TENKAI_RUNTIME_RELEASE_TRUST_ROOTS",
        )?;
        StepExecutor::Builtin(std::sync::Arc::new(
            tenkai::runtime_builtin::BuiltinConfig {
                executors,
                release_roots: tenkai::runtime_builtin::load_release_roots(&roots)?,
                cluster_config: cli.cluster_config,
                secret_dir: cli.secret_dir,
                sealing_dir: cli.credential_file.as_deref().map(|file| {
                    tenkai::runtime_agent::sealing_dir(cli.certificate_dir.as_deref(), file)
                }),
                work_root: cli
                    .work_dir
                    .context("built-in mode needs --work-dir or TENKAI_RUNTIME_WORK_DIR")?,
            },
        ))
    } else {
        StepExecutor::Program(PathBuf::from(executor))
    };
    let token = match &cli.credential_file {
        Some(file) => {
            tenkai::runtime_agent::enrolled_credential(
                &server_url,
                &environment,
                || tenkai::secret_source::read("TENKAI_RUNTIME_ENROLLMENT_TOKEN"),
                file,
                cli.certificate_dir.as_deref(),
                cli.preflight_config.as_deref(),
            )
            .await?
        }
        None => tenkai::secret_source::require("TENKAI_RUNTIME_TOKEN")?,
    };
    let inventory_report = !cli.no_inventory_report && env_inventory_enabled();
    let mut client = RuntimeClient::new_with_options(
        server_url,
        environment,
        token,
        executor,
        inventory_report,
    )?;
    if let Some(dir) = &cli.certificate_dir {
        anyhow::ensure!(
            cli.credential_file.is_some(),
            "--certificate-dir needs --credential-file: the certificate is issued at enrollment"
        );
        client = client.with_certificate_dir(dir.clone())?;
    }
    if let Some(path) = cli.preflight_config {
        client = client.with_preflight(path);
    }
    if let Some(path) = cli.approval_policy {
        client = client.with_local_policy(tenkai::runtime_local_approval::load(&path)?);
    }
    if let Some(home) = cli.home {
        client = client.with_home(tenkai::runtime_self_upgrade::Home::new(home))?;
    }
    if cli.once {
        client.run_once().await?;
    } else {
        client.run(Duration::from_secs(cli.poll_interval)).await?;
    }
    Ok(())
}

fn env_inventory_enabled() -> bool {
    match std::env::var("TENKAI_RUNTIME_INVENTORY") {
        Ok(value) => {
            let lower = value.trim().to_ascii_lowercase();
            !matches!(lower.as_str(), "0" | "false" | "off" | "no")
        }
        Err(_) => true,
    }
}

#[cfg(test)]
#[path = "../../../../tests/support/credential_arguments.rs"]
mod credential_arguments;

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    #[test]
    fn no_argument_takes_a_credential_value() {
        assert_eq!(
            crate::credential_arguments::credential_values(&super::Cli::command()),
            [] as [&str; 0]
        );
    }
}
