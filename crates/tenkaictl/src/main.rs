//! tenkaictl — embedded and remote delivery control-plane CLI.

mod args;
mod authorization;
mod auto_approval;
mod bundle_args;
mod catalog_args;
mod client_config;
mod dark_site;
mod dev_args;
#[cfg(test)]
mod development_bypass;
mod embedded;
mod embedded_apply;
mod embedded_bundle;
mod embedded_catalog;
mod embedded_dev;
mod embedded_env;
mod embedded_env_config;
mod embedded_fleet;
mod embedded_hold;
mod embedded_migrate;
mod embedded_preflight;
mod embedded_product;
mod embedded_quickstart;
mod embedded_reconcile;
mod embedded_remediate;
mod embedded_rollback;
mod embedded_topology;
mod embedded_train;
mod embedded_upgrade;
mod embedded_wave;
mod env_args;
mod flags;
mod fleet_args;
mod fleet_watch;
mod keys;
mod login;
mod migrate_args;
mod output;
mod product_args;
mod release_render;
mod remote;
mod remote_catalog;
mod remote_delivery;
mod remote_env_config;
mod remote_hold;
mod report_args;
mod revocations;
mod secret;
mod self_upgrade;
mod ship;
mod spoke_standby;
#[cfg(test)]
mod task_page_commands;
#[cfg(test)]
mod tests;
mod token_cache;
mod topology_args;
mod train_args;
mod upgrade_args;
mod wave_args;

use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::Parser;
use clap::error::ErrorKind;
use tenkai::command_result::{CommandName, CommandRefusal, CommandResultV1, RetryGuidance};

use args::{Cli, Command, OutputFormat, Target};
use output::{
    ReportedMachineFailure, command_name, machine_output_requested, mutation_retry,
    print_machine_result, refusal_result, remote_failure_result, reported_machine_failure,
};

#[tokio::main]
async fn main() -> ExitCode {
    tenkai_executor::install();
    let args = std::env::args_os().collect::<Vec<_>>();
    let requested_machine_output = machine_output_requested(&args);
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = error.print();
                return ExitCode::SUCCESS;
            }
            if requested_machine_output {
                let result = CommandResultV1::failed(
                    CommandName::Invocation,
                    "invocation_rejected",
                    "The command line is invalid",
                    RetryGuidance::CorrectRequest,
                );
                if let Ok(encoded) = serde_json::to_string(&result) {
                    println!("{encoded}");
                }
            } else {
                let _ = error.print();
            }
            return ExitCode::from(error.exit_code().clamp(1, 255) as u8);
        }
    };
    let output = cli.output;
    let requested_command = command_name(&cli.command, cli.target.unwrap_or(Target::Embedded))
        .unwrap_or(CommandName::Invocation);
    let mut effective_command = None;
    match run(cli, &mut effective_command).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Name the failure after the target `run` resolved (client.toml,
            // host socket, `--database`), not the flag alone (#1349).
            let machine_command = effective_command.unwrap_or(requested_command);
            if output == OutputFormat::JsonV1 {
                let remote = error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<tenkai_http::RemoteFailure>());
                let result = error
                    .downcast_ref::<ReportedMachineFailure>()
                    .map(|reported| reported.0.clone())
                    .or_else(|| {
                        CommandRefusal::from_error(&error)
                            .map(|refusal| refusal_result(machine_command, &refusal))
                    })
                    .or_else(|| {
                        remote.map(|failure| remote_failure_result(machine_command, failure))
                    })
                    .unwrap_or_else(|| {
                        CommandResultV1::failed(
                            machine_command,
                            "operation_failed",
                            "Tenkai rejected the operation",
                            mutation_retry(machine_command),
                        )
                    });
                let _ = print_machine_result(&result);
            } else {
                eprintln!("error: {error:#}");
            }
            ExitCode::FAILURE
        }
    }
}

/// Runs the parsed command. `effective_command` receives the machine
/// command name for the resolved target as soon as that target is known, so
/// a failure after resolution is reported under the right name.
async fn run(mut cli: Cli, effective_command: &mut Option<CommandName>) -> Result<()> {
    tenkai::key_revocation::load_configured()?;
    if let Some(path) = &cli.deploy_profile {
        tenkai::signer::bind_deploy_profile(tenkai::key_provider::DeployProfile::load(path)?)?;
    }
    if let Some(operation_id) = cli
        .operation_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        tenkai::telemetry::bind_process_operation_id(operation_id);
    }
    let config = client_config::ClientConfig::load()?;
    // `--database PATH` names a local store. It overrides client.toml
    // `target = "remote"` so `sudo -u tenkai tenkaictl --database … init`
    // still writes the server's file.
    if cli.target.is_none() && client_config::argv_has_database_flag(std::env::args_os().skip(1)) {
        cli.target = Some(Target::Embedded);
    }
    let token_file_from_flag = cli.token_file.is_some();
    let server_url_from_flag_or_env = cli.server_url.is_some();
    let token_from_env = tenkai::secret_source::is_configured("TENKAI_MANAGEMENT_TOKEN");
    let host_socket = match &cli.command {
        Command::Login { .. } | Command::Logout => None,
        _ => client_config::host_unix_socket(
            server_url_from_flag_or_env,
            token_file_from_flag || token_from_env,
            cli.target,
            &config,
        ),
    };
    // Login and logout manage the OIDC session. A root-only token_file from
    // client.toml would refuse non-root login before the session is used.
    // Overriding the server URL leaves the config token behind so it is not
    // sent to a different host. The host Unix socket sends no token.
    if host_socket.is_none() {
        client_config::apply_server_and_token(&mut cli, &config);
    } else if cli.server_url.is_none() {
        cli.server_url = Some("http://127.0.0.1".into());
    }
    let target_configured =
        cli.target.is_some() || config.target.is_some() || host_socket.is_some();
    let target = if host_socket.is_some() {
        Target::Remote
    } else {
        cli.target.or(config.target).unwrap_or(Target::Embedded)
    };
    *effective_command = command_name(&cli.command, target);
    if cli.output == OutputFormat::JsonV1 && effective_command.is_none() {
        // `unsupported_target` promises that the other target has a result.
        let (code, message) = if command_name(&cli.command, Target::Embedded).is_some() {
            (
                "unsupported_target",
                "This command has no tenkai.command-result/v1 result with --target remote",
            )
        } else {
            (
                "unsupported_command",
                "This command does not support tenkai.command-result/v1",
            )
        };
        return Err(reported_machine_failure(CommandResultV1::failed(
            CommandName::Invocation,
            code,
            message,
            RetryGuidance::CorrectRequest,
        )));
    }
    if let Command::ExecutorGuard {
        lock,
        workdir,
        environment,
        product,
        instance,
        release_version,
        generation,
        command,
    } = &cli.command
    {
        let code = tenkai::fenced_mutation::guard(
            tenkai::fenced_mutation::MutationCommand {
                lock_path: lock,
                workdir,
                environment,
                product,
                instance,
                version: release_version,
                command,
            },
            *generation,
        )
        .await;
        // The exit code carries the command's status or the guard's failure.
        std::process::exit(i32::from(code));
    }
    if matches!(cli.command, Command::Login { .. } | Command::Logout) {
        return login::run(cli).await;
    }
    if let Command::Revocations { command } = &cli.command {
        return revocations::run(command);
    }
    if let Command::Keys { command } = &cli.command {
        return keys::run(command);
    }
    if let Command::DarkSite { command } = &cli.command {
        return dark_site::run(command);
    }
    if let Command::SpokeStandby { command } = &cli.command {
        return spoke_standby::run(command).await;
    }
    if let Command::Registry {
        command:
            args::RegistryCommand::Serve {
                store,
                name,
                listen,
                tls_cert,
                tls_key,
            },
    } = &cli.command
    {
        // Needs no Tenkai store: it serves files that imports wrote.
        let router = tenkai_http::oci_registry::router(store, name)?;
        let tls = tenkai_http::oci_registry::tls_config(tls_cert, tls_key)?;
        let listener = tokio::net::TcpListener::bind(listen).await?;
        eprintln!(
            "seed registry {name} serving {} on {listen}",
            store.display()
        );
        return tenkai_http::oci_registry::serve_tls(listener, tls, router).await;
    }
    // Local only: a runner CA is two files written here.
    if let Command::RunnerCa {
        command: args::RunnerCaCommand::Init { dir, name },
    } = &cli.command
    {
        return init_runner_ca(dir, name);
    }
    // Local only: a server self-upgrade acts on this host's home and store.
    if let Command::SelfUpgrade { .. } = &cli.command {
        let Command::SelfUpgrade { command } = cli.command else {
            unreachable!("matched above");
        };
        return self_upgrade::run(command).await;
    }
    // Local only: host install needs the archive, trust roots, and dest.
    if let Command::Upgrade {
        command:
            upgrade_args::UpgradeCommand::InstallHosts {
                env,
                bundle,
                trust_roots,
                dest,
                platform,
            },
    } = &cli.command
    {
        return embedded_upgrade::install_hosts(
            env,
            bundle,
            trust_roots,
            dest,
            platform.as_deref(),
        );
    }
    // Local only: extracting a bundle's docs needs only the archive, trust
    // roots and destination, never a store (#646).
    if let Command::Bundle {
        command:
            bundle_args::BundleCommand::Docs {
                bundle,
                trust_roots,
                env,
                out,
            },
    } = &cli.command
    {
        return embedded_bundle::extract_docs(bundle, trust_roots, env, out);
    }
    // Local only: verifying a support bundle needs only the file.
    if let Command::SupportBundle {
        command:
            args::SupportBundleCommand::Verify {
                bundle,
                trust_roots,
            },
    } = &cli.command
    {
        let roots = tenkai::release_signing::TrustRoots::load(
            trust_roots,
            tenkai::release_signing::TrustRootKind::Release,
        )?;
        tenkai::support_bundle::verify(
            &tenkai::support_bundle::SupportBundle::load(bundle)?,
            &roots,
        )?;
        println!("support bundle {} verifies", bundle.display());
        return Ok(());
    }
    // Local only: audit exports read the embedded store and verify offline.
    if let Command::Audit { command } = &cli.command {
        return match command {
            args::AuditCommand::Export {
                dir,
                signing_key,
                trust_roots,
            } => {
                tenkai::storage::refuse_postgres_on_embedded()?;
                let store = tenkai_sqlite::SqliteStore::open(&cli.database)?;
                let rotated = trust_roots
                    .as_deref()
                    .map(|path| {
                        tenkai::release_signing::TrustRoots::load(
                            path,
                            tenkai::release_signing::TrustRootKind::Release,
                        )
                    })
                    .transpose()?;
                let export = tenkai::audit_export::export_next(
                    &store,
                    dir,
                    tenkai::now_millis(),
                    signing_key,
                    rotated.as_ref(),
                )?;
                println!(
                    "audit export {} ({} to {}) holds {} entries, digest {}",
                    export.statement.sequence,
                    export.statement.period_start_ms,
                    export.statement.period_end_ms,
                    export.statement.entries.len(),
                    export.digest()?
                );
                Ok(())
            }
            args::AuditCommand::ExportRange {
                dir,
                from,
                to,
                out,
                trust_roots,
            } => {
                let roots = tenkai::release_signing::TrustRoots::load(
                    trust_roots,
                    tenkai::release_signing::TrustRootKind::Release,
                )?;
                let range = tenkai::audit_export::range(dir, *from, *to, &roots)?;
                tenkai::audit_export::write_range(&range, out)?;
                println!(
                    "audit range {from} to {to} holds {} exports",
                    range.exports.len()
                );
                Ok(())
            }
            args::AuditCommand::Verify {
                exports,
                trust_roots,
                anchor,
            } => {
                let roots = tenkai::release_signing::TrustRoots::load(
                    trust_roots,
                    tenkai::release_signing::TrustRootKind::Release,
                )?;
                if let [single] = exports.as_slice() {
                    let raw: serde_json::Value = serde_json::from_slice(&std::fs::read(single)?)?;
                    if raw["schema"] == tenkai::audit_export::AUDIT_RANGE_SCHEMA {
                        let range = tenkai::audit_export::AuditRange::load(single)?;
                        tenkai::audit_export::verify_range(&range, &roots, anchor.as_deref())?;
                        println!(
                            "audit range {} to {} verifies as one chain",
                            range.from, range.to
                        );
                        return Ok(());
                    }
                }
                let loaded = exports
                    .iter()
                    .map(|path| tenkai::audit_export::AuditExport::load(path))
                    .collect::<anyhow::Result<Vec<_>>>()?;
                tenkai::audit_export::verify_chain(&loaded, &roots, anchor.as_deref())?;
                println!("{} audit exports verify as one chain", loaded.len());
                Ok(())
            }
        };
    }
    // Local only: a drill reads backup files and never contacts a hub.
    if let Command::RestoreDrill {
        backup,
        scratch_dir,
        trust_roots,
    } = &cli.command
    {
        let scratch = scratch_dir.clone().unwrap_or_else(std::env::temp_dir);
        let roots = trust_roots
            .as_deref()
            .map(|path| {
                tenkai::release_signing::TrustRoots::load(
                    path,
                    tenkai::release_signing::TrustRootKind::Release,
                )
            })
            .transpose()?;
        let evidence = tenkai::backup::drill(
            backup,
            &scratch,
            tenkai::now_millis(),
            roots.as_ref(),
            tenkai_sqlite::copy_store_file,
            tenkai_sqlite::inspect_restored,
        )?;
        println!("{}", serde_json::to_string_pretty(&evidence)?);
        return Ok(());
    }
    // Local only: evidence goes into the backup directory the hub reads.
    if let Command::BackupEvidence {
        dir,
        backup,
        tool,
        taken_at_ms,
    } = &cli.command
    {
        let now = tenkai::now_millis();
        let evidence = tenkai::backup::evidence_for_file(backup, tool, taken_at_ms.unwrap_or(now))?;
        tenkai::backup::record_evidence(dir, evidence, now)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&tenkai::backup::read_status(dir)?)?
        );
        return Ok(());
    }
    // Local only: keys, signatures, restore, and release render never talk
    // to a server. client.toml `target = "remote"` must not hijack them.
    if matches!(cli.command, Command::Restore { .. }) {
        return embedded_dev::restore(&cli).await;
    }
    if matches!(cli.command, Command::Dev { .. }) {
        return embedded_dev::run_dev(&cli).await;
    }
    if matches!(cli.command, Command::Quickstart { .. }) {
        return embedded_quickstart::run(&cli).await;
    }
    if matches!(
        cli.command,
        Command::Release {
            command: crate::catalog_args::ReleaseCommand::Render { .. }
        }
    ) {
        let Command::Release { command } = cli.command else {
            unreachable!("matched above");
        };
        return crate::release_render::run(command);
    }
    if target == Target::Remote {
        return remote::run(cli, &config, token_file_from_flag, host_socket).await;
    }
    if !target_configured {
        let default = std::path::PathBuf::from(client_config::DEFAULT_DATABASE);
        if cli.database == default
            && !cli.database.exists()
            && !client_config::command_creates_store(&cli.command)
        {
            bail!(
                "{}",
                client_config::missing_default_store_message(&cli.database)
            );
        }
    }
    embedded::run(cli, &config).await
}

/// Write a new runner CA into `dir`, refusing to replace an existing one.
///
/// Both files are written to hidden temporaries with their final modes, then
/// hard-linked into place: `link` never replaces an existing name. If the
/// second link fails, the first is removed again, so a failed run leaves no
/// orphaned key that blocks the next attempt.
fn init_runner_ca(dir: &std::path::Path, name: &str) -> Result<()> {
    use anyhow::Context as _;
    let (cert, key) = tenkai::runner_ca::RunnerCa::generate(name)?;
    std::fs::create_dir_all(dir)?;
    let files = [
        ("runner-ca-key.pem", &key, 0o600),
        ("runner-ca.pem", &cert, 0o644),
    ];
    let mut temporaries = Vec::new();
    let mut published = Vec::new();
    let result = (|| {
        for (file, contents, mode) in files {
            let temporary = dir.join(format!(".{file}.{}.tmp", uuid::Uuid::new_v4().simple()));
            temporaries.push(temporary.clone());
            write_new_file(&temporary, contents.as_bytes(), mode)?;
        }
        for ((file, _, _), temporary) in files.iter().zip(&temporaries) {
            let path = dir.join(file);
            std::fs::hard_link(temporary, &path).with_context(|| {
                format!(
                    "creating {} (an existing CA is never replaced; if only one of runner-ca.pem and runner-ca-key.pem exists, an interrupted init left it: remove it by hand)",
                    path.display()
                )
            })?;
            published.push(path);
        }
        tenkai::atomic_state::sync_dir(dir)
    })();
    // On success only the temporaries go; on failure also every name this
    // run linked, never a file that already existed.
    let remove = if result.is_ok() {
        temporaries
    } else {
        temporaries.into_iter().chain(published).collect()
    };
    let leftovers: Vec<String> = remove
        .iter()
        .filter_map(|path| {
            tenkai::atomic_state::remove_if_exists(path)
                .err()
                .map(|error| format!("{error:#}"))
        })
        .collect();
    if let Err(error) = result {
        return Err(if leftovers.is_empty() {
            error
        } else {
            error.context(format!(
                "and removing the partial runner CA failed, remove it by hand: {}",
                leftovers.join("; ")
            ))
        });
    }
    for leftover in &leftovers {
        eprintln!("warning: runner CA written, but a temporary file remains: {leftover}");
    }
    println!(
        "wrote {}/runner-ca.pem and runner-ca-key.pem",
        dir.display()
    );
    Ok(())
}

/// Create `path` exclusively with exactly `mode`, write `bytes` and sync.
fn write_new_file(path: &std::path::Path, bytes: &[u8], mode: u32) -> Result<()> {
    use anyhow::Context as _;
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    out.set_permissions(std::fs::Permissions::from_mode(mode))?;
    out.write_all(bytes)?;
    out.sync_all()?;
    Ok(())
}
