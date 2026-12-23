use anyhow::{Context as _, Result, bail};
use tenkai::{client, inventory, maintenance, plan};

use crate::env_args::{
    ApprovalPolicyCommand, ArtifactMirrorCommand, ClusterConfigCommand, ClusterNamespaceCommand,
    ConstraintsCommand, CriticalityCommand, DockerSecretsCommand, FactsCommand, LabelsCommand,
    MaintenanceCommand, OverlayCommand, OwnerCommand, RunnerAttestationCommand, WebhooksCommand,
};

pub(crate) async fn maintenance(ctx: &mut client::Ctx, command: MaintenanceCommand) -> Result<()> {
    match command {
        MaintenanceCommand::Set {
            env,
            identity,
            timezone,
            weekdays,
            start,
            duration_minutes,
            ..
        } => {
            let window = maintenance::Window::new(
                identity,
                timezone,
                maintenance::weekday_values(&weekdays)?,
                start,
                duration_minutes,
            )?;
            println!("{}", maintenance::set(ctx, &env, window).await?);
        }
        MaintenanceCommand::List { env } => {
            let windows = maintenance::list(ctx, &env).await?;
            if windows.is_empty() {
                println!("{env} has no maintenance windows");
            } else {
                for window in windows {
                    println!(
                        "{}: {} {:?} {} for {} minutes",
                        window.identity,
                        window.timezone,
                        window.weekdays,
                        window.start,
                        window.duration_minutes
                    );
                }
            }
        }
        MaintenanceCommand::Remove { env, identity, .. } => {
            println!("{}", maintenance::remove(ctx, &env, &identity).await?);
        }
        MaintenanceCommand::Repair { env } => {
            println!("{}", maintenance::repair(ctx, &env).await?);
        }
    }
    Ok(())
}

pub(crate) async fn labels(ctx: &mut client::Ctx, command: LabelsCommand) -> Result<()> {
    match command {
        LabelsCommand::List { env } => {
            let labels = tenkai::labels::list_environment(ctx, &env).await?;
            if labels.is_empty() {
                println!("{env} has no labels");
            } else {
                for (key, label) in labels {
                    println!("{}", tenkai::labels::render_label(&key, &label));
                }
            }
        }
        LabelsCommand::Set { env, spec, remote } => {
            let (key, value) = tenkai::labels::parse_label_pair(&spec)?;
            let actor = crate::authorization::embedded_management_actor()?.audit_principal();
            let reason = remote.reason.unwrap_or_default();
            println!(
                "{}",
                tenkai::labels::set_environment(ctx, &env, &key, &value, &actor, &reason).await?
            );
        }
        LabelsCommand::Clear { env, key, remote } => {
            let actor = crate::authorization::embedded_management_actor()?.audit_principal();
            let reason = remote.reason.unwrap_or_default();
            println!(
                "{}",
                tenkai::labels::clear_environment(ctx, &env, &key, &actor, &reason).await?
            );
        }
        LabelsCommand::History { env } => {
            for change in tenkai::labels::environment_history(ctx, &env).await? {
                println!("{}", tenkai::labels::render_change(&change));
            }
        }
    }
    Ok(())
}

pub(crate) async fn facts(ctx: &mut client::Ctx, command: FactsCommand) -> Result<()> {
    match command {
        FactsCommand::List { env } => {
            let facts = plan::list_environment_facts(ctx, &env).await?;
            if facts.is_empty() {
                println!("{env} has no capability facts");
            } else {
                for (key, value) in facts {
                    println!("{key}={value}");
                }
            }
        }
        FactsCommand::Set { env, spec, .. } => {
            let Some((key, value)) = spec.split_once('=') else {
                bail!("expected <key>=<value>, got {spec:?}");
            };
            println!(
                "{}",
                plan::set_environment_fact(ctx, &env, key, value).await?
            );
        }
        FactsCommand::Clear { env, key, .. } => {
            println!("{}", plan::clear_environment_fact(ctx, &env, &key).await?);
        }
        FactsCommand::Probe { env, apply } => {
            let facts = inventory::probe_local_inventory()?;
            if !apply {
                println!("{}", inventory::format_dry_run(&env, &facts));
            } else if facts.is_empty() {
                println!("no inventory facts detected for {env}");
            } else {
                for fact in &facts {
                    println!(
                        "{}",
                        plan::set_environment_fact(ctx, &env, &fact.key, &fact.value).await?
                    );
                }
                println!("applied {} local-probe fact(s) to {env}", facts.len());
            }
        }
    }
    Ok(())
}

pub(crate) async fn constraints(ctx: &mut client::Ctx, command: ConstraintsCommand) -> Result<()> {
    match command {
        ConstraintsCommand::List { env } => {
            let constraints = plan::list_environment_constraints(ctx, &env).await?;
            if constraints.is_empty() {
                println!("{env} has no planning constraints");
            } else {
                for (key, value) in constraints {
                    println!("{key}={value}");
                }
            }
        }
        ConstraintsCommand::Set {
            env,
            kind,
            name,
            value,
            ..
        } => {
            println!(
                "{}",
                plan::set_environment_constraint(ctx, &env, &kind, &name, &value).await?
            );
        }
        ConstraintsCommand::Clear {
            env, kind, name, ..
        } => {
            println!(
                "{}",
                plan::clear_environment_constraint(ctx, &env, &kind, &name).await?
            );
        }
    }
    Ok(())
}

pub(crate) async fn overlay(ctx: &mut client::Ctx, command: OverlayCommand) -> Result<()> {
    match command {
        OverlayCommand::List { env, product } => {
            let overlays = plan::list_environment_overlays(ctx, &env, product.as_deref()).await?;
            let presets = plan::list_environment_presets(ctx, &env).await?;
            let presets: Vec<_> = presets
                .into_iter()
                .filter(|(name, _)| product.as_deref().is_none_or(|product| product == name))
                .collect();
            let values = match product {
                Some(_) => Default::default(),
                None => plan::list_environment_values(ctx, &env).await?,
            };
            if overlays.is_empty() && presets.is_empty() && values.is_empty() {
                println!("{env} has no environment values or product overlays");
            }
            for (key, value) in values {
                println!("environment {key}={value}");
            }
            for (product, preset) in presets {
                println!("{product} preset {preset}");
            }
            for (key, value) in overlays {
                println!("{key}={value}");
            }
        }
        OverlayCommand::Set { env, subject, spec } => {
            let (product, spec) = match spec {
                Some(spec) => (Some(subject), spec),
                None => (None, subject),
            };
            let Some((key, value)) = spec.split_once('=') else {
                bail!("expected <key>=<value>, got {spec:?}");
            };
            let message = match product {
                Some(product) => {
                    plan::set_environment_overlay(ctx, &env, &product, key, value).await?
                }
                None => plan::set_environment_value(ctx, &env, key, value).await?,
            };
            println!("{message}");
        }
        OverlayCommand::Clear {
            env,
            product,
            key,
            value,
        } => {
            let message = match (product, value) {
                (_, Some(value)) => plan::clear_environment_value(ctx, &env, &value).await?,
                (Some(product), None) => {
                    plan::clear_environment_overlay(ctx, &env, &product, key.as_deref()).await?
                }
                (None, None) => bail!("name a product or --value <key>"),
            };
            println!("{message}");
        }
        OverlayCommand::Preset {
            env,
            product,
            name,
            clear: _,
        } => {
            println!(
                "{}",
                plan::set_environment_preset(ctx, &env, &product, name.as_deref()).await?
            );
        }
        OverlayCommand::Rebase { env, product } => {
            let rebase = plan::rebase_environment_overlay(ctx, &env, &product).await?;
            if rebase.dropped.is_empty() && rebase.dropped_preset.is_none() {
                println!("{env} overlays for {product} need no rebase");
            }
            if let Some(preset) = &rebase.dropped_preset {
                println!("drop preset {preset}: not declared by the release");
            }
            for (key, reason) in &rebase.dropped {
                println!("drop {product}.{key}: {reason}");
            }
            for (key, value) in &rebase.kept {
                println!("keep {product}.{key}={value}");
            }
            if rebase.dropped_preset.is_some() {
                println!("run: tenkaictl env overlay preset {env} {product} --clear");
            }
            for key in rebase.dropped.keys() {
                println!("run: tenkaictl env overlay clear {env} {product} {key}");
            }
        }
    }
    Ok(())
}

pub(crate) async fn artifact_mirror(
    ctx: &mut client::Ctx,
    command: ArtifactMirrorCommand,
) -> Result<()> {
    match command {
        ArtifactMirrorCommand::List { env } => {
            let mirrors = plan::list_artifact_mirrors(ctx, &env).await?;
            if mirrors.is_empty() {
                println!("{env} has no artifact mirrors");
            } else {
                for (registry, mirror) in mirrors {
                    println!("{registry}={mirror}");
                }
            }
        }
        ArtifactMirrorCommand::Set { env, spec } => {
            let Some((registry, mirror)) = spec.split_once('=') else {
                bail!("expected <registry>=<mirror>, got {spec:?}");
            };
            println!(
                "{}",
                plan::set_artifact_mirror(ctx, &env, registry, mirror).await?
            );
        }
        ArtifactMirrorCommand::Clear { env, registry } => {
            println!(
                "{}",
                plan::clear_artifact_mirror(ctx, &env, &registry).await?
            );
        }
    }
    Ok(())
}

pub(crate) fn cluster_namespace_spec(
    labels: &[String],
    annotations: &[String],
    quota: &[String],
) -> Result<tenkai::cluster_namespace::ClusterNamespaceSpec> {
    Ok(tenkai::cluster_namespace::ClusterNamespaceSpec {
        labels: parse_pairs(labels, "label")?,
        annotations: parse_pairs(annotations, "annotation")?,
        quota: parse_pairs(quota, "quota")?,
        ..tenkai::cluster_namespace::ClusterNamespaceSpec::default()
    })
}

fn parse_pairs(
    values: &[String],
    what: &str,
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut map = std::collections::BTreeMap::new();
    for spec in values {
        let Some((key, value)) = spec.split_once('=') else {
            bail!("expected {what} KEY=VALUE, got {spec:?}");
        };
        if key.is_empty() || value.is_empty() {
            bail!("expected {what} KEY=VALUE, got {spec:?}");
        }
        map.insert(key.to_string(), value.to_string());
    }
    Ok(map)
}

pub(crate) async fn cluster_namespace(
    ctx: &mut client::Ctx,
    command: ClusterNamespaceCommand,
) -> Result<()> {
    match command {
        ClusterNamespaceCommand::Set {
            env,
            name,
            labels,
            annotations,
            quota,
            ..
        } => {
            let spec = cluster_namespace_spec(&labels, &annotations, &quota)?;
            println!(
                "{}",
                tenkai::cluster_namespace::set(ctx, &env, &name, spec).await?
            );
        }
        ClusterNamespaceCommand::Clear { env, name, .. } => {
            println!(
                "{}",
                tenkai::cluster_namespace::clear(ctx, &env, &name).await?
            );
        }
        ClusterNamespaceCommand::Delete { env, name, .. } => {
            println!(
                "{}",
                tenkai::cluster_namespace::request_delete(ctx, &env, &name).await?
            );
        }
        ClusterNamespaceCommand::Bind {
            env,
            instance,
            name,
            ..
        } => {
            println!(
                "{}",
                tenkai::cluster_namespace::bind(ctx, &env, &instance, &name).await?
            );
        }
        ClusterNamespaceCommand::Unbind { env, instance, .. } => {
            println!(
                "{}",
                tenkai::cluster_namespace::unbind(ctx, &env, &instance).await?
            );
        }
        ClusterNamespaceCommand::List { env } => {
            let env_obj = plan::inspect_environment(ctx, &env).await?;
            if env_obj.cluster_namespaces.is_empty() {
                println!("{env} declares no cluster namespaces");
                return Ok(());
            }
            for row in env_obj.cluster_namespaces {
                let instances = if row.instances.is_empty() {
                    "-".into()
                } else {
                    row.instances.join(",")
                };
                println!("{} {} instances={instances}", row.name, row.state);
            }
        }
    }
    Ok(())
}

pub(crate) async fn cluster_config(
    ctx: &mut client::Ctx,
    command: ClusterConfigCommand,
) -> Result<()> {
    match command {
        ClusterConfigCommand::Show { env } => match plan::cluster_config_path(ctx, &env).await? {
            Some(path) => println!("{}", path.display()),
            None => println!("{env} has no cluster_config_path"),
        },
        ClusterConfigCommand::Set { env, path } => {
            println!("{}", plan::set_cluster_config_path(ctx, &env, &path).await?);
        }
        ClusterConfigCommand::Clear { env } => {
            println!("{}", plan::clear_cluster_config_path(ctx, &env).await?);
        }
    }
    Ok(())
}

pub(crate) async fn docker_secrets(
    ctx: &mut client::Ctx,
    command: DockerSecretsCommand,
) -> Result<()> {
    match command {
        DockerSecretsCommand::Show { env } => match plan::docker_secret_dir(ctx, &env).await? {
            Some(path) => println!("{}", path.display()),
            None => println!("{env} has no docker_secret_dir"),
        },
        DockerSecretsCommand::Set { env, path } => {
            println!("{}", plan::set_docker_secret_dir(ctx, &env, &path).await?);
        }
        DockerSecretsCommand::Clear { env } => {
            println!("{}", plan::clear_docker_secret_dir(ctx, &env).await?);
        }
    }
    Ok(())
}

pub(crate) async fn owner(ctx: &mut client::Ctx, command: OwnerCommand) -> Result<()> {
    match command {
        OwnerCommand::Show { env } => match tenkai::owner::environment_owner(ctx, &env).await? {
            Some(owner) => {
                if owner.endpoints.is_empty() {
                    println!("{} (no notification endpoint)", owner.contact);
                } else {
                    println!("{} endpoints={}", owner.contact, owner.endpoints.join(","));
                }
            }
            None => println!("{env} has no owner"),
        },
        OwnerCommand::Set { env, contact, .. } => {
            println!(
                "{}",
                tenkai::owner::set_environment_owner(ctx, &env, &contact).await?
            );
        }
        OwnerCommand::Clear { env, .. } => {
            println!(
                "{}",
                tenkai::owner::clear_environment_owner(ctx, &env).await?
            );
        }
    }
    Ok(())
}

pub(crate) async fn webhooks(ctx: &mut client::Ctx, command: WebhooksCommand) -> Result<()> {
    match command {
        WebhooksCommand::List { env } => {
            let endpoints = tenkai::deploy_webhook::list_environment_webhooks(ctx, &env).await?;
            if endpoints.is_empty() {
                println!("{env} has no webhooks");
                return Ok(());
            }
            for endpoint in endpoints {
                println!(
                    "{} secret_env={} events={}",
                    endpoint.url,
                    endpoint.secret_env,
                    format_webhook_subscription(&endpoint)
                );
            }
        }
        WebhooksCommand::Set {
            env,
            url,
            secret_env,
            events,
            ..
        } => {
            let (events, operational, feedback) = parse_webhook_events(events.as_deref())?;
            println!(
                "{}",
                tenkai::deploy_webhook::set_environment_webhook(
                    ctx,
                    &env,
                    tenkai::deploy_webhook::WebhookEndpoint {
                        sources: Vec::new(),
                        url,
                        secret_env,
                        events,
                        operational,
                        feedback,
                    },
                )
                .await?
            );
        }
        WebhooksCommand::Clear { env, url, .. } => {
            println!(
                "{}",
                tenkai::deploy_webhook::clear_environment_webhooks(ctx, &env, url.as_deref())
                    .await?
            );
        }
    }
    Ok(())
}

/// Names this endpoint is subscribed to, for `tenkaictl env webhooks list`.
/// Empty `events` means every apply outcome only when operational and
/// feedback lists are also empty.
pub(crate) fn format_webhook_subscription(
    endpoint: &tenkai::deploy_webhook::WebhookEndpoint,
) -> String {
    let mut names: Vec<&str> = endpoint.events.iter().map(|event| event.as_str()).collect();
    names.extend(endpoint.operational.iter().map(|event| event.as_str()));
    names.extend(endpoint.feedback.iter().map(|event| event.as_str()));
    if names.is_empty() {
        "apply.succeeded,apply.failed,apply.rolled_back".into()
    } else {
        names.join(",")
    }
}

/// `--events` split into apply outcomes, operational events, and feedback
/// observations, which an endpoint stores in separate fields.
pub(crate) fn parse_webhook_events(
    raw: Option<&str>,
) -> Result<(
    Vec<tenkai::deploy_webhook::WebhookEvent>,
    Vec<tenkai::deploy_webhook::OperationalEvent>,
    Vec<tenkai::deploy_webhook::FeedbackEvent>,
)> {
    let Some(raw) = raw else {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    };
    let (mut events, mut operational, mut feedback) = (Vec::new(), Vec::new(), Vec::new());
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part {
            "apply.succeeded" => events.push(tenkai::deploy_webhook::WebhookEvent::ApplySucceeded),
            "apply.failed" => events.push(tenkai::deploy_webhook::WebhookEvent::ApplyFailed),
            "apply.rolled_back" => {
                events.push(tenkai::deploy_webhook::WebhookEvent::ApplyRolledBack)
            }
            other => {
                if let Some(event) = tenkai::deploy_webhook::OperationalEvent::parse(other) {
                    operational.push(event);
                } else if let Some(event) = tenkai::deploy_webhook::FeedbackEvent::parse(other) {
                    feedback.push(event);
                } else {
                    bail!("unknown webhook event {other:?}");
                }
            }
        }
    }
    Ok((events, operational, feedback))
}

pub(crate) async fn runner_attestation(
    ctx: &mut client::Ctx,
    command: RunnerAttestationCommand,
) -> Result<()> {
    use tenkai::runner_attestation as attestation;
    match command {
        RunnerAttestationCommand::Show { env } => match attestation::policy(ctx, &env).await? {
            Some(policy) => println!("{}", serde_json::to_string_pretty(&policy)?),
            None => println!("{env} does not require runner attestation"),
        },
        RunnerAttestationCommand::Set {
            env,
            max_age_ms,
            require_hardware_key,
            ..
        } => println!(
            "{}",
            attestation::set_policy(ctx, &env, max_age_ms, require_hardware_key).await?
        ),
        RunnerAttestationCommand::Clear { env, .. } => {
            println!("{}", attestation::clear_policy(ctx, &env).await?)
        }
    }
    Ok(())
}

pub(crate) async fn criticality(ctx: &mut client::Ctx, command: CriticalityCommand) -> Result<()> {
    match command {
        CriticalityCommand::Show { env } => {
            let view = tenkai::criticality_store::inspect_environment(ctx, &env).await?;
            if view.is_empty() {
                println!("{env} has no criticality");
            } else {
                println!("{}", serde_json::to_string_pretty(&view)?);
            }
        }
        CriticalityCommand::Set {
            env,
            level,
            owner,
            reason,
            ..
        } => {
            println!(
                "{}",
                tenkai::criticality_store::set_environment(
                    ctx,
                    &env,
                    &tenkai::criticality::SetCriticalityRequest {
                        level: tenkai::criticality::CriticalityLevel::parse(&level)?,
                        owner,
                        reason,
                    },
                )
                .await?
            );
        }
        CriticalityCommand::Clear { env, .. } => {
            println!(
                "{}",
                tenkai::criticality_store::clear_environment(ctx, &env).await?
            );
        }
    }
    Ok(())
}

pub(crate) async fn approval_policy(
    ctx: &mut client::Ctx,
    command: ApprovalPolicyCommand,
) -> Result<()> {
    match command {
        ApprovalPolicyCommand::Show { env } => match plan::plan_approval_policy(ctx, &env).await? {
            Some(path) => println!("{}", path.display()),
            None => println!("{env} has no plan_approval_policy"),
        },
        ApprovalPolicyCommand::Set { env, path, .. } => {
            println!(
                "{}",
                plan::set_plan_approval_policy(ctx, &env, &path).await?
            );
        }
        ApprovalPolicyCommand::Clear { env, .. } => {
            println!("{}", plan::clear_plan_approval_policy(ctx, &env).await?);
        }
    }
    Ok(())
}

pub(crate) async fn compatibility(
    ctx: &mut client::Ctx,
    command: crate::env_args::CompatibilityCommand,
) -> Result<()> {
    match command {
        crate::env_args::CompatibilityCommand::Record {
            env,
            evidence,
            release,
        } => {
            let evidence = match &release.release {
                Some(spec) => {
                    let inspected = tenkai::catalog::inspect_release(ctx, spec).await?;
                    release_observation(&env, inspected, release)?
                }
                None => read_observation(evidence)?,
            };
            tenkai::software_compatibility::record_evidence(ctx, &env, evidence).await?;
            println!("recorded software compatibility evidence for {env}");
        }
        crate::env_args::CompatibilityCommand::Check { env, release } => {
            let report =
                tenkai::software_compatibility::report_outcome(ctx, &env, &release).await?;
            print_compatibility_report(report)?;
        }
    }
    Ok(())
}

/// The complete observation document an operator wrote.
pub(crate) fn read_observation(
    path: Option<std::path::PathBuf>,
) -> Result<tenkai::software_compatibility::CompatibilityEvidence> {
    let path = path.ok_or_else(|| anyhow::anyhow!("pass an observation file or --release"))?;
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

/// The observation for an inspected release plus what the operator observed.
pub(crate) fn release_observation(
    env: &str,
    release: tenkai::catalog::ReleaseVerificationView,
    observed: crate::env_args::ReleaseObservation,
) -> Result<tenkai::software_compatibility::CompatibilityEvidence> {
    use crate::env_args::ObservedMigration;
    use tenkai::software_compatibility::{EnvironmentObservation, MigrationState};
    let Some(profile) = &release.compatibility else {
        bail!(
            "release {}@{} declares no compatibility profile, so it needs no evidence",
            release.product,
            release.version
        );
    };
    let mut contracts = std::collections::BTreeMap::new();
    for (name, version) in observed.contracts {
        if contracts.insert(name.clone(), version).is_some() {
            bail!("--contract {name} is given twice");
        }
    }
    profile
        .observe(
            &release.manifest_digest,
            env,
            tenkai::now_millis(),
            EnvironmentObservation {
                contracts,
                capabilities: observed.capabilities,
                schema_version: observed.schema_version,
                migration: observed.migration.map(|state| match state {
                    ObservedMigration::Stable => MigrationState::Stable,
                    ObservedMigration::Pending => MigrationState::Pending,
                }),
            },
        )
        .context("pass --schema-version and --migration")
}

pub(crate) fn print_compatibility_report(
    report: Option<tenkai::software_compatibility::CompatibilityOutcome>,
) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.is_some_and(|report| !report.failures.is_empty()) {
        bail!("software compatibility blocked");
    }
    Ok(())
}
