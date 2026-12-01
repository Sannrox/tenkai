use std::path::Path;

use anyhow::{Result, bail};
use tenkai::command_result::{CommandName, CommandResultV1, RetryGuidance};
use tenkai::{apply, client, plan};

use crate::args::{ApplyCommand, Command, OutputFormat, PlanCommand, RecoveryCommand};
use crate::authorization::execution_authorization;
use crate::output::{print_machine_result, print_steps, reported_machine_failure};

pub(crate) struct PlanResultContext<'a> {
    pub(crate) command: CommandName,
    pub(crate) environment: &'a str,
    pub(crate) step_count: usize,
    pub(crate) output: OutputFormat,
}

pub(crate) async fn run(
    ctx: &mut client::Ctx,
    command: Command,
    output: OutputFormat,
    database: &Path,
) -> Result<()> {
    match command {
        Command::Plan {
            command: Some(PlanCommand::Show { plan_id }),
            ..
        } => {
            let stored = plan::load(ctx, &plan_id).await?;
            crate::output::print_plan(&stored)?;
        }
        Command::Plan {
            command:
                Some(PlanCommand::Withdraw {
                    plan_id,
                    env,
                    reason,
                }),
            ..
        } => {
            let actor = crate::authorization::embedded_management_actor()?;
            let withdrawal = tenkai::plan_withdrawal::withdraw(
                ctx,
                &env,
                &plan_id,
                actor.principal_id(),
                &reason,
            )
            .await?;
            println!("plan {plan_id} {}", withdrawal.plan.status_detail);
        }
        Command::Plan {
            command: None,
            env,
            recalled_upgrade_reason,
            generation: _,
            ..
        } => {
            let env = crate::client_config::require_env(env)?;
            if output == OutputFormat::JsonV1 {
                tenkai::command_result::validate_resource_reference(
                    "plan",
                    &format!("tenkai:plan:{env}:18446744073709551615:{}", "0".repeat(64)),
                )
                .map_err(|message| anyhow::anyhow!(message))?;
            }
            if let Ok(actor) = crate::authorization::embedded_management_actor() {
                ctx.set_plan_proposer(tenkai::plan::PlanProposer {
                    principal: actor.principal_id().to_string(),
                    actor_chain: actor.actor_chain().to_vec(),
                });
            }
            let stored = if let Some(reason) = recalled_upgrade_reason.as_deref() {
                plan::create_with_recalled_upgrade(ctx, &env, reason).await?
            } else {
                plan::create(ctx, &env).await?
            };
            if output == OutputFormat::JsonV1 {
                print_machine_result(
                    &CommandResultV1::succeeded(CommandName::Plan)
                        .resource("plan", stored.id)
                        .resource("environment", stored.environment)
                        .counts(Some(stored.steps.len()), None),
                )?;
            } else {
                println!("plan id: {}", stored.id);
                crate::output::print_plan_human(&stored);
            }
        }
        Command::Apply {
            command:
                Some(ApplyCommand::Cancel {
                    env,
                    reason,
                    generation,
                    no_hold,
                }),
            ..
        } => {
            if no_hold {
                bail!("cancel always holds the environment; `--no-hold` is refused");
            }
            let actor = crate::authorization::embedded_management_actor()?;
            let report = apply::cancel_apply(
                ctx,
                &env,
                generation,
                reason.as_deref(),
                actor.principal_id(),
            )
            .await?;
            if output == OutputFormat::JsonV1 {
                print_machine_result(
                    &CommandResultV1::succeeded(CommandName::ApplyCancel)
                        .resource("environment", env),
                )?;
            } else {
                println!("{}", report.message);
            }
        }
        Command::Apply {
            command: None,
            plan_id,
            approval,
            skip_gates,
            emergency_reason,
            generation: _,
        } => {
            let plan_id = plan_id.ok_or_else(|| anyhow::anyhow!("apply requires a plan id"))?;
            let stored = plan::load(ctx, &plan_id).await?;
            if output == OutputFormat::JsonV1 {
                CommandResultV1::succeeded(CommandName::Apply)
                    .resource("plan", &stored.id)
                    .resource("environment", &stored.environment)
                    .counts(Some(stored.steps.len()), None)
                    .validate()
                    .map_err(|message| anyhow::anyhow!(message))?;
            }
            if output == OutputFormat::Human {
                println!("applying {} to {}:", stored.id, stored.environment);
                print_steps(&stored.steps);
            }
            let actor = crate::authorization::embedded_management_actor().ok();
            let requester = actor.as_ref().map(|actor| actor.principal_id());
            let authorization = execution_authorization(
                approval.approval.as_deref(),
                approval.approval_trust_roots.as_deref(),
                approval.allow_unapproved_development,
                approval.development_reason.as_deref(),
                "plan execution requires --approval and --approval-trust-roots; local development may explicitly use --allow-unapproved-development with --development-reason",
                requester,
            )?;
            run_plan(
                ctx,
                &plan_id,
                apply::ExecutionOptions {
                    rollback_hold: true,
                    skip_gates,
                    emergency_reason: emergency_reason.as_deref(),
                    authorization,
                    software_executors: tenkai::software_executor::SoftwareExecutors::default(),
                    model_runtime_executor:
                        tenkai::model_runtime::selected_model_runtime_executor_factory(),
                    worker_lifecycle: None,
                    artifact_registry: None,
                    delivery_adapter: None,
                },
                PlanResultContext {
                    command: CommandName::Apply,
                    environment: &stored.environment,
                    step_count: stored.steps.len(),
                    output,
                },
            )
            .await?;
        }
        Command::Explain { env, instance } => {
            let report = tenkai::instance_explain::explain_instance_for_policy(
                ctx,
                &env,
                &instance,
                tenkai::approval_policy::ExecutionPolicy::from_host_env(),
            )
            .await?;
            if output == OutputFormat::JsonV1 {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                crate::output::print_explain(&report);
            }
        }
        Command::Status { env } => {
            let env = crate::client_config::require_env(env)?;
            let rows = plan::status(ctx, &env).await?;
            if output == OutputFormat::JsonV1 {
                print_machine_result(&crate::output::status_result(&env, rows.len()))?;
                return Ok(());
            }
            if let Some(owner) = tenkai::owner::environment_owner(ctx, &env).await? {
                if owner.endpoints.is_empty() {
                    println!("{env} owner {} (no notification endpoint)", owner.contact);
                } else {
                    println!("{env} owner {}", owner.contact);
                }
            }
            if let Some(hold) = tenkai::delivery_hold::get(
                ctx,
                &tenkai::delivery_hold::HoldScope::environment(&env),
            )
            .await?
            {
                println!(
                    "{env} held at {} by {}: {}",
                    hold.held_at, hold.actor, hold.reason
                );
            }
            crate::output::print_delivery_freezes(
                Some(&env),
                &tenkai::delivery_hold::visible_freezes(ctx, &env, tenkai::now_millis()).await?,
            );
            if rows.is_empty() {
                println!("{env} has no channel subscriptions");
                return Ok(());
            }
            println!(
                "{:<24} {:<10} {:<12} {:<12} state",
                "product", "channel", "deployed", "head"
            );
            for r in rows {
                let deployed = r.deployed.clone().unwrap_or_else(|| "-".into());
                let state = plan::status_state(&r);
                println!(
                    "{:<24} {:<10} {:<12} {:<12} {state}",
                    r.product, r.channel, deployed, r.head
                );
                if let Some(owner) = &r.owner {
                    println!("  owner {owner}");
                }
                if let Some(hold) = &r.dependency_hold {
                    let waiting = hold
                        .contracts
                        .iter()
                        .map(|c| format!("{} >= {}", c.contract, c.minimum))
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!("  waiting on {waiting}");
                }
                if let Some(hold) = &r.delivery_hold {
                    println!(
                        "  channel hold at {} by {}: {}",
                        hold.held_at, hold.actor, hold.reason
                    );
                }
                if let Some(drift) = &r.spec_drift {
                    crate::output::print_spec_drift(drift);
                }
                for line in crate::output::health_check_lines(&r.health_checks) {
                    println!("{line}");
                }
                if let Some(line) = r
                    .certificate
                    .as_ref()
                    .and_then(crate::output::certificate_line)
                {
                    println!("{line}");
                }
                if matches!(r.health.as_deref(), Some("unknown") | Some("unhealthy"))
                    && let Some(error) = r.error.as_deref()
                {
                    println!("  recovery required: {error}");
                }
            }
        }
        Command::Recovery { command } => match command {
            RecoveryCommand::Export { env, plan, out } => {
                let bundle = tenkai::recovery_bundle::export(ctx, &env, &plan).await?;
                tenkai::recovery_bundle::write_verified(&out, &bundle)?;
                println!(
                    "wrote recovery diagnostic {} (authority=none)",
                    out.display()
                );
            }
        },
        Command::Inspect => {
            let summary = serde_json::json!({
                "mode": "embedded",
                "database": database,
                "products": ctx.list_kind(tenkai::ontology::KIND_PRODUCT).await?.len(),
                "releases": ctx.list_kind(tenkai::ontology::KIND_RELEASE).await?.len(),
                "channels": ctx.list_kind(tenkai::ontology::KIND_CHANNEL).await?.len(),
                "environments": ctx.list_kind(tenkai::ontology::KIND_ENVIRONMENT).await?.len(),
                "plans": ctx.list_kind(tenkai::ontology::KIND_PLAN).await?.len(),
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::Backup { destination } => {
            ctx.backup_embedded(&destination).await?;
            println!("backed up embedded state to {}", destination.display());
        }
        _ => unreachable!("apply dispatcher received a non-apply command"),
    }
    Ok(())
}

pub(crate) async fn run_plan(
    ctx: &mut client::Ctx,
    plan_id: &str,
    execution: apply::ExecutionOptions<'_>,
    result_context: PlanResultContext<'_>,
) -> Result<()> {
    let software = tenkai::software_executor::SoftwareExecutors::try_from_process()?;
    let worker_lifecycle =
        tenkai::worker_pool::selected_worker_lifecycle()?.map(std::sync::Arc::from);
    let execution = apply::ExecutionOptions {
        rollback_hold: true,
        skip_gates: execution.skip_gates,
        emergency_reason: execution.emergency_reason,
        authorization: execution.authorization,
        software_executors: software,
        model_runtime_executor: tenkai::model_runtime::selected_model_runtime_executor_factory(),
        worker_lifecycle,
        artifact_registry: tenkai::oci_artifact::selected_registry()?,
        delivery_adapter: None,
    };
    let outcomes = apply::execute_with_options(ctx, plan_id, execution).await?;
    let mut failed = false;
    for o in &outcomes {
        if result_context.output == OutputFormat::JsonV1 {
            failed |= !o.classified_status()?.is_success();
            continue;
        }
        let status = o.classified_status()?;
        failed |= !status.is_success();
        println!(
            "{}",
            step_line(status, &o.step.product, &o.step.to, &o.detail)
        );
    }
    if failed {
        if result_context.output == OutputFormat::JsonV1 {
            return Err(reported_machine_failure(
                CommandResultV1::failed(
                    result_context.command,
                    "execution_failed",
                    "One or more delivery steps did not succeed",
                    RetryGuidance::ReconcileBeforeRetry,
                )
                .resource("plan", plan_id)
                .resource("environment", result_context.environment)
                .counts(Some(result_context.step_count), None),
            ));
        }
        bail!("one or more delivery steps did not succeed");
    }
    if result_context.output == OutputFormat::JsonV1 {
        print_machine_result(
            &CommandResultV1::succeeded(result_context.command)
                .resource("plan", plan_id)
                .resource("environment", result_context.environment)
                .counts(Some(result_context.step_count), None),
        )?;
    }
    Ok(())
}

/// One step's line in human apply output, the same for embedded and remote
/// applies (#1076).
pub(crate) fn step_line(
    status: apply::StepOutcomeStatus,
    product: &str,
    to_version: &str,
    detail: &str,
) -> String {
    match status {
        apply::StepOutcomeStatus::Succeeded => format!("  ok        {product:<24} {to_version}"),
        apply::StepOutcomeStatus::Blocked => format!("  BLOCKED   {product:<24} {detail}"),
        apply::StepOutcomeStatus::RolledBack => format!("  ROLLBACK  {product:<24} {detail}"),
        apply::StepOutcomeStatus::Failed => format!("  FAILED    {product:<24} {detail}"),
    }
}
