use clap::Subcommand;

use crate::flags::ApprovalDirFlags;

#[derive(Subcommand)]
pub(crate) enum WaveCommand {
    /// Observe an ordered environment cohort without applying or promoting.
    Run {
        /// Comma-separated environment names, or a selector (`tier=canary`).
        cohort: String,
        /// Continue after failures (default: stop and skip remaining).
        #[arg(long)]
        continue_on_failure: bool,
    },
    /// Admit and execute a durable release wave through named cohorts.
    Execute {
        /// Durable wave name (content-bound identity key).
        name: String,
        #[arg(long)]
        product: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        channel: String,
        /// Comma-separated environment names, or a selector (`tier=canary`).
        #[arg(long)]
        cohort: String,
        #[arg(long)]
        continue_on_failure: bool,
        #[command(flatten)]
        approval: ApprovalDirFlags,
    },
    /// Show a durable wave's cohort status.
    Status { name: String },
    /// Stop advancing a durable wave without rewriting completed cohorts.
    Stop { name: String },
    /// Resume a wave that is admitted, stopped, awaiting approval, or waiting for recovery.
    Resume {
        name: String,
        #[command(flatten)]
        approval: ApprovalDirFlags,
    },
    /// Roll back every environment of a durable wave that has the release, through Tenkai rollback plans.
    Rollback {
        name: String,
        #[command(flatten)]
        approval: ApprovalDirFlags,
    },
}
