use std::path::PathBuf;

use clap::{Args, Subcommand};

#[derive(Args)]
pub(crate) struct ShipArgs {
    /// Checked-in manifest; it is read, never rewritten.
    pub(crate) manifest: PathBuf,
    /// Channel that receives the release.
    #[arg(long)]
    pub(crate) channel: String,
    /// Release version. By default a timestamped pre-release that sorts after
    /// the manifest's version and after earlier default versions.
    #[arg(long)]
    pub(crate) version: Option<String>,
    /// Pin `<repository>=<digest>` for a declared artifact; repeat for more.
    #[arg(long = "artifact", value_name = "REPOSITORY=DIGEST")]
    pub(crate) artifacts: Vec<String>,
    /// Pin `<repository>=<digest>` for a declared SBOM; repeat for more.
    #[arg(long = "sbom", value_name = "REPOSITORY=DIGEST")]
    pub(crate) sboms: Vec<String>,
    /// Release signing key: a seed file or a `pkcs11:` locator.
    #[arg(long, env = "TENKAI_RELEASE_SIGNING_KEY")]
    pub(crate) signing_key: PathBuf,
    /// Trust roots that must accept the signing key.
    #[arg(long, env = "TENKAI_RELEASE_TRUST_ROOTS")]
    pub(crate) trust_roots: PathBuf,
    /// Source URL for the signed provenance; defaults to the Git remote `origin`.
    #[arg(long)]
    pub(crate) source_uri: Option<String>,
    /// Source revision for the signed provenance; defaults to the Git commit.
    #[arg(long)]
    pub(crate) revision: Option<String>,
}

#[derive(Subcommand)]
pub(crate) enum CanaryCommand {
    /// Mark an environment as eligible for canary cohorts.
    Designate {
        /// Environment name, or a selector (`tier=canary`).
        env: String,
        /// Remove the explicit canary designation.
        #[arg(long)]
        remove: bool,
    },
    /// Require successful evidence from every named environment before promotion.
    Policy {
        spec: String,
        channel: String,
        /// Required canary environment; repeat for the complete cohort.
        #[arg(long = "env", required_unless_present = "selector")]
        cohort: Vec<String>,
        /// Resolve this selector to the cohort when the policy is configured.
        #[arg(long, conflicts_with = "cohort")]
        selector: Option<String>,
        /// Start a fresh activation; prior evidence remains audited but no longer applies.
        #[arg(long)]
        reactivate: bool,
    },
    /// Rebuild durable canary outcomes for a completed apply.
    Repair { plan_id: String },
    /// Free a promotion lock now instead of waiting a minute for it to expire.
    Unlock { product: String, channel: String },
}

#[derive(Subcommand)]
pub(crate) enum ReleaseCommand {
    /// Show stored release verification evidence as JSON.
    Inspect { spec: String },
    /// Reverify stored release content and evidence against current trust roots.
    Verify {
        spec: String,
        #[arg(long)]
        trust_roots: PathBuf,
    },
    /// Recall a published release, or a version range of one product.
    Recall {
        spec: String,
        /// Inclusive start of a product recall range.
        #[arg(long, conflicts_with = "close", requires = "reason")]
        from: Option<String>,
        /// Exclusive end of a product recall range.
        #[arg(long)]
        before: Option<String>,
        /// Open-ended range `--from` to close.
        #[arg(long, conflicts_with = "from", requires = "before")]
        close: Option<String>,
        /// Exclude this version from the range named by `--from`.
        #[arg(
            long,
            requires = "from",
            conflicts_with_all = ["before", "close", "environments", "widen"]
        )]
        exclude: Option<String>,
        /// Remove `--exclude` so the range recalls that version again.
        #[arg(long = "remove-exclusion", requires = "exclude")]
        remove_exclusion: bool,
        #[arg(long)]
        reason: Option<String>,
        /// Limit removal to these environments. Repeatable. Omitted covers the fleet.
        #[arg(long = "env", conflicts_with_all = ["from", "close"])]
        environments: Vec<String>,
        /// Append environments, or with `--fleet` switch to fleet-wide. Requires `--reason`.
        #[arg(long, requires = "reason", conflicts_with_all = ["from", "close"])]
        widen: bool,
        /// With `--widen`, switch the recall to fleet-wide.
        #[arg(long, requires = "widen")]
        fleet: bool,
    },
    /// Manage operator grouping labels on a published release.
    Labels {
        #[command(subcommand)]
        command: ReleaseLabelsCommand,
    },
    /// Pin version and artifact digests, then validate the manifest to sign.
    Render {
        manifest: PathBuf,
        /// Set `product.version`.
        #[arg(long)]
        version: Option<String>,
        /// Set the digest of the `[[artifacts]]` entry with this repository.
        #[arg(long = "artifact", value_name = "REPOSITORY=DIGEST")]
        artifacts: Vec<String>,
        /// Set that entry's SBOM digest and keep its declared media type.
        #[arg(long = "sbom", value_name = "REPOSITORY=DIGEST")]
        sboms: Vec<String>,
        /// Write the rendered manifest here. Without it, validate only.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum ReleaseLabelsCommand {
    /// List labels for a published release.
    List { spec: String },
    /// Set a label, e.g. `set api@1.0.0 tier=stable`.
    Set {
        spec: String,
        pair: String,
        /// Why the label is set; required with --target remote.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Clear one label key.
    Clear {
        spec: String,
        key: String,
        /// Why the label is cleared; required with --target remote.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Recorded label changes, oldest first.
    History { spec: String },
}

#[derive(Subcommand)]
pub(crate) enum ChannelCommand {
    /// Pause delivery to every environment subscribed to this channel.
    Hold {
        product: String,
        channel: String,
        #[command(subcommand)]
        action: crate::env_args::HoldAction,
    },
    /// Stop this channel delivering the product. Installed instances stay
    /// until their environments unsubscribe.
    Remove {
        product: String,
        channel: String,
        /// Refuse unless the channel still heads this `<product>@<version>`.
        #[arg(long)]
        expected_head: Option<String>,
    },
    /// Declare, pause, or resume automatic promotion into this channel.
    Policy {
        product: String,
        channel: String,
        /// Source channel whose head is promoted.
        #[arg(long = "from")]
        source: Option<String>,
        /// Minimum soak (`30`, `250ms`, `2m`, `24h`). A bare number is seconds.
        #[arg(long)]
        soak: Option<String>,
        /// Require a passing canary cohort for the target channel.
        #[arg(long)]
        require_canary: bool,
        /// Require passing health/SLO gate evidence.
        #[arg(long)]
        require_health_slo: bool,
        /// Require published evaluation evidence.
        #[arg(long)]
        require_evaluation: bool,
        /// Recall the soaking source release when failing share exceeds the policy.
        #[arg(long)]
        recall_on_failing: bool,
        /// Pause the policy without deleting soak state.
        #[arg(long, conflicts_with = "resume")]
        pause: bool,
        /// Resume a paused policy.
        #[arg(long, conflicts_with = "pause")]
        resume: bool,
    },
    /// Spread upgrades to a newly promoted release over a duration.
    Configure {
        product: String,
        channel: String,
        /// Duration (`30`, `250ms`, `2m`, `3h`) or `off`. A bare number is seconds.
        #[arg(long = "upgrade-pace")]
        upgrade_pace: String,
    },
    /// Admit one instance onto the current head before its paced slot.
    Admit {
        product: String,
        channel: String,
        environment: String,
        instance: String,
        #[arg(long)]
        reason: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum EvalEvidenceCommand {
    /// Install trusted Ed25519 signers for model-evaluation records.
    Trust {
        /// Versioned TOML file containing trusted evaluation signers.
        #[arg(long)]
        trust_roots: PathBuf,
    },
    /// Record a signed chisei.model_evaluation_evidence.v1 JSON document.
    Record { evidence: PathBuf },
}

#[derive(Subcommand)]
pub(crate) enum ApprovalCommand {
    /// Show signer, policy, scope, expiry, and bypass evidence without credentials.
    Inspect { plan_id: String },
    /// Record signed approval evidence without executing the plan.
    Submit {
        plan_id: String,
        #[arg(long, env = "TENKAI_ENVIRONMENT")]
        env: Option<String>,
        #[arg(long)]
        approval: PathBuf,
        #[arg(long)]
        approval_trust_roots: PathBuf,
        /// Current fencing generation; required with --target remote.
        #[arg(long)]
        generation: Option<u64>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Cli, Command};
    use clap::Parser;

    #[test]
    fn parses_canary_policy_cohort_and_reactivation() {
        let cli = Cli::try_parse_from([
            "tenkaictl",
            "canary",
            "policy",
            "api@1.2.3",
            "stable",
            "--env",
            "canary-a",
            "--env",
            "canary-b",
            "--reactivate",
        ])
        .unwrap();
        let Command::Canary {
            command:
                CanaryCommand::Policy {
                    spec,
                    channel,
                    cohort,
                    selector,
                    reactivate,
                },
        } = cli.command
        else {
            panic!("expected canary policy command");
        };
        assert_eq!(spec, "api@1.2.3");
        assert_eq!(channel, "stable");
        assert_eq!(cohort, ["canary-a", "canary-b"]);
        assert!(selector.is_none());
        assert!(reactivate);

        let selected = Cli::try_parse_from([
            "tenkaictl",
            "canary",
            "policy",
            "api@1.2.3",
            "stable",
            "--selector",
            "tier=canary",
        ])
        .unwrap();
        let Command::Canary {
            command:
                CanaryCommand::Policy {
                    cohort,
                    selector,
                    reactivate,
                    ..
                },
        } = selected.command
        else {
            panic!("expected canary policy command");
        };
        assert!(cohort.is_empty());
        assert_eq!(selector.as_deref(), Some("tier=canary"));
        assert!(!reactivate);
    }

    #[test]
    fn parses_channel_promotion_policy() {
        let cli = Cli::try_parse_from([
            "tenkaictl",
            "channel",
            "policy",
            "api",
            "stable",
            "--from",
            "candidate",
            "--soak",
            "24h",
            "--require-canary",
        ])
        .unwrap();
        let Command::Channel {
            command:
                ChannelCommand::Policy {
                    product,
                    channel,
                    source,
                    soak,
                    require_canary,
                    require_health_slo,
                    require_evaluation,
                    recall_on_failing,
                    pause,
                    resume,
                },
        } = cli.command
        else {
            panic!("expected channel policy command");
        };
        assert_eq!(product, "api");
        assert_eq!(channel, "stable");
        assert_eq!(source.as_deref(), Some("candidate"));
        assert_eq!(soak.as_deref(), Some("24h"));
        assert!(require_canary);
        assert!(!require_health_slo);
        assert!(!require_evaluation);
        assert!(!recall_on_failing);
        assert!(!pause);
        assert!(!resume);
    }

    #[test]
    fn parses_channel_upgrade_pace_and_admit() {
        let configure = Cli::try_parse_from([
            "tenkaictl",
            "channel",
            "configure",
            "api",
            "stable",
            "--upgrade-pace",
            "3h",
        ])
        .unwrap();
        let Command::Channel {
            command:
                ChannelCommand::Configure {
                    product,
                    channel,
                    upgrade_pace,
                },
        } = configure.command
        else {
            panic!("expected channel configure");
        };
        assert_eq!(product, "api");
        assert_eq!(channel, "stable");
        assert_eq!(upgrade_pace, "3h");

        let admit = Cli::try_parse_from([
            "tenkaictl",
            "channel",
            "admit",
            "api",
            "stable",
            "stage",
            "api",
            "--reason",
            "canary host",
        ])
        .unwrap();
        let Command::Channel {
            command:
                ChannelCommand::Admit {
                    product,
                    channel,
                    environment,
                    instance,
                    reason,
                },
        } = admit.command
        else {
            panic!("expected channel admit");
        };
        assert_eq!(product, "api");
        assert_eq!(channel, "stable");
        assert_eq!(environment, "stage");
        assert_eq!(instance, "api");
        assert_eq!(reason, "canary host");
    }

    #[test]
    fn parses_signed_and_explicit_unsigned_publication() {
        let signed = Cli::try_parse_from([
            "tenkaictl",
            "publish",
            "tenkai.toml",
            "--signature",
            "tenkai.sig.json",
            "--trust-roots",
            "release-trust.toml",
        ])
        .unwrap();
        let Command::Publish {
            signature,
            trust_roots,
            allow_unsigned_development,
            provenance,
            ..
        } = signed.command
        else {
            panic!("expected publish command");
        };
        assert_eq!(signature, Some(PathBuf::from("tenkai.sig.json")));
        assert_eq!(trust_roots, Some(PathBuf::from("release-trust.toml")));
        assert!(!allow_unsigned_development);
        assert!(provenance.is_empty());

        let unsigned = Cli::try_parse_from([
            "tenkaictl",
            "publish",
            "tenkai.toml",
            "--allow-unsigned-development",
            "--provenance",
            "subject.json",
            "--provenance",
            "build.json",
            "--provenance-trust-roots",
            "provenance-trust.toml",
            "--change-set-evidence",
            "closure.json",
        ])
        .unwrap();
        assert!(matches!(
            unsigned.command,
            Command::Publish {
                allow_unsigned_development: true,
                provenance,
                change_set_evidence,
                ..
            } if provenance == [PathBuf::from("subject.json"), PathBuf::from("build.json")]
                && change_set_evidence == Some(PathBuf::from("closure.json"))
        ));
    }

    #[test]
    fn parses_release_inspection_and_reverification() {
        let inspect =
            Cli::try_parse_from(["tenkaictl", "release", "inspect", "api@1.2.3"]).unwrap();
        assert!(matches!(
            inspect.command,
            Command::Release {
                command: ReleaseCommand::Inspect { spec }
            } if spec == "api@1.2.3"
        ));

        let labels = Cli::try_parse_from([
            "tenkaictl",
            "release",
            "labels",
            "set",
            "api@1.2.3",
            "tier=stable",
            "--reason",
            "grouping",
        ])
        .unwrap();
        assert!(matches!(
            labels.command,
            Command::Release {
                command: ReleaseCommand::Labels {
                    command: ReleaseLabelsCommand::Set {
                        ref spec,
                        ref pair,
                        ref reason,
                    }
                }
            } if spec == "api@1.2.3"
                && pair == "tier=stable"
                && reason.as_deref() == Some("grouping")
        ));

        let verify = Cli::try_parse_from([
            "tenkaictl",
            "release",
            "verify",
            "api@1.2.3",
            "--trust-roots",
            "release-trust.toml",
        ])
        .unwrap();
        assert!(matches!(
            verify.command,
            Command::Release {
                command: ReleaseCommand::Verify { spec, trust_roots }
            } if spec == "api@1.2.3" && trust_roots == std::path::Path::new("release-trust.toml")
        ));
    }

    #[test]
    fn parses_release_recall_and_range() {
        let single = Cli::try_parse_from(["tenkaictl", "release", "recall", "api@1.1.0"]).unwrap();
        assert!(matches!(
            single.command,
            Command::Release {
                command: ReleaseCommand::Recall {
                    ref spec,
                    from: None,
                    close: None,
                    ..
                }
            } if spec == "api@1.1.0"
        ));

        let range = Cli::try_parse_from([
            "tenkaictl",
            "release",
            "recall",
            "api",
            "--from",
            "1.0.0",
            "--before",
            "1.2.0",
            "--reason",
            "bad series",
        ])
        .unwrap();
        assert!(matches!(
            range.command,
            Command::Release {
                command: ReleaseCommand::Recall {
                    ref spec,
                    from: Some(ref from),
                    before: Some(ref before),
                    close: None,
                    reason: Some(ref reason),
                    ..
                }
            } if spec == "api"
                && from == "1.0.0"
                && before == "1.2.0"
                && reason == "bad series"
        ));

        let close = Cli::try_parse_from([
            "tenkaictl",
            "release",
            "recall",
            "api",
            "--close",
            "1.0.0",
            "--before",
            "1.2.0",
        ])
        .unwrap();
        assert!(matches!(
            close.command,
            Command::Release {
                command: ReleaseCommand::Recall {
                    ref spec,
                    from: None,
                    before: Some(ref before),
                    close: Some(ref from),
                    ..
                }
            } if spec == "api" && from == "1.0.0" && before == "1.2.0"
        ));

        assert!(
            Cli::try_parse_from([
                "tenkaictl",
                "release",
                "recall",
                "api",
                "--from",
                "1.0.0",
                "--close",
                "1.0.0",
                "--before",
                "1.2.0",
                "--reason",
                "bad series",
            ])
            .is_err()
        );

        let scoped = Cli::try_parse_from([
            "tenkaictl",
            "release",
            "recall",
            "api@1.0.0",
            "--env",
            "stage",
        ])
        .unwrap();
        assert!(matches!(
            scoped.command,
            Command::Release {
                command: ReleaseCommand::Recall {
                    ref spec,
                    ref environments,
                    widen: false,
                    fleet: false,
                    ..
                }
            } if spec == "api@1.0.0" && environments == &["stage".to_string()]
        ));
        let widen = Cli::try_parse_from([
            "tenkaictl",
            "release",
            "recall",
            "api@1.0.0",
            "--widen",
            "--env",
            "prod",
            "--reason",
            "roll off prod",
        ])
        .unwrap();
        assert!(matches!(
            widen.command,
            Command::Release {
                command: ReleaseCommand::Recall {
                    widen: true,
                    fleet: false,
                    reason: Some(ref reason),
                    ref environments,
                    ..
                }
            } if reason == "roll off prod" && environments == &["prod".to_string()]
        ));
        let exclude = Cli::try_parse_from([
            "tenkaictl",
            "release",
            "recall",
            "api",
            "--from",
            "1.0.0",
            "--exclude",
            "1.1.0",
            "--reason",
            "keep serving 1.1.0",
        ])
        .unwrap();
        assert!(matches!(
            exclude.command,
            Command::Release {
                command: ReleaseCommand::Recall {
                    ref spec,
                    from: Some(ref from),
                    exclude: Some(ref version),
                    remove_exclusion: false,
                    reason: Some(ref reason),
                    ..
                }
            } if spec == "api" && from == "1.0.0" && version == "1.1.0" && reason == "keep serving 1.1.0"
        ));
        let remove = Cli::try_parse_from([
            "tenkaictl",
            "release",
            "recall",
            "api",
            "--from",
            "1.0.0",
            "--exclude",
            "1.1.0",
            "--remove-exclusion",
            "--reason",
            "put 1.1.0 back",
        ])
        .unwrap();
        assert!(matches!(
            remove.command,
            Command::Release {
                command: ReleaseCommand::Recall {
                    exclude: Some(ref version),
                    remove_exclusion: true,
                    ..
                }
            } if version == "1.1.0"
        ));
    }

    #[test]
    fn parses_release_render_pins_and_output() {
        let cli = Cli::try_parse_from([
            "tenkaictl",
            "release",
            "render",
            "deploy/tenkai.toml",
            "--version",
            "1.4.0",
            "--artifact",
            "edge/app=sha256:aaa",
            "--sbom",
            "edge/app=sha256:bbb",
            "--out",
            "out/tenkai.toml",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Release {
                command: ReleaseCommand::Render {
                    ref manifest,
                    ref version,
                    ref artifacts,
                    ref sboms,
                    ref out,
                }
            } if manifest == std::path::Path::new("deploy/tenkai.toml")
                && version.as_deref() == Some("1.4.0")
                && artifacts == &["edge/app=sha256:aaa".to_string()]
                && sboms == &["edge/app=sha256:bbb".to_string()]
                && out.as_deref() == Some(std::path::Path::new("out/tenkai.toml"))
        ));
    }

    #[test]
    fn parses_eval_evidence_trust_and_record() {
        let trust = Cli::try_parse_from([
            "tenkaictl",
            "eval-evidence",
            "trust",
            "--trust-roots",
            "eval-trust.toml",
        ])
        .unwrap();
        assert!(matches!(
            trust.command,
            Command::EvalEvidence {
                command: EvalEvidenceCommand::Trust { trust_roots }
            } if trust_roots == std::path::Path::new("eval-trust.toml")
        ));

        let record = Cli::try_parse_from([
            "tenkaictl",
            "eval-evidence",
            "record",
            "evaluation-result.json",
        ])
        .unwrap();
        assert!(matches!(
            record.command,
            Command::EvalEvidence {
                command: EvalEvidenceCommand::Record { evidence }
            } if evidence == std::path::Path::new("evaluation-result.json")
        ));
    }
}
