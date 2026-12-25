//! `tenkaictl reconcile` over a worker pool whose processes changed (#1744).

use std::fs;
use std::process::Command;

#[allow(dead_code)]
mod common;

use common::{CliDrill, workspace_bin};

const TOKEN: &str = "worker-pool-cli-management-token";

/// Runs `args` with the local worker adapter; returns success and all output.
fn run(cli: &CliDrill, args: &[&str]) -> (bool, String) {
    let output = cli
        .command(args)
        .env("TENKAI_WORKER_LIFECYCLE", "local-process")
        .env("TENKAI_WORKER_LIFECYCLE_ROOT", cli.root.join("workers"))
        .env(
            "TENKAI_WORKER_LIFECYCLE_FIXTURE",
            workspace_bin("tenkai-worker-lifecycle-fixture"),
        )
        .output()
        .unwrap();
    let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
    (output.status.success(), text)
}

#[test]
fn reconcile_replaces_a_dead_worker_and_reports_a_damaged_generation() {
    let cli = CliDrill::new("tenkai-worker-pool", TOKEN, &["TENKAI_WORKER_LIFECYCLE"]);
    cli.ok(&["init"]);
    let source = cli.root.join("source");
    fs::create_dir_all(&source).unwrap();
    let manifest = source.join("tenkai.toml");
    fs::write(
        &manifest,
        "[product]\nname = \"edge-workers\"\nversion = \"1.0.0\"\nkind = \"worker_pool\"\n\
         [worker_pool]\nintake = \"plane\"\nreplicas = 2\n",
    )
    .unwrap();
    cli.ok(&[
        "publish",
        manifest.to_str().unwrap(),
        "--allow-unsigned-development",
    ]);
    cli.ok(&["promote", "edge-workers@1.0.0", "stable"]);
    cli.ok(&["env", "add", "local"]);
    cli.ok(&["env", "subscribe", "local", "edge-workers=stable"]);
    let tick = || {
        run(
            &cli,
            &[
                "reconcile",
                "--once",
                "--allow-unapproved-development",
                "--development-reason",
                "worker pool test",
            ],
        )
    };
    let files = cli.root.join("workers/local/edge-workers");
    let pid = |worker: &str| fs::read_to_string(files.join(format!("{worker}.pid"))).unwrap();

    let (ok, text) = tick();
    assert!(ok, "{text}");
    let (dead, alive) = (pid("w1"), pid("w2"));
    assert!(
        Command::new("kill")
            .args(["-KILL", &dead])
            .status()
            .unwrap()
            .success()
    );

    let (ok, text) = tick();
    assert!(ok, "{text}");
    let replaced = pid("w1");
    assert_ne!(replaced, dead, "{text}");
    assert_eq!(pid("w2"), alive, "{text}");

    // Converged again: another tick starts nothing.
    let (ok, text) = tick();
    assert!(ok, "{text}");
    assert_eq!((pid("w1"), pid("w2")), (replaced.clone(), alive.clone()));

    let generation = files.join("w1.generation");
    fs::write(&generation, "").unwrap();
    let (_, text) = tick();
    assert!(text.contains("w1.generation"), "{text}");
    assert_eq!(fs::read_to_string(&generation).unwrap(), "");
    assert_eq!((pid("w1"), pid("w2")), (replaced, alive));
}
