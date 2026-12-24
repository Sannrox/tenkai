//! `adopt` and `env reconcile` against a product subscribed as two named
//! instances, on the embedded target and through a server (#1631).

use std::collections::BTreeMap;
use std::fs;

use tenkai::environment::EnvironmentInspectReport;

#[allow(dead_code)]
mod common;
#[path = "common/remote.rs"]
mod remote;

const TOKEN: &str = "named-instance-management-token-0123456789";

/// `local` with `web` 1.0.0 subscribed as `web-a` and `web-b`, and `api`
/// 1.0.0 as its own default instance.
fn drill(name: &str) -> common::CliDrill {
    let cli = common::CliDrill::new(name, TOKEN, &["TENKAI_TARGET", "TENKAI_SERVER_URL"]);
    cli.ok(&["init"]);
    for product in ["web", "api"] {
        let dir = cli.root.join(product);
        fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join("tenkai.toml");
        fs::write(
            &manifest,
            format!(
                "[product]\nname = \"{product}\"\nversion = \"1.0.0\"\n[deploy]\ninstances = \"many\"\ninstall = \"true\"\n"
            ),
        )
        .unwrap();
        cli.ok(&[
            "publish",
            manifest.to_str().unwrap(),
            "--allow-unsigned-development",
        ]);
        cli.ok(&["promote", &format!("{product}@1.0.0"), "stable"]);
    }
    for instance in ["web-a", "web-b"] {
        cli.ok(&[
            "env",
            "subscribe",
            "local",
            "web=stable",
            "--instance",
            instance,
        ]);
    }
    cli.ok(&["env", "subscribe", "local", "api=stable"]);
    cli
}

fn inspect(cli: &common::CliDrill) -> EnvironmentInspectReport {
    serde_json::from_str(&cli.ok(&["env", "inspect", "local"])).unwrap()
}

/// The recorded version by instance.
fn deployed(cli: &common::CliDrill) -> BTreeMap<String, String> {
    inspect(cli)
        .subscriptions
        .into_iter()
        .filter_map(|row| Some((row.instance, row.deployed?)))
        .collect()
}

fn recorded(instances: &[&str]) -> BTreeMap<String, String> {
    instances
        .iter()
        .map(|instance| (instance.to_string(), "1.0.0".to_string()))
        .collect()
}

fn assert_ambiguous(refused: &str) {
    assert!(
        refused.contains("web-a, web-b") && refused.contains("--instance"),
        "{refused}"
    );
}

const BYPASS: [&str; 3] = [
    "--allow-unapproved-development",
    "--development-reason",
    "named instance test",
];

/// `args` with the current generation: each fenced change advances it, so
/// read it from the database both targets share.
fn fenced(cli: &common::CliDrill, args: &[&str]) -> Vec<String> {
    let generation = inspect(cli).lease.generation.unwrap_or(0).to_string();
    let args = [args, &["--generation", &generation]].concat();
    args.into_iter().map(str::to_owned).collect()
}

#[test]
fn embedded_adopt_and_reconcile_address_a_named_instance() {
    let cli = drill("tenkai-named-instance-embedded");
    let adopt = |args: &[&'static str]| [&["adopt", "local"], args, &BYPASS].concat();

    assert_ambiguous(&cli.fail(&adopt(&["web@1.0.0"])));
    assert_eq!(deployed(&cli), recorded(&[]));
    cli.ok(&adopt(&["web@1.0.0", "--instance", "web-b"]));
    assert_eq!(deployed(&cli), recorded(&["web-b"]));
    // The instance name inside the release stays accepted.
    cli.ok(&adopt(&["web-a@1.0.0"]));
    assert_eq!(deployed(&cli), recorded(&["web-a", "web-b"]));
    cli.ok(&adopt(&["api@1.0.0"]));
    assert_eq!(deployed(&cli), recorded(&["api", "web-a", "web-b"]));

    // Clearing and recording again: by flag, by instance name, and by the
    // name of a product with one instance.
    let reconcile = |args: &[&'static str]| [&["env", "reconcile", "local"], args].concat();
    assert_ambiguous(&cli.fail(&reconcile(&["web"])));
    let unknown = cli.fail(&reconcile(&["web", "--instance", "web-c"]));
    assert!(unknown.contains("no instance web-c"), "{unknown}");
    let mistyped = cli.fail(&reconcile(&["web-c"]));
    assert!(mistyped.contains("no deployment of web-c"), "{mistyped}");
    let mistyped = cli.fail(&reconcile(&["web-c", "--deployed", "1.0.0"]));
    assert!(mistyped.contains("no instance web-c"), "{mistyped}");
    let other = cli.fail(&reconcile(&["api", "--instance", "web-a"]));
    assert!(other.contains("an instance of web, not api"), "{other}");
    cli.ok(&reconcile(&["web", "--instance", "web-a"]));
    assert_eq!(deployed(&cli), recorded(&["api", "web-b"]));
    cli.ok(&reconcile(&["web-a", "--deployed", "1.0.0"]));
    let cleared = cli.ok(&reconcile(&["api"]));
    assert!(
        cleared.contains("cleared recorded deployment of api"),
        "{cleared}"
    );
    let nothing = cli.ok(&reconcile(&["api"]));
    assert!(nothing.contains("to clear"), "{nothing}");
    assert_eq!(deployed(&cli), recorded(&["web-a", "web-b"]));
}

#[test]
fn remote_adopt_and_reconcile_address_a_named_instance() {
    let cli = drill("tenkai-named-instance-remote");
    let remote = remote::Remote::start(&cli, TOKEN);

    assert_ambiguous(&remote.fail(&fenced(&cli, &["adopt", "local", "web@1.0.0"])));
    let planned = remote.ok(&fenced(
        &cli,
        &["adopt", "local", "web@1.0.0", "--instance", "web-b"],
    ));

    let reconcile = ["env", "reconcile", "local", "web", "--deployed", "1.0.0"];
    assert_ambiguous(&remote.fail(&fenced(&cli, &reconcile)));
    remote.ok(&fenced(
        &cli,
        &[&reconcile[..], &["--instance", "web-a"]].concat(),
    ));
    assert_eq!(deployed(&cli), recorded(&["web-a"]));

    // A line about a named instance names it (#1644).
    let plan = common::plan_id_from(&planned);
    let shown = cli.ok(&["plan", "show", &plan]);
    assert!(shown.contains(" web/web-b "), "{shown}");
    assert_eq!(remote.ok(&["plan", "show", &plan]), shown);
    cli.ok(&["product", "owner", "set", "api", "oncall"]);
    let status = cli.ok(&["status", "--env", "local"]);
    for label in ["web/web-a ", "web/web-b ", "api "] {
        assert!(
            status.lines().any(|line| line.starts_with(label)),
            "{status}"
        );
    }
    assert_eq!(remote.ok(&["status", "--env", "local"]), status);

    drop(remote);
    let applied = cli.ok(&[&["apply", &plan], &BYPASS[..]].concat());
    assert!(
        applied
            .lines()
            .any(|line| line.starts_with("  ok        web/web-b ")),
        "{applied}"
    );
    assert_eq!(deployed(&cli), recorded(&["web-a", "web-b"]));

    // A recall that removes the release elsewhere is still a warning here.
    cli.ok(&["env", "add", "other"]);
    cli.ok(&["release", "recall", "web@1.0.0", "--env", "other"]);
    let status = cli.ok(&["status", "--env", "local"]);
    assert_eq!(
        status.matches("  recalled, removal not in scope").count(),
        2,
        "{status}"
    );
}

/// A failed install that was cleaned up leaves no deployment and no health,
/// so `status` prints why it is missing (#1679).
#[test]
fn status_explains_a_failed_install_that_was_cleaned_up() {
    let cli = drill("tenkai-failed-install-status");
    let dir = cli.root.join("broken");
    fs::create_dir_all(&dir).unwrap();
    let manifest = dir.join("tenkai.toml");
    fs::write(
        &manifest,
        "[product]\nname = \"broken\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"exit 7\"\nuninstall = \"true\"\n",
    )
    .unwrap();
    cli.ok(&[
        "publish",
        manifest.to_str().unwrap(),
        "--allow-unsigned-development",
    ]);
    cli.ok(&["promote", "broken@1.0.0", "stable"]);
    cli.ok(&["env", "subscribe", "local", "broken=stable"]);

    const HELD: &str = "automatic retry held; create and approve an explicit plan to retry";
    let untried = cli.ok(&["status", "--env", "local"]);
    assert!(!untried.contains(HELD), "{untried}");

    let plan = common::plan_id_from(&cli.ok(&["plan", "--env", "local"]));
    cli.fail(&[&["apply", &plan], &BYPASS[..]].concat());

    let status = cli.ok(&["status", "--env", "local"]);
    let lines: Vec<_> = status.lines().collect();
    let row = lines
        .iter()
        .position(|line| line.starts_with("broken "))
        .unwrap_or_else(|| panic!("{status}"));
    assert!(lines[row].contains("missing"), "{status}");
    assert!(
        lines[row + 1].starts_with("  target failed") && lines[row + 1].ends_with(HELD),
        "{status}"
    );
    // No other product claims a failure of its own.
    assert_eq!(status.matches(HELD).count(), 1, "{status}");

    let remote = remote::Remote::start(&cli, TOKEN);
    assert_eq!(remote.ok(&["status", "--env", "local"]), status);
}
