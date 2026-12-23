//! `adopt` and `env reconcile` against a product subscribed as two named
//! instances, on the embedded target and through a server (#1631).

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use tenkai::environment::EnvironmentInspectReport;

#[allow(dead_code)]
mod common;
#[path = "../../tenkai-server/tests/support/mod.rs"]
mod support;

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

/// A server on the drill's database and the remote command line for it.
struct Remote<'a> {
    cli: &'a common::CliDrill,
    url: String,
    _server: support::Spawned,
}

impl<'a> Remote<'a> {
    fn start(cli: &'a common::CliDrill) -> Self {
        let server = support::Spawned::spawn(
            Command::new(common::workspace_bin("tenkai-server"))
                .args(["--listen", "127.0.0.1:0", "--no-unix-socket"])
                .arg("--database")
                .arg(&cli.db)
                .env("TENKAI_MANAGEMENT_TOKEN", TOKEN)
                .env(
                    "TENKAI_EXECUTOR_GUARD",
                    common::workspace_bin("tenkai-executor-guard"),
                ),
        );
        let address = server
            .stdout_line(|line| line.starts_with("tenkai-server listening on "))
            .and_then(|line| line.split_whitespace().nth(3).map(str::to_owned))
            .expect("server reports its address");
        server.ready();
        Self {
            cli,
            url: format!("http://{address}"),
            _server: server,
        }
    }

    fn output(&self, args: &[&str]) -> (bool, String) {
        // Each fenced change advances the generation; read it from the
        // database the server shares with the embedded target.
        let generation = inspect(self.cli).lease.generation.unwrap_or(0).to_string();
        let output = Command::new(common::workspace_bin("tenkaictl"))
            .args(["--target", "remote", "--server-url", &self.url])
            .args(args)
            .args(["--generation", &generation])
            .env("TENKAI_MANAGEMENT_TOKEN", TOKEN)
            .env(
                "TENKAI_SYSTEM_CLIENT_CONFIG",
                self.cli.root.join("no-system-client.toml"),
            )
            .env("XDG_CONFIG_HOME", self.cli.root.join("config"))
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        (output.status.success(), String::from_utf8(text).unwrap())
    }

    fn ok(&self, args: &[&str]) -> String {
        let (success, text) = self.output(args);
        assert!(success, "{args:?}\n{text}");
        text
    }

    fn fail(&self, args: &[&str]) -> String {
        let (success, text) = self.output(args);
        assert!(!success, "{args:?}\n{text}");
        text
    }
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
    let other = cli.fail(&reconcile(&["api", "--instance", "web-a"]));
    assert!(other.contains("an instance of web, not api"), "{other}");
    cli.ok(&reconcile(&["web", "--instance", "web-a"]));
    assert_eq!(deployed(&cli), recorded(&["api", "web-b"]));
    cli.ok(&reconcile(&["web-a", "--deployed", "1.0.0"]));
    cli.ok(&reconcile(&["api"]));
    assert_eq!(deployed(&cli), recorded(&["web-a", "web-b"]));
}

#[test]
fn remote_adopt_and_reconcile_address_a_named_instance() {
    let cli = drill("tenkai-named-instance-remote");
    let remote = Remote::start(&cli);

    assert_ambiguous(&remote.fail(&["adopt", "local", "web@1.0.0"]));
    let planned = remote.ok(&["adopt", "local", "web@1.0.0", "--instance", "web-b"]);

    let reconcile = ["env", "reconcile", "local", "web", "--deployed", "1.0.0"];
    assert_ambiguous(&remote.fail(&reconcile));
    remote.ok(&[&reconcile[..], &["--instance", "web-a"]].concat());
    assert_eq!(deployed(&cli), recorded(&["web-a"]));

    drop(remote);
    let plan = common::plan_id_from(&planned);
    cli.ok(&[&["apply", &plan], &BYPASS[..]].concat());
    assert_eq!(deployed(&cli), recorded(&["web-a", "web-b"]));
}
