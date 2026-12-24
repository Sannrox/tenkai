//! `env compatibility record --release` derives an observation that planning
//! accepts, on the embedded target and through a server (#1634).

use std::fs;

use tenkai::command_result::{CommandResultV1, REFUSAL_COMPATIBILITY};
use tenkai::environment::EnvironmentInspectReport;

#[allow(dead_code)]
mod common;
#[path = "common/remote.rs"]
mod remote;

const TOKEN: &str = "compatibility-record-management-token-0123456789";
const RECORD: [&str; 5] = ["env", "compatibility", "record", "local", "--release"];
const CHECK: [&str; 5] = ["env", "compatibility", "check", "local", "web@1.0.0"];
/// What only the operator knows about `local`.
const OBSERVED: [&str; 8] = [
    "--contract",
    "database=1.3.0",
    "--capability",
    "containers",
    "--schema-version",
    "3",
    "--migration",
    "stable",
];

const MANIFEST: &str = r#"[product]
name = "web"
version = "1.0.0"
[deploy]
install = "true"
[compatibility]
version = 2
max_evidence_age_ms = 60000
capabilities = ["containers"]
[compatibility.schema]
minimum = 2
maximum = 4
migration = "stable"
[compatibility.components.web.pin]
kind = "revision"
value = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[compatibility.components.web.requires]
database = "1.2.0"
queue = { minimum = "0.1.0", optional = true }
[compatibility.components.web.provides]
site = "1.0.0"
"#;

/// `local` subscribed to `web`, which declares a profile, and `plain`, which
/// is only published and declares none.
fn drill(name: &str) -> common::CliDrill {
    let cli = common::CliDrill::new(name, TOKEN, &["TENKAI_TARGET", "TENKAI_SERVER_URL"]);
    cli.ok(&["init"]);
    let plain = "[product]\nname = \"plain\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\n";
    for (product, manifest) in [("web", MANIFEST), ("plain", plain)] {
        let dir = cli.root.join(product);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tenkai.toml");
        fs::write(&path, manifest).unwrap();
        cli.ok(&[
            "publish",
            path.to_str().unwrap(),
            "--allow-unsigned-development",
        ]);
    }
    cli.ok(&["promote", "web@1.0.0", "stable"]);
    cli.ok(&["env", "subscribe", "local", "web=stable"]);
    cli
}

fn record<'a>(release: &'a str, observed: &[&'a str]) -> Vec<&'a str> {
    [&RECORD[..], &[release], observed].concat()
}

#[test]
fn embedded_record_derives_an_observation_planning_accepts() {
    let cli = drill("tenkai-compatibility-record");
    let plan = ["plan", "--env", "local"];
    let missing = cli.fail(&plan);
    assert!(
        missing.contains("no compatibility observation is recorded"),
        "{missing}"
    );

    let unstated = cli.fail(&record("web@1.0.0", &OBSERVED[..4]));
    assert!(unstated.contains("--schema-version"), "{unstated}");
    for contract in ["database=1.3", "data base=1.3.0"] {
        let malformed = cli.fail(&record("web@1.0.0", &["--contract", contract]));
        assert!(
            malformed.contains(&format!("'{contract}' for '--contract <NAME=VERSION>'")),
            "{malformed}"
        );
    }
    let plain = cli.fail(&record("plain@1.0.0", &[]));
    assert!(plain.contains("no compatibility profile"), "{plain}");

    cli.ok(&record("web@1.0.0", &OBSERVED));
    assert!(cli.ok(&plan).contains("none -> 1.0.0"));

    // A written observation that drops the optional requirement names the
    // component and the field, not just the component.
    let evidence = serde_json::json!({
        "version": 1,
        "environment": "local",
        "release_digest": tenkai::manifest::digest(MANIFEST),
        "observed_at_ms": tenkai::now_millis(),
        "components": { "web": {
            "pin": { "kind": "revision", "value": "a".repeat(40) },
            "requires": { "database": "1.2.0" },
            "provides": { "site": "1.0.0" },
        }},
        "contracts": { "database": "1.3.0" },
        "capabilities": ["containers"],
        "schema_version": 3,
        "migration": "stable",
    });
    let path = cli.root.join("observation.json");
    fs::write(&path, evidence.to_string()).unwrap();
    let written = [&RECORD[..4], &[path.to_str().unwrap()]].concat();
    // A statement next to a complete document would be dropped, so refuse it.
    for stated in OBSERVED.chunks(2) {
        let dropped = cli.fail(&[&written[..], stated].concat());
        assert!(dropped.contains("cannot be used with"), "{dropped}");
    }
    cli.ok(&written);
    let refused = cli.fail(&plan);
    assert!(
        refused.contains("component web differs from the signed manifest (requires)"),
        "{refused}"
    );
}

#[test]
fn remote_record_derives_an_observation_planning_accepts() {
    let cli = drill("tenkai-compatibility-record-remote");
    let remote = remote::Remote::start(&cli, TOKEN);
    assert!(remote.fail(&CHECK).contains("missing_evidence"));
    let generation = || {
        let report: EnvironmentInspectReport =
            serde_json::from_str(&cli.ok(&["env", "inspect", "local"])).unwrap();
        report.lease.generation.unwrap_or(0).to_string()
    };

    // The json-v1 refusal names the gate the same way on both targets.
    let plan = ["--output", "json-v1", "plan", "--env", "local"];
    let refusals = [
        cli.fail(&plan),
        remote.fail(&[&plan[..], &["--generation", &generation()]].concat()),
    ]
    .map(|text| {
        let result: CommandResultV1 = serde_json::from_str(text.trim()).unwrap();
        let error = result.error.unwrap();
        (
            error.code,
            result.retry,
            error.reason.expect("a named reason"),
        )
    });
    assert_eq!(refusals[0], refusals[1]);
    assert_eq!(refusals[0].2.code, REFUSAL_COMPATIBILITY);

    remote.ok(&record("web@1.0.0", &OBSERVED));
    remote.ok(&CHECK);
    remote.ok(&["plan", "--env", "local", "--generation", &generation()]);
}
