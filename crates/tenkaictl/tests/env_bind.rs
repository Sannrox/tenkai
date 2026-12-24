//! Drive `tenkaictl env bind` / `env unbind` against two providers of one contract.

use std::collections::BTreeMap;
use std::fs;

use tenkai::software_compatibility::{
    CompatibilityEvidence, ComponentObservation, ComponentPin, MigrationState,
};

#[allow(dead_code)]
mod common;

const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct BindDrill {
    cli: common::CliDrill,
}

impl BindDrill {
    /// `name` is unique per test: drills started in the same millisecond
    /// would otherwise share a directory.
    fn new(name: &str) -> Self {
        Self {
            cli: common::CliDrill::new(name, "env-bind-token", &[]),
        }
    }

    fn write_release(&self, product: &str, extra: &str) -> String {
        let dir = self.cli.root.join(product);
        fs::create_dir_all(&dir).unwrap();
        let raw = format!(
            "[product]\nname = \"{product}\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\n[compatibility]\nversion = 1\nmax_evidence_age_ms = 60000\n[compatibility.components.{product}.pin]\nkind = \"revision\"\nvalue = \"{PIN}\"\n{extra}"
        );
        fs::write(dir.join("tenkai.toml"), &raw).unwrap();
        raw
    }

    fn publish(&self, product: &str) {
        let manifest = self.cli.root.join(product).join("tenkai.toml");
        self.cli.ok(&[
            "publish",
            manifest.to_str().unwrap(),
            "--allow-unsigned-development",
        ]);
        self.cli
            .ok(&["promote", &format!("{product}@1.0.0"), "stable"]);
    }

    fn record_evidence(
        &self,
        product: &str,
        raw: &str,
        requires: BTreeMap<String, String>,
        provides: BTreeMap<String, String>,
    ) {
        let evidence = CompatibilityEvidence {
            version: 1,
            release_digest: tenkai::manifest::digest(raw),
            environment: "local".into(),
            observed_at_ms: tenkai::now_millis() - 1_000,
            components: BTreeMap::from([(
                product.into(),
                ComponentObservation {
                    pin: ComponentPin::Revision(PIN.into()),
                    requires,
                    provides,
                },
            )]),
            contracts: BTreeMap::new(),
            capabilities: Vec::new(),
            schema_version: None,
            migration: MigrationState::Stable,
        };
        let path = self.cli.root.join(format!("{product}-evidence.json"));
        fs::write(&path, serde_json::to_vec(&evidence).unwrap()).unwrap();
        self.cli.ok(&[
            "env",
            "compatibility",
            "record",
            "local",
            path.to_str().unwrap(),
        ]);
    }
}

fn run_sequence(drill: &BindDrill) {
    let app = drill.write_release(
        "app",
        "[compatibility.components.app.requires]\ndatabase = \"1.0.0\"\n",
    );
    let db_a = drill.write_release(
        "db-a",
        "[compatibility.components.db-a.provides]\ndatabase = \"1.0.0\"\n",
    );
    let db_b = drill.write_release(
        "db-b",
        "[compatibility.components.db-b.provides]\ndatabase = \"1.1.0\"\n",
    );
    drill.cli.ok(&["init"]);
    drill.cli.ok(&["env", "add", "local"]);
    for product in ["app", "db-a", "db-b"] {
        drill.publish(product);
        drill
            .cli
            .ok(&["env", "subscribe", "local", &format!("{product}=stable")]);
    }
    drill.record_evidence(
        "app",
        &app,
        BTreeMap::from([("database".into(), "1.0.0".into())]),
        BTreeMap::new(),
    );
    drill.record_evidence(
        "db-a",
        &db_a,
        BTreeMap::new(),
        BTreeMap::from([("database".into(), "1.0.0".into())]),
    );
    drill.record_evidence(
        "db-b",
        &db_b,
        BTreeMap::new(),
        BTreeMap::from([("database".into(), "1.1.0".into())]),
    );
    drill
        .cli
        .ok(&["env", "reconcile", "local", "db-a", "--deployed", "1.0.0"]);
    drill
        .cli
        .ok(&["env", "reconcile", "local", "db-b", "--deployed", "1.0.0"]);

    let unbound = drill.cli.fail(&["plan", "--env", "local"]);
    let refusal = "software compatibility blocked for app@1.0.0: \
                   contract database has more than one provider (db-a, db-b)";
    assert!(unbound.contains(refusal), "{unbound}");

    let deps = drill.cli.ok(&["env", "dependencies", "local"]);
    assert!(
        deps.contains("database >= 1.0.0  ambiguous (db-a, db-b)"),
        "{deps}"
    );

    let missing = drill
        .cli
        .fail(&["env", "bind", "local", "app", "database=missing"]);
    assert!(
        missing.contains("missing does not provide a satisfying version of database for app"),
        "{missing}"
    );

    let bound = drill
        .cli
        .ok(&["env", "bind", "local", "app", "database=db-a"]);
    assert!(bound.contains("bound local app database=db-a"), "{bound}");
    // The binding names db-a, not the other provider of the contract.
    let deps = drill.cli.ok(&["env", "dependencies", "local"]);
    assert!(deps.contains("database >= 1.0.0  db-a@1.0.0"), "{deps}");
    assert!(!deps.contains("ambiguous"), "{deps}");

    let planned = drill.cli.ok(&["plan", "--env", "local"]);
    assert!(planned.contains("plan id:"), "{planned}");
    assert!(planned.contains("install   app"), "{planned}");

    // Before app is installed, unbinding succeeds and the ambiguity is back.
    let unbound_ok = drill.cli.ok(&["env", "unbind", "local", "app", "database"]);
    assert!(
        unbound_ok.contains("unbound local app database"),
        "{unbound_ok}"
    );
    let ambiguous = drill.cli.fail(&["plan", "--env", "local"]);
    assert!(ambiguous.contains(refusal), "{ambiguous}");
    drill
        .cli
        .ok(&["env", "bind", "local", "app", "database=db-a"]);

    drill
        .cli
        .ok(&["env", "reconcile", "local", "app", "--deployed", "1.0.0"]);
    let unbind = drill
        .cli
        .fail(&["env", "unbind", "local", "app", "database"]);
    assert!(
        unbind.contains("unbind refused: installed dependent app requires database"),
        "{unbind}"
    );
}

#[test]
fn tenkaictl_env_bind_selects_one_of_several_providers() {
    run_sequence(&BindDrill::new("tenkai-env-bind"));
}

/// An unbound second provider holds only the dependent: `plan` still changes
/// the other products, and refuses once it would change the dependent (#1678).
#[test]
fn an_ambiguous_deployed_dependent_does_not_block_other_products() {
    let drill = BindDrill::new("tenkai-env-bind-deployed");
    let contract = |version: &str| BTreeMap::from([("database".to_string(), version.to_string())]);
    let releases = [
        ("db-a", "provides", BTreeMap::new(), contract("1.0.0")),
        ("app", "requires", contract("1.0.0"), BTreeMap::new()),
        ("db-b", "provides", BTreeMap::new(), contract("1.0.0")),
    ];
    let mut manifests = BTreeMap::new();
    drill.cli.ok(&["init"]);
    for (product, table, requires, provides) in &releases {
        let raw = drill.write_release(
            product,
            &format!("[compatibility.components.{product}.{table}]\ndatabase = \"1.0.0\"\n"),
        );
        drill.publish(product);
        drill.record_evidence(product, &raw, requires.clone(), provides.clone());
        drill
            .cli
            .ok(&["env", "subscribe", "local", &format!("{product}=stable")]);
        drill
            .cli
            .ok(&["env", "reconcile", "local", product, "--deployed", "1.0.0"]);
        manifests.insert(*product, raw);
    }
    // Promote 1.1.0 of a product, with an observation planning accepts.
    let upgrade = |product: &str| {
        let raw = manifests[product].replacen("version = \"1.0.0\"", "version = \"1.1.0\"", 1);
        let path = drill.cli.root.join(product).join("tenkai.toml");
        fs::write(&path, &raw).unwrap();
        drill.cli.ok(&[
            "publish",
            path.to_str().unwrap(),
            "--allow-unsigned-development",
        ]);
        let (_, _, requires, provides) = releases.iter().find(|r| r.0 == product).unwrap();
        drill.record_evidence(product, &raw, requires.clone(), provides.clone());
        drill
            .cli
            .ok(&["promote", &format!("{product}@1.1.0"), "stable"]);
    };

    drill.cli.ok(&["plan", "--env", "local"]);
    upgrade("db-a");
    let planned = drill.cli.ok(&["plan", "--env", "local"]);
    assert!(planned.contains("upgrade   db-a"), "{planned}");
    assert!(!planned.contains(" app "), "{planned}");
    drill.cli.ok(&[
        "apply",
        &common::plan_id_from(&planned),
        "--allow-unapproved-development",
        "--development-reason",
        "ambiguous dependent test",
    ]);
    let status = drill.cli.ok(&["status", "--env", "local"]);
    let row = status.lines().find(|line| line.starts_with("db-a "));
    assert!(row.is_some_and(|row| row.contains("1.1.0")), "{status}");

    upgrade("app");
    let refused = drill.cli.fail(&["plan", "--env", "local"]);
    assert!(
        refused.contains("contract database has more than one provider (db-a, db-b)")
            && refused.contains("tenkaictl env bind"),
        "{refused}"
    );
}

/// #1316: embedded environment mutations take the same management actor as
/// the server, so with no management credential they are refused and change
/// nothing.
#[test]
fn embedded_environment_mutations_require_a_management_actor() {
    let admin = common::CliDrill::new("tenkai-embedded-actor", "embedded-actor-token", &[]);
    admin.ok(&["init"]);
    admin.ok(&["env", "add", "local"]);
    for args in [
        &["env", "retire", "local", "--reason", "gone"][..],
        &["env", "subscribe", "local", "app=stable"],
        &["env", "unsubscribe", "local", "app"],
        &["env", "labels", "set", "local", "tier=canary"],
        &["env", "labels", "clear", "local", "tier"],
    ] {
        let output = admin
            .command(args)
            .env_remove("TENKAI_MANAGEMENT_TOKEN")
            .output()
            .unwrap();
        let refusal = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success()
                && refusal.contains("TENKAI_MANAGEMENT_TOKEN or TENKAI_JWT_ASSERTION is required"),
            "{args:?}: {refusal}"
        );
    }
    assert!(
        admin
            .ok(&["env", "labels", "list", "local"])
            .contains("no labels")
    );
    admin.ok(&["env", "retire", "local", "--reason", "gone"]);
}
