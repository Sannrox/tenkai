//! `tenkaictl spoke-standby promote` against a store restored from a real backup.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Output;

#[allow(dead_code)]
mod common;

use common::CliDrill;

/// `spoke-standby promote` of `store`, with the profile and key of `cli`.
fn promote(cli: &CliDrill, store: &Path, environment: &str, locks: &Path) -> Output {
    let profile = cli.root.join("profile.toml");
    fs::write(
        &profile,
        "version = 1\nmembers = 2\nbackup_interval_ms = 300000\npromotion = \"manual\"\n",
    )
    .unwrap();
    let key = cli.root.join("promotion.seed");
    fs::write(&key, [9u8; 32]).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    cli.run(&[
        "spoke-standby",
        "promote",
        "--profile",
        profile.to_str().unwrap(),
        "--holder",
        "spoke-b",
        "--environment",
        environment,
        "--state",
        store.to_str().unwrap(),
        "--lease-dir",
        locks.to_str().unwrap(),
        "--signing-key",
        key.to_str().unwrap(),
    ])
}

/// #1694: `--environment` takes the registered name or the stored id. An
/// unknown name is refused before the shared lock is claimed, so the corrected
/// command works at once.
#[test]
fn promote_takes_the_environment_name_and_refuses_an_unknown_one_without_claiming() {
    let cli = CliDrill::new("tenkai-spoke-standby", "spoke-standby-cli-token", &[]);
    cli.ok(&["init"]);
    cli.ok(&["env", "add", "local"]);
    let backup = cli.root.join("backup.db");
    cli.ok(&["backup", backup.to_str().unwrap()]);

    let restored = |name: &str| {
        let store = cli.root.join(name);
        tenkai_sqlite::restore(&backup, &store).unwrap();
        store
    };
    let (by_name, by_id) = (restored("by-name.db"), restored("by-id.db"));
    let locks = cli.root.join("locks");
    let refused = promote(&cli, &by_name, "lcoal", &locks);
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "{error}");
    assert!(
        error.contains("environment lcoal is not registered; registered: local"),
        "{error}"
    );

    // Epoch 1, right away: the refusal neither spent an epoch nor kept the lock.
    for (store, environment, epoch) in [(&by_name, "local", 1u64), (&by_id, "tenkai:env:local", 2)]
    {
        let promoted = promote(&cli, store, environment, &locks);
        let error = String::from_utf8_lossy(&promoted.stderr);
        assert!(promoted.status.success(), "{environment}: {error}");
        let output = String::from_utf8_lossy(&promoted.stdout);
        let generation = format!("generation {} ", epoch << 32);
        assert!(output.contains(&generation), "{environment}: {output}");
        let lease = tenkai_sqlite::open_spoke(store)
            .unwrap()
            .0
            .current_lease("tenkai:env:local")
            .unwrap()
            .unwrap();
        assert_eq!(lease.generation, epoch << 32);
    }
}

/// One spoke host: its own store and the shared promotion folder.
struct Spoke {
    cli: CliDrill,
    locks: std::path::PathBuf,
}

impl Spoke {
    fn new(name: &str, locks: &Path) -> Self {
        Self {
            cli: CliDrill::new(
                &format!("tenkai-spoke-{name}"),
                "spoke-standby-cli-token",
                &[],
            ),
            locks: locks.into(),
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cli
            .command(args)
            .env("TENKAI_SPOKE_LEASE_DIR", &self.locks)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn promote(&self) {
        let promoted = promote(&self.cli, &self.cli.db, "local", &self.locks);
        assert!(promoted.status.success(), "{promoted:?}");
    }

    /// Release `version`, whose install appends its execution generation to
    /// `target`, and plan it.
    fn plan(&self, version: &str, target: &Path) -> String {
        let manifest = self.cli.root.join("source/tenkai.toml");
        fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        fs::write(
            &manifest,
            format!(
                "[product]\nname = \"app\"\nversion = \"{version}\"\n[deploy]\n\
                 install = 'echo {version} \"$TENKAI_FENCING_GENERATION\" >> \"{}\"'\n",
                target.display()
            ),
        )
        .unwrap();
        self.ok(&[
            "publish",
            manifest.to_str().unwrap(),
            "--allow-unsigned-development",
        ]);
        self.ok(&["promote", &format!("app@{version}"), "stable"]);
        self.ok(&["env", "subscribe", "local", "app=stable"]);
        common::plan_id_from(&self.ok(&["plan", "--env", "local"]))
    }

    fn apply(&self, plan: &str) -> Output {
        self.run(&[
            "apply",
            plan,
            "--allow-unapproved-development",
            "--development-reason",
            "spoke standby test",
        ])
    }

    fn refused(&self, plan: &str, reason: &str) {
        let output = self.apply(plan);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{output:?}");
        assert!(error.contains(reason), "{error}");
    }
}

/// #1693: of several copies of one spoke, only the one promoted last applies,
/// at a generation no other copy was given.
#[test]
fn only_the_last_promoted_copy_applies() {
    let shared = CliDrill::new("tenkai-spoke-shared", "spoke-standby-cli-token", &[]);
    let (locks, target) = (shared.root.join("locks"), shared.root.join("target.log"));
    let (a, b) = (Spoke::new("a", &locks), Spoke::new("b", &locks));
    let generations = || -> Vec<(String, u64)> {
        fs::read_to_string(&target)
            .unwrap()
            .lines()
            .map(|line| {
                let (version, generation) = line.split_once(' ').unwrap();
                (version.into(), generation.parse().unwrap())
            })
            .collect()
    };

    a.ok(&["init"]);
    // Shipped before the promotion, so no live writer lease delays the
    // promotion of the copy below.
    let backup = a.cli.root.join("backup.db");
    a.ok(&["backup", backup.to_str().unwrap()]);
    a.promote();
    let plan = a.plan("0.1.0", &target);
    assert!(a.apply(&plan).status.success());

    b.ok(&["restore", backup.to_str().unwrap()]);
    let b_plan = b.plan("0.1.1", &target);
    b.refused(&b_plan, "was never promoted");
    b.promote();
    assert!(b.apply(&b_plan).status.success());

    let a_plan = a.plan("0.1.2", &target);
    a.refused(&a_plan, "promoted at generation 4294967296");

    let applied = generations();
    assert_eq!(applied.len(), 2, "{applied:?}");
    assert_eq!((applied[0].0.as_str(), applied[0].1 >> 32), ("0.1.0", 1));
    assert_eq!((applied[1].0.as_str(), applied[1].1 >> 32), ("0.1.1", 2));

    // The folder is gone: even the promoted spoke stops.
    let b_plan = b.plan("0.1.3", &target);
    let away = shared.root.join("away");
    fs::rename(&locks, &away).unwrap();
    b.refused(&b_plan, "shared lease folder");
    assert!(!locks.exists(), "a missing folder is not created");
    fs::rename(&away, &locks).unwrap();
    assert!(b.apply(&b_plan).status.success());

    // A restore ends the promotion, even of the promoted store's own backup.
    let backup = b.cli.root.join("backup.db");
    b.ok(&["backup", backup.to_str().unwrap()]);
    b.ok(&["restore", backup.to_str().unwrap()]);
    let b_plan = b.plan("0.1.4", &target);
    b.refused(&b_plan, "was never promoted");
}
