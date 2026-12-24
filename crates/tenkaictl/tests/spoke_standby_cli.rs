//! `tenkaictl spoke-standby promote` against a store restored from a real backup.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

#[allow(dead_code)]
mod common;

use common::CliDrill;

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

    let profile = cli.root.join("profile.toml");
    fs::write(
        &profile,
        "version = 1\nmembers = 2\nbackup_interval_ms = 300000\npromotion = \"manual\"\n",
    )
    .unwrap();
    let key = cli.root.join("promotion.seed");
    fs::write(&key, [9u8; 32]).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let restored = |name: &str| {
        let store = cli.root.join(name);
        tenkai_sqlite::restore(&backup, &store).unwrap();
        store
    };
    let (by_name, by_id) = (restored("by-name.db"), restored("by-id.db"));
    let locks = cli.root.join("locks");
    let promote = |store: &std::path::Path, environment: &str| {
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
    };

    let refused = promote(&by_name, "lcoal");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "{error}");
    assert!(
        error.contains("environment lcoal is not registered; registered: local"),
        "{error}"
    );

    // Epoch 1, right away: the refusal neither spent an epoch nor kept the lock.
    for (store, environment, epoch) in [(&by_name, "local", 1u64), (&by_id, "tenkai:env:local", 2)]
    {
        let promoted = promote(store, environment);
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
