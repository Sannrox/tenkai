//! `tenkaictl ship` puts one signed build on a channel (#1686).

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use base64::Engine as _;
use tenkai::signer::ContentSigner as _;

#[allow(dead_code)]
mod common;
#[path = "common/remote.rs"]
mod remote;

use common::CliDrill;

const TOKEN: &str = "ship-cli-management-token";

fn drill(name: &str) -> CliDrill {
    let cli = CliDrill::new(
        &format!("tenkai-ship-{name}"),
        TOKEN,
        &[
            "TENKAI_DEPLOY_PROFILE",
            "TENKAI_KEY_REVOCATIONS",
            "TENKAI_RELEASE_SIGNING_KEY",
            "TENKAI_RELEASE_TRUST_ROOTS",
        ],
    );
    cli.ok(&["init"]);
    cli
}

/// A manifest whose install records the version it was given and whose health
/// probe rejects the version named in `<root>/bad`. Also creates the release
/// key and its trust roots.
fn manifest(cli: &CliDrill) -> PathBuf {
    let source = cli.root.join("source");
    fs::create_dir_all(&source).unwrap();
    let manifest = source.join("tenkai.toml");
    let root = cli.root.display();
    fs::write(
        &manifest,
        format!(
            "[product]\nname = \"app\"\nversion = \"0.1.0\"\n\
             [deploy]\n\
             install = 'printf %s \"$TENKAI_VERSION\" > \"{root}/live\"'\n\
             health = 'test \"$TENKAI_VERSION\" != \"$(cat \"{root}/bad\")\"'\n"
        ),
    )
    .unwrap();
    fs::write(cli.root.join("bad"), "none").unwrap();
    cli.sign_release(&manifest, &cli.root.join("unused.signature.json"));
    manifest
}

fn release_key(cli: &CliDrill) -> PathBuf {
    cli.keys.join("release.ed25519")
}

fn ship_args<'a>(manifest: &'a Path, key: &'a Path, trust: &'a Path) -> Vec<&'a str> {
    vec![
        "ship",
        manifest.to_str().unwrap(),
        "--channel",
        "nightly",
        "--signing-key",
        key.to_str().unwrap(),
        "--trust-roots",
        trust.to_str().unwrap(),
    ]
}

/// The version in `published app@<version> (...)`.
fn shipped(output: &str) -> String {
    output
        .lines()
        .find_map(|line| line.strip_prefix("published app@"))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no published release in:\n{output}"))
        .to_string()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "git {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

/// Let `staging` approve its own plans with a key scoped to it.
fn approve_automatically(cli: &CliDrill) {
    let seed = cli.keys.join("approval.ed25519");
    let key = tenkai::signer::open_key("test", &seed).unwrap();
    fs::write(
        &cli.approval_trust,
        format!(
            "version = 1\n[[signers]]\nkey_id = \"{}\"\nidentity = \"staging-auto\"\n\
             public_key = \"{}\"\nenvironments = [\"staging\"]\nproviders = [\"builtin-auto\"]\n",
            key.key_id(),
            base64::engine::general_purpose::STANDARD.encode(key.public_key()),
        ),
    )
    .unwrap();
    let policy = cli.root.join("policy.toml");
    fs::write(
        &policy,
        format!(
            "version = 1\nmode = \"auto\"\nttl_ms = 3600000\nauto_signer_key = \"{}\"\n",
            seed.display()
        ),
    )
    .unwrap();
    cli.ok(&["env", "add", "staging"]);
    cli.ok(&[
        "env",
        "approval-policy",
        "set",
        "staging",
        policy.to_str().unwrap(),
    ]);
}

fn reconcile(cli: &CliDrill) -> (bool, String) {
    let output = cli
        .command(&["reconcile", "--once"])
        .env("TENKAI_PLAN_APPROVAL_DIR", &cli.approvals)
        .env("TENKAI_PLAN_APPROVAL_TRUST_ROOTS", &cli.approval_trust)
        .output()
        .unwrap();
    let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
    (output.status.success(), text)
}

#[test]
fn unattended_builds_converge_and_a_failed_one_restores_its_predecessor() {
    let cli = drill("nightly");
    let manifest = manifest(&cli);
    let source = manifest.parent().unwrap();
    git(source, &["init", "-q"]);
    git(
        source,
        &[
            "remote",
            "add",
            "origin",
            "git@git.example.com:team/app.git",
        ],
    );
    git(source, &["add", "."]);
    git(source, &["commit", "-qm", "app"]);
    approve_automatically(&cli);
    let checked_in = fs::read(&manifest).unwrap();
    let key = release_key(&cli);
    let args = ship_args(&manifest, &key, &cli.release_trust);
    let live = || fs::read_to_string(cli.root.join("live")).unwrap();

    let first = shipped(&cli.ok(&args));
    cli.ok(&["env", "subscribe", "staging", "app=nightly"]);
    let (ok, text) = reconcile(&cli);
    assert!(ok, "{text}");
    assert_eq!(live(), first);
    let evidence = cli.ok(&["release", "inspect", &format!("app@{first}")]);
    assert!(evidence.contains(&git(source, &["rev-parse", "HEAD"])));
    assert!(evidence.contains("ssh://git.example.com/team/app.git"));

    // Stamps have one-second resolution.
    std::thread::sleep(Duration::from_millis(1100));
    let second = shipped(&cli.ok(&args));
    assert_ne!(second, first);
    let (ok, text) = reconcile(&cli);
    assert!(ok, "{text}");
    assert_eq!(live(), second);
    assert_eq!(fs::read(&manifest).unwrap(), checked_in);

    // The checked-in version's next patch still upgrades a stamped build.
    let broken = shipped(&cli.ok(&[&args[..], &["--version", "0.1.1"]].concat()));
    assert_eq!(broken, "0.1.1");
    fs::write(cli.root.join("bad"), &broken).unwrap();
    let (ok, text) = reconcile(&cli);
    assert!(!ok, "{text}");
    assert_eq!(live(), second, "{text}");
}

#[test]
fn a_refused_ship_publishes_nothing() {
    let cli = drill("refused");
    let manifest = manifest(&cli);
    let key = release_key(&cli);
    let seed = |name: &str, mode| {
        let path = cli.root.join(name);
        fs::write(&path, [7_u8; 32]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    };
    let untrusted = seed("untrusted.ed25519", 0o600);
    let absent = cli.root.join("absent.ed25519");
    let production = cli.root.join("production.toml");
    fs::write(
        &production,
        "version = 1\nclass = \"production\"\n[key_provider]\nkind = \"pkcs11\"\n",
    )
    .unwrap();
    let fixed = [
        "--version",
        "1.0.0",
        "--source-uri",
        "https://git.example.com/team/app",
        "--revision",
        "abc",
    ];
    let profile = ["--deploy-profile", production.to_str().unwrap()];
    for (key, extra, reason) in [
        (&absent, &[][..], "absent.ed25519"),
        (
            &untrusted,
            &[][..],
            "not accepted by the release trust roots",
        ),
        (&key, &profile[..], "ship --signing-key names a seed file"),
    ] {
        let args = ship_args(&manifest, key, &cli.release_trust);
        let refused = cli.fail(&[&args[..], &fixed, extra].concat());
        assert!(refused.contains(reason), "{refused}");
        cli.fail(&["release", "inspect", "app@1.0.0"]);
    }
    let mut args = ship_args(&manifest, &key, &cli.release_trust);
    args[3] = "not a channel";
    cli.fail(&[&args[..], &fixed].concat());
    cli.fail(&["release", "inspect", "app@1.0.0"]);
    args[3] = "nightly";
    cli.ok(&[&args[..], &fixed].concat());
    cli.ok(&["release", "inspect", "app@1.0.0"]);
}

#[test]
fn a_remote_ship_moves_the_channel_on_the_server() {
    let cli = drill("remote");
    let manifest = manifest(&cli);
    let key = release_key(&cli);
    let server = remote::Remote::start_with(
        &cli,
        TOKEN,
        &[("TENKAI_RELEASE_TRUST_ROOTS", cli.release_trust.as_path())],
    );
    let mut args = ship_args(&manifest, &key, &cli.release_trust);
    args.extend(["--source-uri", "https://git.example.com/team/app"]);
    args.extend(["--revision", "abc"]);
    let version = shipped(&server.ok(&args));
    cli.ok(&["env", "add", "staging"]);
    cli.ok(&["env", "subscribe", "staging", "app=nightly"]);
    let plan = cli.ok(&["plan", "--env", "staging"]);
    assert!(plan.contains(&version), "{plan}");
}
