//! `tenkaictl ship` puts one signed build on a channel (#1686).

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use tenkai::plan_approval::{TrustRootKind, TrustRoots};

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

/// One tick of a host whose plan-approval roots are at `trust`.
fn reconcile(cli: &CliDrill, trust: &Path) -> (bool, String) {
    let output = cli
        .command(&["reconcile", "--once"])
        .env("TENKAI_PLAN_APPROVAL_DIR", &cli.approvals)
        .env("TENKAI_PLAN_APPROVAL_TRUST_ROOTS", trust)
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
    cli.ok(&["env", "add", "staging", "--auto-approve"]);
    let trust = cli.root.join("plan-approval-trust.toml");
    let checked_in = fs::read(&manifest).unwrap();
    let key = release_key(&cli);
    let args = ship_args(&manifest, &key, &cli.release_trust);
    let live = || fs::read_to_string(cli.root.join("live")).unwrap();

    let first = shipped(&cli.ok(&args));
    cli.ok(&["env", "subscribe", "staging", "app=nightly"]);
    let (ok, text) = reconcile(&cli, &trust);
    assert!(ok, "{text}");
    assert_eq!(live(), first);
    let evidence = cli.ok(&["release", "inspect", &format!("app@{first}")]);
    assert!(evidence.contains(&git(source, &["rev-parse", "HEAD"])));
    assert!(evidence.contains("ssh://git.example.com/team/app.git"));

    // Stamps have one-second resolution.
    std::thread::sleep(Duration::from_millis(1100));
    let second = shipped(&cli.ok(&args));
    assert_ne!(second, first);
    let (ok, text) = reconcile(&cli, &trust);
    assert!(ok, "{text}");
    assert_eq!(live(), second);
    assert_eq!(fs::read(&manifest).unwrap(), checked_in);

    // The checked-in version's next patch still upgrades a stamped build.
    let broken = shipped(&cli.ok(&[&args[..], &["--version", "0.1.1"]].concat()));
    assert_eq!(broken, "0.1.1");
    fs::write(cli.root.join("bad"), &broken).unwrap();
    let (ok, text) = reconcile(&cli, &trust);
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

/// #1707: a server without the promotion schema refuses the shipment before it
/// publishes, instead of leaving a release on no channel.
#[test]
fn a_remote_ship_to_an_uninitialised_server_publishes_nothing() {
    let cli = CliDrill::new("tenkai-ship-uninitialised", TOKEN, &[]);
    let manifest = manifest(&cli);
    let key = release_key(&cli);
    let server = remote::Remote::start_with(
        &cli,
        TOKEN,
        &[("TENKAI_RELEASE_TRUST_ROOTS", cli.release_trust.as_path())],
    );
    let mut args = ship_args(&manifest, &key, &cli.release_trust);
    args.extend(["--source-uri", "https://git.example.com/team/app"]);
    args.extend(["--revision", "abc", "--version", "1.0.0"]);
    let refused = server.fail(&args);
    assert!(refused.contains("run `tenkaictl init`"), "{refused}");

    // The same version can still ship, so the refusal published nothing.
    cli.ok(&["init"]);
    assert_eq!(shipped(&server.ok(&args)), "1.0.0");
}

/// #1743: the embedded host refuses the same way as the server.
#[test]
fn an_embedded_ship_to_an_uninitialised_store_publishes_nothing() {
    let cli = CliDrill::new("tenkai-ship-embedded-uninitialised", TOKEN, &[]);
    let manifest = manifest(&cli);
    let key = release_key(&cli);
    let mut args = ship_args(&manifest, &key, &cli.release_trust);
    args.extend(["--source-uri", "https://git.example.com/team/app"]);
    args.extend(["--revision", "abc", "--version", "1.0.0"]);
    let refused = cli.fail(&args);
    assert!(refused.contains("run `tenkaictl init`"), "{refused}");

    // The same version can still ship, so the refusal published nothing.
    cli.ok(&["init"]);
    assert_eq!(shipped(&cli.ok(&args)), "1.0.0");
}

/// #1709: only a version that is in the catalog can be finished with `promote`.
#[test]
fn a_refused_publication_names_promote_only_for_a_published_version() {
    let cli = drill("promote-hint");
    let plain = manifest(&cli);
    let digest = format!("sha256:{}", "ab".repeat(32));
    let missing = plain.with_file_name("missing.toml");
    fs::write(
        &missing,
        format!(
            "{}[[artifacts]]\nregistry = \"registry.example.com\"\nrepository = \"edge/app\"\n\
             digest = \"{digest}\"\nmedia_type = \"application/vnd.oci.image.manifest.v1+json\"\n",
            fs::read_to_string(&plain).unwrap()
        ),
    )
    .unwrap();
    let store = cli.root.join("empty-store");
    fs::create_dir_all(&store).unwrap();
    let key = release_key(&cli);
    let server = remote::Remote::start_with(
        &cli,
        TOKEN,
        &[
            ("TENKAI_RELEASE_TRUST_ROOTS", cli.release_trust.as_path()),
            ("TENKAI_OCI_STORE", store.as_path()),
        ],
    );
    let embedded = |args: &[&str]| {
        let output = cli
            .command(args)
            .env("TENKAI_OCI_STORE", &store)
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        (output.status.success(), String::from_utf8(text).unwrap())
    };
    let remote = |args: &[&str]| server.output(args);
    type Ship<'a> = &'a dyn Fn(&[&str]) -> (bool, String);
    for (version, ship) in [("1.0.0", &embedded as Ship), ("2.0.0", &remote)] {
        let args = |manifest| {
            let mut args = ship_args(manifest, &key, &cli.release_trust);
            args.extend(["--source-uri", "https://git.example.com/team/app"]);
            args.extend(["--revision", "abc", "--version", version]);
            args
        };
        let (shipped, refused) = ship(&args(&missing));
        assert!(!shipped && refused.contains(&digest), "{refused}");
        assert!(!refused.contains("promote"), "{refused}");

        let (shipped, output) = ship(&args(&plain));
        assert!(shipped, "{output}");
        let (shipped, repeated) = ship(&args(&plain));
        let promote = format!("tenkaictl promote app@{version} nightly");
        assert!(!shipped && repeated.contains(&promote), "{repeated}");
    }
}

/// A publication whose answer is lost may have happened, so `promote` stays
/// on offer.
#[test]
fn a_ship_that_loses_its_connection_still_names_promote() {
    let cli = drill("lost-response");
    let manifest = manifest(&cli);
    let key = release_key(&cli);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            // Read the request before hanging up, so it counts as sent.
            let _ = std::io::Read::read(&mut stream.unwrap(), &mut [0; 1024]);
        }
    });
    let mut args = ship_args(&manifest, &key, &cli.release_trust);
    args.extend(["--source-uri", "https://git.example.com/team/app"]);
    args.extend(["--revision", "abc", "--version", "1.0.0"]);
    let (shipped, output) = remote::remote_output(&cli, TOKEN, &url, &args);
    assert!(!shipped, "{output}");
    assert!(
        output.contains("tenkaictl promote app@1.0.0 nightly"),
        "{output}"
    );
}

/// `env add staging --auto-approve` on a host whose roots are already set.
fn auto_approve(cli: &CliDrill, extra: &[&str]) -> (bool, String) {
    let output = cli
        .command(&[&["env", "add", "staging", "--auto-approve"], extra].concat())
        .env("TENKAI_PLAN_APPROVAL_TRUST_ROOTS", &cli.approval_trust)
        .output()
        .unwrap();
    let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
    (output.status.success(), text)
}

/// #1687: migrations wait until the policy opts in, and nothing an operator
/// set, edited or took away is replaced.
#[test]
fn automatic_approval_keeps_operator_choices() {
    let cli = drill("auto-approve");
    let manifest = manifest(&cli);
    tenkai::dev_sign::write_dev_trust_roots(&cli.keys, &cli.release_trust, &cli.approval_trust)
        .unwrap();
    let human = format!(
        "# on call\n{}",
        fs::read_to_string(&cli.approval_trust).unwrap()
    );
    fs::write(&cli.approval_trust, &human).unwrap();
    let state = cli.root.join("auto-approval");
    let policy = state.join("staging.policy.toml");
    let key = state.join("staging.ed25519");

    let (ok, text) = auto_approve(&cli, &[]);
    assert!(ok, "{text}");
    let trusted = fs::read_to_string(&cli.approval_trust).unwrap();
    assert!(trusted.starts_with(human.trim_end()), "{trusted}");
    let roots = TrustRoots::load(&cli.approval_trust, TrustRootKind::PlanApproval).unwrap();
    assert_eq!(roots.signers.len(), 2);
    assert_eq!(roots.signers[1].environments, ["staging"]);
    assert_eq!(roots.signers[1].providers, ["builtin-auto"]);

    let release = release_key(&cli);
    let args = ship_args(&manifest, &release, &cli.release_trust);
    let live = || fs::read_to_string(cli.root.join("live")).unwrap();
    let ship = |version| {
        shipped(
            &cli.ok(&[
                &args[..],
                &[
                    "--version",
                    version,
                    "--source-uri",
                    "https://git.example.com/app",
                    "--revision",
                    "abc",
                ],
            ]
            .concat()),
        )
    };
    ship("0.1.0");
    cli.ok(&["env", "subscribe", "staging", "app=nightly"]);
    let (ok, text) = reconcile(&cli, &cli.approval_trust);
    assert!(ok, "{text}");
    assert_eq!(live(), "0.1.0");

    let envelope = fs::read_dir(&cli.approvals).unwrap().next().unwrap();
    let approval: serde_json::Value =
        serde_json::from_slice(&fs::read(envelope.unwrap().path()).unwrap()).unwrap();
    assert_eq!(approval["key_id"], roots.signers[1].key_id);
    assert_eq!(approval["statement"]["policy_provider"], "builtin-auto");
    let digest = tenkai::approval_policy::ApprovalPolicy::load(&policy)
        .unwrap()
        .digest()
        .unwrap();
    assert_eq!(approval["statement"]["policy_digest"], digest);

    let plain = fs::read_to_string(&manifest).unwrap();
    fs::write(
        &manifest,
        format!("{plain}[delivery]\nhas_migration = true\n"),
    )
    .unwrap();
    ship("0.2.0");
    let (_, text) = reconcile(&cli, &cli.approval_trust);
    assert_eq!(live(), "0.1.0", "{text}");

    let written = fs::read_to_string(&policy).unwrap();
    let (ok, text) = auto_approve(&cli, &["--approve-migrations"]);
    assert!(
        !ok && text.contains("auto_approve_migrations = true"),
        "{text}"
    );
    assert_eq!(fs::read_to_string(&policy).unwrap(), written);
    fs::write(
        &policy,
        format!("{written}auto_approve_migrations = true\n"),
    )
    .unwrap();
    let (ok, text) = reconcile(&cli, &cli.approval_trust);
    assert!(ok, "{text}");
    assert_eq!(live(), "0.2.0", "{text}");

    let files = || [&policy, &key, &cli.approval_trust].map(|path| fs::read(path).unwrap());
    let before = files();
    let (ok, text) = auto_approve(&cli, &["--approve-migrations"]);
    assert!(ok, "{text}");
    assert_eq!(files(), before);

    fs::write(&cli.approval_trust, &human).unwrap();
    let (ok, text) = auto_approve(&cli, &[]);
    assert!(!ok && text.contains("does not trust"), "{text}");
    assert_eq!(fs::read_to_string(&cli.approval_trust).unwrap(), human);
    let by_hand = text.split_once("again:\n\n").unwrap().1;
    fs::write(&cli.approval_trust, by_hand).unwrap();
    let (ok, text) = auto_approve(&cli, &[]);
    assert!(ok, "{text}");
    fs::remove_file(&key).unwrap();
    let (ok, text) = auto_approve(&cli, &[]);
    assert!(!ok && text.contains("was removed"), "{text}");
    assert!(!key.exists());
    fs::remove_file(&policy).unwrap();
    let (ok, text) = auto_approve(&cli, &[]);
    assert!(!ok && text.contains("approval-policy clear"), "{text}");
    assert!(!policy.exists());

    // A new key never joins the entry of the one it replaces.
    fs::write(&cli.approval_trust, &trusted).unwrap();
    cli.ok(&["env", "approval-policy", "clear", "staging"]);
    let (ok, text) = auto_approve(&cli, &[]);
    assert!(!ok && text.contains("already trusts another key"), "{text}");
    assert_eq!(fs::read_to_string(&cli.approval_trust).unwrap(), trusted);
    fs::write(&cli.approval_trust, &human).unwrap();
    let (ok, text) = auto_approve(&cli, &[]);
    assert!(ok, "{text}");
}

/// #1688: a plan the automatic policy leaves alone says why, and only then.
#[test]
fn an_unapproved_plan_names_what_stopped_the_automatic_policy() {
    let cli = drill("auto-refusal");
    let manifest = manifest(&cli);
    let release = release_key(&cli);
    let (ok, text) = auto_approve(&cli, &[]);
    assert!(ok, "{text}");
    let args = ship_args(&manifest, &release, &cli.release_trust);
    let source = [
        "--source-uri",
        "https://git.example.com/app",
        "--revision",
        "abc",
        "--version",
    ];
    let ship = |version| cli.ok(&[&args[..], &source, &[version]].concat());
    ship("0.1.0");
    cli.ok(&["env", "subscribe", "staging", "app=nightly"]);

    let missing = "needs TENKAI_PLAN_APPROVAL_DIR and TENKAI_PLAN_APPROVAL_TRUST_ROOTS to be set";
    for text in [
        cli.ok(&["reconcile", "--once"]),
        cli.ok(&["status", "--env", "staging"]),
    ] {
        assert!(text.contains(missing), "{text}");
    }

    let apply = || {
        let (ok, text) = reconcile(&cli, &cli.approval_trust);
        assert!(ok && text.contains("applied"), "{text}");
        let status = cli.ok(&["status", "--env", "staging"]);
        assert!(!status.contains("automatically"), "{status}");
    };
    apply();
    ship("0.2.0");
    apply();

    // A signer that lost its trust is named, also once it signed the plan.
    ship("0.3.0");
    let trusted = fs::read_to_string(&cli.approval_trust).unwrap();
    let scoped = trusted.replace("[\"staging\"]", "[\"other\"]");
    assert_ne!(scoped, trusted);
    fs::write(&cli.approval_trust, scoped).unwrap();
    let (ok, text) = reconcile(&cli, &cli.approval_trust);
    assert!(!ok && text.contains("FAILED"), "{text}");
    let status = cli
        .command(&["status", "--env", "staging"])
        .env("TENKAI_PLAN_APPROVAL_DIR", &cli.approvals)
        .env("TENKAI_PLAN_APPROVAL_TRUST_ROOTS", &cli.approval_trust)
        .output()
        .unwrap();
    let status = String::from_utf8(status.stdout).unwrap();
    assert!(status.contains("signer is not trusted"), "{status}");
    fs::write(&cli.approval_trust, trusted).unwrap();
    apply();

    cli.ok(&["promote", "app@0.2.0", "nightly"]);
    let server = remote::Remote::start(&cli, TOKEN);
    let outputs = || {
        let (ok, text) = reconcile(&cli, &cli.approval_trust);
        assert!(ok && text.contains("awaiting signed approval"), "{text}");
        [
            text,
            cli.ok(&["status", "--env", "staging"]),
            server.ok(&["status", "--env", "staging"]),
        ]
    };
    for text in outputs() {
        assert!(
            text.contains("downgrade or rollback requires a human"),
            "{text}"
        );
    }

    // The channel moved on, so the waiting downgrade no longer matters.
    cli.ok(&["promote", "app@0.3.0", "nightly"]);
    let status = [
        &cli.ok(&["status", "--env", "staging"]),
        &server.ok(&["status", "--env", "staging"]),
    ]
    .map(|text| text.contains("automatically"));
    assert_eq!(status, [false, false]);
    cli.ok(&["promote", "app@0.2.0", "nightly"]);

    cli.ok(&["env", "approval-policy", "clear", "staging"]);
    let [tick, local, remote] = outputs();
    let line = tick.lines().find(|line| line.contains("awaiting")).unwrap();
    let plan = line.split_once(" in ").unwrap().1;
    assert!(!plan.contains(' '), "{line}");
    for text in [local, remote] {
        assert!(!text.contains(plan), "{text}");
    }
}

#[test]
fn automatic_approval_creates_no_key_where_it_is_refused() {
    let cli = drill("auto-approve-refused");
    let production = cli.root.join("production.toml");
    fs::write(
        &production,
        "version = 1\nclass = \"production\"\n[key_provider]\nkind = \"pkcs11\"\n",
    )
    .unwrap();
    let add = ["env", "add", "staging", "--auto-approve"];
    let profile = ["--deploy-profile", production.to_str().unwrap()];
    let refused = cli.fail(&[&add[..], &profile].concat());
    assert!(
        refused.contains("keeps its key in a seed file"),
        "{refused}"
    );
    let remote = remote::Remote::start(&cli, TOKEN);
    let refused = remote.fail(&add);
    assert!(refused.contains("--target embedded"), "{refused}");
    assert!(!cli.root.join("auto-approval/staging.ed25519").exists());
    assert!(!cli.root.join("plan-approval-trust.toml").exists());
}

/// Hosts that share one trust file never drop each other's entry.
#[test]
fn concurrent_setups_keep_every_trust_entry() {
    let hosts = ["one", "two", "three", "four"].map(|name| drill(&format!("shared-{name}")));
    let trust = hosts[0].root.join("shared-trust.toml");
    let running: Vec<_> = hosts
        .iter()
        .enumerate()
        .map(|(index, cli)| {
            cli.command(&["env", "add", &format!("site-{index}"), "--auto-approve"])
                .env("TENKAI_PLAN_APPROVAL_TRUST_ROOTS", &trust)
                .spawn()
                .unwrap()
        })
        .collect();
    for mut child in running {
        assert!(child.wait().unwrap().success());
    }
    let roots = TrustRoots::load(&trust, TrustRootKind::PlanApproval).unwrap();
    assert_eq!(roots.signers.len(), hosts.len());
}
