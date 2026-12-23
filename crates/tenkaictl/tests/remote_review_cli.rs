//! `plan show` and `release inspect` print the same through a server as on
//! the embedded target (#1635).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;

#[allow(dead_code)]
mod common;
#[path = "common/remote.rs"]
mod remote;

const TOKEN: &str = "remote-review-management-token-0123456789";

fn drill(name: &str) -> common::CliDrill {
    common::CliDrill::new(name, TOKEN, &["TENKAI_TARGET", "TENKAI_SERVER_URL"])
}

#[test]
fn remote_plan_show_and_release_inspect_match_embedded() {
    let cli = drill("tenkai-remote-review");
    cli.ok(&["init"]);
    let workdir = cli.root.join("web");
    fs::create_dir_all(&workdir).unwrap();
    let manifest = workdir.join("tenkai.toml");
    fs::write(
        &manifest,
        "[product]\nname = \"web\"\nversion = \"1.0.0\"\n[deploy]\ninstall = \"true\"\n",
    )
    .unwrap();
    let signature = cli.root.join("release.sig.json");
    cli.sign_release(&manifest, &signature);
    cli.ok(&[
        "publish",
        manifest.to_str().unwrap(),
        "--signature",
        signature.to_str().unwrap(),
        "--trust-roots",
        cli.release_trust.to_str().unwrap(),
    ]);
    cli.ok(&["promote", "web@1.0.0", "stable"]);
    cli.ok(&["env", "subscribe", "local", "web=stable"]);
    let plan = common::plan_id_from(&cli.ok(&["plan", "--env", "local"]));
    let remote = remote::Remote::start(&cli, TOKEN);

    let shown = cli.ok(&["plan", "show", &plan]);
    assert!(
        shown.contains("approval brief:") && shown.contains("none -> 1.0.0"),
        "{shown}"
    );
    assert_eq!(remote.ok(&["plan", "show", &plan]), shown);

    let inspected = cli.ok(&["release", "inspect", "web@1.0.0"]);
    assert!(
        inspected.contains("\"manifest_digest\"") && inspected.contains("\"signer_identity\""),
        "{inspected}"
    );
    assert_eq!(remote.ok(&["release", "inspect", "web@1.0.0"]), inspected);

    // Neither target passes off a withdrawn plan or a recalled release as
    // deployable.
    assert!(!shown.contains("state:"), "{shown}");
    assert!(!inspected.contains("recalled"), "{inspected}");
    cli.ok(&[
        "plan",
        "withdraw",
        &plan,
        "--env",
        "local",
        "--reason",
        "made by mistake",
    ]);
    let withdrawn = cli.ok(&["plan", "show", &plan]);
    assert!(
        withdrawn.contains("state: failed: withdrawn by ")
            && withdrawn.contains(": made by mistake"),
        "{withdrawn}"
    );
    assert_eq!(remote.ok(&["plan", "show", &plan]), withdrawn);
    cli.ok(&["release", "recall", "web@1.0.0", "--env", "local"]);
    for from in ["0.9.0", "1.0.0"] {
        cli.ok(&[
            "release", "recall", "web", "--from", from, "--reason", "defect",
        ]);
    }
    cli.ok(&[
        "release",
        "recall",
        "web",
        "--from",
        "1.0.0",
        "--exclude",
        "1.0.0",
        "--reason",
        "not affected",
    ]);
    let recalled = cli.ok(&["release", "inspect", "web@1.0.0"]);
    let view: serde_json::Value = serde_json::from_str(&recalled).unwrap();
    assert_eq!(view["recalled"], true, "{recalled}");
    assert_eq!(view["recall_removal_scope"], serde_json::json!(["local"]));
    let ranges: Vec<_> = view["recall_ranges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|range| {
            (
                range["from"].as_str().unwrap(),
                range["exclusions"][0]["version"].as_str(),
            )
        })
        .collect();
    assert_eq!(ranges, [("0.9.0", None), ("1.0.0", Some("1.0.0"))]);
    assert_eq!(remote.ok(&["release", "inspect", "web@1.0.0"]), recalled);

    // Neither has a json-v1 result, and both targets refuse the same way.
    for args in [
        ["--output", "json-v1", "plan", "show", &plan],
        ["--output", "json-v1", "release", "inspect", "web@1.0.0"],
    ] {
        let refused = cli.fail(&args);
        assert!(refused.contains("unsupported_command"), "{refused}");
        assert_eq!(remote.fail(&args), refused);
    }

    let unknown = remote.fail(&["release", "inspect", "web@9.9.9"]);
    assert!(unknown.contains("web@9.9.9 is not published"), "{unknown}");
}

#[test]
fn a_server_without_the_routes_is_named_too_old() {
    let cli = drill("tenkai-remote-review-old");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    // The answer of a router that has no such route.
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            );
        }
    });
    for args in [
        ["plan", "show", "tenkai:plan:local:1:opaque"],
        ["release", "inspect", "web@1.0.0"],
    ] {
        let (success, text) = remote::remote_output(&cli, TOKEN, &url, &args);
        assert!(!success && text.contains("too old"), "{args:?}\n{text}");
    }
}
