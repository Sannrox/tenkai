//! A `tenkai-server` on a drill's database and the remote command line for
//! it. Loaded with `#[path]` by the tests that need a server.
#![allow(dead_code)]

use std::ffi::OsStr;
use std::fmt::Debug;
use std::path::Path;
use std::process::Command;

use crate::common::{CliDrill, workspace_bin};

#[path = "../../../tenkai-server/tests/support/mod.rs"]
mod support;

pub struct Remote<'a> {
    cli: &'a CliDrill,
    token: &'static str,
    url: String,
    _server: support::Spawned,
}

impl<'a> Remote<'a> {
    pub fn start(cli: &'a CliDrill, token: &'static str) -> Self {
        Self::start_with(cli, token, &[])
    }

    /// [`Remote::start`] with extra server settings that name files.
    pub fn start_with(cli: &'a CliDrill, token: &'static str, settings: &[(&str, &Path)]) -> Self {
        let server = support::Spawned::spawn(
            Command::new(workspace_bin("tenkai-server"))
                .args(["--listen", "127.0.0.1:0", "--no-unix-socket"])
                .arg("--database")
                .arg(&cli.db)
                .env("TENKAI_MANAGEMENT_TOKEN", token)
                .envs(settings.iter().copied())
                .env(
                    "TENKAI_EXECUTOR_GUARD",
                    workspace_bin("tenkai-executor-guard"),
                ),
        );
        let address = server
            .stdout_line(|line| line.starts_with("tenkai-server listening on "))
            .and_then(|line| line.split_whitespace().nth(3).map(str::to_owned))
            .expect("server reports its address");
        server.ready();
        Self {
            cli,
            token,
            url: format!("http://{address}"),
            _server: server,
        }
    }

    /// Whether the command succeeded, with its stdout followed by its stderr.
    pub fn output(&self, args: &[impl AsRef<OsStr> + Debug]) -> (bool, String) {
        remote_output(self.cli, self.token, &self.url, args)
    }

    pub fn ok(&self, args: &[impl AsRef<OsStr> + Debug]) -> String {
        let (success, text) = self.output(args);
        assert!(success, "{args:?}\n{text}");
        text
    }

    pub fn fail(&self, args: &[impl AsRef<OsStr> + Debug]) -> String {
        let (success, text) = self.output(args);
        assert!(!success, "{args:?}\n{text}");
        text
    }
}

/// `tenkaictl --target remote` against the server at `url`.
pub fn remote_output(
    cli: &CliDrill,
    token: &str,
    url: &str,
    args: &[impl AsRef<OsStr>],
) -> (bool, String) {
    let output = Command::new(workspace_bin("tenkaictl"))
        .args(["--target", "remote", "--server-url", url])
        .args(args)
        .env("TENKAI_MANAGEMENT_TOKEN", token)
        .env(
            "TENKAI_SYSTEM_CLIENT_CONFIG",
            cli.root.join("no-system-client.toml"),
        )
        .env("XDG_CONFIG_HOME", cli.root.join("config"))
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    (output.status.success(), String::from_utf8(text).unwrap())
}
