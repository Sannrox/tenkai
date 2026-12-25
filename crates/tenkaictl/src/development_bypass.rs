//! Every `--allow-*-development` flag in the argument tree is off unless
//! typed, and refused with `--target remote` before any request (#1703), with
//! or without `--env` (#1742).

use std::io::Write as _;

use anyhow::anyhow;
use clap::{Arg, ArgMatches, Command, CommandFactory, FromArgMatches};
use tokio::net::TcpListener;

use crate::args::Cli;

fn is_bypass(arg: &Arg) -> bool {
    arg.get_long()
        .is_some_and(|long| long.starts_with("allow-") && long.ends_with("-development"))
}

/// Each command that takes a bypass flag, with its path below `tenkaictl`.
fn commands_with_a_bypass(command: &Command, path: &[String]) -> Vec<(Vec<String>, Command)> {
    let mut found = Vec::new();
    if command.get_arguments().any(is_bypass) {
        found.push((path.to_vec(), command.clone()));
    }
    for child in command.get_subcommands() {
        let path = [path, &[child.get_name().to_owned()]].concat();
        found.extend(commands_with_a_bypass(child, &path));
    }
    found
}

/// The arguments `command` needs to reach its handler: the required ones,
/// and those of `also` that it takes.
fn arguments(command: &Command, also: &[&str]) -> Vec<String> {
    let mut words = Vec::new();
    for arg in command.get_arguments() {
        let long = arg.get_long();
        if !arg.is_required_set() && !long.is_some_and(|long| also.contains(&long)) {
            continue;
        }
        words.extend(long.map(|long| format!("--{long}")));
        if arg.get_action().takes_values() {
            let allowed = arg.get_possible_values();
            words.push(allowed.first().map_or("1", |value| value.get_name()).into());
        }
    }
    words
}

fn parse(argv: &[String]) -> ArgMatches {
    Cli::command()
        .try_get_matches_from(argv)
        .unwrap_or_else(|error| panic!("{}: {error}", argv.join(" ")))
}

#[tokio::test]
async fn development_bypasses_are_off_by_default_and_refused_remotely() {
    // A connection here means a request left before the refusal.
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token = std::env::temp_dir().join(format!(
        "tenkai-development-bypass-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(&token)
        .unwrap()
        .write_all(b"development-bypass-management-token")
        .unwrap();
    let remote = [
        "tenkaictl".to_owned(),
        "--target=remote".into(),
        format!("--server-url=http://{}", server.local_addr().unwrap()),
        format!("--token-file={}", token.display()),
    ];

    let commands = commands_with_a_bypass(&Cli::command(), &[]);
    assert!(!commands.is_empty(), "no command takes a bypass flag");
    let mut failures = Vec::new();
    for (path, command) in commands {
        let name = path.join(" ");
        for flag in command.get_arguments().filter(|arg| is_bypass(arg)) {
            let long = flag.get_long().unwrap();
            let plain = parse(&[&remote, &path[..], &arguments(&command, &[])].concat());
            let leaf = path.iter().fold(&plain, |matches, name| {
                matches.subcommand_matches(name).unwrap()
            });
            if leaf.get_flag(flag.get_id().as_str()) || flag.get_env().is_some() {
                failures.push(format!("{name}: --{long} is on without being typed"));
            }

            // Only `reconcile --once` runs remotely.
            let without_env = [long, "development-reason", "once"];
            let with_env = [&without_env[..], &["env"]].concat();
            for also in [&without_env[..], &with_env] {
                let typed = [&remote, &path[..], &arguments(&command, also)].concat();
                let cli = Cli::from_arg_matches(&parse(&typed)).unwrap();
                let mut effective = None;
                let outcome = tokio::select! {
                    outcome = Box::pin(crate::run(cli, &mut effective)) => outcome,
                    _ = server.accept() => Err(anyhow!("it sent a request")),
                };
                if !outcome
                    .as_ref()
                    .is_err_and(|error| error.to_string().contains("--target embedded"))
                {
                    failures.push(format!(
                        "{}: not refused remotely: {outcome:?}",
                        typed[remote.len()..].join(" ")
                    ));
                }
            }
        }
    }
    let _ = std::fs::remove_file(token);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
