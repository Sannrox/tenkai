//! No argument takes a credential value: argv is readable by other local
//! users and kept in shell history (#1702). Loaded with `#[path]` by the
//! tests of each command-line host.

use std::path::PathBuf;

use clap::{Arg, Command, value_parser};

/// Every argument under `command` whose name says it is a credential and that
/// takes neither a path nor the name of an environment variable, as its
/// command path followed by its id. Assert the exact list, so each entry is a
/// reviewed identifier.
pub(crate) fn credential_values(command: &Command) -> Vec<String> {
    let mut found: Vec<String> = command
        .get_arguments()
        .filter(|arg| arg.get_action().takes_values() && names_a_credential(arg))
        .filter(|arg| arg.get_value_parser().type_id() != value_parser!(PathBuf).type_id())
        .filter(|arg| !arg.get_id().as_str().ends_with("_env"))
        .map(|arg| format!("{} {}", command.get_name(), arg.get_id()))
        .collect();
    for child in command.get_subcommands() {
        found.extend(
            credential_values(child)
                .into_iter()
                .map(|path| format!("{} {path}", command.get_name())),
        );
    }
    found
}

fn names_a_credential(arg: &Arg) -> bool {
    let mut names = vec![arg.get_id().to_string()];
    names.extend(arg.get_long().map(String::from));
    names.extend(
        arg.get_all_aliases()
            .into_iter()
            .flatten()
            .map(String::from),
    );
    names.extend(
        arg.get_value_names()
            .into_iter()
            .flatten()
            .map(|name| name.to_string()),
    );
    names.iter().any(|name| {
        let name = name.to_lowercase();
        ["token", "password", "secret", "credential"]
            .iter()
            .any(|word| name.contains(word))
    })
}
