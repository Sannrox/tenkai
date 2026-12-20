//! Replays every fuzz seed and saved crashing input on the stable toolchain.
//!
//! The target bodies live in `fuzz/src/lib.rs`, shared with the cargo-fuzz
//! binaries the scheduled job runs on nightly (`scripts/ci/fuzz.py`). A
//! crash found there is fixed in its own Issue and its input is committed
//! under `fuzz/regressions/<target>/`, so it runs here on every
//! `cargo test`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "../fuzz/src/lib.rs"]
mod targets;

fn fuzz_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz")
}

/// Every regular file under `dir`, at any depth, so an input copied one
/// directory too deep still replays.
fn inputs(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap_or_else(|error| panic!("{dir:?}: {error}")) {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.file_name().is_some_and(|name| name != ".gitkeep") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[test]
fn every_cargo_fuzz_binary_has_a_replayed_target_and_a_seed_corpus() {
    let manifest: toml::Table =
        toml::from_str(&std::fs::read_to_string(fuzz_dir().join("Cargo.toml")).unwrap()).unwrap();
    let binaries: BTreeSet<&str> = manifest["bin"]
        .as_array()
        .unwrap()
        .iter()
        .map(|bin| bin["name"].as_str().unwrap())
        .collect();
    let replayed: BTreeSet<&str> = targets::TARGETS.iter().map(|(name, _)| *name).collect();
    assert_eq!(binaries, replayed, "fuzz/Cargo.toml [[bin]] versus TARGETS");
    for name in replayed {
        assert!(
            !inputs(&fuzz_dir().join("corpus").join(name)).is_empty(),
            "fuzz/corpus/{name} has no seed"
        );
        assert!(
            fuzz_dir().join("regressions").join(name).is_dir(),
            "fuzz/regressions/{name} is missing"
        );
    }
}

#[test]
fn seeds_and_regressions_replay_without_panic() {
    for (name, target) in targets::TARGETS {
        for kind in ["corpus", "regressions"] {
            for input in inputs(&fuzz_dir().join(kind).join(name)) {
                let data = std::fs::read(&input).unwrap();
                if std::panic::catch_unwind(|| target(&data)).is_err() {
                    panic!("fuzz target {name} panicked on {}", input.display());
                }
            }
        }
    }
}
