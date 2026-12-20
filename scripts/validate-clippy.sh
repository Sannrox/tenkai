#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Library code returns typed errors instead of panicking, and holds no
# `unsafe` without a stated reason (#1608). `--lib` leaves tests, examples,
# and binary entry points out by construction; build scripts are linted. A
# site that must stay carries `#[expect(<lint>, reason = "...")]` next to it.
cargo clippy --workspace --lib --all-features --locked -- -D warnings \
  -D clippy::unwrap_used \
  -D clippy::expect_used \
  -D clippy::panic \
  -D unsafe_code
