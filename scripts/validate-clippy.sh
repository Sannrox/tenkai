#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Library code returns typed errors instead of panicking, and holds no
# `unsafe` without a stated reason (#1608). `--lib` leaves tests, examples,
# and binary entry points out by construction; build scripts are linted. A
# site that must stay carries `#[expect(<lint>, reason = "...")]` next to it.
# An `#[allow]`, or an `#[expect]` without a reason, is refused (#1701).
# A `pub` item nothing outside the crate can reach is refused (#1665): it is
# `pub(crate)`, where the compiler also reports it once it is unused.
cargo clippy --workspace --lib --all-features --locked -- -D warnings \
  -D unreachable_pub \
  -D clippy::unwrap_used \
  -D clippy::expect_used \
  -D clippy::panic \
  -D unsafe_code \
  -D clippy::allow_attributes \
  -D clippy::allow_attributes_without_reason

# Outbound HTTP clients are built through `tenkai::outbound_tls`, which applies
# the operator's trust settings (#1661), and files are replaced through
# `tenkai::atomic_state`, which a crash cannot leave partial (#1660). Tests keep
# the raw calls.
CLIPPY_CONF_DIR="$ROOT/scripts/clippy-wrappers" \
  cargo clippy --workspace --lib --bins --all-features --locked -- -D warnings \
  -D clippy::disallowed_methods
