#!/usr/bin/env bash
# Reject a dependency that no source file of its crate names, a normal
# dependency only tests use, and a source file no module declares (#1665).
# The scan reads source without building it: a dependency only generated code
# uses is listed, with the reason, under `[package.metadata.cargo-shear]` in
# that crate's Cargo.toml.
# It counts a `.rs` file named in a macro as part of the crate, so
# tenkai-postgres, which hashes two core sources, also passes with a dependency
# only those two use.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/lib/pinned-tool.sh"

VERSION=1.14.1
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    asset=x86_64-unknown-linux-musl
    sha=7b4cec5ec12e22717670721ace1edbd97a65cb9e08864466d292a3009bb85d1a ;;
  Linux-aarch64 | Linux-arm64)
    asset=aarch64-unknown-linux-musl
    sha=7b8c61cca4f2628cbc847ba4dfda37924b8dd2dba8ba19fe4107797f87e6b3ea ;;
  Darwin-arm64)
    asset=aarch64-apple-darwin
    sha=925a8e005a4966ce1e3f63d70743dbc68dd16e3369eea9aa91cfcb3ba61727cf ;;
  Darwin-x86_64)
    asset=x86_64-apple-darwin
    sha=c414e63bdc08205c19b276456fc8ac5af6e33c3f2b40086a782fedb7c13e5567 ;;
  *) pinned_tool_fail "no pinned cargo-shear for $(uname -s)-$(uname -m)" ;;
esac

shear="$(pinned_tool cargo-shear "$VERSION" \
  "https://github.com/Boshen/cargo-shear/releases/download/v${VERSION}/cargo-shear-${asset}.tar.gz" \
  "$sha")"

cd "$ROOT"
"$shear" shear --locked --deny-warnings
