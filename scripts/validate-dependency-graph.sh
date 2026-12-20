#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# The core crate's dependencies grow only through scripts/dependency-graph.toml,
# and workspace crates depend only on lower layers (#1609).
python3 scripts/dependency-graph.py
