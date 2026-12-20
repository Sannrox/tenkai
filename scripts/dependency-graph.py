#!/usr/bin/env python3
"""Reject growth of the core crate's dependencies and upward crate edges (#1609).

Reads `cargo metadata --no-deps` and the policy in
`scripts/dependency-graph.toml`. Exits 1 and names each violation and the
policy file to edit. Only normal dependencies count; dev- and
build-dependencies are out of scope.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "scripts" / "dependency-graph.toml"
POLICY_NAME = "scripts/dependency-graph.toml"


def normal_dependencies(package: dict) -> set[str]:
    """Names of a package's normal dependencies, for every target platform."""
    return {dep["name"] for dep in package["dependencies"] if dep["kind"] is None}


def violations(metadata: dict, policy: dict) -> list[str]:
    """Every way the workspace graph breaks the policy, sorted for stable output."""
    packages = {package["name"]: package for package in metadata["packages"]}
    layer_of = {
        name: index for index, layer in enumerate(policy["layers"]) for name in layer
    }
    found: list[str] = []

    for name in sorted(packages):
        if name not in layer_of:
            found.append(
                f"workspace crate {name} has no layer; place it in `layers` in {POLICY_NAME}"
            )
            continue
        for dep in sorted(normal_dependencies(packages[name]) & packages.keys()):
            if dep in layer_of and layer_of[dep] >= layer_of[name]:
                found.append(
                    f"{name} depends on {dep}, which is not in a lower layer; "
                    f"see `layers` in {POLICY_NAME}"
                )

    core = policy["core"]["crate"]
    if core not in packages:
        found.append(f"core crate {core} is not in the workspace; fix `core.crate` in {POLICY_NAME}")
        return found
    allowed = set(policy["core"]["allowed"])
    external = normal_dependencies(packages[core]) - packages.keys()
    for dep in sorted(external - allowed):
        found.append(
            f"core crate {core} gained dependency {dep}; move it to an adapter crate "
            f"or add it to `core.allowed` in {POLICY_NAME}"
        )
    for dep in sorted(allowed - external):
        found.append(
            f"core crate {core} no longer depends on {dep}; remove it from "
            f"`core.allowed` in {POLICY_NAME}"
        )
    return found


def workspace_metadata() -> dict | None:
    """The workspace metadata, or None after printing cargo's own error."""
    result = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--no-deps"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(result.stderr, end="", file=sys.stderr)
        print("dependency graph: cargo metadata failed; fix the manifest first", file=sys.stderr)
        return None
    return json.loads(result.stdout)


def main() -> int:
    with POLICY.open("rb") as file:
        policy = tomllib.load(file)
    metadata = workspace_metadata()
    if metadata is None:
        return 1
    found = violations(metadata, policy)
    for violation in found:
        print(f"dependency graph: {violation}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
