#!/usr/bin/env python3
"""Run every cargo-fuzz target for a bounded time (#1611).

The scheduled `Fuzz` workflow calls this; run it by hand the same way:

    python3 scripts/ci/fuzz.py --seconds 60 [--target manifest]

Targets are the `[[bin]]` entries of `fuzz/Cargo.toml`. Each runs over its
seed corpus and its saved regressions with libFuzzer's time, per-input
timeout, and memory limits. Every target runs even after one fails. A
failure prints each crashing input under `fuzz/artifacts/<target>/`, as a
path and as base64, and exits 1.
"""

from __future__ import annotations

import argparse
import base64
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FUZZ = ROOT / "fuzz"

# libFuzzer limits: one input may run at most this long, or allocate this
# much, before it counts as a hang or unbounded allocation.
INPUT_TIMEOUT_SECONDS = 10
MEMORY_LIMIT_MB = 2048
# Inputs printed inline in the log; larger ones are only in the artifact.
INLINE_BYTES = 4096


def targets(manifest: Path) -> list[str]:
    """The cargo-fuzz binaries, in manifest order."""
    with manifest.open("rb") as file:
        return [binary["name"] for binary in tomllib.load(file).get("bin", [])]


def run_command(target: str, seconds: int, toolchain: str) -> list[str]:
    """`cargo fuzz run` with the time, timeout and memory limits. libFuzzer
    writes new inputs into the first corpus directory, so that is the ignored
    `generated/<target>`; the tracked seeds and regressions are only read."""
    return [
        "cargo",
        f"+{toolchain}",
        "fuzz",
        "run",
        target,
        f"generated/{target}",
        f"corpus/{target}",
        f"regressions/{target}",
        "--",
        f"-max_total_time={seconds}",
        f"-timeout={INPUT_TIMEOUT_SECONDS}",
        f"-rss_limit_mb={MEMORY_LIMIT_MB}",
        f"-malloc_limit_mb={MEMORY_LIMIT_MB}",
    ]


def crash_report(artifacts: Path) -> list[str]:
    """One line per saved crashing input, with its bytes when small."""
    if not artifacts.is_dir():
        return []
    lines = []
    for path in sorted(p for p in artifacts.rglob("*") if p.is_file()):
        data = path.read_bytes()
        shown = (
            base64.b64encode(data).decode()
            if len(data) <= INLINE_BYTES
            else f"({len(data)} bytes; see the uploaded artifact)"
        )
        lines.append(f"{path.relative_to(ROOT)}: {shown}")
    return lines


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seconds", type=int, default=60, help="time per target")
    parser.add_argument("--toolchain", default="nightly")
    parser.add_argument("--target", action="append", help="run only these targets")
    args = parser.parse_args(argv)

    known = targets(FUZZ / "Cargo.toml")
    selected = args.target or known
    unknown = sorted(set(selected) - set(known))
    if unknown:
        print(f"fuzz: unknown target(s) {', '.join(unknown)}; known: {', '.join(known)}", file=sys.stderr)
        return 2

    # cargo-fuzz has no --locked; refuse a lock file that drifted first.
    fetched = subprocess.run(
        ["cargo", f"+{args.toolchain}", "fetch", "--locked", "--manifest-path", str(FUZZ / "Cargo.toml")]
    )
    if fetched.returncode != 0:
        print("fuzz: fuzz/Cargo.lock is missing or out of date; refresh it and commit it", file=sys.stderr)
        return 2
    failed = []
    for target in selected:
        print(f"::group::fuzz {target} for {args.seconds}s", flush=True)
        (FUZZ / "generated" / target).mkdir(parents=True, exist_ok=True)
        result = subprocess.run(run_command(target, args.seconds, args.toolchain), cwd=FUZZ)
        print("::endgroup::", flush=True)
        if result.returncode != 0:
            failed.append(target)

    for target in failed:
        print(f"fuzz target {target} failed; crashing inputs:", file=sys.stderr)
        for line in crash_report(FUZZ / "artifacts" / target) or ["(none saved)"]:
            print(f"  {line}", file=sys.stderr)
    if failed:
        print(
            "Reproduce with `cargo +nightly fuzz run <target> <input>` in fuzz/; "
            "fix it in its own Issue and commit the input under fuzz/regressions/<target>/.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
