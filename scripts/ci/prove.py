#!/usr/bin/env python3
"""Run the model-checked proofs of the grant merge (#1670).

The `Proofs` workflow calls this; run it by hand the same way:

    python3 scripts/ci/prove.py --install   # once: the pinned prover
    python3 scripts/ci/prove.py [--harness stored_rules_never_narrow]

The proofs are the `#[kani::proof]` and `#[kani::proof_for_contract]` functions
of the core crate. Each covers every input within its bounds. A failed one prints the assertion that broke,
and the run exits 1. So does a run that proved nothing.

`--replay` also prints the rules that break a failed proof. It writes the
failing input into the proof file as a test and runs it, so use it on a
checkout you can restore.
"""

from __future__ import annotations

import argparse
import hashlib
import platform
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
VERSION = "0.69.0"
BUNDLES = {
    ("Darwin", "arm64"): ("aarch64-apple-darwin", "88de8afd40f652852bf5062621d5f0d71a9f2bac3fc70e40a2372ac96ad3eaeb"),
    ("Linux", "aarch64"): ("aarch64-unknown-linux-gnu", "dbf9545e7a4d9c0daeb0e66ac095c3d9dd42aeb89acb976ccf942d41ea6925ec"),
    ("Linux", "x86_64"): ("x86_64-unknown-linux-gnu", "1e1085ea784c153027bc0160b37fc530efbebad31751158f2a8063684de23e35"),
}
PROVED = re.compile(r"^Complete - (\d+) successfully verified harnesses, 0 failures", re.MULTILINE)


def verified(data: bytes, want: str) -> bytes:
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise ValueError(f"the prover's checksum {got} does not match the pin {want}")
    return data


def install() -> None:
    host = (platform.system(), platform.machine())
    if host not in BUNDLES:
        raise ValueError(f"no pinned prover for {host[0]} {host[1]}")
    target, want = BUNDLES[host]
    name = f"kani-{VERSION}-{target}.tar.gz"
    url = f"https://github.com/model-checking/kani/releases/download/kani-{VERSION}/{name}"
    with urllib.request.urlopen(url, timeout=300) as response:
        data = verified(response.read(), want)
    subprocess.run(["cargo", "install", "--locked", "kani-verifier", "--version", VERSION], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        bundle = Path(tmp) / name
        bundle.write_bytes(data)
        subprocess.run(["cargo", "kani", "setup", "--use-local-bundle", str(bundle)], check=True, cwd=tmp)


def prove_command(harness: str | None, replay: bool) -> list[str]:
    return [
        "cargo",
        "kani",
        "--package=tenkai",
        "--lib",
        "-Zstubbing",
        "-Zfunction-contracts",
        "-Zunstable-options",
        # The proved code is safe Rust, so the compiler covers its memory use;
        # checking it again costs about a third of the time.
        "--no-memory-safety-checks",
        "--output-format=terse",
        *(["-Zconcrete-playback", "--concrete-playback=inplace"] if replay else ["--jobs=2"]),
        *([f"--harness={harness}"] if harness else []),
    ]


# The generated tests share this name prefix.
REPLAY = ["cargo", "kani", "playback", "-Zconcrete-playback", "--package=tenkai", "--lib", "--", "kani_concrete_playback"]


def proved(output: str) -> int:
    """How many proofs held, 0 unless every one did."""
    summary = PROVED.search(output)
    return int(summary[1]) if summary else 0


def prove(harness: str | None, replay: bool) -> int:
    process = subprocess.Popen(prove_command(harness, replay), cwd=ROOT, stdout=subprocess.PIPE, text=True)
    output = []
    for line in process.stdout:
        print(line, end="", flush=True)
        output.append(line)
    count = proved("".join(output))
    if process.wait() != 0 or count == 0:
        print("prove: a proof failed or none ran; see the failed checks above", file=sys.stderr)
        if replay:
            subprocess.run(REPLAY, cwd=ROOT)
        return 1
    print(f"prove: {count} proof(s) hold")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--install", action="store_true", help="install the pinned prover and stop")
    parser.add_argument("--harness", help="run only the proofs whose name contains this")
    parser.add_argument("--replay", action="store_true", help="on failure, print the rules that break the proof")
    args = parser.parse_args(argv)
    if args.install:
        install()
        return 0
    return prove(args.harness, args.replay)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
