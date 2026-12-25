#!/usr/bin/env python3
"""Check the proof that the hub writer lease is safe at every size (#1672).

The `Lease proof` workflow calls this. The pinned TLA+ proof system runs on
x86-64 Linux; elsewhere use a container:

    python3 scripts/ci/prove_lease.py --install   # once, into target/tlaps
    python3 scripts/ci/prove_lease.py

The proof must hold for the protocol as built, and must fail when either guard
is assumed off: a proof that still holds then says nothing about the guard.
"""

from __future__ import annotations

import argparse
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

from prove import verified

ROOT = Path(__file__).resolve().parent.parent.parent
MODEL = ROOT / "docs" / "decisions" / "models" / "hub-writer-lease"
PROOF = "HubWriterLeaseProofs.tla"
HOME = ROOT / "target" / "tlaps"
URL = "https://github.com/tlaplus/tlapm/releases/download/202210041448/tlaps-1.5.0-x86_64-linux-gnu-inst.bin"
SHA256 = "ebb7a3f271bdb564f74cb0a2767ef7b9ff7045621a9be7c50d363a03c2e6f08a"
GUARDS = ("CheckAtCommit", "HoldShareLock")
PROVED = re.compile(r"All [1-9]\d* obligations proved")
UNPROVED = re.compile(r"\d+/\d+ obligations? failed")


def install() -> None:
    host = (platform.system(), platform.machine())
    if host != ("Linux", "x86_64"):
        raise ValueError(f"no pinned proof system for {host[0]} {host[1]}; use an x86-64 Linux container")
    with urllib.request.urlopen(URL, timeout=300) as response:
        data = verified(response.read(), SHA256)
    with tempfile.TemporaryDirectory() as tmp:
        installer = Path(tmp) / "tlaps-inst.bin"
        installer.write_bytes(data)
        installer.chmod(0o700)
        subprocess.run([installer, "-d", HOME], check=True)


def without(proof: str, guard: str) -> str:
    """The proof module, assuming `guard` is switched off."""
    changed, count = re.subn(rf"(ASSUME \w+ == {guard} = )TRUE", r"\1FALSE", proof)
    if count != 1:
        raise ValueError(f"{PROOF} no longer assumes {guard} = TRUE exactly once")
    return changed


def check(proof: str) -> tuple[bool, str]:
    """Whether every step of `proof` holds, and what the checker printed."""
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copy(MODEL / "HubWriterLease.tla", tmp)
        (Path(tmp) / PROOF).write_text(proof)
        run = subprocess.run(
            [HOME / "bin" / "tlapm", "--cleanfp", PROOF],
            cwd=tmp,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    if run.returncode == 0 and PROVED.search(run.stdout):
        return True, run.stdout
    if run.returncode != 0 and UNPROVED.search(run.stdout):
        return False, run.stdout
    raise ValueError(f"the proof was not checked:\n{run.stdout}")


def prove() -> int:
    proof = (MODEL / PROOF).read_text()
    holds, output = check(proof)
    if not holds:
        print(output)
        print("prove_lease: the proof does not hold; see the unproved steps above", file=sys.stderr)
        return 1
    print("prove_lease: the lease is safe at every size")
    for guard in GUARDS:
        if check(without(proof, guard))[0]:
            print(f"prove_lease: the proof holds even without {guard}, so it proves too little", file=sys.stderr)
            return 1
        print(f"prove_lease: fails without {guard}, as it must")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--install", action="store_true", help="install the pinned proof system and stop")
    if parser.parse_args(argv).install:
        install()
        return 0
    return prove()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
