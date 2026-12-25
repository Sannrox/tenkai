#!/usr/bin/env python3
"""Check the proofs that the lease protocols are safe at every size (#1672, #1736).

The `Lease proof` workflow calls this. The pinned TLA+ proof system runs on
x86-64 Linux; elsewhere use a container:

    python3 scripts/ci/prove_lease.py --install   # once, into target/tlaps
    python3 scripts/ci/prove_lease.py [--model spoke-standby]

Each proof must hold for the protocol as designed, and must fail when any one
guard is assumed off: a proof that still holds then says nothing about the guard.
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

from prove import verified

ROOT = Path(__file__).resolve().parent.parent.parent
MODELS = ROOT / "docs" / "decisions" / "models"
HOME = ROOT / "target" / "tlaps"
URL = "https://github.com/tlaplus/tlapm/releases/download/202210041448/tlaps-1.5.0-x86_64-linux-gnu-inst.bin"
SHA256 = "ebb7a3f271bdb564f74cb0a2767ef7b9ff7045621a9be7c50d363a03c2e6f08a"
PROVED = re.compile(r"All [1-9]\d* obligations proved")
UNPROVED = re.compile(r"\d+/\d+ obligations? failed")


class Model(NamedTuple):
    module: str
    """The model in `<module>.tla`, its proof in `<module>Proofs.tla`."""
    guards: tuple[str, ...]
    """The constants the proof assumes TRUE and cannot do without."""


PROOFS = {
    "hub-writer-lease": Model("HubWriterLease", ("CheckAtCommit", "HoldShareLock")),
    "spoke-standby": Model(
        "SpokeStandby",
        ("SharedLock", "EpochFloor", "PromoteBeforeWrite", "ReceiptCheck", "RuntimeFence", "FolderCheck"),
    ),
}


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
    changed, count = re.subn(rf"(ASSUME (?:\w+ == )?{guard} = )TRUE\b", r"\1FALSE", proof)
    if count != 1:
        raise ValueError(f"the proof no longer assumes {guard} = TRUE exactly once")
    return changed


def check(folder: Path, proof: str) -> tuple[bool, str]:
    """Whether every step of the proof module in `folder` holds, and what the
    checker printed. It skips the steps it already proved in that folder."""
    run = subprocess.run(
        [HOME / "bin" / "tlapm", proof],
        cwd=folder,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if run.returncode == 0 and PROVED.search(run.stdout):
        return True, run.stdout
    if run.returncode != 0 and UNPROVED.search(run.stdout):
        return False, run.stdout
    raise ValueError(f"the proof was not checked:\n{run.stdout}")


def prove(name: str) -> int:
    model = PROOFS[name]
    file = f"{model.module}Proofs.tla"
    proof = (MODELS / name / file).read_text()
    with tempfile.TemporaryDirectory() as tmp:
        built = Path(tmp) / "built"
        built.mkdir()
        shutil.copy(MODELS / name / f"{model.module}.tla", built)
        (built / file).write_text(proof)
        holds, output = check(built, file)
        if not holds:
            print(output)
            print(f"prove_lease: the {name} proof does not hold; see the unproved steps above", file=sys.stderr)
            return 1
        print(f"prove_lease: {name} is safe at every size", flush=True)

        def holds_without(guard: str) -> bool:
            # The copy keeps the proved steps, so only those the guard changes run again.
            folder = Path(tmp) / guard
            shutil.copytree(built, folder)
            (folder / file).write_text(without(proof, guard))
            return check(folder, file)[0]

        with ThreadPoolExecutor(os.cpu_count()) as pool:
            idle = [guard for guard, held in zip(model.guards, pool.map(holds_without, model.guards)) if held]
        if idle:
            print(f"prove_lease: {name} holds even without {', '.join(idle)}, so it proves too little", file=sys.stderr)
            return 1
        print(f"prove_lease: {name} fails without any one of {', '.join(model.guards)}, as it must", flush=True)
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--install", action="store_true", help="install the pinned proof system and stop")
    parser.add_argument("--model", choices=PROOFS, help="check only this model")
    args = parser.parse_args(argv)
    if args.install:
        install()
        return 0
    return max(prove(name) for name in ([args.model] if args.model else PROOFS))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
