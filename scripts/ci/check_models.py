#!/usr/bin/env python3
"""Model-check every configuration of the TLA+ models and compare each result
with the one it documents (#1755).

The `Model check` workflow calls this; run it by hand the same way. It needs
Java 11 or later:

    python3 scripts/ci/check_models.py --install   # once, into target/tla
    python3 scripts/ci/check_models.py [--model wave-leases] [--quick]

The first line of a `.cfg` states its expected result: `Expected: no violation.`
or `Expected: <invariant> violated.` In a folder with several models, a line
`\\* Module: <name>` names the one it configures. `Weekly.` on the first line
marks a configuration that `--quick` leaves out.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

from prove import verified

ROOT = Path(__file__).resolve().parent.parent.parent
MODELS = ROOT / "docs" / "decisions" / "models"
JAR = ROOT / "target" / "tla" / "tla2tools.jar"
URL = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"

EXPECTED = re.compile(r"\\\* .*Expected: (?:no violation|(\w+) violated)\.$")
MODULE = re.compile(r"^\\\* Module: (\w+)$", re.MULTILINE)
CLEAN = "Model checking completed. No error has been found."
VIOLATED = re.compile(r"^Error: Invariant (\w+) is violated", re.MULTILINE)


class Config(NamedTuple):
    path: Path
    module: str
    violates: str | None
    """The invariant it must violate, or None when it must hold."""
    weekly: bool

    @property
    def name(self) -> str:
        return f"{self.path.parent.name}/{self.path.name}"


def read(path: Path) -> Config:
    text = path.read_text()
    first = text.partition("\n")[0]
    expected = EXPECTED.match(first)
    if expected is None:
        raise ValueError(f"{path.parent.name}/{path.name} does not state its expected result on the first line")
    modules = [file.stem for file in path.parent.glob("*.tla") if not file.stem.endswith("Proofs")]
    named = MODULE.search(text)
    if named:
        modules = [module for module in modules if module == named[1]]
    if len(modules) != 1:
        raise ValueError(f"{path.parent.name}/{path.name} does not name one model of its folder")
    return Config(path, modules[0], expected[1], " Weekly." in first)


def install() -> None:
    with urllib.request.urlopen(URL, timeout=300) as response:
        data = verified(response.read(), SHA256)
    JAR.parent.mkdir(parents=True, exist_ok=True)
    JAR.write_bytes(data)


def check(config: Config) -> tuple[str | None, str]:
    """The invariant the model violates, if any, and what the checker printed."""
    with tempfile.TemporaryDirectory() as tmp:
        run = subprocess.run(
            [
                "java",
                f"-Djava.io.tmpdir={tmp}",
                "-XX:+UseParallelGC",
                "-cp",
                JAR,
                "tlc2.TLC",
                # One worker always finds the same violation first.
                "-workers",
                "1" if config.violates else "auto",
                "-metadir",
                Path(tmp) / "states",
                "-config",
                config.path.name,
                f"{config.module}.tla",
            ],
            cwd=config.path.parent,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    if run.returncode == 0 and CLEAN in run.stdout:
        return None, run.stdout
    violated = VIOLATED.search(run.stdout)
    if run.returncode != 0 and violated:
        return violated[1], run.stdout
    raise ValueError(f"{config.name} was not checked:\n{run.stdout}")


def matches(config: Config) -> bool:
    started = time.monotonic()
    violated, output = check(config)
    result = f"{violated} violated" if violated else "no violation"
    if violated == config.violates:
        print(f"check_models: {config.name}: {result}, as expected ({time.monotonic() - started:.0f} s)", flush=True)
        return True
    wanted = f"{config.violates} violated" if config.violates else "no violation"
    print(f"{output}\ncheck_models: {config.name}: {result}, expected {wanted}", file=sys.stderr, flush=True)
    return False


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--install", action="store_true", help="download the pinned model checker and stop")
    parser.add_argument("--model", choices=sorted(path.name for path in MODELS.iterdir()), help="check only this model")
    parser.add_argument("--quick", action="store_true", help="leave out the configurations marked weekly")
    args = parser.parse_args(argv)
    if args.install:
        install()
        return 0
    configs = [read(path) for path in sorted(MODELS.glob(f"{args.model or '*'}/*.cfg"))]
    configs = [config for config in configs if not (args.quick and config.weekly)]
    # A violation stops its run early on one core; a full search uses them all.
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(matches, [config for config in configs if config.violates]))
    results += [matches(config) for config in configs if not config.violates]
    return 0 if results and all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
