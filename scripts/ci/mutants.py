#!/usr/bin/env python3
"""Mutation-test the fencing and convergence code (#1664).

The scheduled `Mutants` workflow calls this; run it by hand the same way:

    python3 scripts/ci/mutants.py run --group sqlite [--shard 0]
    python3 scripts/ci/mutants.py report [--group sqlite]

`run` changes one expression at a time in the files `scripts/ci/mutants.toml`
names and runs the tests of its group against each change. It fails only when
the tests could not judge the mutants, for example because they fail on
unchanged code. `report` reads every shard and exits 1 when a mutant survived
that the file does not list with a reason, or when a listed one no longer
survives. A mutant that makes the tests hang counts as caught.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CONFIG = ROOT / "scripts" / "ci" / "mutants.toml"
RESULTS = ROOT / "target" / "mutants"

# cargo-mutants: all caught, some survived, some timed out. Anything else
# means the mutants were not judged.
JUDGED = {0, 2, 3}
DEFAULTS = {"files": [], "lease_files": [], "test_args": [], "postgres": False}


@dataclass(frozen=True)
class Group:
    name: str
    shards: int
    targets: list[str]
    files: list[str]
    lease_files: list[str]
    test_args: list[str]
    postgres: bool


def load(config: Path) -> tuple[list[Group], Counter[str]]:
    """The groups, and how often each known survivor may survive."""
    with config.open("rb") as file:
        doc = tomllib.load(file)
    groups = [Group(**{**DEFAULTS, **group}) for group in doc["group"]]
    known: Counter[str] = Counter()
    for entry in doc.get("survivor", []):
        if not entry.get("reason", "").strip():
            raise ValueError(f"known survivor without a reason: {entry['mutant']}")
        known[entry["mutant"]] += entry.get("count", 1)
    return groups, known


def result_dir(group: Group, shard: int) -> Path:
    return RESULTS / f"{group.name}-{shard}"


def scope(group: Group) -> list[str]:
    """Patterns for the names of the group's mutants, which read
    `path:line:column: replace <function> -> ...` or
    `path:line:column: replace <operator> with ... in <function>`."""
    return [f"^{re.escape(path)}:" for path in group.files] + [
        rf"^{re.escape(path)}:.*(: replace | in )\S*(\b|_)lease" for path in group.lease_files
    ]


def run_command(group: Group, shard: int) -> list[str]:
    return [
        "cargo",
        "mutants",
        "--workspace",
        "--cargo-arg=--locked",
        *(f"--file={path}" for path in group.files + group.lease_files),
        *(f"--re={pattern}" for pattern in scope(group)),
        f"--shard={shard}/{group.shards}",
        "--sharding=round-robin",
        f"--output={result_dir(group, shard)}",
        *(["--features=postgres"] if group.postgres else []),
        # Also narrows the build, which `cargo test` arguments would not.
        *(f"--cargo-arg={target}" for target in group.targets),
        "--",
        *(["--", *group.test_args] if group.test_args else []),
    ]


def without_position(name: str) -> str:
    """`src/a.rs:12:5: replace ...` as `src/a.rs: replace ...`, which survives
    edits elsewhere in the file."""
    return re.sub(r"^([^:]+):\d+:\d+: ", r"\1: ", name)


def judge(groups: list[Group], known: Counter[str]) -> tuple[list[str], list[str]]:
    """The surviving mutants, and every reason the run fails."""
    survivors: list[str] = []
    problems: list[str] = []
    for group in groups:
        seen: set[str] = set()
        for shard in range(group.shards):
            path = result_dir(group, shard) / "mutants.out" / "outcomes.json"
            if not path.is_file():
                problems.append(f"no result for {group.name} shard {shard}")
                continue
            result = json.loads(path.read_text())
            mutants = [o for o in result["outcomes"] if o["scenario"] != "Baseline"]
            if len(mutants) != result["total_mutants"]:
                problems.append(f"{group.name} shard {shard} stopped after {len(mutants)} of {result['total_mutants']} mutants")
            for outcome in mutants:
                mutant = outcome["scenario"]["Mutant"]
                # cargo-mutants 27.1 tests deleted struct fields whatever --re says.
                if not any(re.search(pattern, mutant["name"]) for pattern in scope(group)):
                    continue
                seen.add(mutant["file"])
                if outcome["summary"] == "MissedMutant":
                    survivors.append(mutant["name"])
        for path in group.files + group.lease_files:
            if path not in seen:
                problems.append(f"{group.name}: no mutants in {path}; was it moved?")
    found = Counter(map(without_position, survivors))
    for name in survivors:
        if found[without_position(name)] > known[without_position(name)]:
            problems.append(f"survived: {name}")
    paths = {path for group in groups for path in group.files + group.lease_files}
    for name, count in known.items():
        if name.split(": ")[0] in paths and found[name] < count:
            problems.append(f"listed as a survivor {count} time(s) but found {found[name]}: {name}")
    return survivors, problems


def run(group: Group, shard: int) -> int:
    result_dir(group, shard).mkdir(parents=True, exist_ok=True)
    # Debug information is most of the build time and no test reads it.
    environment = {**os.environ, "CARGO_PROFILE_DEV_DEBUG": "0"}
    if not group.postgres:
        # The embedded store refuses to open while it is set.
        environment.pop("TENKAI_POSTGRES_URL", None)
    code = subprocess.run(run_command(group, shard), cwd=ROOT, env=environment).returncode
    return 0 if code in JUDGED else 1


def report(groups: list[Group], known: Counter[str]) -> int:
    survivors, problems = judge(groups, known)
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "survivors.txt").write_text("".join(f"{name}\n" for name in survivors))
    print(f"{len(survivors)} surviving mutant(s), {len(problems)} problem(s)")
    for problem in problems:
        print(f"  {problem}", file=sys.stderr)
    if problems:
        print(
            "Add a test that catches a new survivor, or list it in "
            "scripts/ci/mutants.toml with the reason no test does.",
            file=sys.stderr,
        )
    return 1 if problems else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    groups, known = load(CONFIG)
    names = [group.name for group in groups]
    runner = commands.add_parser("run", help="test the mutants of one shard")
    runner.add_argument("--group", required=True, choices=names)
    runner.add_argument("--shard", type=int, default=0)
    reporter = commands.add_parser("report", help="judge the results of every shard")
    reporter.add_argument("--group", action="append", choices=names, help="judge only these groups")
    args = parser.parse_args(argv)
    if args.command == "report":
        return report([g for g in groups if g.name in (args.group or names)], known)
    group = next(g for g in groups if g.name == args.group)
    if not 0 <= args.shard < group.shards:
        parser.error(f"{group.name} has shards 0 to {group.shards - 1}")
    return run(group, args.shard)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
