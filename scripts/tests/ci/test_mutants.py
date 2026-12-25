"""The scheduled mutation runner and its workflow (#1664)."""

import contextlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[3]


def load_mutants():
    spec = importlib.util.spec_from_file_location("ci_mutants", ROOT / "scripts" / "ci" / "mutants.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


mutants = load_mutants()

CONFIG = """
[[group]]
name = "core"
shards = 2
files = ["src/a.rs"]
targets = ["--lib"]

[[group]]
name = "store"
shards = 1
lease_files = ["src/b.rs"]
targets = ["--lib"]

[[survivor]]
mutant = "src/a.rs: replace < with <= in wait"
reason = "the poll interval hides the difference"
"""

KNOWN = "src/a.rs:7:5: replace < with <= in wait"


class ReportTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.results = Path(tmp.name) / "results"
        self.config = Path(tmp.name) / "mutants.toml"
        self.config.write_text(CONFIG)
        self.shard("core-0", [(KNOWN, "MissedMutant")])
        self.shard("core-1", [("src/a.rs:9:5: replace go with ()", "CaughtMutant")])
        self.shard("store-0", [("src/b.rs:3:5: replace take_lease with ()", "Timeout")])

    def shard(self, name, outcomes, total=None):
        out = self.results / name / "mutants.out"
        out.mkdir(parents=True, exist_ok=True)
        listed = [{"scenario": "Baseline", "summary": "Success"}] + [
            {"scenario": {"Mutant": {"name": mutant, "file": mutant.split(":")[0]}}, "summary": summary}
            for mutant, summary in outcomes
        ]
        total = len(outcomes) if total is None else total
        (out / "outcomes.json").write_text(json.dumps({"outcomes": listed, "total_mutants": total}))

    def report(self, *argv):
        stderr = io.StringIO()
        with (
            mock.patch.object(mutants, "RESULTS", self.results),
            mock.patch.object(mutants, "CONFIG", self.config),
            contextlib.redirect_stderr(stderr),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code = mutants.main(["report", *argv])
        return code, stderr.getvalue(), (self.results / "survivors.txt").read_text()

    def test_known_survivors_and_hangs_pass_and_survivors_are_published(self):
        self.assertEqual(self.report(), (0, "", f"{KNOWN}\n"))

    def test_a_new_survivor_fails_and_is_named(self):
        new = "src/b.rs:3:5: replace take_lease with ()"
        self.shard("store-0", [(new, "MissedMutant")])
        code, stderr, survivors = self.report()
        self.assertEqual(code, 1)
        self.assertIn(f"survived: {new}", stderr)
        self.assertIn(new, survivors)

    def test_a_second_survivor_like_a_known_one_fails(self):
        self.shard("core-1", [("src/a.rs:70:5: replace < with <= in wait", "MissedMutant")])
        code, stderr, _ = self.report()
        self.assertEqual(code, 1)
        self.assertIn("src/a.rs:70:5", stderr)

    def test_a_listed_survivor_that_is_now_caught_fails(self):
        self.shard("core-0", [(KNOWN, "CaughtMutant")])
        code, stderr, _ = self.report()
        self.assertEqual(code, 1)
        self.assertIn("found 0: src/a.rs: replace < with <= in wait", stderr)

    def test_a_missing_or_unfinished_shard_fails(self):
        (self.results / "core-1" / "mutants.out" / "outcomes.json").unlink()
        self.shard("core-0", [(KNOWN, "MissedMutant")], total=5)
        code, stderr, _ = self.report()
        self.assertEqual(code, 1)
        self.assertIn("no result for core shard 1", stderr)
        self.assertIn("core shard 0 stopped after 1 of 5", stderr)

    def test_a_scoped_file_without_mutants_fails(self):
        self.shard("store-0", [])
        code, stderr, _ = self.report()
        self.assertEqual(code, 1)
        self.assertIn("no mutants in src/b.rs", stderr)

    def test_a_survivor_outside_the_scope_is_ignored(self):
        mutant = "delete field id from struct Object expression in upsert_plan"
        taken = ("src/b.rs:3:5: replace take_lease with ()", "CaughtMutant")
        self.shard("store-0", [taken, (f"src/b.rs:9:5: {mutant}", "MissedMutant")])
        self.assertEqual(self.report()[0], 0)

    def test_one_group_is_judged_alone(self):
        self.shard("core-0", [("src/a.rs:1:1: replace x with ()", "MissedMutant")])
        self.assertEqual(self.report("--group", "store")[0], 0)

    def test_a_known_survivor_needs_a_reason(self):
        self.config.write_text(CONFIG.replace("the poll interval hides the difference", " "))
        with self.assertRaisesRegex(ValueError, "without a reason"):
            mutants.load(self.config)


class RunTest(unittest.TestCase):
    def test_scope_is_whole_files_and_lease_functions(self):
        groups, _ = mutants.load(mutants.CONFIG)
        group = next(g for g in groups if g.name == "sqlite")
        patterns = [
            arg.removeprefix("--re=") for arg in mutants.run_command(group, 0) if arg.startswith("--re=")
        ]
        plans, leases = group.lease_files[0], group.files[0]
        for name, chosen in {
            f"{leases}:1:1: replace decode with ()": True,
            f"{plans}:1:1: replace require_lease -> Result<()> with Ok(())": True,
            f"{plans}:1:1: replace SqliteStore::lease_takeover with ()": True,
            f"{plans}:1:1: replace < with > in SqliteStore::grant_lease": True,
            f"{plans}:1:1: replace SqliteStore::release_plan with ()": False,
            f"{plans}:1:1: replace SqliteStore::create_plan with ()": False,
        }.items():
            with self.subTest(name):
                self.assertEqual(any(re.search(p, name) for p in patterns), chosen)

    def test_only_unjudged_mutants_fail_a_run(self):
        # 0 caught, 2 survivors, 3 timeouts; 4 is a failing baseline.
        for code, expected in {0: 0, 2: 0, 3: 0, 4: 1, 1: 1}.items():
            with (
                self.subTest(code),
                tempfile.TemporaryDirectory() as tmp,
                mock.patch.object(mutants, "RESULTS", Path(tmp)),
                mock.patch.object(
                    mutants.subprocess, "run", return_value=subprocess.CompletedProcess([], code)
                ),
            ):
                self.assertEqual(mutants.main(["run", "--group", "fencing"]), expected)

    def test_only_the_postgres_group_sees_the_database(self):
        # The embedded store refuses to open while the variable is set.
        for name, expected in {"sqlite": None, "postgres": "postgresql://x"}.items():
            with (
                self.subTest(name),
                tempfile.TemporaryDirectory() as tmp,
                mock.patch.object(mutants, "RESULTS", Path(tmp)),
                mock.patch.dict(mutants.os.environ, {"TENKAI_POSTGRES_URL": "postgresql://x"}),
                mock.patch.object(
                    mutants.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)
                ) as run,
            ):
                mutants.main(["run", "--group", name])
                self.assertEqual(run.call_args.kwargs["env"].get("TENKAI_POSTGRES_URL"), expected)


class WorkflowTest(unittest.TestCase):
    """Structure only, per the release-test rules: never step names."""

    def setUp(self):
        doc = yaml.safe_load((ROOT / ".github" / "workflows" / "mutants.yml").read_text())
        doc["on"] = doc.pop(True, doc.get("on"))  # YAML 1.1 reads a bare `on` as True.
        self.doc = doc

    def test_runs_on_a_schedule_or_by_hand_never_on_pull_requests(self):
        self.assertEqual(set(self.doc["on"]), {"schedule", "workflow_dispatch"})

    def test_reads_the_repository_only(self):
        self.assertEqual(self.doc["permissions"], {"contents": "read"})

    def test_every_shard_of_every_group_runs(self):
        matrix = self.doc["jobs"]["mutants"]["strategy"]["matrix"]
        jobs = [(group, shard) for group in matrix["group"] for shard in matrix["shard"]]
        jobs += [(entry["group"], entry["shard"]) for entry in matrix["include"]]
        groups, _ = mutants.load(mutants.CONFIG)
        self.assertCountEqual(jobs, [(g.name, shard) for g in groups for shard in range(g.shards)])

    def test_survivors_are_judged_after_every_shard_then_published(self):
        report = self.doc["jobs"]["report"]
        self.assertEqual(report["needs"], "mutants")
        self.assertEqual(report["if"], "${{ !cancelled() }}")
        steps = report["steps"]
        judge = next(i for i, s in enumerate(steps) if "mutants.py report" in s.get("run", ""))
        upload = next(
            i for i, s in enumerate(steps) if s.get("uses", "").startswith("actions/upload-artifact")
        )
        self.assertGreater(upload, judge)
        self.assertEqual(steps[upload]["if"], "${{ !cancelled() }}")
        self.assertEqual(steps[upload]["with"]["path"], "target/mutants/survivors.txt")


if __name__ == "__main__":
    unittest.main()
