"""The lease proof runner and its workflow (#1672)."""

import contextlib
import importlib
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[3]

with mock.patch.object(sys, "path", [str(ROOT / "scripts" / "ci"), *sys.path]):
    prove_lease = importlib.import_module("prove_lease")


class ProveLeaseTest(unittest.TestCase):
    def prove(self, holds) -> int:
        """Run with a stand-in checker: `holds` maps the proof text to a verdict."""
        with (
            mock.patch.object(prove_lease, "check", lambda proof: (holds(proof), "")),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return prove_lease.main([])

    def test_passes_only_when_both_guards_matter(self):
        self.assertEqual(self.prove(lambda proof: "= FALSE" not in proof), 0)
        self.assertEqual(self.prove(lambda proof: False), 1)
        for guard in prove_lease.GUARDS:
            ignored = f"{guard} = FALSE"
            self.assertEqual(self.prove(lambda proof: "= FALSE" not in proof or ignored in proof), 1, guard)

    def test_a_run_that_checked_nothing_is_an_error(self):
        for code, output in [(0, "All 0 obligations proved."), (1, "Could not parse"), (0, "")]:
            run = mock.Mock(returncode=code, stdout=output)
            with mock.patch.object(prove_lease.subprocess, "run", return_value=run), self.assertRaises(ValueError):
                prove_lease.check("")


class WorkflowTest(unittest.TestCase):
    """Structure only, per the release-test rules: never step names."""

    def setUp(self):
        doc = yaml.safe_load((ROOT / ".github" / "workflows" / "lease-proof.yml").read_text())
        doc["on"] = doc.pop(True, doc.get("on"))  # YAML 1.1 reads a bare `on` as True.
        self.doc = doc

    def test_runs_when_the_model_or_its_proof_changes(self):
        paths = self.doc["on"]["pull_request"]["paths"]
        matched = {path for pattern in paths for path in ROOT.glob(pattern)}
        self.assertIn(prove_lease.MODEL / prove_lease.PROOF, matched)
        self.assertIn(prove_lease.MODEL / "HubWriterLease.tla", matched)
        for pattern in paths:
            # A moved file would silently stop triggering the proof.
            self.assertTrue(list(ROOT.glob(pattern)), pattern)

    def test_reads_the_repository_only(self):
        self.assertEqual(self.doc["permissions"], {"contents": "read"})

    def test_installs_the_checker_then_proves(self):
        (job,) = self.doc["jobs"].values()
        runs = [step["run"] for step in job["steps"] if "run" in step]
        self.assertEqual(
            runs, ["python3 scripts/ci/prove_lease.py --install", "python3 scripts/ci/prove_lease.py"]
        )


if __name__ == "__main__":
    unittest.main()
