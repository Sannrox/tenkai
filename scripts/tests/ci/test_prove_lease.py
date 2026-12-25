"""The lease proof runner and its workflow (#1672, #1736)."""

import contextlib
import importlib
import io
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[3]
OFF = re.compile(r"ASSUME (?:\w+ == )?(\w+) = FALSE\b")

with mock.patch.object(sys, "path", [str(ROOT / "scripts" / "ci"), *sys.path]):
    prove_lease = importlib.import_module("prove_lease")


class ProveLeaseTest(unittest.TestCase):
    def prove(self, name, holds) -> int:
        """Run with a stand-in checker: `holds` maps the proof text to a verdict."""
        with (
            mock.patch.object(prove_lease, "check", lambda folder, proof: (holds((folder / proof).read_text()), "")),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return prove_lease.main(["--model", name] if name else [])

    def test_passes_only_when_every_guard_matters(self):
        for name, model in prove_lease.PROOFS.items():
            self.assertEqual(self.prove(name, lambda proof: not OFF.search(proof)), 0, name)
            self.assertEqual(self.prove(name, lambda proof: False), 1, name)
            for guard in model.guards:
                self.assertEqual(self.prove(name, lambda proof: OFF.findall(proof) in ([], [guard])), 1, guard)

    def test_one_failing_model_fails_the_run(self):
        for name, model in prove_lease.PROOFS.items():
            broken = f"MODULE {model.module}Proofs"
            self.assertEqual(self.prove(None, lambda proof: broken not in proof and not OFF.search(proof)), 1, name)

    def test_every_guard_the_proof_assumes_is_switched_off_once(self):
        for name, model in prove_lease.PROOFS.items():
            proof = (prove_lease.MODELS / name / f"{model.module}Proofs.tla").read_text()
            assumed = re.findall(r"ASSUME (?:\w+ == )?(\w+) = TRUE\b", proof)
            self.assertCountEqual(model.guards, assumed, name)

    def test_a_run_that_checked_nothing_is_an_error(self):
        for code, output in [(0, "All 0 obligations proved."), (1, "Could not parse"), (0, "")]:
            run = mock.Mock(returncode=code, stdout=output)
            with mock.patch.object(prove_lease.subprocess, "run", return_value=run), self.assertRaises(ValueError):
                prove_lease.check(ROOT, "")


class WorkflowTest(unittest.TestCase):
    """Structure only, per the release-test rules: never step names."""

    def setUp(self):
        doc = yaml.safe_load((ROOT / ".github" / "workflows" / "lease-proof.yml").read_text())
        doc["on"] = doc.pop(True, doc.get("on"))  # YAML 1.1 reads a bare `on` as True.
        self.doc = doc

    def test_runs_when_the_model_or_its_proof_changes(self):
        paths = self.doc["on"]["pull_request"]["paths"]
        matched = {path for pattern in paths for path in ROOT.glob(pattern)}
        for name, model in prove_lease.PROOFS.items():
            self.assertIn(prove_lease.MODELS / name / f"{model.module}Proofs.tla", matched)
            self.assertIn(prove_lease.MODELS / name / f"{model.module}.tla", matched)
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
