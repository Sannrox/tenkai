"""The proof runner and its workflow (#1670)."""

import contextlib
import hashlib
import importlib.util
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[3]


def load_prove():
    spec = importlib.util.spec_from_file_location("ci_prove", ROOT / "scripts" / "ci" / "prove.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prove = load_prove()


class ProveTest(unittest.TestCase):
    def run_prover(self, output: str, code: int) -> int:
        stand_in = [sys.executable, "-c", f"import sys; print({output!r}); sys.exit({code})"]
        with (
            mock.patch.object(prove, "prove_command", return_value=stand_in),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return prove.main([])

    def test_passes_only_when_every_proof_held(self):
        held = "Complete - 7 successfully verified harnesses, 0 failures, 7 total."
        self.assertEqual(self.run_prover(held, 0), 0)
        broken = "Complete - 6 successfully verified harnesses, 1 failures, 7 total."
        self.assertEqual(self.run_prover(broken, 1), 1)

    def test_a_run_without_proofs_fails(self):
        self.assertEqual(self.run_prover("No proof harnesses were found to verify.", 0), 1)
        self.assertEqual(
            self.run_prover("Complete - 0 successfully verified harnesses, 0 failures, 0 total.", 0), 1
        )


class InstallTest(unittest.TestCase):
    def test_a_changed_download_is_never_installed(self):
        self.assertEqual(prove.verified(b"x", hashlib.sha256(b"x").hexdigest()), b"x")
        with (
            mock.patch.object(prove.platform, "system", return_value="Linux"),
            mock.patch.object(prove.platform, "machine", return_value="x86_64"),
            mock.patch.object(prove.urllib.request, "urlopen", return_value=io.BytesIO(b"changed")),
            mock.patch.object(prove.subprocess, "run") as run,
            self.assertRaisesRegex(ValueError, "does not match the pin"),
        ):
            prove.main(["--install"])
        run.assert_not_called()


class WorkflowTest(unittest.TestCase):
    """Structure only, per the release-test rules: never step names."""

    def setUp(self):
        doc = yaml.safe_load((ROOT / ".github" / "workflows" / "proofs.yml").read_text())
        doc["on"] = doc.pop(True, doc.get("on"))  # YAML 1.1 reads a bare `on` as True.
        self.doc = doc

    def test_runs_weekly_and_when_the_proved_code_changes(self):
        self.assertEqual(set(self.doc["on"]), {"pull_request", "schedule", "workflow_dispatch"})
        paths = self.doc["on"]["pull_request"]["paths"]
        self.assertIn("src/oidc_verifier.rs", paths)
        for path in paths:
            # A moved file would silently stop triggering the proofs.
            self.assertTrue((ROOT / path.removesuffix("/**")).exists(), path)

    def test_reads_the_repository_only(self):
        self.assertEqual(self.doc["permissions"], {"contents": "read"})

    def test_installs_the_prover_then_proves(self):
        (job,) = self.doc["jobs"].values()
        runs = [step["run"] for step in job["steps"] if "prove.py" in step.get("run", "")]
        self.assertEqual(runs, ["python3 scripts/ci/prove.py --install", "python3 scripts/ci/prove.py --replay"])


if __name__ == "__main__":
    unittest.main()
