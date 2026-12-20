"""The scheduled fuzz runner and its workflow (#1611)."""

import base64
import contextlib
import importlib.util
import io
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[3]


def load_fuzz():
    spec = importlib.util.spec_from_file_location("ci_fuzz", ROOT / "scripts" / "ci" / "fuzz.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fuzz = load_fuzz()


def completed(code: int) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=code)


class TargetsTest(unittest.TestCase):
    def test_targets_are_the_manifest_binaries_in_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "Cargo.toml"
            manifest.write_text(
                '[package]\nname = "x"\n\n[[bin]]\nname = "b"\n\n[[bin]]\nname = "a"\n'
            )
            self.assertEqual(fuzz.targets(manifest), ["b", "a"])

    def test_a_run_reads_seeds_and_regressions_within_the_limits(self):
        command = fuzz.run_command("manifest", 30, "nightly-2026-12-01")
        self.assertEqual(command[:5], ["cargo", "+nightly-2026-12-01", "fuzz", "run", "manifest"])
        flags = command[command.index("--") + 1 :]
        # New inputs land in the ignored first directory, never the tracked seeds.
        self.assertEqual(command[5:8], ["generated/manifest", "corpus/manifest", "regressions/manifest"])
        self.assertIn("-max_total_time=30", flags)
        self.assertIn(f"-timeout={fuzz.INPUT_TIMEOUT_SECONDS}", flags)
        self.assertIn(f"-rss_limit_mb={fuzz.MEMORY_LIMIT_MB}", flags)
        self.assertIn(f"-malloc_limit_mb={fuzz.MEMORY_LIMIT_MB}", flags)


class CrashReportTest(unittest.TestCase):
    def test_small_inputs_print_inline_and_large_ones_by_size(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "fuzz") as tmp:
            artifacts = Path(tmp)
            (artifacts / "crash-small").write_bytes(b"\x00boom")
            (artifacts / "nested").mkdir()
            (artifacts / "nested" / "oom-large").write_bytes(b"x" * (fuzz.INLINE_BYTES + 1))
            lines = fuzz.crash_report(artifacts)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].endswith(base64.b64encode(b"\x00boom").decode()), lines[0])
        self.assertIn(f"({fuzz.INLINE_BYTES + 1} bytes", lines[1])

    def test_no_artifacts_directory_reports_nothing(self):
        self.assertEqual(fuzz.crash_report(ROOT / "fuzz" / "no-such-artifacts"), [])


class MainTest(unittest.TestCase):
    def run_main(self, argv, codes):
        calls = []

        def fake_run(command, **_kwargs):
            calls.append(command)
            return completed(codes.get(command[4] if command[2] == "fuzz" else "fetch", 0))

        # A scratch fuzz/ with the real manifest, so a run creates nothing in the tree.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        scratch = Path(tmp.name)
        shutil.copy(fuzz.FUZZ / "Cargo.toml", scratch / "Cargo.toml")
        stderr = io.StringIO()
        with (
            mock.patch.object(fuzz, "FUZZ", scratch),
            mock.patch.object(fuzz.subprocess, "run", side_effect=fake_run),
            contextlib.redirect_stderr(stderr),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code = fuzz.main(argv)
        return code, calls, stderr.getvalue()

    def test_an_unknown_target_runs_nothing(self):
        code, calls, stderr = self.run_main(["--target", "nope"], {})
        self.assertEqual(code, 2)
        self.assertEqual(calls, [])
        self.assertIn("nope", stderr)

    def test_a_drifted_lock_file_stops_before_fuzzing(self):
        code, calls, stderr = self.run_main([], {"fetch": 101})
        self.assertEqual(code, 2)
        self.assertEqual(len(calls), 1)
        self.assertIn("Cargo.lock", stderr)

    def test_one_failing_target_fails_the_run_after_every_target_ran(self):
        known = fuzz.targets(fuzz.FUZZ / "Cargo.toml")
        code, calls, stderr = self.run_main(["--seconds", "1"], {known[0]: 1})
        self.assertEqual(code, 1)
        self.assertEqual([call[4] for call in calls[1:]], known)
        self.assertIn(f"fuzz target {known[0]} failed", stderr)


class WorkflowTest(unittest.TestCase):
    """Structure only, per the release-test rules: never step names."""

    def setUp(self):
        doc = yaml.safe_load((ROOT / ".github" / "workflows" / "fuzz.yml").read_text())
        doc["on"] = doc.pop(True, doc.get("on"))  # YAML 1.1 reads a bare `on` as True.
        self.doc = doc

    def test_runs_on_a_schedule_or_by_hand_never_on_pull_requests(self):
        self.assertEqual(set(self.doc["on"]), {"schedule", "workflow_dispatch"})

    def test_reads_the_repository_only(self):
        self.assertEqual(self.doc["permissions"], {"contents": "read"})

    def test_runs_the_fuzz_script_then_uploads_crashes_on_failure(self):
        (job,) = self.doc["jobs"].values()
        steps = job["steps"]
        runner = next(
            i for i, step in enumerate(steps) if "scripts/ci/fuzz.py" in step.get("run", "")
        )
        upload = next(
            i
            for i, step in enumerate(steps)
            if step.get("uses", "").startswith("actions/upload-artifact")
        )
        self.assertGreater(upload, runner)
        self.assertEqual(steps[upload]["if"], "failure()")
        self.assertEqual(steps[upload]["with"]["path"], "fuzz/artifacts/")


if __name__ == "__main__":
    unittest.main()
