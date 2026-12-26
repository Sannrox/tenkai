"""The model checker's runner, its documented results and its workflow (#1755)."""

import contextlib
import importlib
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[3]
ROW = re.compile(r"^\| `(\w+\.cfg)` \|.*\| (?:no error|`(\w+)` violated) \|$", re.MULTILINE)
SOURCE = re.compile(r"`([\w/-]+\.rs)`")

with mock.patch.object(sys, "path", [str(ROOT / "scripts" / "ci"), *sys.path]):
    check_models = importlib.import_module("check_models")

FOLDERS = sorted(path for path in check_models.MODELS.iterdir() if path.is_dir())


class CheckModelsTest(unittest.TestCase):
    def run_with(self, violated, *argv) -> tuple[int, str]:
        """Run with a stand-in checker: `violated` maps a configuration to its result."""
        errors = io.StringIO()
        with (
            mock.patch.object(check_models, "check", lambda config: (violated(config), "")),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(errors),
        ):
            return check_models.main(list(argv)), errors.getvalue()

    def test_passes_only_when_every_result_is_the_documented_one(self):
        self.assertEqual(self.run_with(lambda config: config.violates), (0, ""))
        for name, result in [("MutantNoCheck", None), ("MutantNoCheck", "TypeOK"), ("SpokeStandby", "TypeOK")]:
            code, errors = self.run_with(
                lambda config: result if config.path.stem == name else config.violates
            )
            self.assertEqual(code, 1)
            self.assertIn(f"{name}.cfg", errors)

    def test_quick_keeps_every_mutant_and_one_clean_run_of_every_model(self):
        def ran(*argv) -> set:
            configs = set()
            self.run_with(lambda config: configs.add(config) or config.violates, *argv)
            return configs

        every, quick = ran(), ran("--quick")
        self.assertEqual({config.path for config in every}, set(check_models.MODELS.glob("*/*.cfg")))
        self.assertEqual({config for config in every - quick if config.violates}, set())
        self.assertEqual(
            {config.module for config in quick if not config.violates}, {config.module for config in every}
        )

    def test_a_configuration_must_state_its_result_and_its_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "New.cfg"
            (Path(tmp) / "One.tla").touch()
            config.write_text("SPECIFICATION Spec\n")
            with self.assertRaisesRegex(ValueError, "New.cfg"):
                check_models.read(config)
            config.write_text("\\* New. Expected: Safe violated.\n")
            self.assertEqual(check_models.read(config)[1:3], ("One", "Safe"))
            (Path(tmp) / "Two.tla").touch()
            with self.assertRaisesRegex(ValueError, "New.cfg"):
                check_models.read(config)

    def test_a_run_that_checked_nothing_is_an_error(self):
        config = check_models.read(check_models.MODELS / "hub-writer-lease" / "MutantNoCheck.cfg")
        for code, output in [(0, ""), (1, "Parsing or semantic analysis failed."), (1, "Error: Deadlock reached.")]:
            run = mock.Mock(returncode=code, stdout=output)
            with mock.patch.object(check_models.subprocess, "run", return_value=run), self.assertRaises(ValueError):
                check_models.check(config)

    def test_every_readme_documents_the_result_of_every_configuration(self):
        for folder in FOLDERS:
            rows = ROW.findall((folder / "README.md").read_text())
            configs = [check_models.read(path) for path in folder.glob("*.cfg")]
            self.assertCountEqual(rows, [(c.path.name, c.violates or "") for c in configs], folder.name)


class WorkflowTest(unittest.TestCase):
    """Structure only, per the release-test rules: never step names."""

    def setUp(self):
        doc = yaml.safe_load((ROOT / ".github" / "workflows" / "model-check.yml").read_text())
        doc["on"] = doc.pop(True, doc.get("on"))  # YAML 1.1 reads a bare `on` as True.
        self.doc = doc

    def test_runs_when_a_model_or_the_code_it_mirrors_changes(self):
        paths = self.doc["on"]["pull_request"]["paths"]
        self.assertIn("docs/decisions/models/**", paths)
        for folder in FOLDERS:
            mirrored = SOURCE.findall((folder / "README.md").read_text())
            self.assertTrue(mirrored, folder.name)
            for source in mirrored:
                self.assertIn(source, paths, folder.name)
        for pattern in paths:
            # A moved file would silently stop triggering the check.
            self.assertTrue(list(ROOT.glob(pattern)), pattern)

    def test_reads_the_repository_only(self):
        self.assertEqual(self.doc["permissions"], {"contents": "read"})

    def test_pull_requests_run_quick_and_the_schedule_runs_everything(self):
        self.assertIn("schedule", self.doc["on"])
        (job,) = self.doc["jobs"].values()
        runs = [(step["run"], step.get("if")) for step in job["steps"] if "run" in step]
        script = "python3 scripts/ci/check_models.py"
        self.assertEqual(
            runs,
            [
                (f"{script} --install", None),
                (f"{script} --quick", "github.event_name == 'pull_request'"),
                (script, "github.event_name != 'pull_request'"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
