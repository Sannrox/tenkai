"""Core-crate dependency growth and upward crate edges fail; the rest passes."""

import importlib.util
import tomllib
import unittest

from scripts.tests.release import ROOT

DEPENDENCY_GRAPH = ROOT / "scripts" / "dependency-graph.py"


def load_checker():
    spec = importlib.util.spec_from_file_location("dependency_graph", DEPENDENCY_GRAPH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def package(name, normal=(), dev=(), build=()):
    deps = [{"name": dep, "kind": None} for dep in normal]
    deps += [{"name": dep, "kind": "dev"} for dep in dev]
    deps += [{"name": dep, "kind": "build"} for dep in build]
    return {"name": name, "dependencies": deps}


POLICY = {
    "layers": [["wire"], ["core"], ["adapter"]],
    "core": {"crate": "core", "allowed": ["serde"]},
}


def metadata(*packages):
    return {"packages": list(packages)}


class DependencyGraph(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_checker()

    def check(self, *packages):
        return self.mod.violations(metadata(*packages), POLICY)

    def test_the_allowed_graph_passes(self):
        self.assertEqual(
            self.check(
                package("wire"),
                package("core", normal=["wire", "serde"]),
                package("adapter", normal=["core", "wire", "reqwest"]),
            ),
            [],
        )

    def test_a_new_core_dependency_names_the_crate_and_the_policy(self):
        [violation] = self.check(
            package("wire"),
            package("core", normal=["wire", "serde", "axum"]),
            package("adapter", normal=["core"]),
        )
        self.assertIn("axum", violation)
        self.assertIn("scripts/dependency-graph.toml", violation)

    def test_a_dropped_core_dependency_must_leave_the_allowlist(self):
        [violation] = self.check(
            package("wire"), package("core", normal=["wire"]), package("adapter")
        )
        self.assertIn("no longer depends on serde", violation)

    def test_dev_and_build_dependencies_do_not_count(self):
        self.assertEqual(
            self.check(
                package("wire", dev=["adapter"]),
                package("core", normal=["serde"], dev=["axum"], build=["prost-build"]),
                package("adapter"),
            ),
            [],
        )

    def test_an_edge_to_a_higher_layer_fails(self):
        [violation] = self.check(
            package("wire", normal=["core"]),
            package("core", normal=["serde"]),
            package("adapter"),
        )
        self.assertIn("wire depends on core", violation)

    def test_an_edge_within_one_layer_fails(self):
        policy = {**POLICY, "layers": [["wire"], ["core"], ["adapter", "twin"]]}
        [violation] = self.mod.violations(
            metadata(
                package("wire"),
                package("core", normal=["serde"]),
                package("adapter", normal=["twin"]),
                package("twin"),
            ),
            policy,
        )
        self.assertIn("adapter depends on twin", violation)

    def test_a_workspace_crate_without_a_layer_fails(self):
        violations = self.check(
            package("wire"), package("core", normal=["serde"]), package("adapter"), package("new")
        )
        self.assertEqual(len(violations), 1)
        self.assertIn("new has no layer", violations[0])

    def test_the_checked_in_policy_parses(self):
        with (ROOT / "scripts" / "dependency-graph.toml").open("rb") as file:
            policy = tomllib.load(file)
        names = [name for layer in policy["layers"] for name in layer]
        self.assertEqual(len(names), len(set(names)))
        self.assertIn(policy["core"]["crate"], names)


if __name__ == "__main__":
    unittest.main()
