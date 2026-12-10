"""Tests for selector accounting in the mesh/lease conformance runner."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
RUNNER_PATH = ROOT / "scripts/run-mesh-lease-conformance.py"
SPEC = importlib.util.spec_from_file_location("mesh_lease_conformance", RUNNER_PATH)
assert SPEC is not None and SPEC.loader is not None
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class MeshLeaseConformanceRunnerTests(unittest.TestCase):
    def test_counts_multiple_cargo_test_binaries(self) -> None:
        output = "running 3 tests\ntest one ... ok\n\nrunning 1 test\ntest two ... ok\n"
        self.assertEqual(RUNNER.count_selected_tests(output), 4)

    def test_zero_match_is_detectable(self) -> None:
        self.assertEqual(RUNNER.count_selected_tests("running 0 tests\n"), 0)

    def test_suite_selectors_are_named_and_limitations_are_explicit(self) -> None:
        self.assertEqual(set(RUNNER.SUITES), {"mesh", "leases"})
        for cases in RUNNER.SUITES.values():
            self.assertTrue(cases)
            self.assertTrue(all(label and selector for label, selector in cases))
        self.assertTrue(any("distributed" in item for item in RUNNER.LIMITATIONS))


if __name__ == "__main__":
    unittest.main()
