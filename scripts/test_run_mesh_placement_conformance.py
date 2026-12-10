"""Tests for mesh-placement conformance selector accounting."""

import importlib.util
import unittest
from pathlib import Path

RUNNER_PATH = Path(__file__).with_name("run-mesh-placement-conformance.py")
SPEC = importlib.util.spec_from_file_location("mesh_placement_runner", RUNNER_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class MeshPlacementRunnerTests(unittest.TestCase):
    def test_counts_cargo_test_suites(self):
        output = "running 2 tests\n\nrunning 0 tests\n"
        self.assertEqual(MODULE.selected_count(output), 2)

    def test_rejects_zero_match_success(self):
        self.assertEqual(MODULE.selected_count("running 0 tests\n"), 0)
        with self.assertRaisesRegex(ValueError, "matched zero tests"):
            MODULE.validate_selection(0, 0, 0, 0)

    def test_rejects_test_failure_or_command_failure(self):
        with self.assertRaisesRegex(ValueError, "failed"):
            MODULE.validate_selection(0, 1, 0, 1)
        with self.assertRaisesRegex(ValueError, "exit=101"):
            MODULE.validate_selection(101, 1, 1, 0)


if __name__ == "__main__":
    unittest.main()
