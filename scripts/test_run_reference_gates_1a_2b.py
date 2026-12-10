"""Runner accounting tests for the local 1A–2B reference gate suite."""

import importlib.util
import unittest
from pathlib import Path

RUNNER_PATH = Path(__file__).with_name("run-reference-gates-1a-2b.py")
SPEC = importlib.util.spec_from_file_location("reference_gates_runner", RUNNER_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ReferenceGateRunnerTests(unittest.TestCase):
    def test_counts_selected_test_headers(self):
        output = "running 1 test\ntest test_a ... ok\ntest result: ok. 1 passed; 0 failed;"
        self.assertEqual(MODULE.selected_count(output), 1)
        self.assertEqual(MODULE.result_counts(output), (1, 0))

    def test_zero_match_is_not_a_pass(self):
        with self.assertRaisesRegex(ValueError, "zero-match"):
            MODULE.validate_selection(0, 0, 0, 0)

    def test_failed_cargo_selection_is_not_a_pass(self):
        with self.assertRaisesRegex(ValueError, "failed or zero-match"):
            MODULE.validate_selection(101, 1, 0, 1)


if __name__ == "__main__":
    unittest.main()
