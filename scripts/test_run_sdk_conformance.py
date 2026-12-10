"""Test exact selected-test accounting for the SDK conformance runner."""

import importlib.util
import unittest
from pathlib import Path

RUNNER_PATH = Path(__file__).with_name("run-sdk-conformance.py")
SPEC = importlib.util.spec_from_file_location("sdk_conformance_runner", RUNNER_PATH)
assert SPEC is not None and SPEC.loader is not None
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class TestSdkConformanceSelection(unittest.TestCase):
    def test_counts_cargo_suites(self):
        output = "running 2 tests\n...\ntest result: ok. 2 passed; 0 failed;"
        self.assertEqual(RUNNER.selected_count(output), 2)

    def test_rejects_zero_match(self):
        with self.assertRaises(ValueError):
            RUNNER.validate_selection(0, 0, 0, 0)

    def test_rejects_failed_selection(self):
        with self.assertRaises(ValueError):
            RUNNER.validate_selection(0, 1, 0, 1)


if __name__ == "__main__":
    unittest.main()
