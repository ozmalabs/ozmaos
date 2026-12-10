"""Tests for workload lifecycle test selection and result parsing."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("run-workload-lifecycle-conformance.py")
SPEC = importlib.util.spec_from_file_location("workload_lifecycle_runner", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class WorkloadLifecycleRunnerTests(unittest.TestCase):
    def test_counts_selected_and_passed_tests(self) -> None:
        output = """running 1 test
test workload::fake_adapter_passes_reusable_lifecycle_conformance ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 368 filtered out
"""
        self.assertEqual(MODULE.selected_count(output), 1)
        self.assertEqual(MODULE.result_counts(output), (1, 0))
        MODULE.validate_selection(0, 1, 1, 0)

    def test_rejects_zero_match_selector(self) -> None:
        with self.assertRaisesRegex(ValueError, "zero-match selector"):
            MODULE.validate_selection(0, 0, 0, 0)

    def test_rejects_failed_selector(self) -> None:
        with self.assertRaisesRegex(ValueError, "failed or zero-match selector"):
            MODULE.validate_selection(101, 1, 0, 1)


if __name__ == "__main__":
    unittest.main()
