"""Unit tests for storage runner selector-count parsing."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("run-storage-conformance.py")
SPEC = importlib.util.spec_from_file_location("run_storage_conformance", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class SelectorCountTests(unittest.TestCase):
    def test_python_unittest_count(self):
        self.assertEqual(MODULE.selected_count("python", "Ran 1 test in 0.02s\n"), 1)
        self.assertEqual(MODULE.selected_count("python", "Ran 2 tests in 0.02s\n"), 2)

    def test_cargo_sums_empty_and_selected_binary_targets(self):
        output = "running 0 tests\n\nrunning 1 test\ntest passed\n"
        self.assertEqual(MODULE.selected_count("cargo", output), 1)

    def test_empty_selector_is_detected(self):
        self.assertEqual(MODULE.selected_count("cargo", "running 0 tests\n"), 0)
        self.assertEqual(MODULE.selected_count("python", "Ran 0 tests in 0.01s\n"), 0)


if __name__ == "__main__":
    unittest.main()
