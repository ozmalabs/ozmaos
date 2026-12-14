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

    def test_runner_executes_and_hashes_shared_file_entry_feed_vector(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(
            "file_entry_feed_matches_shared_vector_across_rust_stores_and_reopen",
            source,
        )
        self.assertIn('"docs/test-vectors/file-entry-feed-v1.json"', source)
        self.assertIn('"platform/windows-host/src/lib.rs"', source)

    def test_runner_executes_and_hashes_private_settings_provider_vector(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(
            "file_backed_settings_provider_matches_shared_vector_across_reopen",
            source,
        )
        self.assertIn('"docs/test-vectors/private-settings-provider-v1.json"', source)
        self.assertIn('"core/ozmad/src/broker_settings.rs"', source)
        self.assertIn('"core/settings-broker/src/lib.rs"', source)

    def test_runner_registers_sequenced_log_provider_vector_consumers_and_hashes(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(
            "sequenced_log_provider_matches_shared_vector_across_reopen",
            source,
        )
        self.assertIn("sequenced-log-provider-v1.json", source)
        for selector in (
            "windows_memory_sequenced_log_matches_shared_vector_and_volatile_reopen",
            "sqlite_sequenced_log_matches_shared_vector_across_reopen",
        ):
            self.assertIn(selector, source)
        self.assertIn('"core/ozmad/src/ozma_log.rs"', source)
        self.assertIn('"platform/windows-host/src/windows_logs.rs"', source)
        self.assertIn('"platform/windows-host/src/windows_log_sqlite.rs"', source)


if __name__ == "__main__":
    unittest.main()
