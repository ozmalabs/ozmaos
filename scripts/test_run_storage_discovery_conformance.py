"""Unit tests for storage discovery conformance runner inputs and reporting."""

import importlib.util
import unittest
from pathlib import Path

RUNNER = Path(__file__).with_name("run-storage-discovery-conformance.py")
SPEC = importlib.util.spec_from_file_location("storage_discovery_runner", RUNNER)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class StorageDiscoveryRunnerTests(unittest.TestCase):
    def test_all_selectors_are_distinct_and_sources_exist(self):
        selectors = [selector for _, selector in MODULE.SELECTORS]
        self.assertEqual(len(selectors), len(set(selectors)))
        self.assertTrue(all((MODULE.ROOT / path).exists() for path in MODULE.SOURCES))

    def test_fixture_tree_digest_is_stable_and_nonempty(self):
        digest = MODULE.digest(MODULE.ROOT / "core/ozmad/tests/fixtures/storage")
        self.assertEqual(len(digest), 64)
        self.assertTrue(int(digest, 16))


if __name__ == "__main__":
    unittest.main()
