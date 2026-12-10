"""Tests for the draft mesh Phase 0 Rust test selector loader."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("run-mesh-phase0-contract-tests.py")
SPEC = importlib.util.spec_from_file_location("mesh_phase0_runner", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class ContractSelectorTests(unittest.TestCase):
    def load(self, contracts):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "map.json"
            path.write_text(json.dumps({"contracts": contracts}), encoding="utf-8")
            return RUNNER.load_contracts(path)

    def test_accepts_distinct_nonempty_contract_selectors(self):
        contracts = [
            {"id": "enrollment", "test_selector": "enrollment_is_bound"},
            {"id": "leases", "test_selector": "lease_rejects_stale_epoch"},
        ]

        self.assertEqual(self.load(contracts), contracts)

    def test_rejects_duplicate_contract_ids(self):
        with self.assertRaisesRegex(SystemExit, "duplicate contract id"):
            self.load([
                {"id": "same", "test_selector": "first"},
                {"id": "same", "test_selector": "second"},
            ])

    def test_rejects_duplicate_selectors(self):
        with self.assertRaisesRegex(SystemExit, "duplicate test selector"):
            self.load([
                {"id": "first", "test_selector": "same_test"},
                {"id": "second", "test_selector": "same_test"},
            ])

    def test_rejects_non_string_contract_id(self):
        with self.assertRaisesRegex(SystemExit, "contract id must be"):
            self.load([{"id": 7, "test_selector": "valid_test"}])

    def test_rejects_empty_selector(self):
        with self.assertRaisesRegex(SystemExit, "invalid test selector"):
            self.load([{"id": "contract", "test_selector": "  "}])


if __name__ == "__main__":
    unittest.main()
