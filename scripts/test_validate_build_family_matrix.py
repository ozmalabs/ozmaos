#!/usr/bin/env python3
"""Negative tests for SDK contract pins in build-family declarations."""

from __future__ import annotations

import copy
import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "validate_build_family_matrix", ROOT / "scripts/validate-build-family-matrix.py"
)
validator = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(validator)
MATRIX = json.loads((ROOT / "docs/build-families/matrix.json").read_text(encoding="utf-8"))
LEDGER = json.loads((ROOT / "docs/work-ledger.json").read_text(encoding="utf-8"))


class BuildFamilySdkPinTests(unittest.TestCase):
    def setUp(self):
        self.matrix = copy.deepcopy(MATRIX)

    def validate(self):
        return validator.validate(self.matrix, LEDGER, "1.14")

    def test_current_matrix_has_development_and_draft_pins_without_qualification(self):
        self.assertEqual(len(self.validate()), len(MATRIX["families"]))

    def test_rejects_abi_pin_that_drifts_from_public_header(self):
        self.matrix["families"][0]["sdk_contracts"][0]["version"] = "1.5"
        with self.assertRaisesRegex(ValueError, "match the development header"):
            self.validate()

    def test_rejects_upstream_draft_pin_without_exact_revision(self):
        self.matrix["families"][0]["sdk_contracts"][1]["revision"] = "moving"
        with self.assertRaisesRegex(ValueError, "pin draft SDK revision"):
            self.validate()

    def test_rejects_missing_contract_declaration(self):
        self.matrix["families"][0]["sdk_contracts"] = []
        with self.assertRaisesRegex(ValueError, "sdk_contracts must be non-empty"):
            self.validate()


if __name__ == "__main__":
    unittest.main()
