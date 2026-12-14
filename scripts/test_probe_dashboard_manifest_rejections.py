#!/usr/bin/env python3
"""Unit checks for incompatible Dashboard manifest probes (SDK-independent)."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROBE_PATH = ROOT / "scripts/probe_dashboard_manifest_rejections.py"
SPEC = importlib.util.spec_from_file_location("probe_dashboard_manifest_rejections", PROBE_PATH)
PROBE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(PROBE)


class RejectIncompatibleValidator:
    @staticmethod
    def validate(document):
        errors = []
        if document.get("schema") != "org.ozma.portable-app/1":
            errors.append("unsupported schema")
        if document.get("sdk_contract") != "1":
            errors.append("unsupported sdk_contract")
        return errors


class DashboardManifestRejectionProbeTests(unittest.TestCase):
    def test_probes_both_incompatible_fields_against_the_actual_document(self):
        manifest = {
            "schema": "org.ozma.portable-app/1",
            "sdk_contract": "1",
            "app_id": "org.ozma.core-dashboard-cli",
        }
        result = PROBE.probe_document(manifest, RejectIncompatibleValidator)
        self.assertEqual(
            [(case["field"], case["value"], case["rejected"]) for case in result["cases"]],
            [("schema", "org.ozma.portable-app/99", True), ("sdk_contract", "99", True)],
        )
        self.assertTrue(all(case["errors"] for case in result["cases"]))

    def test_probe_fails_if_validator_accepts_either_incompatible_variant(self):
        class AcceptEverything:
            @staticmethod
            def validate(_document):
                return []

        with self.assertRaisesRegex(ValueError, "accepted incompatible schema"):
            PROBE.probe_document({"schema": "org.ozma.portable-app/1", "sdk_contract": "1"}, AcceptEverything)


if __name__ == "__main__":
    unittest.main()
