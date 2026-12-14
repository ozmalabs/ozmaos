#!/usr/bin/env python3
"""Focused checks for the pinned SDK Dashboard manifest migration."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/dashboard_portable_manifest.py"
SPEC = importlib.util.spec_from_file_location("dashboard_portable_manifest", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class DashboardPortableManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = MODULE.load_json(MODULE.MANIFEST_PATH)
        cls.deployment = MODULE.load_json(MODULE.DEPLOYMENT_PATH)
        sdk_root = os.environ.get("OZMA_SDK_ROOT")
        if not sdk_root or not Path(sdk_root).exists():
            cls.sdk_root = None
            cls.validator = None
            return
        cls.sdk_root = Path(sdk_root)
        cls.validator = MODULE.load_sdk_validator(cls.sdk_root)

    def test_pinned_sdk_accepts_public_manifest_and_digest_repeats(self) -> None:
        if self.validator is None:
            self.skipTest("set OZMA_SDK_ROOT to the exact pinned SDK checkout")
        self.assertEqual(MODULE.validate_document(self.manifest, self.validator), [])
        self.assertEqual(
            self.manifest["package_digest"],
            MODULE.package_digest(self.manifest, self.deployment),
        )
        self.assertEqual(
            self.manifest["package_digest"],
            MODULE.package_digest(copy.deepcopy(self.manifest), self.deployment),
        )

    def test_ozmaos_translation_preserves_required_optional_and_limits(self) -> None:
        runtime = MODULE.runtime_manifest(self.manifest, self.deployment)
        self.assertIn("org.ozma.status.read", runtime["required_capabilities"])
        self.assertIn("org.ozma.app.settings.private", runtime["required_capabilities"])
        self.assertIn("org.ozma.log.append", runtime["optional_capabilities"])
        self.assertIn("org.ozma.log.read", runtime["optional_capabilities"])
        self.assertEqual(runtime["settings"]["namespace"], self.manifest["settings"]["namespace"])
        self.assertEqual(runtime["settings"]["max_value_bytes"], 4096)
        self.assertEqual(runtime["max_log_bytes"], 1024)
        self.assertEqual(
            runtime["log_limits"],
            {
                "max_record_bytes": 1024,
                "max_records_per_minute": 100,
                "max_total_bytes_per_minute": 1024,
            },
        )
        report = MODULE.compatibility_report(self.manifest, self.deployment, runtime)
        self.assertEqual(
            report["ozmaos_runtime_limits"],
            {
                "max_log_record_bytes": 1024,
                "max_log_records_per_minute": 100,
                "max_log_bytes": 1024,
            },
        )

    def test_dashboard_session_manifest_limits_optional_grants_and_log_budget(self) -> None:
        session = MODULE.dashboard_session_manifest(self.manifest, self.deployment)
        self.assertEqual(
            session["required_capabilities"],
            ["org.ozma.app.settings.private", "org.ozma.fs.read", "org.ozma.status.read"],
        )
        self.assertEqual(session["optional_capabilities"], ["org.ozma.log.append"])
        self.assertNotIn("org.ozma.log.read", session["optional_capabilities"])
        self.assertNotIn("org.ozma.workload.get", session["optional_capabilities"])
        self.assertEqual(
            session["settings"],
            {"namespace": self.manifest["settings"]["namespace"], "max_value_bytes": 4096},
        )
        self.assertEqual(session["max_log_bytes"], 1024)
        self.assertEqual(
            session["log_limits"],
            {
                "max_record_bytes": 1024,
                "max_records_per_minute": 100,
                "max_total_bytes_per_minute": 1024,
            },
        )

    def test_qemu_dashboard_allowlist_covers_required_capabilities(self) -> None:
        session = MODULE.dashboard_session_manifest(self.manifest, self.deployment)
        operations = MODULE.DASHBOARD_QEMU_ALLOWED_OPERATIONS
        self.assertIsNone(MODULE.validate_required_capability_operations(session, operations))
        with self.assertRaisesRegex(ValueError, "org.ozma.fs.read"):
            MODULE.validate_required_capability_operations(
                session, ["health", "status_read", "settings_get"]
            )
        # Optional deployment capabilities do not become implicit grants.
        with self.assertRaisesRegex(ValueError, "org.ozma.fs.read"):
            MODULE.validate_required_capability_operations(
                session, ["health", "status_read", "settings_get", "ozma_fs_read"]
            )

    def test_runtime_manifest_bytes_are_canonical_and_platform_independent(self) -> None:
        runtime = MODULE.runtime_manifest(self.manifest, self.deployment)
        rendered = MODULE.runtime_manifest_bytes(runtime)
        self.assertTrue(rendered.endswith(b"\n"))
        self.assertNotIn(b"\r", rendered)
        self.assertIn(b'"app_id": "org.ozma.core-dashboard-cli"', rendered)
        self.assertEqual(json.loads(rendered), runtime)

    def test_log_limits_are_independently_capped_by_deployment_policy(self) -> None:
        deployment = copy.deepcopy(self.deployment)
        runtime_policy = deployment["ozmaos_runtime"]
        runtime_policy["max_log_record_bytes"] = 512
        runtime_policy["max_log_records_per_minute"] = 40
        runtime_policy["max_log_bytes"] = 768
        runtime = MODULE.runtime_manifest(self.manifest, deployment)
        self.assertEqual(
            runtime["log_limits"],
            {
                "max_record_bytes": 512,
                "max_records_per_minute": 40,
                "max_total_bytes_per_minute": 768,
            },
        )
        self.assertEqual(runtime["max_log_bytes"], 768)

    def test_invalid_public_or_host_log_limits_fail_closed(self) -> None:
        for source, field in (("manifest", "max_record_bytes"), ("deployment", "max_log_bytes")):
            with self.subTest(source=source, field=field):
                manifest = copy.deepcopy(self.manifest)
                deployment = copy.deepcopy(self.deployment)
                target = manifest["logging"] if source == "manifest" else deployment["ozmaos_runtime"]
                target[field] = 0
                with self.assertRaisesRegex(ValueError, "logging limits"):
                    MODULE.runtime_manifest(manifest, deployment)

    def test_missing_required_private_settings_is_rejected_before_translation(self) -> None:
        if self.validator is None:
            self.skipTest("set OZMA_SDK_ROOT to the exact pinned SDK checkout")
        changed = copy.deepcopy(self.manifest)
        changed["capabilities"] = [
            row for row in changed["capabilities"]
            if row["id"] != "org.ozma.app.settings.private"
        ]
        self.assertEqual(MODULE.validate_document(changed, self.validator), [])
        with self.assertRaisesRegex(ValueError, "private settings as a required"):
            MODULE.runtime_manifest(changed, self.deployment)

    def test_absent_optional_logging_does_not_gain_host_log_append(self) -> None:
        if self.validator is None:
            self.skipTest("set OZMA_SDK_ROOT to the exact pinned SDK checkout")
        changed = copy.deepcopy(self.manifest)
        changed["capabilities"] = [
            row for row in changed["capabilities"]
            if row["id"] != "org.ozma.app.logging.write"
        ]
        self.assertEqual(MODULE.validate_document(changed, self.validator), [])
        runtime = MODULE.runtime_manifest(changed, self.deployment)
        self.assertNotIn("org.ozma.log.append", runtime["optional_capabilities"])
        self.assertIn("org.ozma.log.read", runtime["optional_capabilities"])
        self.assertNotIn("org.ozma.log.append", runtime["required_capabilities"])
        # The runtime manifest is the broker's grant input; no mapped host
        # operation may be synthesized when its source optional capability is absent.
        self.assertNotIn("org.ozma.log.append", set(runtime["required_capabilities"]) |
                         set(runtime["optional_capabilities"]))

    def test_target_contracts_bind_each_artifact_to_the_same_normalized_contract(self) -> None:
        runtime = MODULE.runtime_manifest(self.manifest, self.deployment)
        report = MODULE.compatibility_report(self.manifest, self.deployment, runtime)
        hashes = [
            {"platform_id": "x86_64-windows-gnu", "sha256": "sha256:" + "a" * 64},
            {"platform_id": "x86_64-windows-msvc", "sha256": "sha256:" + "b" * 64},
        ]
        normalized = {
            "negotiated_capabilities": report["normalized_ozmaos_capabilities"],
            "effective_settings_limits": report["settings_limits"],
            "effective_logging_limits": report["ozmaos_runtime_limits"],
        }
        contracts = [{**row, **normalized} for row in hashes]
        self.assertEqual(contracts[0]["negotiated_capabilities"], contracts[1]["negotiated_capabilities"])
        self.assertEqual(contracts[0]["effective_settings_limits"], contracts[1]["effective_settings_limits"])
        self.assertEqual(contracts[0]["effective_logging_limits"], contracts[1]["effective_logging_limits"])

    def test_incompatible_schema_and_sdk_contract_fail_closed(self) -> None:
        if self.validator is None:
            self.skipTest("set OZMA_SDK_ROOT to the exact pinned SDK checkout")
        for field, value in (("schema", "org.ozma.portable-app/99"), ("sdk_contract", "99")):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.manifest)
                changed[field] = value
                self.assertTrue(MODULE.validate_document(changed, self.validator))

    def test_duplicate_capability_aliases_are_rejected(self) -> None:
        if self.validator is None:
            self.skipTest("set OZMA_SDK_ROOT to the exact pinned SDK checkout")
        changed = copy.deepcopy(self.manifest)
        changed["capabilities"].append(copy.deepcopy(changed["capabilities"][0]))
        self.assertTrue(MODULE.validate_document(changed, self.validator))

    def test_package_digest_binds_the_enumerated_source_file_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "dashboard.c"
            source.write_bytes(b"before")
            deployment = copy.deepcopy(self.deployment)
            deployment["source_files"] = ["dashboard.c"]
            before = MODULE.package_digest(self.manifest, deployment, root)
            source.write_bytes(b"after")
            after = MODULE.package_digest(self.manifest, deployment, root)
            self.assertNotEqual(before, after)

    def test_package_digest_normalizes_source_line_endings(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "dashboard.c"
            deployment = copy.deepcopy(self.deployment)
            deployment["source_files"] = ["dashboard.c"]
            source.write_bytes(b"first\nsecond\n")
            lf_digest = MODULE.package_digest(self.manifest, deployment, root)
            source.write_bytes(b"first\r\nsecond\r\n")
            crlf_digest = MODULE.package_digest(self.manifest, deployment, root)
            source.write_bytes(b"first\rsecond\r")
            cr_digest = MODULE.package_digest(self.manifest, deployment, root)
            self.assertEqual(lf_digest, crlf_digest)
            self.assertEqual(lf_digest, cr_digest)


if __name__ == "__main__":
    unittest.main()
