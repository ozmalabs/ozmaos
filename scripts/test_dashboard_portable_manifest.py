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
        sdk_root = os.environ.get("OZMA_SDK_ROOT")
        if not sdk_root or not Path(sdk_root).exists():
            raise unittest.SkipTest("set OZMA_SDK_ROOT to the exact pinned SDK checkout")
        cls.sdk_root = Path(sdk_root)
        cls.validator = MODULE.load_sdk_validator(cls.sdk_root)
        cls.manifest = MODULE.load_json(MODULE.MANIFEST_PATH)
        cls.deployment = MODULE.load_json(MODULE.DEPLOYMENT_PATH)

    def test_pinned_sdk_accepts_public_manifest_and_digest_repeats(self) -> None:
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

    def test_missing_required_private_settings_is_rejected_before_translation(self) -> None:
        changed = copy.deepcopy(self.manifest)
        changed["capabilities"] = [
            row for row in changed["capabilities"]
            if row["id"] != "org.ozma.app.settings.private"
        ]
        self.assertEqual(MODULE.validate_document(changed, self.validator), [])
        with self.assertRaisesRegex(ValueError, "private settings as a required"):
            MODULE.runtime_manifest(changed, self.deployment)

    def test_absent_optional_logging_does_not_gain_host_log_append(self) -> None:
        changed = copy.deepcopy(self.manifest)
        changed["capabilities"] = [
            row for row in changed["capabilities"]
            if row["id"] != "org.ozma.app.logging.write"
        ]
        self.assertEqual(MODULE.validate_document(changed, self.validator), [])
        runtime = MODULE.runtime_manifest(changed, self.deployment)
        self.assertNotIn("org.ozma.log.append", runtime["optional_capabilities"])
        self.assertIn("org.ozma.log.read", runtime["optional_capabilities"])

    def test_incompatible_schema_and_sdk_contract_fail_closed(self) -> None:
        for field, value in (("schema", "org.ozma.portable-app/99"), ("sdk_contract", "99")):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.manifest)
                changed[field] = value
                self.assertTrue(MODULE.validate_document(changed, self.validator))

    def test_duplicate_capability_aliases_are_rejected(self) -> None:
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
