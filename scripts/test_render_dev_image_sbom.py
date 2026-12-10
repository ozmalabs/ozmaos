#!/usr/bin/env python3
"""Focused tests for deterministic development-image SPDX output."""

from __future__ import annotations

import importlib.util
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("render-dev-image-sbom.py")
SPEC = importlib.util.spec_from_file_location("render_dev_image_sbom", MODULE_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def fake_manifest():
    digest = "a" * 64
    return {
        "manifest_version": 1,
        "classification": "development-only",
        "qualification": "none",
        "inputs": {
            "kernel": {"sha256": digest, "size_bytes": 1, "classification": "provisional-development-input"},
            "ozmad": {"sha256": digest, "size_bytes": 2},
            "busybox": {"sha256": digest, "size_bytes": 3},
        },
        "tools": {
            "cpio": {"sha256": digest, "version": "GNU cpio fake"},
            "python": {"sha256": digest, "version": "Python fake"},
        },
        "outputs": {
            "initramfs.cpio": {"sha256": digest, "size_bytes": 4},
            "initramfs.cpio.gz": {"sha256": digest, "size_bytes": 5},
        },
    }


class DevImageSbomTests(unittest.TestCase):
    def test_output_is_deterministic_and_lists_observed_inputs_tools_and_archives(self):
        manifest = fake_manifest()
        first = MODULE.render(manifest, 0)
        second = MODULE.render(manifest, 0)
        self.assertEqual(first, second)
        self.assertEqual(first["spdxVersion"], "SPDX-2.3")
        self.assertIn("qualification=none", first["comment"])
        packages = {entry["SPDXID"]: entry for entry in first["packages"]}
        self.assertIn("SPDXRef-Input-kernel", packages)
        self.assertIn("SPDXRef-Input-ozmad", packages)
        self.assertIn("SPDXRef-Input-busybox", packages)
        self.assertIn("SPDXRef-Tool-cpio", packages)
        self.assertIn("SPDXRef-Output-Cpio", packages)
        self.assertIn("SPDXRef-Output-Gzip", packages)
        self.assertEqual(packages["SPDXRef-Input-kernel"]["checksums"][0]["checksumValue"], "a" * 64)

    def test_non_development_and_non_provisional_kernel_are_rejected(self):
        manifest = fake_manifest()
        manifest["qualification"] = "physical-board-qualified"
        with self.assertRaisesRegex(ValueError, "development-only"):
            MODULE.render(manifest)
        manifest = fake_manifest()
        manifest["inputs"]["kernel"]["classification"] = "qualified"
        with self.assertRaisesRegex(ValueError, "provisional"):
            MODULE.render(manifest)

    def test_malformed_digest_and_epoch_are_rejected(self):
        manifest = fake_manifest()
        manifest["tools"]["cpio"]["sha256"] = "ABC"
        with self.assertRaisesRegex(ValueError, "lowercase SHA-256"):
            MODULE.render(manifest)
        with self.assertRaisesRegex(ValueError, "SOURCE_DATE_EPOCH"):
            MODULE.render(fake_manifest(), -1)

    def test_cli_artifact_verification_rehashes_inputs_tools_and_archives(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = fake_manifest()

            def artifact(name: str, content: bytes) -> dict:
                path = root / name
                path.write_bytes(content)
                return {"path": str(path), "sha256": hashlib.sha256(content).hexdigest(), "size_bytes": len(content)}

            for key in ("kernel", "ozmad", "busybox"):
                content = key.encode()
                manifest["inputs"][key] = {**artifact(key, content), "classification": "provisional-development-input" if key == "kernel" else "development-only-input"}
            for key in manifest["tools"]:
                manifest["tools"][key] = {**artifact(f"tool-{key}", key.encode()), "version": f"{key} fake"}
            for key in manifest["outputs"]:
                content = key.encode()
                record = artifact(key, content)
                manifest["outputs"][key] = {"sha256": record["sha256"], "size_bytes": record["size_bytes"]}

            provenance_path = root / "provenance.json"
            provenance_path.write_text(json.dumps(manifest), encoding="utf-8")
            MODULE.verify_artifacts(manifest, provenance_path)

            (root / "ozmad").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "differs from provenance"):
                MODULE.verify_artifacts(manifest, provenance_path)


if __name__ == "__main__":
    unittest.main()
