"""Unit tests for the local image/recovery evidence runner."""

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

RUNNER_PATH = Path(__file__).with_name("run-image-recovery-conformance.py")
sys.path.insert(0, str(RUNNER_PATH.parent))
SPEC = importlib.util.spec_from_file_location("image_recovery_runner", RUNNER_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ImageRecoveryEvidenceTests(unittest.TestCase):
    def test_positive_signed_boot_log_needs_all_guest_markers(self):
        valid = "secureboot-state=1\nozmaos-secureboot-selected-slot=A\nozmad: reconcile generation=1"
        MODULE.verify_positive_log(valid, "A")

        with self.assertRaisesRegex(ValueError, "lacks markers"):
            MODULE.verify_positive_log("secureboot-state=1", "A")

    def test_negative_firmware_rejection_cannot_reach_guest(self):
        MODULE.verify_negative_log("BdsDxe: Access Denied")
        with self.assertRaisesRegex(ValueError, "lacks firmware"):
            MODULE.verify_negative_log("booting guest")
        with self.assertRaisesRegex(ValueError, "reached a guest marker"):
            MODULE.verify_negative_log("Access Denied\nsecureboot-state=1")

    def test_retained_hash_must_match_exact_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "fixture.log"
            path.write_bytes(b"retained test evidence\n")
            expected = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(MODULE.verify_hash(path, expected), expected)
            with self.assertRaisesRegex(ValueError, "does not match pinned"):
                MODULE.verify_hash(path, "0" * 64)

    def test_self_contained_3a_bundle_invokes_file_closure_validator(self):
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / "bootcount-trial-report.json"
            report.write_text(json.dumps({
                "classification": "development-qemu-secureboot-trial-recovery",
                "qualification": "none",
                "inputs": {"kernel": {"sha256": "a" * 64}},
                "artifacts": {"boot.esp": {"sha256": "b" * 64}},
            }))
            record = {
                "evidence_level": "guest-tested",
                "report": str(report),
                "report_sha256": hashlib.sha256(report.read_bytes()).hexdigest(),
            }
            with patch.object(MODULE.subprocess, "run", return_value=MODULE.subprocess.CompletedProcess(
                args=[], returncode=0, stdout="valid"
            )) as run:
                result = MODULE.verify_self_contained_trial_rollback({"self_contained_trial_rollback_3a": record})
            self.assertEqual(result["status"], "verified")
            self.assertEqual(result["kernel_sha256"], "a" * 64)
            command = run.call_args.args[0]
            self.assertIn("--verify-files", command)

    def test_2k_manifest_verifies_staged_module_and_helper_hashes(self):
        from kernel_payload_manifest import OUTPUT_ARTIFACTS, render_manifest

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            output = root / "2k"
            output.mkdir()
            sources = []
            for name in ("kernel", "module", "helper", "runner"):
                source = root / f"source-{name}"
                source.write_bytes(name.encode())
                sources.append(source)
            for name, filename in OUTPUT_ARTIFACTS.items():
                if name.startswith("qemu_log_"):
                    slot = name.removeprefix("qemu_log_")
                    content = f"secureboot-state=1\nkernel-payload=present\nozmaos-secureboot-selected-slot={slot}\n"
                elif name.endswith("_log"):
                    content = "Access Denied\n"
                else:
                    content = name
                (output / filename).write_text(content)
            manifest = render_manifest(
                output, *sources[:3], ["A", "B", "recovery"], runner=sources[3]
            )
            manifest_path = output / "kernel-enabled-image-manifest.json"
            record = {
                "evidence_level": "guest-tested",
                "manifest": str(manifest_path),
                "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
            }
            result = MODULE.verify_kernel_payload_2k({"kernel_payload_2k": record})
            self.assertEqual(result["status"], "verified")
            self.assertEqual(result["module_sha256"], manifest["artifacts"]["module"]["sha256"])
            self.assertEqual(result["helper_sha256"], manifest["artifacts"]["helper"]["sha256"])
            self.assertFalse(result["module_loaded"])

    def test_2k_manifest_mutation_is_rejected(self):
        from kernel_payload_manifest import OUTPUT_ARTIFACTS, render_manifest

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            output = root / "2k"
            output.mkdir()
            sources = []
            for name in ("kernel", "module", "helper", "runner"):
                source = root / f"source-{name}"
                source.write_bytes(name.encode())
                sources.append(source)
            for name, filename in OUTPUT_ARTIFACTS.items():
                if name.startswith("qemu_log_"):
                    slot = name.removeprefix("qemu_log_")
                    content = f"secureboot-state=1\nkernel-payload=present\nozmaos-secureboot-selected-slot={slot}\n"
                elif name.endswith("_log"):
                    content = "Access Denied\n"
                else:
                    content = name
                (output / filename).write_text(content)
            render_manifest(output, *sources[:3], ["A", "B", "recovery"], runner=sources[3])
            manifest_path = output / "kernel-enabled-image-manifest.json"
            record = {
                "evidence_level": "guest-tested",
                "manifest": str(manifest_path),
                "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
            }
            (output / "inputs/helper").write_bytes(b"mutated helper")
            with self.assertRaisesRegex(ValueError, "helper artifact is missing or has a SHA-256 mismatch"):
                MODULE.verify_kernel_payload_2k({"kernel_payload_2k": record})


if __name__ == "__main__":
    unittest.main()
