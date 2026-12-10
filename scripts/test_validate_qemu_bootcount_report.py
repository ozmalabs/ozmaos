#!/usr/bin/env python3
"""Tests for the machine-readable 3A QEMU trial/recovery report."""

from __future__ import annotations

import hashlib
import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("validate-qemu-bootcount-report.py")
SPEC = importlib.util.spec_from_file_location("validate_qemu_bootcount_report", MODULE_PATH)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def report_fixture(root: Path) -> dict:
    def record(name: str) -> dict:
        path = root / name
        path.write_bytes(name.encode())
        return {"path": str(path), "size_bytes": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

    runner = record("runner.sh")
    qemu = {**record("qemu"), "version": "QEMU fake"}
    inputs = {key: record(key) for key in MODULE.INPUT_KEYS}
    inputs["kernel"]["classification"] = "provisional-development-input"
    inputs["secure_boot_test_certificate"]["classification"] = "distro-snakeoil-public-test-certificate"
    artifacts = {key: record(f"artifact-{key}") for key in MODULE.ARTIFACT_KEYS}
    return {
        "report_version": 1,
        "classification": "development-qemu-secureboot-trial-recovery",
        "evidence_level": "guest-tested",
        "qualification": "none",
        "result": "passed",
        "source": {"revision": "a" * 40, "worktree_dirty": True, "runner": runner},
        "environment": {"host": "Linux test", "qemu": qemu, "rustc": "rustc fake", "cargo": "cargo fake"},
        "inputs": inputs,
        "artifacts": artifacts,
        "phase_results": [
            {"phase": "seed", "slot": "A", "settings": "revision 1, value 0x05", "result": "passed"},
            {"phase": "trial", "slot": "B", "settings": "revision 2 committed; reply discarded before boot interruption", "result": "passed"},
            {"phase": "fallback", "slot": "A", "settings": "revision 2, value 0x06, original receipt recovered", "result": "passed"},
            {"phase": "recovery", "slot": "recovery", "update_outcome": "synthetic signed health rejection recorded and reopened", "result": "passed"},
        ],
        "limitations": ["provisional kernel", "synthetic authority", "no physical power-loss claim"],
    }


class BootcountReportTests(unittest.TestCase):
    def test_accepts_ordered_development_phases_and_explicit_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            report = report_fixture(Path(directory))
            self.assertEqual(MODULE.validate(report)["result"], "passed")

    def test_rejects_phase_reordering_and_missing_trial(self):
        with tempfile.TemporaryDirectory() as directory:
            report = report_fixture(Path(directory))
            report["phase_results"][1], report["phase_results"][2] = report["phase_results"][2], report["phase_results"][1]
            with self.assertRaisesRegex(ValueError, "unexpected phase"):
                MODULE.validate(report)
            report = report_fixture(Path(directory))
            report["phase_results"].pop(1)
            with self.assertRaisesRegex(ValueError, "four ordered phases"):
                MODULE.validate(report)

    def test_rejects_qualification_or_non_provisional_kernel_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            report = report_fixture(Path(directory))
            report["qualification"] = "qualified"
            with self.assertRaisesRegex(ValueError, "must not claim qualification"):
                MODULE.validate(report)
            report = report_fixture(Path(directory))
            report["inputs"]["kernel"]["classification"] = "production"
            with self.assertRaisesRegex(ValueError, "provisional development input"):
                MODULE.validate(report)

    def test_optional_file_verification_detects_mutated_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            report = report_fixture(Path(directory))
            MODULE.verify_files(report)
            Path(report["artifacts"]["boot.esp"]["path"]).write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "size differs|digest differs"):
                MODULE.verify_files(report)

    def test_relative_report_paths_verify_after_bundle_relocation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = report_fixture(root)
            records = [report["source"]["runner"], report["environment"]["qemu"]]
            records.extend(report["inputs"].values())
            records.extend(report["artifacts"].values())
            for item in records:
                item["path"] = Path(item["path"]).relative_to(root).as_posix()
            destination = root.parent / f"{root.name}-relocated"
            shutil.copytree(root, destination)
            try:
                MODULE.validate(report)
                MODULE.verify_files(report, destination)
            finally:
                shutil.rmtree(destination)


if __name__ == "__main__":
    unittest.main()
