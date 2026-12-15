from __future__ import annotations

import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


MODULE_PATH = Path(__file__).with_name("validate-qemu-status-read-matrix.py")
SPEC = importlib.util.spec_from_file_location("validate_qemu_status_read_matrix", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)


def report_for(case: str) -> dict[str, object]:
    forced: dict[str, object] = {}
    if case == "mapping-ready":
        forced["mapping_bootstrap"] = {
            "records": ["OFFER", "SELECT", "CONFIRM", "READY"],
            "ready_reached": True,
            "status_delivered_after_ready": True,
        }
    else:
        forced["negative_case"] = {"case": case}
    return {"forced_kernel_status": forced}


class StatusReadMatrixValidatorTests(unittest.TestCase):
    def create_artifacts(self, root: Path) -> None:
        for case in VALIDATOR.EXPECTED_CASES:
            artifact = root / f"{VALIDATOR.ARTIFACT_PREFIX}{case}"
            artifact.mkdir()
            (artifact / VALIDATOR.REPORT_NAME).write_text(
                json.dumps(report_for(case)), encoding="utf-8"
            )

    def test_requires_all_case_artifacts_and_runs_strict_validator_per_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.create_artifacts(root)
            with patch.object(VALIDATOR.subprocess, "run") as strict_run:
                reports = VALIDATOR.validate_matrix(root, Path.cwd())
            self.assertEqual(set(reports), VALIDATOR.EXPECTED_CASES)
            self.assertEqual(strict_run.call_count, len(VALIDATOR.EXPECTED_CASES))

    def test_rejects_missing_case_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.create_artifacts(root)
            shutil.rmtree(root / f"{VALIDATOR.ARTIFACT_PREFIX}wrong-pin")
            with self.assertRaisesRegex(ValueError, "missing=.*wrong-pin"):
                VALIDATOR.validate_matrix(root, Path.cwd())

    def test_rejects_duplicate_or_cross_bound_case_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.create_artifacts(root)
            wrong_pin = root / f"{VALIDATOR.ARTIFACT_PREFIX}wrong-pin" / VALIDATOR.REPORT_NAME
            wrong_pin.write_text(json.dumps(report_for("revoked-pin")), encoding="utf-8")
            with patch.object(VALIDATOR.subprocess, "run"):
                with self.assertRaisesRegex(ValueError, "cross-bound report"):
                    VALIDATOR.validate_matrix(root, Path.cwd())

    def test_rejects_duplicate_reports_inside_one_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.create_artifacts(root)
            artifact = root / f"{VALIDATOR.ARTIFACT_PREFIX}wrong-pin" / "nested"
            artifact.mkdir()
            (artifact / VALIDATOR.REPORT_NAME).write_text(
                json.dumps(report_for("wrong-pin")), encoding="utf-8"
            )
            with patch.object(VALIDATOR.subprocess, "run"):
                with self.assertRaisesRegex(ValueError, "exactly one"):
                    VALIDATOR.validate_matrix(root, Path.cwd())


if __name__ == "__main__":
    unittest.main()
