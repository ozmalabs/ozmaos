import copy
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "run_3b_evidence_join", Path(__file__).with_name("run-3b-evidence-join.py")
)
assert SPEC and SPEC.loader
JOIN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(JOIN)
validate_join_payload = JOIN.validate_join_payload


class JoinedEvidencePayloadTests(unittest.TestCase):
    def setUp(self):
        self.report = {
            "report_version": 1,
            "classification": "development-only-separate-run-evidence-join",
            "result": "passed",
            "generated_at_utc": "2026-12-10T00:00:00+00:00",
            "provisional_kernel_sha256": "a" * 64,
            "children": {
                "3a_secureboot_trial_fallback_recovery": {
                    "path": "evidence/3a/report.json", "report_sha256": "b" * 64,
                },
                "3b_signed_app_status_settings_generation": {
                    "path": "evidence/3b/report.json", "report_sha256": "c" * 64,
                },
                "3b_update_rollback_appraisal_model": {
                    "path": "evidence/model.json", "report_sha256": "d" * 64,
                },
            },
            "join_assertions": ["children share a kernel", "model selector passed", "guest app passed"],
            "limitations": [
                "The guest children are separate QEMU runs; no runtime correlation is asserted",
                "The evidence is development-only",
                "Kernel transport is unqualified",
                "Update authority is synthetic",
            ],
        }

    def test_accepts_explicit_separate_run_scope(self):
        validate_join_payload(self.report)

    def test_rejects_qualification_relabeling(self):
        report = copy.deepcopy(self.report)
        report["classification"] = "production-qualified-3b"
        with self.assertRaisesRegex(ValueError, "remain separate-run"):
            validate_join_payload(report)

    def test_rejects_missing_separate_run_limit(self):
        report = copy.deepcopy(self.report)
        report["limitations"][0] = "The guest runs passed."
        with self.assertRaisesRegex(ValueError, "disclose separate QEMU runs"):
            validate_join_payload(report)


if __name__ == "__main__":
    unittest.main()
