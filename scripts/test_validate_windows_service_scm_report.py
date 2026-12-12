#!/usr/bin/env python3
"""Mutation checks for the native Windows SCM report validator."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "validate_windows_service_scm_report",
    Path(__file__).with_name("validate-windows-service-scm-report.py"),
)
assert SPEC and SPEC.loader
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)

HASH = "a" * 64
CASES = {
    name: "passed"
    for name in VALIDATOR.REQUIRED_CASES
}
CASES["start_and_running"] = {"status": "passed", "pid": 10}


def report() -> dict:
    return {
        "schema_version": 1,
        "evidence_level": "native-windows-scm-integration",
        "qualified": False,
        "qualification": "none",
        "commit_sha": "b" * 40,
        "run_id": "1234567890",
        "run_attempt": "1",
        "os_build": "{\"Caption\":\"Windows Server\",\"BuildNumber\":\"20348\"}",
        "service_name": "OzmaScm123",
        "fixture_root": "C:\\Program Files\\OzmaScmFixture-123",
        "service_binary_sha256": HASH,
        "launch_artifact_sha256": HASH,
        "catalog_sha256": HASH,
        "config_sha256": HASH,
        "command": "cargo test -p ozmaos-windows-host --test windows_service_scm_lifecycle -- --nocapture",
        "cases": dict(CASES),
        "deferred": ["full provider suite remains open"],
        "cleanup": "passed",
        "failure": None,
    }


class WindowsServiceReportTests(unittest.TestCase):
    def test_accepts_complete_unqualified_report(self) -> None:
        VALIDATOR.validate(report())

    def test_rejects_missing_required_case(self) -> None:
        value = report()
        del value["cases"]["crash_recovery"]
        with self.assertRaisesRegex(ValueError, "missing required lifecycle cases"):
            VALIDATOR.validate(value)

    def test_rejects_malformed_case_status(self) -> None:
        value = report()
        value["cases"]["remove"] = "complete"
        with self.assertRaisesRegex(ValueError, "case remove must be passed"):
            VALIDATOR.validate(value)

    def test_rejects_deferred_required_lifecycle_case(self) -> None:
        for case in (
            "install",
            "start_and_running",
            "pipe_settings_and_ozmafs_put",
            "restart_and_durable_replay",
            "crash_recovery",
            "stop",
            "remove",
            "cleanup",
        ):
            with self.subTest(case=case):
                value = report()
                value["cases"][case] = "deferred: unavailable"
                with self.assertRaisesRegex(ValueError, f"case {case} must be passed"):
                    VALIDATOR.validate(value)

    def test_setup_cases_may_be_exercised(self) -> None:
        value = report()
        value["cases"]["fixture_and_signed_catalog"] = "exercised"
        value["cases"]["service_account_acl_setup"] = {
            "status": "exercised",
            "service_sid": "S-1-5-80-1",
        }
        VALIDATOR.validate(value)

    def test_non_setup_cases_may_not_be_exercised(self) -> None:
        value = report()
        value["cases"]["install"] = "exercised"
        with self.assertRaisesRegex(ValueError, "case install must be passed"):
            VALIDATOR.validate(value)

    def test_rejects_missing_or_malformed_provenance_hash(self) -> None:
        value = report()
        value["catalog_sha256"] = "bad"
        with self.assertRaisesRegex(ValueError, "catalog_sha256"):
            VALIDATOR.validate(value)

    def test_rejects_qualification_claim(self) -> None:
        value = report()
        value["qualified"] = True
        with self.assertRaisesRegex(ValueError, "must remain unqualified"):
            VALIDATOR.validate(value)

    def test_rejects_missing_cleanup(self) -> None:
        value = report()
        value["cleanup"] = "failed"
        with self.assertRaisesRegex(ValueError, "cleanup did not pass"):
            VALIDATOR.validate(value)


if __name__ == "__main__":
    unittest.main()
