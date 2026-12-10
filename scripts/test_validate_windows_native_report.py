#!/usr/bin/env python3
"""Mutation checks for the Windows development smoke report validator."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "validate_windows_native_report",
    Path(__file__).with_name("validate-windows-native-report.py"),
)
assert SPEC and SPEC.loader
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)

HASH = "a" * 64


def report() -> dict:
    return {
        "report_version": 2,
        "result": "passed",
        "transport": "windows-named-pipe",
        "child_process_id": 42,
        "app_id": "org.ozma.core-dashboard-cli",
        "app_claims_from_request_used_for_authorization": False,
        "native_windows_qualification": False,
        "production_authority_claim": False,
        "capability_negotiation": {
            "required": ["org.ozma.status.read", "org.ozma.app.settings.private"],
            "optional_available": ["org.ozma.log.append"],
            "optional_unavailable": ["org.ozma.log.read"],
            "missing_required_denied_before_launch": True,
            "max_log_bytes": 1024,
            "max_setting_value_bytes": 4096,
            "manifest_sha256": HASH,
        },
        "settings": {
            "result": "commit-reopen-and-exact-lost-reply-retry-passed",
            "revision": 1,
            "request_id": HASH,
            "namespace": "org.ozma.core-dashboard-cli.private",
            "namespace_from_request": False,
            "backend": "Win32 CreateFileW and FlushFileBuffers",
            "crash_model": "broker restart and power loss not tested",
            "state_sha256": HASH,
        },
        "bounded_log": {
            "quota_bytes": 1024,
            "first_append_accepted_bytes": 700,
            "second_append_accepted_bytes": 324,
            "second_append_dropped_bytes": 376,
        },
        "typed_denial": {"operation": 22, "result": "denied"},
        "completed_contract_cases": [
            "server-launches-client", "client-PID-bound-to-child",
            "client-token-SID-matches-child", "required-capabilities-granted-by-host",
            "missing-required-capability-denied-before-launch",
            "available-and-unavailable-optional-capabilities-reported",
            "settings-commit-reopen", "lost-reply-receipt-lookup-and-exact-retry",
            "bounded-log-quota-and-drop-report", "typed-denial",
        ],
        "open_contract_cases": [
            "process-and-storage-capabilities", "compact-binding-packet-schedule",
            "host-process-restart-settings-recovery", "power-loss-durability",
        ],
        "app_sha256": HASH,
        "provider_dll_sha256": HASH,
        "fixture_sha256": HASH,
        "fixture_source_sha256": HASH,
        "dashboard_source_sha256": HASH,
        "runner_source_sha256": HASH,
    }


class WindowsNativeReportTests(unittest.TestCase):
    def validate_report(self, value: dict) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(value), encoding="utf-8")
            VALIDATOR.validate(path)

    def test_valid_development_report(self) -> None:
        self.validate_report(report())

    def test_rejects_false_production_qualification(self) -> None:
        value = report()
        value["native_windows_qualification"] = True
        with self.assertRaisesRegex(ValueError, "cannot qualify native Windows"):
            self.validate_report(value)

    def test_rejects_log_quota_overrun(self) -> None:
        value = report()
        value["bounded_log"]["second_append_accepted_bytes"] = 400
        with self.assertRaisesRegex(ValueError, "quota/drop evidence mismatch"):
            self.validate_report(value)

    def test_rejects_missing_required_capability_case(self) -> None:
        value = report()
        value["capability_negotiation"]["missing_required_denied_before_launch"] = False
        with self.assertRaisesRegex(ValueError, "not denied before launch"):
            self.validate_report(value)


if __name__ == "__main__":
    unittest.main()
