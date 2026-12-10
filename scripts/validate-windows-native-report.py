#!/usr/bin/env python3
"""Validate the development-only Windows portable-app smoke report."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def validate(path: Path) -> None:
    report = json.loads(path.read_text(encoding="utf-8-sig"))
    require(report.get("report_version") == 2, "report_version must be 2")
    require(report.get("result") == "passed", "native Windows smoke did not pass")
    require(report.get("transport") == "windows-named-pipe", "unexpected transport")
    require(report.get("child_process_id", 0) > 0, "missing child process identity")
    require(report.get("app_id") == "org.ozma.core-dashboard-cli",
            "server-bound app identity mismatch")
    require(report.get("app_claims_from_request_used_for_authorization") is False,
            "request claims must not authorize the app")
    require(report.get("native_windows_qualification") is False,
            "development fixture cannot qualify native Windows")
    require(report.get("production_authority_claim") is False,
            "development fixture cannot claim production authority")

    capabilities = report.get("capability_negotiation", {})
    require(set(capabilities.get("required", [])) == {
        "org.ozma.status.read", "org.ozma.app.settings.private"
    }, "required capabilities do not match the fixture manifest")
    require(capabilities.get("optional_available") == ["org.ozma.log.append"],
            "available optional capability mismatch")
    require(capabilities.get("optional_unavailable") == ["org.ozma.log.read"],
            "unavailable optional capability mismatch")
    require(capabilities.get("missing_required_denied_before_launch") is True,
            "missing required capability was not denied before launch")
    require(capabilities.get("max_log_bytes") == 1024 and
            capabilities.get("max_setting_value_bytes") == 4096,
            "negotiated limits mismatch")

    settings = report.get("settings", {})
    require(settings.get("result") == "commit-reopen-and-exact-lost-reply-retry-passed",
            "settings commit/reopen/retry evidence is missing")
    require(settings.get("revision") == 1, "unexpected settings revision")
    require(settings.get("namespace") == "org.ozma.core-dashboard-cli.private" and
            settings.get("namespace_from_request") is False,
            "settings namespace must be server-bound")
    require(re.fullmatch(r"[0-9a-f]{64}", settings.get("request_id", "")) is not None,
            "settings receipt request ID is malformed")
    require("CreateFileW" in settings.get("backend", "") and
            "FlushFileBuffers" in settings.get("backend", ""),
            "settings backend is not identified")
    require("broker restart and power loss not tested" in settings.get("crash_model", ""),
            "settings crash boundary is not explicit")

    log = report.get("bounded_log", {})
    require(log.get("quota_bytes") == 1024 and
            log.get("first_append_accepted_bytes") == 700 and
            log.get("second_append_accepted_bytes") == 324 and
            log.get("second_append_dropped_bytes") == 376,
            "bounded log quota/drop evidence mismatch")
    require(log.get("first_append_accepted_bytes", 0) +
            log.get("second_append_accepted_bytes", 0) == log.get("quota_bytes"),
            "accepted log bytes exceed negotiated quota")
    denial = report.get("typed_denial", {})
    require(denial.get("operation") == 22 and denial.get("result") == "denied",
            "typed optional-capability denial is missing")

    completed = set(report.get("completed_contract_cases", []))
    expected_completed = {
        "server-launches-client", "client-PID-bound-to-child",
        "client-token-SID-matches-child", "required-capabilities-granted-by-host",
        "missing-required-capability-denied-before-launch",
        "available-and-unavailable-optional-capabilities-reported",
        "settings-commit-reopen", "lost-reply-receipt-lookup-and-exact-retry",
        "bounded-log-quota-and-drop-report", "typed-denial",
    }
    require(expected_completed <= completed,
            f"missing completed cases: {sorted(expected_completed - completed)}")
    open_cases = set(report.get("open_contract_cases", []))
    require({"process-and-storage-capabilities", "compact-binding-packet-schedule",
             "host-process-restart-settings-recovery", "power-loss-durability"} <= open_cases,
            "report does not retain required open 2C boundaries")

    for key in ("app_sha256", "provider_dll_sha256", "fixture_sha256",
                "fixture_source_sha256", "dashboard_source_sha256", "runner_source_sha256"):
        require(re.fullmatch(r"[0-9a-f]{64}", report.get(key, "")) is not None,
                f"{key} is missing or malformed")
    require(re.fullmatch(r"[0-9a-f]{64}", capabilities.get("manifest_sha256", "")) is not None,
            "manifest_sha256 is missing or malformed")
    require(re.fullmatch(r"[0-9a-f]{64}", settings.get("state_sha256", "")) is not None,
            "settings state hash is missing or malformed")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} REPORT.json", file=sys.stderr)
        return 2
    try:
        validate(Path(argv[1]))
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"Windows native smoke report invalid: {error}", file=sys.stderr)
        return 1
    print("Windows native portable-app smoke report=valid (development-only)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
