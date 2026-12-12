#!/usr/bin/env python3
"""Validate retained evidence from the opt-in native SCM lifecycle test."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any


REQUIRED_CASES = {
    "fixture_and_signed_catalog",
    "install",
    "service_account_acl_setup",
    "start_and_running",
    "pipe_settings_and_ozmafs_put",
    "workload_submit_running",
    "workload_recovery_lost_stop",
    "restart_and_durable_replay",
    "crash_recovery",
    "stop",
    "remove",
    "cleanup",
}
SETUP_CASES = {"fixture_and_signed_catalog", "service_account_acl_setup"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


def validate(report: Any) -> None:
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object")
    if report.get("schema_version") != 1:
        raise ValueError("unsupported schema_version")
    if report.get("evidence_level") != "native-windows-scm-integration":
        raise ValueError("evidence_level must identify native SCM integration")
    if report.get("qualified") is not False or report.get("qualification") != "none":
        raise ValueError("service harness evidence must remain unqualified")
    if not isinstance(report.get("commit_sha"), str) or not COMMIT_RE.fullmatch(report["commit_sha"]):
        raise ValueError("commit_sha must be a full Git commit hash")
    if not isinstance(report.get("os_build"), str) or not report["os_build"].strip():
        raise ValueError("os_build must record the native Windows edition and build")
    if not isinstance(report.get("run_id"), str) or not report["run_id"].strip():
        raise ValueError("run_id must identify the hosted workflow run")
    if not isinstance(report.get("run_attempt"), str) or not report["run_attempt"].isdigit():
        raise ValueError("run_attempt must identify the hosted workflow attempt")
    if not isinstance(report.get("service_name"), str) or not report["service_name"].startswith("OzmaScm"):
        raise ValueError("service_name must identify the isolated test service")
    if not isinstance(report.get("fixture_root"), str) or not report["fixture_root"]:
        raise ValueError("fixture_root must be recorded")
    for field in (
        "service_binary_sha256",
        "launch_artifact_sha256",
        "catalog_sha256",
        "config_sha256",
    ):
        if not isinstance(report.get(field), str) or not SHA256_RE.fullmatch(report[field]):
            raise ValueError(f"{field} must be a SHA-256 digest")
    if report.get("command") != (
        "cargo test -p ozmaos-windows-host --test windows_service_scm_lifecycle -- --nocapture"
    ):
        raise ValueError("command must identify the lifecycle test invocation")
    if report.get("cleanup") != "passed":
        raise ValueError("fixture cleanup did not pass")
    cases = report.get("cases")
    if not isinstance(cases, dict):
        raise ValueError("cases must be a JSON object")
    missing = REQUIRED_CASES - cases.keys()
    if missing:
        raise ValueError(f"missing required lifecycle cases: {', '.join(sorted(missing))}")
    for name in REQUIRED_CASES:
        value = cases[name]
        if isinstance(value, str):
            status = value.split(":", 1)[0]
        elif isinstance(value, dict):
            status = value.get("status")
        else:
            raise ValueError(f"case {name} must be a status string or object")
        allowed = {"passed", "exercised"} if name in SETUP_CASES else {"passed"}
        if status not in allowed:
            expected = "passed or exercised" if name in SETUP_CASES else "passed"
            raise ValueError(f"case {name} must be {expected}, got {status!r}")
    deferred = report.get("deferred")
    if not isinstance(deferred, list) or any(not isinstance(item, str) or not item for item in deferred):
        raise ValueError("deferred must be a list of explicit acceptance limits")
    failure = report.get("failure")
    if failure is not None and (not isinstance(failure, str) or not failure):
        raise ValueError("failure must be null or a nonempty error string")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: validate-windows-service-scm-report.py REPORT.json", file=sys.stderr)
        return 2
    path = Path(argv[1])
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
        validate(report)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"invalid Windows service SCM report: {error}", file=sys.stderr)
        return 1
    print(f"validated native Windows SCM report: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
