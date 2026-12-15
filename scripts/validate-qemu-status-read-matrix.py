#!/usr/bin/env python3
"""Require the complete set of independently validated signed-app 2B cases."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


ARTIFACT_PREFIX = "ozmaos-2b-status-read-"
REPORT_NAME = "runtime-app-broker-e2e-report.json"
EXPECTED_CASES = {
    "wrong-pin",
    "wrong-identity",
    "revoked-pin",
    "stale-policy",
    "unauthorized-profile",
    "unauthorized-subscription",
    "unavailable-kernel",
    "mapping-no-common-profile",
    "mapping-ready",
}
STRICT_VALIDATOR = Path(__file__).with_name("validate_cabi_private_settings_report.py")


def case_id(report: Any) -> str:
    if not isinstance(report, dict):
        raise ValueError("report root must be an object")
    forced = report.get("forced_kernel_status")
    if not isinstance(forced, dict):
        raise ValueError("report lacks forced_kernel_status evidence")
    negative = forced.get("negative_case")
    if isinstance(negative, dict) and isinstance(negative.get("case"), str):
        return negative["case"]
    mapping = forced.get("mapping_bootstrap")
    if (
        isinstance(mapping, dict)
        and mapping.get("records") == ["OFFER", "SELECT", "CONFIRM", "READY"]
        and mapping.get("ready_reached") is True
        and mapping.get("status_delivered_after_ready") is True
    ):
        return "mapping-ready"
    raise ValueError("report does not identify one of the expected StatusRead cases")


def validate_matrix(root: Path, repository: Path) -> dict[str, str]:
    if not root.is_dir():
        raise ValueError(f"artifact directory does not exist: {root}")
    expected_artifacts = {f"{ARTIFACT_PREFIX}{case}" for case in EXPECTED_CASES}
    artifact_dirs = {path.name: path for path in root.iterdir() if path.is_dir()}
    if set(artifact_dirs) != expected_artifacts:
        missing = sorted(expected_artifacts - set(artifact_dirs))
        unexpected = sorted(set(artifact_dirs) - expected_artifacts)
        raise ValueError(f"artifact set differs: missing={missing}, unexpected={unexpected}")

    found: dict[str, str] = {}
    for artifact_name in sorted(expected_artifacts):
        expected = artifact_name.removeprefix(ARTIFACT_PREFIX)
        artifact = artifact_dirs[artifact_name]
        reports = sorted(artifact.rglob(REPORT_NAME))
        if len(reports) != 1:
            raise ValueError(f"{artifact_name} must contain exactly one {REPORT_NAME}; found {len(reports)}")
        report_path = reports[0]
        report = json.loads(report_path.read_text(encoding="utf-8"))
        actual = case_id(report)
        if actual != expected:
            raise ValueError(f"cross-bound report: artifact={expected}, report={actual}")
        if actual in found:
            raise ValueError(f"duplicate StatusRead case report: {actual}")
        subprocess.run(
            [sys.executable, str(STRICT_VALIDATOR), str(report_path)],
            cwd=repository,
            check=True,
        )
        found[actual] = str(report_path)

    if set(found) != EXPECTED_CASES:
        raise ValueError(f"case reports differ: missing={sorted(EXPECTED_CASES - set(found))}")
    return found


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("artifact_directory", type=Path)
    args = parser.parse_args()
    try:
        reports = validate_matrix(args.artifact_directory.resolve(), Path(__file__).resolve().parents[1])
    except (OSError, ValueError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"StatusRead matrix validation failed: {error}") from error
    print(f"validated_status_read_cases={','.join(sorted(reports))}")
    print("case_count=9 duplicates=0 missing=0 qualification=none")


if __name__ == "__main__":
    main()
