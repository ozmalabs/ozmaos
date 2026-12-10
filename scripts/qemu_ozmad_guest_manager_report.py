#!/usr/bin/env python3
"""Validate a closed development report from the ozmad QEMU child manager."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def artifact(root: Path, row: dict[str, str]) -> Path:
    relative = Path(row["path"])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"unsafe bundle path: {relative}")
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(f"symlink in bundle path: {relative}")
    resolved = path.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise ValueError(f"artifact escapes bundle: {relative}") from error
    if not resolved.is_file() or digest(resolved) != row["sha256"]:
        raise ValueError(f"missing or changed artifact: {relative}")
    return resolved


def validate(root: Path) -> dict:
    root = root.resolve()
    report_path = root / "qemu-ozmad-guest-manager-report.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report.get("report_version") != 1 or report.get("family_id") != "family-core-hypervisor":
        raise ValueError("report version or family binding mismatch")
    if (report.get("classification"), report.get("qualification"), report.get("result")) != (
        "development-only", "none", "passed"
    ):
        raise ValueError("report has invalid result classification")
    if report.get("events") != ["booted", "paused", "fresh-manager-adopted", "resumed", "stopped"]:
        raise ValueError("manager lifecycle events are incomplete or out of order")
    manager = report.get("manager", {})
    qemu = report.get("qemu", {})
    if qemu.get("cpu_model") != "max":
        raise ValueError("QEMU guest manager report must pin the development CPU model")
    if manager.get("supervisor_backend_integrated") is not False:
        raise ValueError("report may not promote the Supervisor VM backend")
    for required in ("process_identity_bound", "qmp_control", "checksummed_journal", "single_writer_lock", "manager_process_restart_adoption"):
        if manager.get(required) is not True:
            raise ValueError(f"manager evidence missing: {required}")
    inputs = report.get("inputs")
    artifacts = report.get("artifacts")
    if not isinstance(inputs, dict) or not isinstance(artifacts, dict):
        raise ValueError("report inputs or artifacts are missing")
    for name in ("provisional_kernel", "initramfs", "qemu", "manager_source", "smoke_source", "runner", "report_validator"):
        artifact(root, inputs[name])
    for name in ("profile", "capabilities", "family_matrix", "guest_manager_log", "serial_log", "journal"):
        artifact(root, artifacts[name])
    matrix = json.loads((root / artifacts["family_matrix"]["path"]).read_text(encoding="utf-8"))
    families = {row.get("id") for row in matrix.get("families", [])}
    if "family-core-hypervisor" not in families:
        raise ValueError("family matrix does not declare Core Hypervisor")
    capabilities = json.loads((root / artifacts["capabilities"]["path"]).read_text(encoding="utf-8"))
    caps = {row.get("id"): row for row in capabilities.get("capabilities", [])}
    development = caps.get("ozmad-qemu-child-lifecycle-development", {})
    if (development.get("status"), development.get("enforcement"), capabilities.get("qualification")) != (
        "supported_with_limits", "observed_only", "none"
    ):
        raise ValueError("development manager capability is overstated")
    if caps.get("ozmad-vm-workload-backend", {}).get("status") != "unsupported":
        raise ValueError("Supervisor VM backend must remain unsupported")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    validate(args.bundle)
    print(f"{args.bundle}: valid closed development-only QEMU manager report")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(str(error)) from error
