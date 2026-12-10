#!/usr/bin/env python3
"""Bundle and cross-check separate local 3B model, 3A boot, and 3B app runs.

The output is an evidence join only. It does not assert that the separate QEMU
runs share a process, image, boot, application session, or runtime authority.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BOOTCOUNT_VALIDATOR = ROOT / "scripts/validate-qemu-bootcount-report.py"
MODEL_RUNNER = ROOT / "scripts/run-3b-local-joined-slice.py"


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot read {label} JSON at {path}: {error}") from error
    if not isinstance(value, dict):
        raise ValueError(f"{label} report must be a JSON object")
    return value


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify_3b_guest(folder: Path) -> dict[str, Any]:
    report_path = folder / "generation-management-qemu-report.json"
    report = load_json(report_path, "3B app QEMU")
    require(report.get("report_version") == 1, "unsupported 3B app report")
    require(report.get("classification") == "development-only", "3B app report is not development-only")
    require(report.get("qualification") == "none", "3B app report overclaims qualification")
    require(report.get("result") == "passed", "3B app QEMU did not pass")
    require(report.get("joined_scope") == [
        "status_read", "private_settings_put_get", "generation_reconcile_inspect_replay_release"
    ], "3B app report has unexpected scope")
    kernel = report.get("kernel_sha256")
    require(isinstance(kernel, str) and len(kernel) == 64, "3B app report lacks a kernel digest")

    source = report.get("source_sha256")
    expected_sources = {
        "core/ozmad/src/bin/qemu-generation-management-e2e.rs",
        "scripts/qemu-generation-management-e2e-smoke.sh",
    }
    require(isinstance(source, dict) and set(source) == expected_sources, "3B app source hash set is incomplete")
    for relative, expected in source.items():
        require(digest(ROOT / relative) == expected, f"3B app source changed since guest run: {relative}")

    expected_artifacts = report.get("artifacts")
    require(isinstance(expected_artifacts, dict), "3B app artifacts are missing")
    artifact_files = {
        "signed_app_sha256": "qemu-generation-management-e2e-app",
        "manifest_sha256": "app-manifest.json",
        "envelope_sha256": "app-envelope.json",
        "status_config_sha256": "status-profile.json",
        "generation_config_sha256": "generation-management.json",
    }
    for key, filename in artifact_files.items():
        require(digest(folder / filename) == expected_artifacts.get(key), f"3B app artifact digest differs: {filename}")

    scenarios = report.get("scenarios")
    require(isinstance(scenarios, dict) and set(scenarios) == {"missing", "enabled"}, "3B app scenarios are incomplete")
    for scenario, record in scenarios.items():
        require(isinstance(record, dict), f"invalid 3B app scenario {scenario}")
        log_name = f"qemu-generation-{scenario}.log"
        initrd_name = f"initramfs-generation-{scenario}.cpio.gz"
        catalog_name = f"apps-{scenario}.json"
        require(digest(folder / log_name) == record.get("log_sha256"), f"3B app log digest differs: {log_name}")
        require(record.get("log_path") == log_name, f"unexpected 3B app log path for {scenario}")
        require(digest(folder / initrd_name) == record.get("initramfs_sha256"), f"3B app initramfs digest differs: {initrd_name}")
        require(digest(folder / catalog_name) == record.get("catalog_sha256"), f"3B app catalog digest differs: {catalog_name}")
        log = (folder / log_name).read_text(encoding="utf-8", errors="replace")
        require("signed app generation-management scenario passed" in log, f"3B app guest marker missing: {scenario}")
        require("status_read and private settings roundtrip passed in the same signed app session" in log,
                f"3B app joined status/settings marker missing: {scenario}")
    require("generation routes denied without opt-in config" in
            (folder / "qemu-generation-missing.log").read_text(encoding="utf-8", errors="replace"),
            "3B missing-config denial marker is absent")
    return {"report_sha256": digest(report_path), "kernel_sha256": kernel}


def verify_model_report(path: Path) -> dict[str, Any]:
    report = load_json(path, "3B model")
    require(report.get("report_version") == 1, "unsupported 3B model report")
    require(report.get("trace_id") == "ozmaos-3b-local-joined-slice-v1", "unexpected 3B model trace")
    require(report.get("classification") == "development-only", "3B model trace is not development-only")
    require(report.get("evidence_level") == "model-tested" and report.get("result") == "passed",
            "3B model trace did not pass at model-tested level")
    require(report.get("test_counts") == {"passed": 1, "failed": 0}, "3B model selector count differs")
    inputs = report.get("inputs")
    require(isinstance(inputs, dict), "3B model inputs are missing")
    fixture = ROOT / "docs/test-vectors/3b-local-joined-slice-v1.json"
    require(digest(fixture) == inputs.get("trace_fixture_sha256"), "3B model trace fixture changed")
    sources = inputs.get("source_sha256")
    require(isinstance(sources, dict) and sources, "3B model source hash set is empty")
    for relative, expected in sources.items():
        require(digest(ROOT / relative) == expected, f"3B model source changed: {relative}")
    require(bool(report.get("limitations")), "3B model limitations are absent")
    return {"report_sha256": digest(path), "trace_fixture_sha256": inputs["trace_fixture_sha256"]}


def validate_join_payload(report: dict[str, Any]) -> None:
    expected_keys = {
        "report_version", "classification", "result", "generated_at_utc",
        "provisional_kernel_sha256", "children", "join_assertions", "limitations",
    }
    require(set(report) == expected_keys, "joined evidence report has unexpected fields")
    require(report["report_version"] == 1, "unsupported joined evidence report version")
    require(report["classification"] == "development-only-separate-run-evidence-join",
            "joined evidence report must remain separate-run and development-only")
    require(report["result"] == "passed", "joined evidence report did not pass")
    require(isinstance(report["provisional_kernel_sha256"], str)
            and len(report["provisional_kernel_sha256"]) == 64,
            "joined evidence report lacks a provisional kernel digest")
    children = report["children"]
    expected_children = {
        "3a_secureboot_trial_fallback_recovery",
        "3b_signed_app_status_settings_generation",
        "3b_update_rollback_appraisal_model",
    }
    require(isinstance(children, dict) and set(children) == expected_children,
            "joined evidence report child set is incomplete")
    for child in children.values():
        require(isinstance(child, dict) and isinstance(child.get("path"), str),
                "joined evidence child must name a report path")
        digest_value = child.get("report_sha256")
        require(isinstance(digest_value, str) and len(digest_value) == 64,
                "joined evidence child must name its report digest")
    require(isinstance(report["join_assertions"], list) and len(report["join_assertions"]) >= 3,
            "joined evidence assertions are incomplete")
    require(isinstance(report["limitations"], list) and len(report["limitations"]) >= 4
            and all(isinstance(item, str) and item for item in report["limitations"]),
            "joined evidence limitations are incomplete")
    require(any("separate QEMU runs" in item for item in report["limitations"]),
            "joined evidence must disclose separate QEMU runs")


def validate_bundle(bundle: Path) -> dict[str, Any]:
    bundle = bundle.resolve(strict=True)
    report_path = bundle / "3b-evidence-join-report.json"
    report = load_json(report_path, "joined 3B evidence")
    validate_join_payload(report)
    child_reports: dict[str, Path] = {}
    for name, child in report["children"].items():
        relative = Path(child["path"])
        require(not relative.is_absolute() and ".." not in relative.parts and relative.parts,
                f"joined evidence path escapes the bundle: {relative}")
        path = (bundle / relative).resolve(strict=True)
        require(bundle == path or bundle in path.parents, f"joined evidence path escapes the bundle: {relative}")
        require(digest(path) == child["report_sha256"], f"joined child report digest differs: {name}")
        child_reports[name] = path

    boot_path = child_reports["3a_secureboot_trial_fallback_recovery"]
    boot_validation = subprocess.run(
        [sys.executable, str(BOOTCOUNT_VALIDATOR), str(boot_path), "--verify-files"],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    require(boot_validation.returncode == 0, f"3A child report failed validation:\n{boot_validation.stdout}")
    boot = load_json(boot_path, "3A bootcount")
    boot_kernel = boot["inputs"]["kernel"]["sha256"]

    app_path = child_reports["3b_signed_app_status_settings_generation"]
    app_info = verify_3b_guest(app_path.parent)
    require(app_info["report_sha256"] == report["children"]["3b_signed_app_status_settings_generation"]["report_sha256"],
            "3B app report digest changed")
    model_path = child_reports["3b_update_rollback_appraisal_model"]
    verify_model_report(model_path)
    require(boot_kernel == app_info["kernel_sha256"] == report["provisional_kernel_sha256"],
            "joined child reports do not share the declared provisional kernel")
    return report


def join_evidence(bootcount_folder: Path, app_folder: Path, output_folder: Path) -> Path:
    bootcount_folder = bootcount_folder.resolve(strict=True)
    app_folder = app_folder.resolve(strict=True)
    output_folder = output_folder.resolve()
    if output_folder.exists() and any(output_folder.iterdir()):
        raise ValueError(f"output directory must be empty: {output_folder}")
    output_folder.mkdir(parents=True, exist_ok=True)
    children = output_folder / "evidence"
    boot_destination = children / "3a-bootcount"
    app_destination = children / "3b-app-qemu"
    children.mkdir(parents=True, exist_ok=True)
    shutil.copytree(bootcount_folder, boot_destination)
    shutil.copytree(app_folder, app_destination)

    boot_report_path = boot_destination / "bootcount-trial-report.json"
    validation = subprocess.run(
        [sys.executable, str(BOOTCOUNT_VALIDATOR), str(boot_report_path), "--verify-files"],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    if validation.returncode:
        raise ValueError(f"3A child report failed file-closure validation:\n{validation.stdout}")
    boot_report = load_json(boot_report_path, "3A bootcount")
    boot_kernel = boot_report["inputs"]["kernel"]["sha256"]
    app_info = verify_3b_guest(app_destination)
    require(boot_kernel == app_info["kernel_sha256"], "3A and 3B app guest runs used different provisional kernels")

    model_path = children / "3b-model-trace.json"
    model_run = subprocess.run(
        [sys.executable, str(MODEL_RUNNER), "--report", str(model_path)],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    if model_run.returncode:
        raise ValueError(f"fresh 3B local model trace failed:\n{model_run.stdout}")
    model_info = verify_model_report(model_path)

    report = {
        "report_version": 1,
        "classification": "development-only-separate-run-evidence-join",
        "result": "passed",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "provisional_kernel_sha256": boot_kernel,
        "children": {
            "3a_secureboot_trial_fallback_recovery": {
                "path": "evidence/3a-bootcount/bootcount-trial-report.json",
                "report_sha256": digest(boot_report_path),
                "evidence_level": "guest-tested",
                "file_closure_verified": True,
            },
            "3b_signed_app_status_settings_generation": {
                "path": "evidence/3b-app-qemu/generation-management-qemu-report.json",
                "report_sha256": app_info["report_sha256"],
                "evidence_level": "guest-tested",
                "scope": ["status_read", "private_settings_put_get", "generation_reconcile_inspect_replay_release"],
            },
            "3b_update_rollback_appraisal_model": {
                "path": "evidence/3b-model-trace.json",
                "report_sha256": model_info["report_sha256"],
                "evidence_level": "model-tested",
                "trace_fixture_sha256": model_info["trace_fixture_sha256"],
            },
        },
        "join_assertions": [
            "3A rollback/recovery guest report verifies all referenced inputs and outputs after bundle relocation",
            "3A and 3B app QEMU reports bind the same provisional kernel SHA-256",
            "3B signed app guest report binds status, private settings, and local generation-management in the same app session",
            "fresh 3B model selector binds update rollback, settings receipt recovery, boot appraisal, and SDK claim structure",
        ],
        "limitations": [
            "The guest children are separate QEMU runs; no report claims runtime correlation or one joined boot/session",
            "The 3A selector uses test signing material and synthetic settings/appraisal; this is not production update authority",
            "The 3B app guest does not exercise Core UpdateTransaction trial/fallback or boot appraisal",
            "The 3B model trace is model-tested only and its authorities/evidence are synthetic",
            "Kernel transport, forced-kernel 2B, live Control/revocation authority, physical power-loss behavior, shared-storage fencing, and production trust remain unqualified",
        ],
    }
    report_path = output_folder / "3b-evidence-join-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    validate_bundle(output_folder)
    return report_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootcount-dir", type=Path, help="self-contained 3A report bundle")
    parser.add_argument("--generation-app-dir", type=Path, help="3B status/settings/generation QEMU output")
    parser.add_argument("--output-dir", type=Path, help="new directory for the joined evidence bundle")
    parser.add_argument("--validate-bundle", type=Path, help="validate an existing joined evidence bundle")
    args = parser.parse_args()
    try:
        if args.validate_bundle:
            if any(value is not None for value in (args.bootcount_dir, args.generation_app_dir, args.output_dir)):
                parser.error("--validate-bundle cannot be combined with input/output directories")
            validate_bundle(args.validate_bundle)
            print(f"3B evidence join bundle valid: {args.validate_bundle}")
            return 0
        if any(value is None for value in (args.bootcount_dir, args.generation_app_dir, args.output_dir)):
            parser.error("--bootcount-dir, --generation-app-dir, and --output-dir are required")
        report = join_evidence(args.bootcount_dir, args.generation_app_dir, args.output_dir)
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit(f"3B evidence join failed: {error}") from error
    print(f"3B separate-run evidence join passed: {report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
