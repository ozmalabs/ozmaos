#!/usr/bin/env python3
"""Check retained 2A/3A development evidence and run recovery model selectors.

The retained QEMU outputs are optional outside the originating development
host. If a configured output directory is present, every pinned hash and
expected marker is checked; partial or changed evidence fails closed. Model
selectors always run and remain separate from guest evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from kernel_payload_manifest import validate_manifest as validate_kernel_payload_manifest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "docs/test-vectors/image-recovery-evidence-v1.json"
RUN_COUNT = re.compile(r"^running (\d+) tests?$", re.MULTILINE)
RESULT = re.compile(r"test result: ok\. (\d+) passed; (\d+) failed;")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_hash(path: Path, expected: str) -> str:
    if not path.is_file():
        raise ValueError(f"missing retained evidence file: {path}")
    actual = sha256(path)
    if actual != expected:
        raise ValueError(f"{path}: SHA-256 {actual} does not match pinned {expected}")
    return actual


def verify_positive_log(text: str, slot: str) -> None:
    required = [
        "secureboot-state=1",
        f"ozmaos-secureboot-selected-slot={slot}",
        "ozmad: reconcile generation=1",
    ]
    missing = [marker for marker in required if marker not in text]
    if missing:
        raise ValueError(f"positive {slot} guest log lacks markers: {missing}")


def verify_negative_log(text: str) -> None:
    if "Access Denied" not in text:
        raise ValueError("negative Secure Boot log lacks firmware Access Denied")
    if "secureboot-state=" in text or "ozmaos-secureboot-selected-slot=" in text:
        raise ValueError("negative Secure Boot log reached a guest marker")


def verify_secureboot(fixture: dict[str, object]) -> dict[str, object]:
    record = fixture["secure_boot_2a"]
    assert isinstance(record, dict)
    out_dir = Path(record["output_dir"])
    summary = Path(record["summary_log"])
    if not out_dir.exists() and not summary.exists():
        return {"status": "not-present", "evidence_level": record["evidence_level"]}
    verify_hash(summary, str(record["summary_log_sha256"]))
    summary_text = summary.read_text(encoding="utf-8", errors="replace")
    for marker in [
        "result=passed QEMU OVMF Secure Boot UKI checks",
        "claim=firmware signature enforcement for development UKIs only",
        f"output_dir={out_dir}",
    ]:
        if marker not in summary_text:
            raise ValueError(f"2A summary log missing marker: {marker}")

    artifact_hashes: dict[str, str] = {}
    for name, expected in record["artifacts"].items():
        artifact_hashes[name] = verify_hash(out_dir / name, expected)
    for name, expected in record["positive_logs"].items():
        verify_hash(out_dir / name, expected)
        slot = name.removesuffix(".qemu.log")
        verify_positive_log((out_dir / name).read_text(encoding="utf-8", errors="replace"), slot)
    for name, expected in record["negative_logs"].items():
        verify_hash(out_dir / name, expected)
        verify_negative_log((out_dir / name).read_text(encoding="utf-8", errors="replace"))
    return {
        "status": "verified",
        "evidence_level": record["evidence_level"],
        "summary_log": str(summary),
        "summary_log_sha256": sha256(summary),
        "artifacts": artifact_hashes,
        "positive_guest_logs": sorted(record["positive_logs"]),
        "negative_firmware_rejections": sorted(record["negative_logs"]),
    }


def verify_trial_rollback(fixture: dict[str, object]) -> dict[str, object]:
    record = fixture["trial_rollback_3a"]
    assert isinstance(record, dict)
    out_dir = Path(record["output_dir"])
    if not out_dir.exists():
        return {
            "status": "not-present",
            "evidence_level": record["evidence_level"],
            "profile": record["profile"],
        }
    artifact_hashes = {
        name: verify_hash(out_dir / name, expected)
        for name, expected in record["artifacts"].items()
    }
    log_hashes: dict[str, str] = {}
    for name, expected in record["log_hashes"].items():
        path = out_dir / name
        log_hashes[name] = verify_hash(path, expected)
        text = path.read_text(encoding="utf-8", errors="replace")
        missing = [marker for marker in record["markers"][name] if marker not in text]
        if missing:
            raise ValueError(f"{path}: missing expected markers: {missing}")
    metadata_hashes: dict[str, str] = {}
    for name, marker in record["metadata_markers"].items():
        path = out_dir / name
        content = path.read_text(encoding="utf-8", errors="replace")
        if marker not in content:
            raise ValueError(f"{path}: expected metadata marker is absent: {marker}")
        metadata_hashes[name] = sha256(path)
    return {
        "status": "verified",
        "evidence_level": record["evidence_level"],
        "profile": record["profile"],
        "artifact_hashes": artifact_hashes,
        "log_hashes": log_hashes,
        "metadata_hashes": metadata_hashes,
    }


def verify_self_contained_trial_rollback(fixture: dict[str, object]) -> dict[str, object]:
    record = fixture["self_contained_trial_rollback_3a"]
    assert isinstance(record, dict)
    report_path = Path(record["report"])
    if not report_path.is_file():
        return {"status": "not-present", "evidence_level": record["evidence_level"]}
    report_hash = verify_hash(report_path, str(record["report_sha256"]))
    validator = ROOT / "scripts/validate-qemu-bootcount-report.py"
    result = subprocess.run(
        [sys.executable, str(validator), "--verify-files", str(report_path)],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if result.returncode:
        raise ValueError(f"self-contained 3A report/file closure validation failed: {result.stdout.strip()}")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report.get("classification") != "development-qemu-secureboot-trial-recovery" or report.get("qualification") != "none":
        raise ValueError("self-contained 3A evidence must remain development-only and unqualified")
    kernel_hash = report["inputs"]["kernel"]["sha256"]
    return {
        "status": "verified",
        "evidence_level": record["evidence_level"],
        "report": str(report_path),
        "report_sha256": report_hash,
        "bundle_file_closure": "verified",
        "kernel_sha256": kernel_hash,
        "artifact_count": len(report["artifacts"]),
        "limitation": "provisional kernel and development signing/appraisal only",
    }


def verify_kernel_payload_2k(fixture: dict[str, object]) -> dict[str, object]:
    record = fixture["kernel_payload_2k"]
    assert isinstance(record, dict)
    manifest_path = Path(record["manifest"])
    if not manifest_path.is_file():
        return {"status": "not-present", "evidence_level": record["evidence_level"]}
    manifest_hash = verify_hash(manifest_path, str(record["manifest_sha256"]))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    validate_kernel_payload_manifest(manifest, manifest_path.resolve().parent)
    artifacts = manifest["artifacts"]
    if manifest.get("classification") != "provisional-development-only":
        raise ValueError("2K kernel payload evidence must remain provisional")
    qualifications = manifest["qualification"]
    if any(qualifications.get(key) is not False for key in (
        "module_loaded", "module_abi_qualified", "kernel_transport_qualified", "production_signer_qualified"
    )):
        raise ValueError("2K kernel payload manifest overstates qualification")
    return {
        "status": "verified",
        "evidence_level": record["evidence_level"],
        "manifest": str(manifest_path),
        "manifest_sha256": manifest_hash,
        "artifact_count": len(artifacts),
        "kernel_sha256": artifacts["kernel"]["sha256"],
        "module_sha256": artifacts["module"]["sha256"],
        "helper_sha256": artifacts["helper"]["sha256"],
        "module_loaded": False,
        "module_abi_qualified": False,
        "kernel_transport_qualified": False,
        "production_signer_qualified": False,
    }


def run_selector(selector: str) -> dict[str, object]:
    if selector in {
        "compatible_trial_write_with_lost_reply_recovers_for_continuous_instance",
        "absent_continuity_preserves_uncertainty_and_blocks_retry",
        "different_instance_cannot_read_or_recover_receipt",
        "incompatible_trial_write_is_deferred_without_acknowledging_commit",
        "trial_write_model_bounds_receipts_values_and_identifiers",
    }:
        command = ["cargo", "test", "-p", "ozmad", "--bin", "ozmad", "--", selector]
    else:
        command = ["cargo", "test", "-p", "ozmad", "--lib", selector]
    print(f"== image/recovery model selector: {' '.join(command)} ==", flush=True)
    result = subprocess.run(
        command,
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.returncode:
        raise SystemExit(f"selector {selector}: cargo exited with {result.returncode}")
    counts = [int(value) for value in RUN_COUNT.findall(result.stdout)]
    passed_failed = [(int(ok), int(failed)) for ok, failed in RESULT.findall(result.stdout)]
    passed = sum(ok for ok, _ in passed_failed)
    failed = sum(count for _, count in passed_failed)
    if not counts or passed == 0 or failed:
        raise SystemExit(f"selector {selector}: no selected passing tests (passed={passed}, failed={failed})")
    return {"selector": selector, "command": command, "selected": sum(counts), "passed": passed, "failed": failed}


def version(command: list[str]) -> str:
    try:
        result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, check=False)
    except OSError as error:
        return f"unavailable: {error}"
    return result.stdout.strip().splitlines()[0] if result.stdout.strip() else "unavailable"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write a JSON evidence report")
    parser.add_argument(
        "--require-retained",
        action="store_true",
        help="fail if required 2A, self-contained 3A, or provisional 2K evidence is unavailable",
    )
    args = parser.parse_args()

    try:
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SystemExit(f"cannot load {FIXTURE}: {error}") from error
    if fixture.get("evidence_version") != 1 or fixture.get("classification") != "development-only":
        raise SystemExit(f"{FIXTURE}: unsupported version or overclaimed classification")

    try:
        secureboot = verify_secureboot(fixture)
        trial = verify_trial_rollback(fixture)
        self_contained_trial = verify_self_contained_trial_rollback(fixture)
        kernel_payload = verify_kernel_payload_2k(fixture)
    except (KeyError, TypeError, ValueError, OSError) as error:
        raise SystemExit(f"image/recovery evidence validation failed: {error}") from error
    if args.require_retained and any(
        item["status"] != "verified" for item in (secureboot, self_contained_trial, kernel_payload)
    ):
        raise SystemExit("required retained 2A, self-contained 3A, and provisional 2K evidence is not present")

    selectors = []
    for selector in fixture["model_selectors"]:
        selectors.append(run_selector(selector))

    report = {
        "report_version": 1,
        "classification": "development-image-recovery-conformance",
        "qualification": "none",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
        },
        "fixture_sha256": sha256(FIXTURE),
        "current_sources": {
            path: sha256(ROOT / path)
            for path in [
                "scripts/qemu-secureboot-slots-dev.sh",
                "scripts/qemu-bootcount-trial-dev.sh",
                "scripts/validate-qemu-bootcount-report.py",
                "scripts/qemu-secureboot-slots-dev.sh",
                "scripts/kernel_payload_manifest.py",
                "core/ozmad/src/update_transaction.rs",
                "core/ozmad/src/model/trial_rollback_model.rs",
                "core/ozmad/src/main.rs",
            ]
        },
        "retained_qemu_evidence": {
            "2a_secure_boot": secureboot,
            "3a_trial_rollback_supplemental": trial,
            "3a_self_contained_bundle": self_contained_trial,
            "2k_kernel_payload": kernel_payload,
        },
        "model_selectors": selectors,
        "limitations": fixture["limitations"],
    }
    if args.report:
        destination = args.report if args.report.is_absolute() else ROOT / args.report
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"image/recovery report written: {destination}")
    print(
        "image/recovery conformance passed: "
        f"{len(selectors)} model selectors; 2A QEMU={secureboot['status']}; "
        f"3A bundle={self_contained_trial['status']}; 2K payload={kernel_payload['status']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
