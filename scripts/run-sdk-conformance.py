#!/usr/bin/env python3
"""Run focused SDK semantic and provider-intersection conformance checks.

The runner covers discovery/admission least privilege, the portable app fake
broker, and C ABI error mapping against the shared broker-fault contract. The
separate schema-wire runner covers canonical wire vectors and live C clients.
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

ROOT = Path(__file__).resolve().parents[1]
RUN_COUNT = re.compile(r"^running (\d+) tests?$", re.MULTILINE)
TEST_RESULT = re.compile(r"test result: ok\. (\d+) passed; (\d+) failed;")

SELECTORS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "provider-local and manifest grants intersect",
        ("cargo", "test", "-p", "ozmad", "--test", "sdk_discovery_admission", "shared_vector_intersects_provider_local_and_manifest_grants"),
    ),
    (
        "missing grant denies before admission effects",
        ("cargo", "test", "-p", "ozmad", "--test", "sdk_discovery_admission", "missing_manifest_lease_grant_denies_before_admission_side_effects"),
    ),
    (
        "policy derives caller and owner with exact replay",
        ("cargo", "test", "-p", "ozmad", "--test", "sdk_discovery_admission", "caller_and_owner_are_policy_derived_and_exact_admission_retry_replays"),
    ),
    (
        "unknown capacity and unconfirmed stop deny",
        ("cargo", "test", "-p", "ozmad", "--test", "sdk_discovery_admission", "unknown_capacity_denies_and_unconfirmed_stop_cannot_release_reservation"),
    ),
    (
        "portable fake broker replays lost settings receipt",
        ("cargo", "test", "-p", "ozmad", "--test", "portable_sdk_fake_broker", "manifest_negotiation_drives_fake_broker_settings_and_lost_reply_replay"),
    ),
    (
        "missing optional capability denies before store creation",
        ("cargo", "test", "-p", "ozmad", "--test", "portable_sdk_fake_broker", "absent_optional_settings_capability_is_denied_before_store_creation"),
    ),
    (
        "C ABI preserves shared typed broker faults",
        ("cargo", "test", "-p", "ozmaos-sdk-c-abi", "--lib", "provider_statuses_preserve_extended_broker_faults"),
    ),
    (
        "SDK status mapping descriptor matches Core carrier bytes",
        ("cargo", "test", "-p", "ozmad", "--lib", "sdk_status_mapping_descriptor_is_the_core_carrier_fixture"),
    ),
)

SOURCES = (
    "core/ozmad/src/sdk_discovery_admission.rs",
    "core/ozmad/tests/sdk_discovery_admission.rs",
    "core/ozmad/tests/portable_sdk_fake_broker.rs",
    "sdk/c-abi/contracts/broker-faults-v1.json",
    "sdk/c-abi/contracts/status-mapping-descriptor-v1.json",
    "sdk/c-abi/contracts/status-mapping-v1.md",
    "core/ozmad/tests/fixtures/status_mapping_descriptor_v1.json",
    "core/ozmad/src/mapping_tls_carrier_tests.rs",
    "sdk/c-abi/src/lib.rs",
    "sdk/c-abi/src/unix_provider.rs",
    "sdk/c-abi/src/windows_pipe_provider.rs",
)


def selected_count(output: str) -> int:
    return sum(int(value) for value in RUN_COUNT.findall(output))


def result_counts(output: str) -> tuple[int, int]:
    results = TEST_RESULT.findall(output)
    return sum(int(passed) for passed, _ in results), sum(int(failed) for _, failed in results)


def validate_selection(returncode: int, matched: int, passed: int, failed: int) -> None:
    if returncode or matched == 0 or failed or passed == 0:
        raise ValueError(
            f"failed or zero-match selector "
            f"(exit={returncode}, matched={matched}, passed={passed}, failed={failed})"
        )


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def version(command: list[str]) -> str:
    try:
        result = subprocess.run(
            command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, check=False,
        )
    except OSError as error:
        return f"unavailable: {error}"
    return result.stdout.strip().splitlines()[0] if result.stdout.strip() else "unavailable"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write a JSON conformance report")
    args = parser.parse_args()

    validator = [sys.executable, "scripts/validate-sdk-abi-contract.py"]
    print(f"== shared broker fault fixture: {' '.join(validator)} ==", flush=True)
    validation = subprocess.run(
        validator, cwd=ROOT, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, check=False,
    )
    if validation.stdout:
        print(validation.stdout, end="" if validation.stdout.endswith("\n") else "\n")
    if validation.returncode:
        raise SystemExit(f"shared broker fault fixture validation failed: {validation.returncode}")

    checks: list[dict[str, object]] = [{
        "label": "shared broker fault mapping fixture",
        "command": validator,
        "result": "passed",
        "exit_code": 0,
    }]
    total = 0
    for label, command_tuple in SELECTORS:
        command = list(command_tuple)
        print(f"== {label}: {' '.join(command)} ==", flush=True)
        result = subprocess.run(
            command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, check=False,
        )
        if result.stdout:
            print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
        matched = selected_count(result.stdout)
        passed, failed = result_counts(result.stdout)
        try:
            validate_selection(result.returncode, matched, passed, failed)
        except ValueError as error:
            raise SystemExit(f"{label}: {error}") from error
        checks.append({
            "label": label,
            "command": command,
            "result": "passed",
            "exit_code": 0,
            "matched": matched,
            "passed": passed,
            "failed": failed,
        })
        total += passed

    report = {
        "report_version": 1,
        "classification": "development-sdk-conformance",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
        },
        "sources": {path: digest(ROOT / path) for path in SOURCES},
        "checks": checks,
        "limitations": [
            "SDK admission and portable-app checks use local model/fake-broker fixtures; they do not prove authenticated discovery or production policy authority.",
            "C ABI fault mapping is cross-checked against the shared broker-fault fixture; schema-wire and C/C++ transport execution are covered by the separate schema-wire runner.",
            "Native Windows/macOS runtime capability backends, host authorization, generated language bindings, and production transport security remain unqualified.",
        ],
    }
    if args.report:
        destination = args.report if args.report.is_absolute() else ROOT / args.report
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"SDK conformance report written: {destination}")
    print(f"SDK conformance passed: {len(checks)} checks, {total} focused Rust tests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
