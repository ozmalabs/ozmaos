#!/usr/bin/env python3
"""Run focused local Rust checks for reference gates 0D and 0E.

These selectors exercise local mapping-bootstrap control, signed boot-evidence
appraisal, and model-only SDK claim production. They do not qualify a carrier,
measured-evidence producer, or authority.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUN_COUNT = re.compile(r"^running (\d+) tests?$", re.MULTILINE)
SELECTORS = [
    (
        "0D mapping bootstrap SDK vector",
        "--lib",
        "exact_sdk_vector_selects_second_profile_and_blocks_payload_until_ready",
    ),
    (
        "0D responder rechecks admission after READY write",
        "--lib",
        "responder_rechecks_admission_after_ready_write_before_activation",
    ),
    (
        "0D mapping bootstrap broker completion",
        "--lib",
        "broker_services_mapping_bootstrap_completes_exact_profile_flow",
    ),
    (
        "0D mapping bootstrap broker denial and replay",
        "--lib",
        "broker_services_mapping_bootstrap_denies_ungranted_mismatch_and_replay",
    ),
    (
        "0E boot evidence appraisal negatives",
        "--lib",
        "rejects_wrong_signer_stale_revocation_revoked_and_binding_mismatch",
    ),
    (
        "0E SDK claim adapter model and binding negatives",
        "--lib",
        "boot_integrity_claim::tests",
    ),
    (
        "0E transition consumes matching appraisal",
        "--bin",
        "ozmad",
        "signed_appraisal_output_must_match_transition_target_generation",
    ),
]


def main() -> int:
    total = 0
    for entry in SELECTORS:
        label, target, *selector_parts = entry
        command = ["cargo", "test", "-p", "ozmad", target]
        if target == "--bin":
            command.append(selector_parts.pop(0))
        selector = " ".join(selector_parts)
        command.append(selector)
        print(f"== {label}: {' '.join(command)} ==", flush=True)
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
            raise SystemExit(f"{label}: cargo test exited with {result.returncode}")
        matched = sum(int(count) for count in RUN_COUNT.findall(result.stdout))
        if matched == 0:
            raise SystemExit(f"{label}: selector matched zero Rust tests: {selector}")
        total += matched
        print(f"{label}: passed ({matched} test(s))", flush=True)
    print(f"reference gates 0D/0E: {len(SELECTORS)} selectors, {total} tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
