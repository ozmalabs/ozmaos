#!/usr/bin/env python3
"""Run focused local mesh identity and resource-lease conformance selectors.

The suites exercise development models and local durable journals only. They
do not qualify live authority, network transport, distributed fencing, or a
production lease backend.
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

SUITES: dict[str, list[tuple[str, str]]] = {
    "mesh": [
        ("enrollment compatibility and durable offer replay", "mesh_enrollment_protocol"),
        ("simulated authority binds node nonce, expiry, and replay", "mock_exchange_binds_node_nonce_expiry_and_replay_across_reopen"),
        ("revocation blocks grant consumption across simulated authority exchange", "revoked_identity_does_not_consume_grant_before_simulated_authority_retry"),
        ("simulated transport rejects proof tampering", "proof_tampering_is_rejected_by_simulated_transport"),
        ("revocation sequence persists and rejects rollback", "signed_revocation_sequence_survives_reopen_and_rejects_rollback"),
        ("observation sequence persists and rejects replay", "sequence_and_capacity_survive_restart_and_reject_replay"),
        ("foreign-key and missing-scope observations are denied", "stale_foreign_key_and_missing_scope_are_denied_without_capacity_mutation"),
        ("revocation journal rejects key changes and concurrent writer", "rejects_replay_key_change_and_concurrent_writer"),
    ],
    "leases": [
        ("resource graph grants are idempotent and capacity is reserved", "grants_are_idempotent_and_capacity_is_reserved_deterministically"),
        ("expiry and revoke retain capacity until fence and drain", "expiry_and_revoke_keep_capacity_until_fence_and_drain_are_confirmed"),
        ("resource graph restart preserves idempotency and fence state", "restart_preserves_idempotency_reservations_and_fence_state"),
        ("admission exact retry replays original grant", "exact_retry_replays_original_grant_before_revision_check"),
        ("local coordinator retains capacity through uncertain termination", "uncertain_termination_keeps_capacity_after_restart_until_drain_ack"),
        ("ambiguous start retry reuses durable lease and rejects bad ack", "ambiguous_start_retry_reuses_durable_lease_and_bad_ack_never_releases"),
    ],
}

SOURCE_PATHS = [
    "core/ozmad/src/mesh_enrollment_protocol.rs",
    "core/ozmad/src/mesh_authority_simulator.rs",
    "core/ozmad/src/enrollment_runtime.rs",
    "core/ozmad/src/enrollment_revocation_journal.rs",
    "core/ozmad/src/resource_observation.rs",
    "core/ozmad/src/model/resource_graph_lease.rs",
    "core/ozmad/src/local_lease_coordinator.rs",
    "core/ozmad/src/admission.rs",
]

LIMITATIONS = [
    "Mesh cases use local models, deterministic development authority, and local test keys; they do not establish live authority provenance, network transport, or protocol interoperability.",
    "Revocation and observation journal tests establish process-reopen model behavior only; they do not establish distributed freshness or rollback resistance against storage rollback.",
    "Lease cases use in-memory or local file-backed models and fake backends; no distributed issuer, backend-enforced fencing, qualified drain acknowledgment, or production resource observer is established.",
]


def count_selected_tests(output: str) -> int:
    """Count Cargo test cases from one or more Rust test result headers."""
    return sum(int(value) for value in RUN_COUNT.findall(output))


def run_suite(suite_id: str, selector: str) -> dict[str, object]:
    command = ["cargo", "test", "-p", "ozmad", "--lib", selector]
    print(f"== {suite_id}: {' '.join(command)} ==", flush=True)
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
        raise SystemExit(f"{suite_id}: cargo exited with {result.returncode}")
    count = count_selected_tests(result.stdout)
    if count == 0:
        raise SystemExit(f"{suite_id}: selector matched zero tests: {selector}")
    return {
        "id": suite_id,
        "selector": selector,
        "command": command,
        "tests_selected": count,
        "exit_code": 0,
    }


def version(command: list[str]) -> str:
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
    except OSError as error:
        return f"unavailable: {error}"
    return result.stdout.strip().splitlines()[0] if result.stdout.strip() else "unavailable"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--suite",
        choices=["all", *SUITES],
        default="all",
        help="run one conformance family or both (default: all)",
    )
    parser.add_argument("--report", type=Path, help="write a JSON run report")
    args = parser.parse_args()

    suite_ids = list(SUITES) if args.suite == "all" else [args.suite]
    checks: list[dict[str, object]] = []
    for suite_id in suite_ids:
        for label, selector in SUITES[suite_id]:
            checks.append(run_suite(f"{suite_id}: {label}", selector))

    report = {
        "report_version": 1,
        "classification": "development-model-conformance",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "suites": suite_ids,
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
        },
        "inputs": {
            path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
            for path in SOURCE_PATHS
        },
        "checks": checks,
        "limitations": LIMITATIONS,
    }
    if args.report:
        destination = args.report if args.report.is_absolute() else ROOT / args.report
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"mesh/lease conformance report written: {destination}")
    print(
        f"mesh/lease conformance passed: {len(checks)} selectors, "
        f"{sum(int(item['tests_selected']) for item in checks)} tests"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
