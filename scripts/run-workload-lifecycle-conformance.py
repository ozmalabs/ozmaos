#!/usr/bin/env python3
"""Run focused development conformance checks for workload lifecycle behavior.

The selected Rust tests exercise the shared fake/native lifecycle contract,
native process ownership and restart uncertainty, desired-state convergence,
and admitted reservation release, including app-owned retry reconciliation
after journal reopen. They do not qualify production isolation.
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

SELECTORS: tuple[tuple[str, str, str], ...] = (
    ("fake adapter reusable lifecycle", "--lib", "fake_adapter_passes_reusable_lifecycle_conformance"),
    ("native adapter shared lifecycle", "--lib", "native_process_adapter_passes_shared_lifecycle_conformance"),
    ("native idempotent start and process-group stop", "--lib", "starts_idempotently_and_stops_owned_process_group"),
    ("native child exit restart policy", "--lib", "child_exit_is_failed_and_same_revision_is_not_restarted"),
    ("native restart uncertainty", "--lib", "restart_reports_lost_and_never_signals_recovered_group"),
    ("native descendant uncertainty", "--lib", "leader_exit_with_a_background_descendant_is_lost_not_stopped"),
    ("unavailable backend denial", "--lib", "unavailable_backend_preserves_pending_desired_state_without_launch"),
    ("running and stopped reconciliation", "--lib", "reconciler_applies_running_and_stopped_without_launching_real_work"),
    ("interrupted apply inspection recovery", "--lib", "interrupted_apply_is_recovered_by_inspection_on_retry"),
    ("requested revision convergence", "--lib", "backend_must_converge_to_requested_revision"),
    ("lost owner replacement denial", "--lib", "lost_owner_is_persisted_and_never_automatically_replaced"),
    ("owner-scoped stop commit", "--lib", "get_and_stop_are_owner_scoped_and_stop_commits_desired_state"),
    ("reservation release after observed stop", "--lib", "reservation_releases_only_after_observed_stopped_revision"),
    ("restart reservation hold", "--lib", "restart_keeps_stopped_workload_reservation_until_exact_revision_is_observed"),
    ("admitted submit exact replay", "--lib", "commit_links_reservation_and_exact_retry_reuses_both_receipts"),
    ("admitted retry reconciles after reopen", "--lib", "authenticated_exact_submit_retry_reconciles_after_journal_reopen"),
)

SOURCES = (
    "core/ozmad/src/workload.rs",
    "core/ozmad/src/native_process.rs",
    "core/ozmad/src/workload_service.rs",
    "core/ozmad/src/admitted_workload.rs",
    "core/ozmad/src/admitted_workload_service.rs",
)


def selected_count(output: str) -> int:
    return sum(int(value) for value in RUN_COUNT.findall(output))


def result_counts(output: str) -> tuple[int, int]:
    counts = TEST_RESULT.findall(output)
    return sum(int(ok) for ok, _ in counts), sum(int(failed) for _, failed in counts)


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
    parser.add_argument("--report", type=Path, help="write a JSON conformance report")
    args = parser.parse_args()

    records: list[dict[str, object]] = []
    total = 0
    for label, target, selector in SELECTORS:
        command = ["cargo", "test", "-p", "ozmad", target, selector]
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
        matched = selected_count(result.stdout)
        passed, failed = result_counts(result.stdout)
        try:
            validate_selection(result.returncode, matched, passed, failed)
        except ValueError as error:
            raise SystemExit(f"{label}: {error}") from error
        records.append(
            {
                "label": label,
                "command": command,
                "matched": matched,
                "passed": passed,
                "failed": failed,
                "result": "passed",
            }
        )
        total += passed
        print(f"{label}: passed ({passed} selected test(s))", flush=True)

    report = {
        "report_version": 1,
        "classification": "development-workload-conformance",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
        },
        "sources": {path: digest(ROOT / path) for path in SOURCES},
        "checks": records,
        "coverage": {
            "idempotent_submit_start_stop": "covered by selected fake/native and admitted-service cases",
            "restart_uncertainty_and_convergence": "covered by selected native/workload cases",
            "readiness_operation": "not implemented by current workload contract; not covered",
            "cancellation_operation": "not implemented by current workload contract; Stop is not cancellation; not covered",
        },
        "limitations": [
            "Native-process lifecycle checks use the test-only uncontained launch fixture and do not qualify production cgroup containment.",
            "The unavailable backend and deterministic fake backend are model/test adapters, not production executors.",
            "No OCI, VM, WASM, hardware, continuous reconciliation, or cross-platform lifecycle backend is exercised.",
            "The current contract has no separate readiness or cancellation operation; this runner does not infer either from running/stopped state.",
        ],
    }
    serialized = json.dumps(report, indent=2) + "\n"
    if args.report:
        destination = args.report if args.report.is_absolute() else ROOT / args.report
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(serialized, encoding="utf-8")
        print(f"workload lifecycle report written: {destination}")
    print(f"workload lifecycle conformance passed: {len(records)} selectors, {total} tests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
