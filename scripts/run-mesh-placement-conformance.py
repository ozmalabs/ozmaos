#!/usr/bin/env python3
"""Run local mesh-placement, lease, and workload-ownership model selectors.

These independent models are development evidence. In particular, a passing
placement proposal does not prove that an issued lease is bound to a production
workload launch or that a remote coordinator enforces fencing.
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
RESULT = re.compile(r"test result: ok\. (\d+) passed; (\d+) failed;")

SELECTORS = (
    ("deterministic best-fit ranking", "ranks_fresh_fitting_nodes_deterministically_by_best_fit"),
    ("stale/future/insufficient resource observations", "rejects_stale_future_invalid_and_insufficient_observations"),
    ("remote top-ranked candidate is not started locally", "remote_top_ranked_candidate_is_never_started_by_local_backend"),
    ("local admission rechecks membership after ranking", "selected_local_target_rechecks_membership_before_backend_start"),
    ("local admission rechecks capacity after ranking", "selected_local_target_rechecks_current_capacity_after_ranking"),
    ("resource graph rejects stale observations and overcommit", "stale_observations_and_overcommit_are_rejected"),
    ("lease grants are idempotent and reserve capacity", "grants_are_idempotent_and_capacity_is_reserved_deterministically"),
    ("stale fence acknowledgements retain reservations", "mismatched_node_or_stale_fence_ack_cannot_release_reservation"),
    ("resource graph restart preserves receipts and fence state", "restart_preserves_idempotency_reservations_and_fence_state"),
    ("workload service owner-scoped stop", "get_and_stop_are_owner_scoped_and_stop_commits_desired_state"),
    ("workload authorizer denies before submit mutation", "request_authorizer_denial_happens_before_submit_effect"),
    ("fake workload backend lifecycle convergence", "fake_adapter_passes_reusable_lifecycle_conformance"),
    ("mesh broker Submit/Get/Stop composition", "mesh_workload_broker_composes_submit_get_stop"),
    ("mesh broker rejects caller owner and placement", "mesh_workload_broker_rejects_client_supplied_owner_and_placement"),
    (
        "signed resource observation feeds shared workload admission graph after reopen",
        "signed_resource_observation_drives_same_graph_workload_admission_after_reopen",
    ),
)

SOURCES = (
    "core/ozmad/src/model/placement_model.rs",
    "core/ozmad/src/mesh_local_admission.rs",
    "core/ozmad/src/mesh_workload_broker.rs",
    "core/ozmad/src/resource_observation.rs",
    "core/ozmad/src/local_lease_coordinator.rs",
    "core/ozmad/src/model/resource_graph_lease.rs",
    "core/ozmad/src/workload.rs",
    "core/ozmad/src/workload_service.rs",
)

LIMITATIONS = [
    "A local selector now connects deterministic ranking to local-only admission and rechecks membership plus durable local capacity. This is a model/fake-backend seam, not production launch integration or remote target dispatch.",
    "A typed broker RequestHandler adapter composes mesh Submit/Get/Stop with the local membership/lease/workload saga; its policy consumes an already-authorized context, and fake-backend tests reject client-supplied owner/placement. It is not wired to the production listener or remote controller.",
    "A signed resource observation is now verified and committed through the same LocalLeaseCoordinator graph used by MeshWorkloadService admission. Local fixture evidence covers publish-scope denial, graph reopen, insufficient-capacity denial before backend start, updated signed capacity, exact Submit replay, and Stop release. The source and backend remain local fixtures; this does not wire a production observation source or activate the mesh broker route.",
    "There is no remote placement coordinator, authenticated transport, distributed lease issuer, or backend-enforced fencing.",
    "Workload lifecycle cases use fake/local backends and do not qualify production cgroup, OCI, VM, WASM, or cross-platform isolation.",
]


def selected_count(output: str) -> int:
    return sum(int(value) for value in RUN_COUNT.findall(output))


def result_counts(output: str) -> tuple[int, int]:
    matches = RESULT.findall(output)
    return sum(int(passed) for passed, _ in matches), sum(int(failed) for _, failed in matches)


def validate_selection(returncode: int, selected: int, passed: int, failed: int) -> None:
    if returncode or selected == 0 or passed == 0 or failed:
        raise ValueError(
            f"selector failed or matched zero tests (exit={returncode}, "
            f"selected={selected}, passed={passed}, failed={failed})"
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

    checks: list[dict[str, object]] = []
    for label, selector in SELECTORS:
        command = ["cargo", "test", "-p", "ozmad", "--lib", selector]
        print(f"== {label}: {' '.join(command)} ==", flush=True)
        result = subprocess.run(
            command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, check=False,
        )
        if result.stdout:
            print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
        selected = selected_count(result.stdout)
        passed, failed = result_counts(result.stdout)
        try:
            validate_selection(result.returncode, selected, passed, failed)
        except ValueError as error:
            raise SystemExit(f"{label}: {error}") from error
        checks.append({
            "label": label,
            "selector": selector,
            "command": command,
            "selected": selected,
            "passed": passed,
            "failed": failed,
            "exit_code": result.returncode,
        })

    report = {
        "report_version": 1,
        "classification": "development-placement-model-conformance",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
        },
        "source_sha256": {path: digest(ROOT / path) for path in SOURCES},
        "checks": checks,
        "limitations": LIMITATIONS,
    }
    if args.report:
        destination = args.report if args.report.is_absolute() else ROOT / args.report
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"mesh placement report written: {destination}")
    print(
        f"mesh placement conformance passed: {len(checks)} selectors, "
        f"{sum(int(item['passed']) for item in checks)} tests; "
        "local models only"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
