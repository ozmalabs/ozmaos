#!/usr/bin/env python3
"""Run fixture-only Linux storage discovery and rate derivation checks.

These checks exercise copied sysfs/procfs fixtures and injected statvfs data.
They do not inspect host storage or qualify a production observer.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUN_COUNT = re.compile(r"^running (\d+) tests?$", re.MULTILINE)
RESULT = re.compile(r"test result: ok\. (\d+) passed; (\d+) failed;")
SELECTORS = (
    ("diskstats major/minor joins and explicit unknowns", "diskstats_counters_are_bound_to_major_minor_and_unknowns_are_explicit"),
    ("configured collector mount preflight", "configured_snapshot_collector_uses_fake_statvfs_after_mount_preflight"),
    ("configured collector rejects missing or ambiguous mounts", "configured_snapshot_collector_never_samples_missing_or_ambiguous_mounts"),
    ("configured collector preserves sysfs/procfs unknowns", "configured_snapshot_collector_includes_sysfs_and_procfs_with_unknowns_preserved"),
    ("fresh capacity from explicit observations", "statvfs_provider_emits_fresh_pool_capacity_from_explicit_snapshot"),
    ("stale, unknown, or aliased capacity fails closed", "statvfs_provider_rejects_stale_unknown_or_ambiguous_pool_inputs"),
    ("duplicate filesystem capacity guard", "statvfs_provider_rejects_distinct_mount_paths_for_same_filesystem_capacity"),
    ("fixture block geometry, mounts, capacity, and pressure", "discovers_block_geometry_mounts_capacity_and_io_pressure_from_fixtures"),
    ("unreadable backing topology stays unknown", "unreadable_block_backing_topology_is_not_reported_as_empty"),
    ("missing stats and arithmetic overflow stay explicit", "missing_mount_stats_and_health_remain_unknown_and_overflow_is_not_estimated"),
    ("malformed mountinfo and clocks are rejected", "rejects_malformed_mountinfo_and_bad_clock_parameters"),
    ("invalid capacity and pressure samples stay unknown", "invalid_statvfs_and_pressure_samples_remain_unknown"),
    ("derive host-device rates from two fresh snapshots", "derives_device_iops_and_throughput_from_two_fresh_samples"),
    ("zero activity requires valid equal counters", "zero_activity_is_known_only_for_equal_valid_counters"),
    ("rate derivation rejects resets and stale samples", "rejects_resets_stale_and_unavailable_counters"),
    ("rate derivation rejects invalid intervals and identity", "rejects_invalid_intervals_identity_changes_and_overflow"),
)
SOURCES = (
    "core/ozmad/src/linux_storage_discovery.rs",
    "core/ozmad/src/storage_io_rates.rs",
    "core/ozmad/tests/fixtures/storage",
)
LIMITATIONS = [
    "All discovery inputs are checked-in fixtures and fake statvfs samples; the runner does not inspect host devices, mounts, or procfs.",
    "Rates are host-device measurements derived from two cumulative samples; no filesystem/workload attribution or admission/QoS integration is claimed.",
    "Filesystem feature and health probes, persistent inventory, general backing-pool canonicalization, quotas, and production observer qualification remain open.",
]


def digest(path: Path) -> str:
    if path.is_dir():
        entries = sorted(child for child in path.rglob("*") if child.is_file())
        content = b"".join(
            child.relative_to(path).as_posix().encode() + b"\0" + child.read_bytes()
            for child in entries
        )
        return hashlib.sha256(content).hexdigest()
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write JSON development report")
    args = parser.parse_args()
    checks = []
    for label, selector in SELECTORS:
        command = ["cargo", "test", "-p", "ozmad", "--lib", selector]
        print(f"== {label}: {' '.join(command)} ==", flush=True)
        result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, check=False)
        if result.stdout:
            print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
        selected = sum(map(int, RUN_COUNT.findall(result.stdout)))
        counts = RESULT.findall(result.stdout)
        passed = sum(int(ok) for ok, _ in counts)
        failed = sum(int(bad) for _, bad in counts)
        if result.returncode or not selected or not passed or failed:
            raise SystemExit(f"{label}: failed or selector matched zero tests (exit={result.returncode}, selected={selected}, passed={passed}, failed={failed})")
        checks.append({"label": label, "selector": selector, "command": command,
                       "selected": selected, "passed": passed, "failed": failed,
                       "exit_code": result.returncode})
    report = {
        "report_version": 1,
        "classification": "development-linux-storage-discovery-conformance",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {"platform": platform.platform()},
        "source_sha256": {path: digest(ROOT / path) for path in SOURCES},
        "checks": checks,
        "limitations": LIMITATIONS,
    }
    if args.report:
        destination = args.report if args.report.is_absolute() else ROOT / args.report
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"storage discovery report written: {destination}")
    print(f"storage discovery conformance passed: {len(checks)} selectors, {sum(int(c['passed']) for c in checks)} tests; fixture-only development evidence")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
