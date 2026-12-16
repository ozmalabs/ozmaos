#!/usr/bin/env python3
"""Run storage vectors, local recoverability, and cache lifecycle checks.

This development runner exercises the checked-in provider vector against the
Python SQLite reference and Rust LocalItemStore, focused reopen/publication
selectors, and local checkpoint-target recovery selectors when a distinct
/dev/shm mount is available. It does not qualify production storage, hardware,
or distributed fencing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CARGO_COUNT = re.compile(r"^running (\d+) tests?$", re.MULTILINE)
PYTHON_COUNT = re.compile(r"^Ran (\d+) tests?(?:\s+in\b.*)?$", re.MULTILINE)


def selected_count(kind: str, output: str) -> int:
    """Return selected test count across cargo or unittest output."""
    pattern = CARGO_COUNT if kind == "cargo" else PYTHON_COUNT
    return sum(int(value) for value in pattern.findall(output))


def run_check(
    label: str,
    command: list[str],
    records: list[dict[str, object]],
    test_kind: str | None = None,
) -> None:
    print(f"== {label}: {' '.join(command)} ==", flush=True)
    environment = os.environ.copy()
    if test_kind == "python":
        provider_path = str(ROOT / "providers")
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = (
            provider_path if not existing else provider_path + os.pathsep + existing
        )
    result = subprocess.run(
        command,
        cwd=ROOT,
        env=environment,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.returncode:
        raise SystemExit(f"{label}: command exited with {result.returncode}")

    record: dict[str, object] = {
        "label": label,
        "command": command,
        "exit_code": result.returncode,
        "result": "passed",
    }
    if test_kind is not None:
        count = selected_count(test_kind, result.stdout)
        if count == 0:
            raise SystemExit(f"{label}: selector matched zero tests")
        record["tests_selected"] = count
    records.append(record)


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
    parser.add_argument("--report", type=Path, help="write a JSON run report to this path")
    args = parser.parse_args()

    records: list[dict[str, object]] = []
    checks = [
        (
            "shared storage vector structure and semantics",
            [sys.executable, "scripts/validate-storage-vectors.py"],
            None,
        ),
        (
            "SQLite reference consumes shared storage vector",
            [
                sys.executable,
                "-m",
                "unittest",
                "providers.test_sqlite_reference.SqliteReferenceTests.test_shared_storage_vector_matches_sqlite_provider_observables",
                "-v",
            ],
            "python",
        ),
        (
            "SQLite reference rejects a changed request-ID body after reopen",
            [
                sys.executable,
                "-m",
                "unittest",
                "providers.test_sqlite_reference.SqliteReferenceTests.test_shared_request_id_conflict_vector_survives_reopen",
                "-v",
            ],
            "python",
        ),
        (
            "Core LocalItemStore and SQLite reject a changed request-ID body after reopen",
            [
                "cargo",
                "test",
                "-p",
                "ozmad",
                "--features",
                "sqlite-provider",
                "--lib",
                "changed_request_id_body_conflicts_after_reopen_across_rust_providers",
            ],
            "cargo",
        ),
        (
            "Rust LocalItemStore consumes shared storage vector",
            [
                "cargo",
                "test",
                "-p",
                "ozmad",
                "--lib",
                "shared_storage_vector_matches_local_provider_observables",
            ],
            "cargo",
        ),
        (
            "Rust SQLite runtime provider consumes shared storage vector",
            [
                "cargo",
                "test",
                "-p",
                "ozmad",
                "--features",
                "sqlite-provider",
                "--lib",
                "sqlite_provider_matches_shared_storage_vector_across_reopen",
            ],
            "cargo",
        ),
        (
            "owner-scoped file-entry snapshots match across LocalItemStore and SQLite",
            [
                "cargo",
                "test",
                "-p",
                "ozmad",
                "--features",
                "sqlite-provider",
                "--lib",
                "file_entry_snapshot_matches_shared_vector_across_rust_stores_and_reopen",
            ],
            "cargo",
        ),
        (
            "owner-scoped file-entry feeds match the shared vector across LocalItemStore and SQLite",
            [
                "cargo",
                "test",
                "-p",
                "ozmad",
                "--features",
                "sqlite-provider",
                "--lib",
                "file_entry_feed_matches_shared_vector_across_rust_stores_and_reopen",
            ],
            "cargo",
        ),
        (
            "owner-scoped file-entry create/move receipts replay exactly across LocalItemStore and SQLite",
            [
                "cargo",
                "test",
                "-p",
                "ozmad",
                "--features",
                "sqlite-provider",
                "--lib",
                "file_entry_mutation_receipts_match_shared_vector_across_rust_stores",
            ],
            "cargo",
        ),
        (
            "Core LocalItemStore enforces shared file-entry change feed capacity vector",
            ["cargo", "test", "-p", "ozmad", "--lib", "file_entry_change_capacity_matches_shared_vector_without_partial_state"],
            "cargo",
        ),
        (
            "Core SQLite provider enforces shared file-entry change feed capacity vector",
            ["cargo", "test", "-p", "ozmad", "--features", "sqlite-provider", "--lib", "sqlite_file_entry_change_capacity_matches_shared_vector_without_partial_state"],
            "cargo",
        ),
        (
            "Core LocalItemStore enforces shared file-entry row capacity vector",
            ["cargo", "test", "-p", "ozmad", "--lib", "file_entry_capacity_matches_shared_vector_without_partial_state"],
            "cargo",
        ),
        (
            "Core SQLite provider enforces shared file-entry row capacity vector",
            ["cargo", "test", "-p", "ozmad", "--features", "sqlite-provider", "--lib", "sqlite_file_entry_capacity_matches_shared_vector_without_partial_state"],
            "cargo",
        ),
        (
            "Core file-backed settings provider matches shared vector across reopen",
            [
                "cargo",
                "test",
                "-p",
                "ozmad",
                "--lib",
                "file_backed_settings_provider_matches_shared_vector_across_reopen",
            ],
            "cargo",
        ),
        (
            "Core sequenced log provider matches shared append/replay vector across reopen",
            ["cargo", "test", "-p", "ozmad", "--lib", "sequenced_log_provider_matches_shared_vector_across_reopen"],
            "cargo",
        ),
        (
            "Core LocalItemStore enforces shared OzmaFS receipt capacity vector",
            ["cargo", "test", "-p", "ozmad", "--lib", "receipt_capacity_matches_shared_vector_and_retries_after_reclaim"],
            "cargo",
        ),
        (
            "Core SQLite provider enforces shared OzmaFS receipt capacity vector",
            ["cargo", "test", "-p", "ozmad", "--features", "sqlite-provider", "--lib", "sqlite_receipt_capacity_matches_shared_vector_and_retries_after_reclaim"],
            "cargo",
        ),
        (
            "Core broker maps unreceipted OzmaFS quota exhaustion",
            ["cargo", "test", "-p", "ozmad", "--features", "sqlite-provider", "--lib", "broker_maps_unreceipted_sqlite_receipt_capacity_to_resource_exhausted"],
            "cargo",
        ),
        (
            "Core LocalItemStore enforces shared OzmaFS logical byte capacity vector",
            ["cargo", "test", "-p", "ozmad", "--lib", "logical_byte_capacity_matches_shared_vector_and_replays_quota_receipt_after_reopen"],
            "cargo",
        ),
        (
            "Core SQLite provider enforces shared OzmaFS logical byte capacity vector",
            ["cargo", "test", "-p", "ozmad", "--features", "sqlite-provider", "--lib", "sqlite_logical_byte_capacity_matches_shared_vector_and_replays_quota_after_reopen"],
            "cargo",
        ),
        (
            "Core SQLite receipt outcome migration preserves existing receipt charges",
            ["cargo", "test", "-p", "ozmad", "--features", "sqlite-provider", "--lib", "sqlite_receipt_outcome_column_migrates_existing_committed_and_conflict_rows"],
            "cargo",
        ),
        (
            "Core broker returns and replays logical byte quota receipt",
            ["cargo", "test", "-p", "ozmad", "--features", "sqlite-provider", "--lib", "broker_returns_and_replays_logical_byte_quota_receipt"],
            "cargo",
        ),
        (
            "Rust SQLite writer lock excludes a second process and releases on close",
            [
                "cargo",
                "test",
                "-p",
                "ozmad",
                "--features",
                "sqlite-provider",
                "--lib",
                "sqlite_writer_lock_rejects_second_process_and_releases_on_close",
            ],
            "cargo",
        ),
        (
            "Rust process reopen and pinned-read behavior",
            [
                "cargo",
                "test",
                "-p",
                "ozmad",
                "--lib",
                "commits_cas_receipts_and_pinned_reads_across_reopen",
            ],
            "cargo",
        ),
        (
            "exclusive storage volume reservation survives owner-process exit",
            [
                "cargo",
                "test",
                "-p",
                "ozmad",
                "--lib",
                "exclusive_storage_reservation_blocks_cross_process_retry_after_owner_exit",
            ],
            "cargo",
        ),
        (
            "Rust interrupted publication recovery",
            [
                "cargo",
                "test",
                "-p",
                "ozmad",
                "--lib",
                "put_publication_cut_matrix_recovers_receipt_or_allows_exact_retry",
            ],
            "cargo",
        ),
    ]
    checkpoint_target_selectors = [
        (
            "checkpoint target rejects same-device writes",
            "same_filesystem_is_rejected_before_target_writes",
        ),
        (
            "checkpoint snapshots are monotonic and restore latest offline",
            "separate_filesystem_target_keeps_monotonic_snapshots_and_restores_latest",
        ),
        (
            "checkpoint target rejects stale watermarks",
            "stale_watermark_is_rejected_without_publishing",
        ),
        (
            "checkpoint target adopts verified interrupted publication on exact retry",
            "exact_retry_adopts_verified_snapshot_left_before_receipt_commit",
        ),
        (
            "checkpoint target rejects conflicting snapshots",
            "conflicting_snapshot_at_same_watermark_is_not_adopted",
        ),
        (
            "checkpoint restore refuses tampered input before publication",
            "restore_refuses_a_modified_checkpoint_before_creating_destination",
        ),
        (
            "checkpoint restore refuses symlink destinations and symlink parents",
            "checkpoint_restore_rejects_existing_symlink_and_symlink_parent",
        ),
    ]
    remote_origin_selectors = [
        (
            "HTTP origin fetches digest-addressed object bytes",
            "http_origin_fetches_only_digest_addressed_identity_bytes",
        ),
        (
            "HTTP origin denies missing objects, redirects, and digest mismatch",
            "http_origin_maps_not_found_redirect_and_digest_mismatch",
        ),
        (
            "HTTP origin bounds declared and streamed bodies and enforces timeout",
            "http_origin_rejects_oversized_encoded_and_unbounded_body_responses",
        ),
        (
            "HTTP origin rejects invalid base URIs and object addresses",
            "http_origin_rejects_ambiguous_base_urls_and_digests",
        ),
    ]
    http_transport_selectors = [
        (
            "FS9 native HTTP transport fetches public items and denies redirects",
            "ureq_transport_fetches_public_item_with_identity_and_denies_redirects",
        ),
        (
            "FS9 native HTTP transport refuses credentials and expired deadlines",
            "ureq_public_transport_refuses_credentials_and_expired_deadlines",
        ),
        (
            "FS9 native HTTP transport enforces deadline while reading body",
            "ureq_transport_deadline_covers_body_reading",
        ),
    ]
    residency_selectors = [
        (
            "broker residency renewal binds authenticated owner/caller and grant",
            "real_unix_listener_uses_session_authority_before_composed_services",
        ),
        (
            "residency renewal enforces scope, TTL and expiry",
            "renewal_checks_scope_ttl_expiry_and_extends_from_current_time",
        ),
        (
            "residency validates cached hits before batch mutation",
            "cache_digest_corruption_is_preflighted_before_batch_mutation",
        ),
        (
            "residency counter exhaustion preserves cache state",
            "counter_exhaustion_is_preflighted_before_cache_mutation",
        ),
        (
            "residency eviction respects reservations held by other callers",
            "another_callers_active_lease_protects_cache_entry_from_eviction",
        ),
        (
            "scoped residency removal preserves origin and other-owner cache data",
            "scoped_cache_removal_preserves_origin_and_other_owner_entry",
        ),
    ]
    index_selectors = [
        (
            "metadata index isolates owner scope and reports stale snapshots",
            "rebuild_is_owner_scoped_complete_and_reports_later_commits",
        ),
        (
            "metadata index binds cursors to query and source scope",
            "cursors_and_index_source_are_bound_and_limits_are_bounded",
        ),
        (
            "metadata index rebuilds across bounded snapshot pages",
            "rebuild_covers_multiple_bounded_snapshot_pages",
        ),
    ]
    for label, selector in remote_origin_selectors:
        checks.append(
            (
                label,
                ["cargo", "test", "-p", "ozmad", "--lib", selector],
                "cargo",
            )
        )
    for label, selector in http_transport_selectors:
        checks.append(
            (
                label,
                ["cargo", "test", "-p", "ozmad", "--lib", selector],
                "cargo",
            )
        )
    for label, selector in residency_selectors:
        checks.append(
            (
                label,
                ["cargo", "test", "-p", "ozmad", "--lib", selector],
                "cargo",
            )
        )
    if os.name == "nt":
        for label, selector in (
            ("Windows memory sequenced log provider matches shared vector", "windows_memory_sequenced_log_matches_shared_vector_and_volatile_reopen"),
            ("Windows SQLite sequenced log provider matches shared vector across reopen", "sqlite_sequenced_log_matches_shared_vector_across_reopen"),
            ("Windows SQLite private settings provider matches shared vector across reopen", "sqlite_settings_provider_matches_shared_vector_across_reopen"),
            ("Windows SQLite OzmaFS provider enforces shared receipt capacity vector", "windows_ozmafs_receipt_capacity_matches_shared_vector_and_retries_after_reclaim"),
            ("Windows SQLite OzmaFS provider enforces shared logical byte capacity vector", "windows_ozmafs_logical_byte_capacity_matches_shared_vector_after_reopen"),
            ("Windows SQLite provider enforces shared file-entry change feed capacity vector", "windows_file_entry_change_capacity_matches_shared_vector_without_partial_state"),
            ("Windows SQLite provider enforces shared file-entry row capacity vector", "windows_file_entry_capacity_matches_shared_vector_without_partial_state"),
            ("Windows SQLite file-entry create/move receipts replay exactly against the shared vector", "windows_file_entry_mutation_receipts_match_shared_vector_after_reopen"),
            ("Windows SQLite file-entry move recovers atomically after interruption", "interrupted_file_entry_move_reopens_atomically_and_exact_retry_commits_once"),
            ("Windows SQLite file-entry move preserves owner and replacement semantics", "windows_file_entry_move_matches_owner_and_replacement_semantics"),
            ("Windows SQLite file-entry move matches the shared vector after reopen", "windows_file_entry_move_matches_shared_vector_after_reopen"),
        ):
            checks.append((
                label,
                ["cargo", "test", "-p", "ozmaos-windows-host", "--lib", selector],
                "cargo",
            ))
    for label, selector in index_selectors:
        checks.append(
            (
                label,
                ["cargo", "test", "-p", "ozmad", "--lib", selector],
                "cargo",
            )
        )
    target_mount = Path("/dev/shm")
    checkpoint_target_available = (
        sys.platform.startswith("linux")
        and target_mount.is_dir()
        and os.stat("/tmp").st_dev != os.stat(target_mount).st_dev
    )
    if checkpoint_target_available:
        for label, selector in checkpoint_target_selectors:
            checks.append(
                (
                    label,
                    ["cargo", "test", "-p", "ozmad", "--lib", selector],
                    "cargo",
                )
            )
    for label, command, test_kind in checks:
        run_check(label, command, records, test_kind)
    if not checkpoint_target_available:
        records.append(
            {
                "label": "local checkpoint target selectors",
                "result": "skipped",
                "reason": "/dev/shm is unavailable or shares the /tmp device",
            }
        )
    if os.name != "nt":
        records.append({
            "label": "Windows memory/SQLite sequenced-log, receipt, byte, file-entry mutation/change, and row capacity shared-vector selectors",
            "result": "skipped",
            "reason": "these native Windows providers are executed by the Windows host test suite",
        })

    vector_path = "docs/test-vectors/storage-provider-v1.json"
    report = {
        "report_version": 1,
        "classification": "development-storage-conformance",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
        },
        "inputs": {
            vector_path: hashlib.sha256((ROOT / vector_path).read_bytes()).hexdigest(),
            "docs/test-vectors/storage-request-id-conflict-v1.json": hashlib.sha256(
                (ROOT / "docs/test-vectors/storage-request-id-conflict-v1.json").read_bytes()
            ).hexdigest(),
            "docs/test-vectors/sequenced-log-provider-v1.json": hashlib.sha256(
                (ROOT / "docs/test-vectors/sequenced-log-provider-v1.json").read_bytes()
            ).hexdigest(),
            "docs/test-vectors/ozmafs-receipt-capacity-v1.json": hashlib.sha256(
                (ROOT / "docs/test-vectors/ozmafs-receipt-capacity-v1.json").read_bytes()
            ).hexdigest(),
            "docs/test-vectors/ozmafs-byte-capacity-v1.json": hashlib.sha256(
                (ROOT / "docs/test-vectors/ozmafs-byte-capacity-v1.json").read_bytes()
            ).hexdigest(),
            "docs/test-vectors/private-settings-provider-v1.json": hashlib.sha256(
                (ROOT / "docs/test-vectors/private-settings-provider-v1.json").read_bytes()
            ).hexdigest(),
            "docs/test-vectors/file-entry-feed-v1.json": hashlib.sha256(
                (ROOT / "docs/test-vectors/file-entry-feed-v1.json").read_bytes()
            ).hexdigest(),
            "docs/test-vectors/file-entry-change-capacity-v1.json": hashlib.sha256(
                (ROOT / "docs/test-vectors/file-entry-change-capacity-v1.json").read_bytes()
            ).hexdigest(),
            "docs/test-vectors/file-entry-capacity-v1.json": hashlib.sha256(
                (ROOT / "docs/test-vectors/file-entry-capacity-v1.json").read_bytes()
            ).hexdigest(),
            "docs/test-vectors/file-entry-mutation-v1.json": hashlib.sha256(
                (ROOT / "docs/test-vectors/file-entry-mutation-v1.json").read_bytes()
            ).hexdigest(),
            "providers/sqlite_reference.py": hashlib.sha256(
                (ROOT / "providers/sqlite_reference.py").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/ozmafs.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/ozmafs.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/ozma_log.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/ozma_log.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/sqlite_item_store.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/sqlite_item_store.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/broker_services.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/broker_services.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/broker_settings.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/broker_settings.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/private_settings.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/private_settings.rs").read_bytes()
            ).hexdigest(),
            "core/settings-broker/src/lib.rs": hashlib.sha256(
                (ROOT / "core/settings-broker/src/lib.rs").read_bytes()
            ).hexdigest(),
            "platform/windows-host/src/lib.rs": hashlib.sha256(
                (ROOT / "platform/windows-host/src/lib.rs").read_bytes()
            ).hexdigest(),
            "platform/windows-host/src/windows_logs.rs": hashlib.sha256(
                (ROOT / "platform/windows-host/src/windows_logs.rs").read_bytes()
            ).hexdigest(),
            "platform/windows-host/src/windows_log_sqlite.rs": hashlib.sha256(
                (ROOT / "platform/windows-host/src/windows_log_sqlite.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/ozmafs_checkpoint_target.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/ozmafs_checkpoint_target.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/ozmafs_remote_origin.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/ozmafs_remote_origin.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/ozmafs_http.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/ozmafs_http.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/ozmafs_residency.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/ozmafs_residency.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/broker_services.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/broker_services.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/ozmafs_index.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/ozmafs_index.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/src/admission.rs": hashlib.sha256(
                (ROOT / "core/ozmad/src/admission.rs").read_bytes()
            ).hexdigest(),
            "core/ozmad/Cargo.toml": hashlib.sha256(
                (ROOT / "core/ozmad/Cargo.toml").read_bytes()
            ).hexdigest(),
            "Cargo.lock": hashlib.sha256((ROOT / "Cargo.lock").read_bytes()).hexdigest(),
            "scripts/run-storage-conformance.py": hashlib.sha256(
                (ROOT / "scripts/run-storage-conformance.py").read_bytes()
            ).hexdigest(),
        },
        "checks": records,
        "limitations": [
            "The Rust SQLite provider is opt-in and uses local process-crash evidence; it is not a production or distributed provider qualification.",
            "Rust tests exercise LocalItemStore and injected publication-cut boundaries; they do not prove power-loss durability.",
            "This runner does not test provider discovery, distributed fencing, hardware device loss, broker authorization, or production topology behavior.",
            "The Python SQLite reference and Rust providers retain different conflict-receipt behavior; the shared vector compares common committed/replay/conflict state, while the Rust SQLite selector additionally verifies its durable conflict receipt.",
            "The request-ID changed-body vector verifies a provider-level conflict after reopen across the Python reference, Rust providers, and Windows SQLite; it does not exercise that behavior through the signed Windows pipe transport, whose request ID is derived from operation and payload.",
            "When available, /dev/shm provides a separate local mount on the same host only; its tests do not prove an independent physical failure domain or power-loss durability.",
            "Checkpoint target journals are private but unauthenticated; remote origin authorization, Git/LFS/submodule recovery, and production backup-watermark policy remain unqualified.",
            "HTTP-origin tests use an unauthenticated loopback fake; HTTPS system trust/hostname validation is configured but public CA, DNS, certificate rotation, proxy, and peer-identity pinning behavior are not exercised.",
            "The HTTP adapter has no credentials, retries, cancellation API, remote receipt, mutable refs, write authority, or fencing semantics.",
            "The FS9 native HTTP transport is tested against an unauthenticated HTTP loopback only; HTTPS certificate validation is configured but public CA/DNS behavior is unqualified. It refuses credentialed requests because no host credential resolver is integrated.",
            "Residency lifecycle selectors use a volatile host-local cache and LocalItemStore; they do not establish offline availability, persistent cache continuity, remote fetching, or production quota isolation.",
            "Metadata-index selectors exercise owner isolation, cursor/source binding, stale-watermark reporting, and bounded paging against a local store; they do not establish broker authorization, independent leakage resistance, persistent index behavior, or cross-provider equivalence.",
        ],
    }
    serialized = json.dumps(report, indent=2) + "\n"
    if args.report:
        destination = args.report if args.report.is_absolute() else ROOT / args.report
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(serialized, encoding="utf-8")
        print(f"storage conformance report written: {destination}")
    passed_count = sum(record.get("result") == "passed" for record in records)
    skipped_count = sum(record.get("result") == "skipped" for record in records)
    summary = f"storage conformance passed: {passed_count} checks"
    if skipped_count:
        summary += f"; skipped: {skipped_count}"
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
