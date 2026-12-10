#!/usr/bin/env python3
"""Run focused local model checks for reference gates 1A, 1B, 1C, 1D, 1E, and 2B.

The selectors cover their named codec, journal, fence, unlock, transition, and
synthetic status-session behavior. Results are model-tested only; they do not
qualify native hosts, kernel transport, measured boot, or hardware.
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

SELECTORS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("1A", "flags-v1 golden byte", ("--lib", "flags_fixture_encodes_online_and_charging_as_05")),
    ("1A", "snapshot replay and stale sequence", ("--lib", "snapshot_schedule_accepts_latest_deduplicates_and_drops_stale")),
    ("1A", "malformed generation reset is atomic", ("--lib", "invalid_full_snapshot_does_not_advance_subscription_generation")),
    ("1B", "private settings reopen and lost-reply receipt", ("--lib", "persistence_reopen_and_lost_reply_receipt_lookup")),
    ("1B", "private settings crash cuts preserve receipts", ("--lib", "injected_crashes_preserve_complete_snapshots_and_receipts")),
    ("1C", "exclusive volume requires fence and drain", ("--bin", "ozmad", "expiry_and_prepared_receipt_do_not_transfer_before_fence_and_drain")),
    ("1C", "local reopened writer fence rejects stale token", ("--lib", "durable_advance_rejects_stale_existing_and_reopened_writers")),
    ("1D", "appraisal binding denies before key release", ("--bin", "ozmad", "appraisal_binding_mismatches_are_denied_before_release")),
    ("1D", "strict bounded unlock wire path", ("--bin", "ozmad", "strict_bounded_wire_path_reaches_appraised_decision_without_secret_output")),
    ("1D", "wire parser rejects ambiguous requests before effects", ("--bin", "ozmad", "wire_parser_rejects_duplicate_unknown_malformed_and_oversized_requests_pre_effect")),
    ("1D", "challenge and replay state stay bounded", ("--bin", "ozmad", "challenge_and_replay_state_are_bounded")),
    ("1D", "unlock challenge replay denied", ("--bin", "ozmad", "v2_replay_is_denied")),
    ("1E", "transition requires matching generation receipt", ("--bin", "ozmad", "verified_rollback_requires_matching_committed_generation_receipt")),
    ("1E", "transition rejects stale and self-authorized changes", ("--bin", "ozmad", "rejects_noop_stale_base_and_self_authorized_transitions")),
    ("2B", "status session rejects profile and replay mismatches", ("--lib", "synthetic_carrier_pinned_status_flow_rejects_wrong_peer_profile_and_replay")),
    ("2B", "status revocation clears snapshot delivery", ("--lib", "revocation_clears_snapshot_and_blocks_future_status")),
    ("2B", "forced kernel failure is typed and has zero effects", ("--lib", "missing_kernel_backend_returns_typed_empty_failure_before_session_effects")),
    ("2B", "forced kernel forbids userspace fallback", ("--lib", "forced_mode_never_selects_userspace_or_kernel_token_without_channel_metadata")),
    ("2B", "forced kernel rejects identity and channel mismatches", ("--lib", "rejects_wrong_identity_binding_stale_revocation_and_channel_semantics_before_delivery")),
    ("2B", "forced kernel rejects wrong pin and tampered signature", ("--lib", "rejects_wrong_peer_pin_and_tampered_signature_before_delivery")),
    ("2B", "forced kernel profile revocation age cannot be relaxed", ("--lib", "caller_cannot_weaken_pinned_revocation_freshness_limit")),
    ("2B", "forced kernel bounds transcript fields", ("--lib", "rejects_oversized_transcript_fields_before_signature_verification_or_effects")),
    ("2B", "forced kernel requires authenticated channel metadata", ("--lib", "authenticated_kernel_channel_metadata_is_required_before_payload_delivery")),
    ("2B", "forced kernel selection vector", ("--lib", "local_vector_pins_forced_backend_failure_and_no_fallback_contract")),
    ("2B", "forced kernel trust profile is enforced", ("--lib", "local_trust_profile_pins_tls_and_stream_preconditions")),
)

SOURCES = (
    "core/ozmad/src/model/status_wire_model.rs",
    "core/ozmad/src/model/status_authorization_model.rs",
    "core/ozmad/src/model/forced_kernel_status.rs",
    "docs/kernel-transport-trust-profile-v1.md",
    "docs/test-vectors/2b-status-trust-profile-v1.json",
    "docs/test-vectors/2b-forced-kernel-selection-v1.json",
    "core/ozmad/src/private_settings.rs",
    "core/ozmad/src/local_volume_fence.rs",
    "core/ozmad/src/model/exclusive_volume_model.rs",
    "core/ozmad/src/unlock_model.rs",
    "core/ozmad/src/model/transition_model.rs",
    "core/ozmad/src/main.rs",
    "docs/test-vectors/1a-status-wire-model.md",
    "docs/test-vectors/1c-exclusive-volume-model.md",
    "docs/test-vectors/1d-disk-unlock-model.md",
    "docs/test-vectors/1e-mode-transition-model.md",
    "docs/test-vectors/2b-forced-kernel-selection-v1.json",
)


def selected_count(output: str) -> int:
    return sum(int(count) for count in RUN_COUNT.findall(output))


def result_counts(output: str) -> tuple[int, int]:
    results = TEST_RESULT.findall(output)
    return sum(int(passed) for passed, _ in results), sum(int(failed) for _, failed in results)


def validate_selection(returncode: int, matched: int, passed: int, failed: int) -> None:
    if returncode != 0 or matched == 0 or failed != 0 or passed == 0:
        raise ValueError(
            f"failed or zero-match selector (exit={returncode}, matched={matched}, "
            f"passed={passed}, failed={failed})"
        )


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
    parser.add_argument("--report", type=Path, help="write a JSON run report")
    args = parser.parse_args()

    records: list[dict[str, object]] = []
    for gate, label, suffix in SELECTORS:
        if suffix[0] == "--bin":
            command = ["cargo", "test", "-p", "ozmad", "--bin", suffix[1], "--", suffix[2]]
        else:
            command = ["cargo", "test", "-p", "ozmad", *suffix]
        print(f"== {gate} {label}: {' '.join(command)} ==", flush=True)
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
            raise SystemExit(f"{gate} {label}: {error}") from error
        records.append({
            "gate": gate,
            "label": label,
            "selector": suffix[-1],
            "command": command,
            "matched": matched,
            "passed": passed,
            "failed": failed,
            "result": "passed",
        })

    report = {
        "report_version": 1,
        "classification": "development-reference-gate-model-conformance",
        "evidence_level": "model-tested",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "rustc": version(["rustc", "--version"]),
            "cargo": version(["cargo", "--version"]),
        },
        "source_sha256": {
            path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
            for path in SOURCES
        },
        "selectors": records,
        "limitations": [
            "1A exercises a local flags codec and sequencing model; it does not qualify a carrier or authenticated delivery.",
            "1B exercises a local file-backed provider and process-crash cuts; it does not establish host identity or physical power-loss behavior.",
            "1C exercises a local epoch callback fence and synthetic handoff model; it does not fence arbitrary handles or distributed writers.",
            "1D uses test-signed evidence and a fake protector; it does not qualify measured boot or hardware key release.",
            "1E consumes local transition receipts and synthetic appraisal; it does not execute production cutover or Control authority.",
            "2B forced-kernel selection has a fail-closed model contract with typed backend_unavailable, zero payload/session effects, no userspace fallback, and a pinned revocation-age ceiling. Synthetic channel metadata does not prove a kernel backend, peer authentication, or kernel-path trust.",
        ],
    }
    if args.report:
        destination = args.report if args.report.is_absolute() else ROOT / args.report
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"reference gate 1A–2B report written: {destination}")
    print(f"reference gates 1A/1B/1C/1D/1E/2B passed: {len(records)} selectors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
