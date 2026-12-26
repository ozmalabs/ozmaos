#!/usr/bin/env python3
"""Validate the development-only Windows portable-app smoke report."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def validate(path: Path) -> None:
    report = json.loads(path.read_text(encoding="utf-8-sig"))
    require(report.get("report_version") == 4, "report_version must be 4")
    require(report.get("result") == "passed", "native Windows smoke did not pass")
    require(report.get("transport") == "windows-named-pipe", "unexpected transport")
    require(report.get("child_process_id", 0) > 0, "missing child process identity")
    require(report.get("app_id") == "org.ozma.core-dashboard-cli",
            "server-bound app identity mismatch")
    require(report.get("app_claims_from_request_used_for_authorization") is False,
            "request claims must not authorize the app")
    require(report.get("native_windows_qualification") is False,
            "development fixture cannot qualify native Windows")
    require(report.get("production_authority_claim") is False,
            "development fixture cannot claim production authority")

    capabilities = report.get("capability_negotiation", {})
    require(set(capabilities.get("required", [])) == {
        "org.ozma.status.read", "org.ozma.app.settings.private", "org.ozma.fs.read"
    }, "required capabilities do not match the fixture manifest")
    require(capabilities.get("optional_available") == [
        "org.ozma.log.append", "org.ozma.workload.get"
    ],
            "available optional capability mismatch")
    require(capabilities.get("optional_unavailable") == ["org.ozma.log.read"],
            "unavailable optional capability mismatch")
    require(capabilities.get("missing_required_denied_before_launch") is True,
            "missing required capability was not denied before launch")
    require(capabilities.get("max_log_bytes") == 1024 and
            capabilities.get("max_setting_value_bytes") == 4096,
            "negotiated limits mismatch")
    omission = report.get("optional_capability_omission", {})
    require(omission == {
        "source_capability": "org.ozma.app.logging.write",
        "host_capability": "org.ozma.log.append",
        "mapping_present": False,
        "result": "denied-before-launch",
    }, "omitted optional capability must not map to its host operation")
    incompatible = report.get("incompatible_manifest_denials", {})
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", capabilities.get("portable_manifest_sha256", "")) is not None,
            "portable_manifest_sha256 is missing or malformed")
    require(incompatible.get("source_manifest_sha256") == capabilities.get("portable_manifest_sha256"),
            "incompatible manifest probes are not bound to the source Dashboard manifest")
    cases = incompatible.get("cases", [])
    require(isinstance(cases, list) and len(cases) == 2 and
            [(case.get("field"), case.get("value")) for case in cases] == [
                ("schema", "org.ozma.portable-app/99"), ("sdk_contract", "99")
            ], "both incompatible schema and SDK contract probes are required")
    for case in cases:
        require(case.get("rejected") is True and isinstance(case.get("errors"), list) and
                bool(case["errors"]) and
                re.fullmatch(r"sha256:[0-9a-f]{64}", case.get("mutated_manifest_sha256", "")) is not None,
                "pinned SDK rejection evidence is incomplete")

    settings = report.get("settings", {})
    require(settings.get("result") == "commit-reopen-and-exact-lost-reply-retry-passed",
            "settings commit/reopen/retry evidence is missing")
    require(settings.get("revision") == 1, "unexpected settings revision")
    require(settings.get("namespace") == "org.ozma.core-dashboard-cli.private" and
            settings.get("namespace_from_request") is False,
            "settings namespace must be server-bound")
    require(re.fullmatch(r"[0-9a-f]{64}", settings.get("request_id", "")) is not None,
            "settings receipt request ID is malformed")
    require("CreateFileW" in settings.get("backend", "") and
            "FlushFileBuffers" in settings.get("backend", ""),
            "settings backend is not identified")
    require("general host recovery and power loss remain untested" in settings.get("crash_model", ""),
            "settings crash boundary is not explicit")

    restart_denial = report.get("host_restart_instance_denial", {})
    require(restart_denial.get("result") ==
            "different-instance-receipt-denial-after-host-restart" and
            restart_denial.get("scope") ==
            "development fixture broker-issued instance ID stored with the shared flat-file receipt" and
            restart_denial.get("first_result") == "committed-reply-lost" and
            restart_denial.get("second_result") == "denied-without-receipt",
            "cross-instance restart denial evidence is missing")
    for key in ("first_instance_id", "second_instance_id", "first_request_id",
                "second_request_id"):
        require(re.fullmatch(r"[0-9a-f]{64}", restart_denial.get(key, "")) is not None,
                f"{key} is missing or malformed")
    require(restart_denial["first_instance_id"] != restart_denial["second_instance_id"] and
            restart_denial["first_request_id"] == restart_denial["second_request_id"] and
            restart_denial.get("first_broker_process_id", 0) > 0 and
            restart_denial.get("second_broker_process_id", 0) > 0 and
            restart_denial["first_broker_process_id"] != restart_denial["second_broker_process_id"] and
            restart_denial.get("first_child_process_id", 0) > 0 and
            restart_denial.get("second_child_process_id", 0) > 0 and
            restart_denial["first_child_process_id"] != restart_denial["second_child_process_id"],
            "restart denial must bind distinct broker/app instances to one request")

    restart_replay = report.get("host_restart_instance_replay", {})
    require(restart_replay.get("result") ==
            "same-instance-receipt-replay-after-host-restart" and
            restart_replay.get("scope") ==
            "development fixture continuity authorization persisted with the shared flat-file receipt" and
            restart_replay.get("first_result") == "committed-reply-lost" and
            restart_replay.get("second_result") == "exact-receipt-replayed",
            "same-instance restart receipt recovery evidence is missing")
    for key in ("instance_id", "first_broker_process_instance_id",
                "second_broker_process_instance_id", "first_request_id",
                "second_request_id", "state_sha256"):
        require(re.fullmatch(r"[0-9a-f]{64}", restart_replay.get(key, "")) is not None,
                f"{key} is missing or malformed")
    require(restart_replay["first_broker_process_instance_id"] !=
            restart_replay["second_broker_process_instance_id"] and
            restart_replay.get("first_broker_process_id", 0) > 0 and
            restart_replay.get("second_broker_process_id", 0) > 0 and
            restart_replay["first_broker_process_id"] != restart_replay["second_broker_process_id"] and
            restart_replay.get("first_child_process_id", 0) > 0 and
            restart_replay.get("second_child_process_id", 0) > 0 and
            restart_replay["first_child_process_id"] != restart_replay["second_child_process_id"] and
            restart_replay["first_request_id"] == restart_replay["second_request_id"],
            "same-instance replay must bind a stable authorized instance across distinct processes")

    log = report.get("bounded_log", {})
    require(log.get("quota_bytes") == 1024 and
            log.get("first_append_accepted_bytes") == 700 and
            log.get("second_append_accepted_bytes") == 324 and
            log.get("second_append_dropped_bytes") == 376,
            "bounded log quota/drop evidence mismatch")
    require(log.get("first_append_accepted_bytes", 0) +
            log.get("second_append_accepted_bytes", 0) == log.get("quota_bytes"),
            "accepted log bytes exceed negotiated quota")
    denial = report.get("typed_denial", {})
    require(denial.get("operation") == 22 and denial.get("result") == "denied",
            "typed optional-capability denial is missing")

    revocation = report.get("child_exit_revocation", {})
    require(revocation.get("result") == "passed" and
            revocation.get("original_child_exited_before_probe") is True and
            revocation.get("server_denied_reconnect_after_child_exit") is True and
            revocation.get("client_result") == "unavailable-without-payload",
            "child-exit session revocation evidence is missing")
    require(revocation.get("child_process_id") == report.get("child_process_id") and
            revocation.get("probe_process_id", 0) > 0 and
            revocation.get("probe_process_id") != revocation.get("child_process_id") and
            revocation.get("probe_peer_pid_matched_session") is False,
            "revocation probe is not bound to a distinct process")

    process_storage = report.get("process_storage_capability", {})
    process_observation = process_storage.get("process_observation", {})
    require(process_observation.get("status") == "limited" and
            process_observation.get("operation") == 3 and
            process_observation.get("capability") == "org.ozma.workload.get" and
            process_observation.get("workload_id") == "dashboard-self" and
            process_observation.get("enforcement") == "observed_only" and
            process_observation.get("backend") ==
            "server-owned child process handle and WaitForSingleObject",
            "server-owned process observation adapter evidence is missing")
    require(process_storage.get("storage") == {"status": "unsupported", "adapter": "none"} and
            process_storage.get("arbitrary_commands_accepted") is False and
            process_storage.get("arbitrary_paths_accepted") is False,
            "general process/storage authority must remain unavailable")

    completed = set(report.get("completed_contract_cases", []))
    expected_completed = {
        "server-launches-client", "client-PID-bound-to-child",
        "client-token-SID-matches-child", "required-capabilities-granted-by-host",
        "missing-required-capability-denied-before-launch",
        "available-and-unavailable-optional-capabilities-reported",
        "incompatible-schema-and-sdk-contract-denied-by-pinned-sdk",
        "server-owned-read-only-process-observation",
        "settings-commit-reopen", "lost-reply-receipt-lookup-and-exact-retry",
        "bounded-log-quota-and-drop-report", "typed-denial",
        "child-exit-session-revocation",
        "different-instance-receipt-denial-after-host-restart",
        "same-instance-receipt-replay-after-host-restart",
    }
    require(expected_completed <= completed,
            f"missing completed cases: {sorted(expected_completed - completed)}")
    open_cases = set(report.get("open_contract_cases", []))
    require({"process-tree-containment-and-mutation", "general-storage-capability-adapter",
             "compact-binding-packet-schedule",
             "host-process-restart-settings-recovery",
             "host-restart-instance-continuity-policy",
             "power-loss-durability"} <= open_cases,
            "report does not retain required open 2C boundaries")

    for key in ("app_sha256", "provider_dll_sha256", "fixture_sha256",
                "fixture_source_sha256", "dashboard_source_sha256", "runner_source_sha256"):
        require(re.fullmatch(r"[0-9a-f]{64}", report.get(key, "")) is not None,
                f"{key} is missing or malformed")
    require(process_observation.get("artifact_sha256") == report.get("app_sha256"),
            "workload observation digest does not bind the launched app")
    require(re.fullmatch(r"[0-9a-f]{64}", capabilities.get("manifest_sha256", "")) is not None,
            "manifest_sha256 is missing or malformed")
    for key in ("portable_manifest_sha256", "deployment_envelope_sha256", "sdk_abi_input_sha256"):
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", capabilities.get(key, "")) is not None,
                f"{key} is missing or malformed")
    require(capabilities.get("package_digest_scheme") == "ozma-core-dashboard-source-v1" and
            re.fullmatch(r"sha256:[0-9a-f]{64}", capabilities.get("package_digest", "")) is not None and
            capabilities.get("package_digest_source_files") == ["apps/core-dashboard-cli/dashboard.c"],
            "scoped development source digest is missing or malformed")
    target_hashes = capabilities.get("target_artifact_hashes", [])
    expected_targets = {"x86_64-windows-gnu", "x86_64-windows-msvc"}
    require(isinstance(target_hashes, list) and len(target_hashes) == len(expected_targets) and
            {row.get("platform_id") for row in target_hashes} == expected_targets and
            all(re.fullmatch(r"sha256:[0-9a-f]{64}", row.get("sha256", "")) for row in target_hashes),
            "exact Windows GNU and MSVC executable digests are required once per target")
    contracts = capabilities.get("target_contracts", [])
    # Check cardinality before indexing: a later row must not hide different limits.
    require(isinstance(contracts, list) and len(contracts) == len(expected_targets) and
            {row.get("platform_id") for row in contracts} == expected_targets,
            "normalized contract evidence is required exactly once per Windows target")
    by_target = {row["platform_id"]: row for row in contracts}
    for row in target_hashes:
        contract = by_target[row["platform_id"]]
        require(contract.get("sha256") == row["sha256"],
                "target contract digest does not bind its executable")
        require(contract.get("negotiated_capabilities") == {
            "required": ["org.ozma.app.settings.private", "org.ozma.fs.read", "org.ozma.status.read"],
            "optional": ["org.ozma.log.append", "org.ozma.log.read", "org.ozma.workload.get"],
        } and contract.get("effective_settings_limits") == {
            "namespace": "org.ozma.core-dashboard-cli.private", "max_value_bytes": 4096,
        } and contract.get("effective_logging_limits") == {
            "max_log_record_bytes": 1024,
            "max_log_records_per_minute": 100,
            "max_log_bytes": 1024,
        }, "target negotiated capabilities or effective limits differ")
    require(by_target["x86_64-windows-gnu"] == {
        **by_target["x86_64-windows-msvc"],
        "platform_id": "x86_64-windows-gnu",
        "sha256": by_target["x86_64-windows-gnu"]["sha256"],
    }, "normalized Windows target contracts do not have parity")
    require(re.fullmatch(r"[0-9a-f]{64}", settings.get("state_sha256", "")) is not None,
            "settings state hash is missing or malformed")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} REPORT.json", file=sys.stderr)
        return 2
    try:
        validate(Path(argv[1]))
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"Windows native smoke report invalid: {error}", file=sys.stderr)
        return 1
    print("Windows native portable-app smoke report=valid (development-only)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
