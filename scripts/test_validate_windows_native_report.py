#!/usr/bin/env python3
"""Mutation checks for the Windows development smoke report validator."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "validate_windows_native_report",
    Path(__file__).with_name("validate-windows-native-report.py"),
)
assert SPEC and SPEC.loader
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)

HASH = "a" * 64


def report() -> dict:
    return {
        "report_version": 4,
        "result": "passed",
        "transport": "windows-named-pipe",
        "child_process_id": 42,
        "app_id": "org.ozma.core-dashboard-cli",
        "app_claims_from_request_used_for_authorization": False,
        "native_windows_qualification": False,
        "production_authority_claim": False,
        "capability_negotiation": {
            "required": ["org.ozma.app.settings.private", "org.ozma.fs.read", "org.ozma.status.read"],
            "optional_available": ["org.ozma.log.append", "org.ozma.workload.get"],
            "optional_unavailable": ["org.ozma.log.read"],
            "missing_required_denied_before_launch": True,
            "max_log_bytes": 1024,
            "max_setting_value_bytes": 4096,
            "manifest_sha256": HASH,
            "portable_manifest_sha256": "sha256:" + HASH,
            "deployment_envelope_sha256": "sha256:" + HASH,
            "package_digest": "sha256:" + HASH,
            "package_digest_scheme": "ozma-core-dashboard-source-v1",
            "package_digest_source_files": ["apps/core-dashboard-cli/dashboard.c"],
            "sdk_abi_input_sha256": "sha256:" + HASH,
            "target_artifact_hashes": [
                {"platform_id": "x86_64-windows-gnu", "sha256": "sha256:" + HASH},
                {"platform_id": "x86_64-windows-msvc", "sha256": "sha256:" + HASH},
            ],
            "target_contracts": [
                {
                    "platform_id": target,
                    "sha256": "sha256:" + HASH,
                    "negotiated_capabilities": {
                        "required": ["org.ozma.app.settings.private", "org.ozma.fs.read", "org.ozma.status.read"],
                        "optional": ["org.ozma.log.append", "org.ozma.log.read", "org.ozma.workload.get"],
                    },
                    "effective_settings_limits": {
                        "namespace": "org.ozma.core-dashboard-cli.private", "max_value_bytes": 4096,
                    },
                    "effective_logging_limits": {
                        "max_log_record_bytes": 1024,
                        "max_log_records_per_minute": 100,
                        "max_log_bytes": 1024,
                    },
                }
                for target in ("x86_64-windows-gnu", "x86_64-windows-msvc")
            ],
        },
        "optional_capability_omission": {
            "source_capability": "org.ozma.app.logging.write",
            "host_capability": "org.ozma.log.append",
            "mapping_present": False,
            "result": "denied-before-launch",
        },
        "incompatible_manifest_denials": {
            "source_manifest_sha256": "sha256:" + HASH,
            "cases": [
                {
                    "field": "schema", "value": "org.ozma.portable-app/99",
                    "rejected": True, "errors": ["unsupported schema"],
                    "mutated_manifest_sha256": "sha256:" + "b" * 64,
                },
                {
                    "field": "sdk_contract", "value": "99",
                    "rejected": True, "errors": ["unsupported sdk_contract"],
                    "mutated_manifest_sha256": "sha256:" + "c" * 64,
                },
            ],
        },
        "settings": {
            "result": "commit-reopen-and-exact-lost-reply-retry-passed",
            "revision": 1,
            "request_id": HASH,
            "namespace": "org.ozma.core-dashboard-cli.private",
            "namespace_from_request": False,
            "backend": "Win32 CreateFileW and FlushFileBuffers",
            "crash_model": "general host recovery and power loss remain untested",
            "state_sha256": HASH,
        },
        "bounded_log": {
            "quota_bytes": 1024,
            "first_append_accepted_bytes": 700,
            "second_append_accepted_bytes": 324,
            "second_append_dropped_bytes": 376,
        },
        "typed_denial": {"operation": 22, "result": "denied"},
        "child_exit_revocation": {
            "result": "passed",
            "original_child_exited_before_probe": True,
            "child_process_id": 42,
            "probe_process_id": 43,
            "probe_peer_pid_matched_session": False,
            "server_denied_reconnect_after_child_exit": True,
            "client_result": "unavailable-without-payload",
        },
        "host_restart_instance_denial": {
            "result": "different-instance-receipt-denial-after-host-restart",
            "scope": "development fixture broker-issued instance ID stored with the shared flat-file receipt",
            "first_instance_id": "a" * 64,
            "second_instance_id": "b" * 64,
            "first_request_id": "c" * 64,
            "second_request_id": "c" * 64,
            "first_broker_process_id": 40,
            "second_broker_process_id": 41,
            "first_child_process_id": 42,
            "second_child_process_id": 43,
            "first_result": "committed-reply-lost",
            "second_result": "denied-without-receipt",
        },
        "host_restart_instance_replay": {
            "result": "same-instance-receipt-replay-after-host-restart",
            "scope": "development fixture continuity authorization persisted with the shared flat-file receipt",
            "instance_id": "e" * 64,
            "first_broker_process_instance_id": "f" * 64,
            "second_broker_process_instance_id": "0" * 64,
            "first_request_id": "1" * 64,
            "second_request_id": "1" * 64,
            "first_broker_process_id": 50,
            "second_broker_process_id": 51,
            "first_child_process_id": 52,
            "second_child_process_id": 53,
            "state_sha256": HASH,
            "first_result": "committed-reply-lost",
            "second_result": "exact-receipt-replayed",
        },
        "process_storage_capability": {
            "process_observation": {
                "status": "limited",
                "operation": 3,
                "capability": "org.ozma.workload.get",
                "workload_id": "dashboard-self",
                "enforcement": "observed_only",
                "backend": "server-owned child process handle and WaitForSingleObject",
                "artifact_sha256": HASH,
            },
            "storage": {"status": "unsupported", "adapter": "none"},
            "arbitrary_commands_accepted": False,
            "arbitrary_paths_accepted": False,
        },
        "completed_contract_cases": [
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
        ],
        "open_contract_cases": [
            "process-tree-containment-and-mutation", "general-storage-capability-adapter", "compact-binding-packet-schedule",
            "host-process-restart-settings-recovery",
            "host-restart-instance-continuity-policy",
            "power-loss-durability",
        ],
        "app_sha256": HASH,
        "provider_dll_sha256": HASH,
        "fixture_sha256": HASH,
        "fixture_source_sha256": HASH,
        "dashboard_source_sha256": HASH,
        "runner_source_sha256": HASH,
    }


class WindowsNativeReportTests(unittest.TestCase):
    def validate_report(self, value: dict) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(value), encoding="utf-8")
            VALIDATOR.validate(path)

    def test_valid_development_report(self) -> None:
        serialized = json.dumps(report())
        decoded = json.loads(serialized)
        for contract in decoded["capability_negotiation"]["target_contracts"]:
            self.assertIsInstance(contract["negotiated_capabilities"]["required"], list)
            self.assertIsInstance(contract["negotiated_capabilities"]["optional"], list)
        self.validate_report(decoded)

    def test_rejects_false_production_qualification(self) -> None:
        value = report()
        value["native_windows_qualification"] = True
        with self.assertRaisesRegex(ValueError, "cannot qualify native Windows"):
            self.validate_report(value)

    def test_rejects_log_quota_overrun(self) -> None:
        value = report()
        value["bounded_log"]["second_append_accepted_bytes"] = 400
        with self.assertRaisesRegex(ValueError, "quota/drop evidence mismatch"):
            self.validate_report(value)

    def test_rejects_missing_required_capability_case(self) -> None:
        value = report()
        value["capability_negotiation"]["missing_required_denied_before_launch"] = False
        with self.assertRaisesRegex(ValueError, "not denied before launch"):
            self.validate_report(value)

    def test_rejects_missing_incompatible_manifest_probe(self) -> None:
        value = report()
        value["incompatible_manifest_denials"]["cases"].pop()
        with self.assertRaisesRegex(ValueError, "both incompatible schema and SDK contract"):
            self.validate_report(value)

    def test_rejects_same_process_or_unobserved_exit_revocation(self) -> None:
        value = report()
        value["child_exit_revocation"]["probe_process_id"] = 42
        with self.assertRaisesRegex(ValueError, "distinct process"):
            self.validate_report(value)

    def test_rejects_arbitrary_process_or_path_capability(self) -> None:
        value = report()
        value["process_storage_capability"]["arbitrary_paths_accepted"] = True
        with self.assertRaisesRegex(ValueError, "must remain unavailable"):
            self.validate_report(value)

    def test_rejects_missing_public_manifest_and_target_hashes(self) -> None:
        value = report()
        del value["capability_negotiation"]["portable_manifest_sha256"]
        with self.assertRaisesRegex(ValueError, "portable_manifest_sha256"):
            self.validate_report(value)

    def test_rejects_duplicate_target_contracts_even_if_last_row_matches(self) -> None:
        for index, field, replacement in (
            (0, "effective_logging_limits", {"max_log_bytes": 65536}),
            (1, "effective_settings_limits", {"max_value_bytes": 8192}),
            (0, "negotiated_capabilities", {"required": [], "optional": []}),
        ):
            with self.subTest(index=index, field=field):
                value = report()
                rows = value["capability_negotiation"]["target_contracts"]
                rows.insert(0, {**rows[index], field: replacement})
                with self.assertRaisesRegex(ValueError, "normalized contract evidence"):
                    self.validate_report(value)

    def test_rejects_repeated_target_artifact_even_when_identical(self) -> None:
        value = report()
        rows = value["capability_negotiation"]["target_artifact_hashes"]
        rows.append(rows[0].copy())
        with self.assertRaisesRegex(ValueError, "Windows GNU and MSVC executable digests"):
            self.validate_report(value)

    def test_target_contracts_match_by_platform_independent_of_order(self) -> None:
        value = report()
        evidence = value["capability_negotiation"]
        for key in ("target_artifact_hashes", "target_contracts"):
            evidence[key][0]["sha256"] = "sha256:" + "b" * 64
        evidence["target_contracts"].reverse()
        self.validate_report(value)

    def test_rejects_target_capabilities_serialized_as_strings(self) -> None:
        value = report()
        value["capability_negotiation"]["target_contracts"][0]["negotiated_capabilities"] = {
            "required": "org.ozma.app.settings.private org.ozma.status.read",
            "optional": "org.ozma.log.append org.ozma.log.read org.ozma.workload.get",
        }
        with self.assertRaisesRegex(ValueError, "target negotiated capabilities"):
            self.validate_report(value)

        value = report()
        value["capability_negotiation"]["target_artifact_hashes"] = []
        with self.assertRaisesRegex(ValueError, "Windows GNU and MSVC executable digests"):
            self.validate_report(value)

    def test_requires_general_instance_continuity_to_remain_open(self) -> None:
        value = report()
        value["open_contract_cases"].remove(
            "host-restart-instance-continuity-policy"
        )
        with self.assertRaisesRegex(ValueError, "required open 2C boundaries"):
            self.validate_report(value)

    def test_rejects_receipt_denial_for_a_different_request(self) -> None:
        value = report()
        value["host_restart_instance_denial"]["second_request_id"] = "d" * 64
        with self.assertRaisesRegex(ValueError, "distinct broker/app instances to one request"):
            self.validate_report(value)

    def test_rejects_receipt_denial_without_distinct_instance_scope(self) -> None:
        value = report()
        value["host_restart_instance_denial"]["second_instance_id"] = "a" * 64
        with self.assertRaisesRegex(ValueError, "distinct broker/app instances to one request"):
            self.validate_report(value)

    def test_rejects_same_instance_replay_for_changed_request(self) -> None:
        value = report()
        value["host_restart_instance_replay"]["second_request_id"] = "2" * 64
        with self.assertRaisesRegex(ValueError, "stable authorized instance across distinct processes"):
            self.validate_report(value)


if __name__ == "__main__":
    unittest.main()
