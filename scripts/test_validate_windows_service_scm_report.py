#!/usr/bin/env python3
"""Mutation checks for the native Windows SCM report validator."""

from __future__ import annotations

import importlib.util
import hashlib
import json
import unittest
from copy import deepcopy
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "validate_windows_service_scm_report",
    Path(__file__).with_name("validate-windows-service-scm-report.py"),
)
assert SPEC and SPEC.loader
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)

HASH = "a" * 64
LOG_RECORDS = [
    {
        "sequence": sequence,
        "digest": hashlib.sha256(bytes(payload)).hexdigest(),
        "payload": payload,
    }
    for sequence, payload in enumerate(([111, 107, 49], [111, 107, 50], [111, 107, 51], [77]), 1)
]
LOG_NDJSON = "".join(
    json.dumps(record, separators=(",", ":")) + "\n" for record in LOG_RECORDS
)
LOG_MIGRATION_REQUEST_ID = hashlib.sha256(
    json.dumps(
        ("ozma_log_append", {"payload": [111, 107, 49], "stream": "stdout"}),
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
).hexdigest()
SETTINGS_PUT_REQUEST_ID = "e" * 64
OZMA_FS_PUT_REQUEST_ID = "c" * 64
CASES = {
    name: "passed"
    for name in VALIDATOR.REQUIRED_CASES
}
# Keep the current resource-limit receipt revisions in the shared valid report.
CASES["workload_active_admission_capacity"] = {
    "status": "passed",
    "policy_origin": "trusted_service_config",
    "max_active_workloads": 2,
    "client_selected_limit": False,
    "policy_config_sha256": HASH,
    "overflow_fault": "resource_exhausted",
    "overflow_request_id": "1" * 64,
    "active_records_before_denial": 2,
    "active_records_after_denial": 2,
    "state_unchanged_after_denial": True,
    "receipt_and_store_state_unchanged": True,
    "launch_count_before_denial": 2,
    "launch_count_after_denial": 2,
    "service_pid_before_denial": 10,
    "service_pid_after_denial": 10,
    "service_running_after_denial": True,
    "release_receipt": {"store_revision": 3, "workload_revision": 2},
    "active_records_after_release": 1,
    "concurrent_start": {
        "workload_ids": ["lifecycle-cap-race-a", "lifecycle-cap-race-b"],
        "accepted_workload_id": "lifecycle-cap-race-a",
        "denied_workload_id": "lifecycle-cap-race-b",
        "accepted_request_id": "2" * 64,
        "accepted_receipt": {"store_revision": 4, "workload_revision": 1},
        "accepted_observation": "running",
        "denied_request_id": "3" * 64,
        "denied_fault": "resource_exhausted",
        "denied_error": '{"Err":"resource_exhausted"}',
        "denied_record_and_receipt_absent": True,
        "active_workloads_after_race": 2,
    },
    "stop_at_capacity_race": {
        "racing_workload_id": "lifecycle-cap-after-stop",
        "stop_receipt": {"store_revision": 5, "workload_revision": 2},
        "racing_submit_fault": "resource_exhausted",
        "racing_submit_error": '{"Err":"resource_exhausted"}',
        "record_and_receipt_absent_before_stop_commit": True,
        "launch_count_before_race": 3,
        "launch_count_after_race": 3,
        "active_workloads_after_stop": 1,
        "workload_after_stop": {"desired": {"phase": "stopped"}, "observed": {"phase": "stopped"}},
    },
    "replacement_submit_receipt": {"store_revision": 6, "workload_revision": 1},
    "replacement_observation": "running",
    "active_records_at_replacement_cap": 2,
    "replacement_stop_receipt": {"store_revision": 7, "workload_revision": 2},
    "replacement_final_state": {"desired": {"phase": "stopped"}, "observed": {"phase": "stopped"}},
    "active_records_after_cleanup": 1,
    "restored_max_active_workloads": 64,
    "restored_policy_config_sha256": HASH,
    "service_pid_before_policy_restore": 10,
    "service_pid_after_policy_restore": 11,
    "service_restart_revalidated_policy": True,
}
_manifest_path = VALIDATOR.PROJECT_ROOT / "apps/core-dashboard-cli/app-manifest.json"
_deployment_path = VALIDATOR.PROJECT_ROOT / "apps/core-dashboard-cli/deployment-v1.json"
_manifest = VALIDATOR.importlib.util.spec_from_file_location(
    "ozma_dashboard_portable_manifest", VALIDATOR.PROJECT_ROOT / "scripts/dashboard_portable_manifest.py"
)
assert _manifest and _manifest.loader
_manifest_module = VALIDATOR.importlib.util.module_from_spec(_manifest)
_manifest.loader.exec_module(_manifest_module)
_portable_manifest = _manifest_module.load_json(_manifest_path)
_deployment = _manifest_module.load_json(_deployment_path)
_runtime_manifest = _manifest_module.runtime_manifest(_portable_manifest, _deployment)
_runtime_bytes = _manifest_module.runtime_manifest_bytes(_runtime_manifest)
_dashboard_pid = 20
_dashboard_app_instance = f"dashboard-scm-{_dashboard_pid}"
_dashboard_session = f"dashboard-scm-session-{_dashboard_pid}"
_dashboard_owner = "dashboard-scm-owner-12345abcdef"
_dashboard_revision_a = 41
_dashboard_revision_b = 42
CASES["dashboard_service_session"] = {
    "status": "passed",
    "installed_catalog_sha256": HASH,
    "manifest_source": "apps/core-dashboard-cli/app-manifest.json",
    "deployment_source": "apps/core-dashboard-cli/deployment-v1.json",
    "runtime_manifest_path": "control/dashboard-runtime-manifest.json",
    "manifest_sha256": hashlib.sha256(_manifest_path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")).hexdigest(),
    "deployment_sha256": hashlib.sha256(_deployment_path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")).hexdigest(),
    "runtime_manifest_sha256": hashlib.sha256(_runtime_bytes).hexdigest(),
    "runtime_manifest": _runtime_manifest,
    "app_id": _portable_manifest["app_id"],
    "package_digest": _portable_manifest["package_digest"],
    "required_capabilities": _runtime_manifest["required_capabilities"],
    "dashboard_executable_sha256": HASH,
    "dashboard_identity": {
        "pid": _dashboard_pid,
        "process_created_filetime": 2000,
        "token_user_sid": "S-1-5-21-10-20-30-1001",
        "executable_path": r"C:\Program Files\OzmaScmFixture-123\bin\ozma-dashboard.exe",
        "executable_sha256": HASH,
    },
    "administrative_identity": {
        "pid": 10,
        "process_created_filetime": 1000,
        "token_user_sid": "S-1-5-21-10-20-30-1001",
        "executable_path": r"C:\host\python.exe",
        "app_id": "org.ozma.scm-test",
        "app_instance": "windows-scm-integration-instance",
        "session": "windows-scm-integration-session",
        "owner": "windows-scm-integration-owner",
        "granted_capabilities": [
            "org.ozma.app.settings.private", "org.ozma.fs.read", "org.ozma.fs.write",
            "org.ozma.workload.submit", "org.ozma.workload.get", "org.ozma.workload.stop",
            "org.ozma.log.append", "org.ozma.log.read",
        ],
        "allowed_operations": [2, 3, 4, 5, 6, 7, 8, 14, 20, 21, 22, 35, 36, 37, 46, 47],
    },
    "app_instance": _dashboard_app_instance,
    "session": _dashboard_session,
    "owner": _dashboard_owner,
    "granted_capabilities": sorted(set(_runtime_manifest["required_capabilities"]) | {"org.ozma.log.append", "org.ozma.workload.get"}),
    "selected_optional_capabilities": ["org.ozma.log.append", "org.ozma.workload.get"],
    "allowed_operations": [3, 5, 6, 14, 20, 30, 35, 36, 37],
    "settings": {
        "namespace": _runtime_manifest["settings"]["namespace"],
        "max_value_bytes": _runtime_manifest["settings"]["max_value_bytes"],
    },
    "log_limits": _runtime_manifest["log_limits"],
    "catalog_entry_bound_to_child": True,
    "status_snapshot": {
        "source":"simulated_development", "profile":"org.ozma.indicators/1",
        "generation":7, "sequence":11, "captured_at_ms":1760000000000,
        "flags_v1":5, "flags":{"online":True,"muted":False,"charging":True},
    },
    "calls": {
        "status_read":"passed", "workload_get":"passed", "settings_put": "passed", "settings_get": "passed", "log_append": "passed",
        "file_entry_lookup":"passed", "file_entry_feed_first_page":"passed", "file_entry_snapshot_first_page":"passed",
        "file_entry_foreign_lookup":"not_found", "file_entry_foreign_feed_cursor":"invalid_request",
        "file_entry_foreign_snapshot_cursor":"invalid_request",
    },
    "file_entry_reads": {
        "owner": _dashboard_owner, "foreign_owner": "windows-dashboard-foreign-owner",
        "entries": [
            {"entry_id":1,"path":"/dashboard/a","item":"dashboard-file-a","item_revision":_dashboard_revision_a},
            {"entry_id":2,"path":"/dashboard/b","item":"dashboard-file-b","item_revision":_dashboard_revision_b},
        ],
        "rows_before":{"entries":2,"changes":2}, "rows_after":{"entries":2,"changes":2},
        "foreign_rows_before":{"entries":1,"changes":1}, "foreign_rows_after":{"entries":1,"changes":1},
        "lookup": {"entry_id":1,"path":"/dashboard/a","item":"dashboard-file-a","item_revision":_dashboard_revision_a},
        "feed_first": {"watermark":2,"entries":[{"sequence":1,"kind":"created","entry_id":1,"path":"/dashboard/a","item":"dashboard-file-a","item_revision":_dashboard_revision_a,"old_path":None,"replaced_entry_id":None}],"next":{"owner":_dashboard_owner,"watermark":2,"after_sequence":1}},
        "snapshot_first": {"entry_sequence":2,"content_sequence":3,"entries":[{"entry_id":1,"path":"/dashboard/a","item":"dashboard-file-a","item_revision":_dashboard_revision_a}],"next":{"owner":_dashboard_owner,"entry_sequence":2,"content_sequence":3,"after_path":"/dashboard/a"}},
        "foreign_path":"/dashboard/foreign","foreign_lookup_fault":"not_found",
        "foreign_feed_cursor_fault":"invalid_request","foreign_snapshot_cursor_fault":"invalid_request",
    },
    "workload_get_observation": {
        "source": "scm_test_host_owned_observed_only",
        "workload_id": "dashboard-self",
        "desired_phase": "running",
        "observed_phase": "running",
        "artifact_sha256": HASH,
        "client_selected_process_fields": False,
    },
    "child_exit_code": 0,
    "catalog_entry_binding": {
        "process_id": _dashboard_pid,
        "process_created_filetime": 2000,
        "token_user_sid_hex": VALIDATOR._sid_hex("S-1-5-21-10-20-30-1001"),
        "executable_path": r"C:\Program Files\OzmaScmFixture-123\bin\ozma-dashboard.exe",
        "artifact_sha256": HASH,
        "app_id": _portable_manifest["app_id"],
        "app_instance": _dashboard_app_instance,
        "session": _dashboard_session,
        "owner": _dashboard_owner,
        "granted_capabilities": sorted(set(_runtime_manifest["required_capabilities"]) | {"org.ozma.log.append", "org.ozma.workload.get"}),
        "allowed_operations": [3, 5, 6, 14, 20, 30, 35, 36, 37],
        "settings": {
            "namespace": _runtime_manifest["settings"]["namespace"],
            "max_value_bytes": _runtime_manifest["settings"]["max_value_bytes"],
        },
        "log_limits": _runtime_manifest["log_limits"],
    },
}
CASES["status_read_authorization"] = {
    "status": "passed",
    "caller_pid": 10,
    "requested_profile": "org.ozma.indicators/1",
    "capability": "org.ozma.status.read",
    "capability_granted": False,
    "operation": "status_read",
    "operation_id": 30,
    "operation_allowed": False,
    "fault": "denied",
}
CASES["status_read_unavailable_source"] = {
    "status": "passed",
    "installed_catalog_sha256": HASH,
    "caller_pid": 10,
    "requested_profile": "org.ozma.indicators/1",
    "capability": "org.ozma.status.read",
    "capability_granted": True,
    "operation": "status_read",
    "operation_id": 30,
    "operation_allowed": True,
    "catalog_entry_granted_capabilities": sorted(set(CASES["dashboard_service_session"]["administrative_identity"]["granted_capabilities"]) | {"org.ozma.status.read"}),
    "catalog_entry_allowed_operations": sorted(set(CASES["dashboard_service_session"]["administrative_identity"]["allowed_operations"]) | {30}),
    "status_source_configured": False,
    "fallback_used": False,
    "result": {"Err": "unavailable"},
    "fault": "unavailable",
    "service_state": "running",
    "service_pid": 11,
}
_dashboard_settings_request_id = hashlib.sha256(json.dumps(("settings_put", {"key":"dashboard.scm-service","value":"manifest-session","expected_revision":0}), separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()).hexdigest()
_dashboard_log_request_id = hashlib.sha256(json.dumps(("ozma_log_append", {"stream":"dashboard-scm","payload":[109,97,110,105,102,101,115,116,45,115,101,115,115,105,111,110]}), separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()).hexdigest()
CASES["dashboard_service_restart_replay"] = {
    "status":"passed", "installed_catalog_sha256":HASH,
    "app_id":_portable_manifest["app_id"], "package_digest":_portable_manifest["package_digest"],
    "namespace":_runtime_manifest["settings"]["namespace"], "app_instance":_dashboard_app_instance,
    "session":_dashboard_session, "owner":_dashboard_owner,
    "settings_request_id":_dashboard_settings_request_id, "settings_replayed":True,
    "settings_value":"manifest-session", "settings_revision":1, "settings_receipts":1,
    "log_request_id":_dashboard_log_request_id, "log_replayed":True,
    "log_sequence":1, "log_digest":hashlib.sha256(b"manifest-session").hexdigest(),
    "log_receipts":1, "log_rows":1,
    "installed_catalog_sha256":HASH,
    "old_identity":{"pid":_dashboard_pid,"process_created_filetime":2000,"executable_path":r"C:\Program Files\OzmaScmFixture-123\bin\ozma-dashboard.exe","token_user_sid":"S-1-5-21-10-20-30-1001"},
    "new_identity":{"pid":21,"process_created_filetime":3000,"executable_path":r"C:\Program Files\OzmaScmFixture-123\bin\ozma-dashboard.exe","token_user_sid":"S-1-5-21-10-20-30-1001"},
    "dashboard_executable_sha256":HASH,"child_exit_code":0,
    "status_snapshot":CASES["dashboard_service_session"]["status_snapshot"].copy(),
    "calls":{"workload_get":"passed"},
    "workload_get_observation":CASES["dashboard_service_session"]["workload_get_observation"].copy(),
    "file_entry_resume": {
        "owner":_dashboard_owner, "app_instance":_dashboard_app_instance,
        "session":_dashboard_session, "service_pid_before":11, "service_pid_after_restart":12,
        "feed_cursor":{"owner":_dashboard_owner,"watermark":2,"after_sequence":1},
        "feed_page":{"watermark":2,"entries":[{"sequence":2,"kind":"created","entry_id":2,"path":"/dashboard/b","item":"dashboard-file-b","item_revision":_dashboard_revision_b,"old_path":None,"replaced_entry_id":None}],"next":None},
        "snapshot_cursor":{"owner":_dashboard_owner,"entry_sequence":2,"content_sequence":3,"after_path":"/dashboard/a"},
        "snapshot_page":{"entry_sequence":2,"content_sequence":3,"entries":[{"entry_id":2,"path":"/dashboard/b","item":"dashboard-file-b","item_revision":_dashboard_revision_b}],"next":None},
        "owner_continuity":True,
    },
}
CASES["dashboard_service_restart_replay"]["catalog_entry_binding"] = {
    "process_id":21,"process_created_filetime":3000,
    "token_user_sid_hex":VALIDATOR._sid_hex("S-1-5-21-10-20-30-1001"),
    "executable_path":r"C:\Program Files\OzmaScmFixture-123\bin\ozma-dashboard.exe",
    "artifact_sha256":HASH,"app_id":_portable_manifest["app_id"],
    "app_instance":_dashboard_app_instance,"session":_dashboard_session,
    "owner":_dashboard_owner,
    "granted_capabilities":sorted(set(_runtime_manifest["required_capabilities"]) | {"org.ozma.log.append", "org.ozma.workload.get"}),
    "allowed_operations":[3,5,6,14,20,30,35,36,37],
    "settings":{"namespace":_runtime_manifest["settings"]["namespace"],"max_value_bytes":_runtime_manifest["settings"]["max_value_bytes"]},
    "log_limits":_runtime_manifest["log_limits"],
}
SERVICE_SID = "S-1-5-80-12345-23456-34567-45678-56789"
WORKLOAD_SID = VALIDATOR._expected_workload_restricting_sid("OzmaScm123")
CASES["service_account_acl_setup"] = {
    "status": "passed",
    "service_sid": SERVICE_SID,
    "pipe_server_acl": "explicit",
    "trusted_launch_root": {
        "owner_sid": "S-1-5-18",
        "dacl_protected": True,
        "service_sid": SERVICE_SID,
        "service_read_execute": True,
        "workload_sid": WORKLOAD_SID,
        "workload_traverse_read_attributes": True,
    },
}
CASES["pipe_settings_and_ozmafs_put"] = {
    "status": "passed",
    "settings_put_request_id": SETTINGS_PUT_REQUEST_ID,
    "settings_put_revision": 1,
    "ozma_fs_put_request_id": OZMA_FS_PUT_REQUEST_ID,
    "ozma_fs_put_revision": 4,
}
CASES["sqlite_sidecar_path_acl"] = {
    "status": "passed",
    "probe_path": r"C:\Program Files\OzmaScmFixture-123\state\sqlite-sidecar-probe-wal",
    "rename_source": r"C:\Program Files\OzmaScmFixture-123\state\sqlite-sidecar-probe-existing",
    "rename_destination": r"C:\Program Files\OzmaScmFixture-123\state\sqlite-sidecar-probe-existing.moved",
    "restricted_workload_create_denied": True,
    "restricted_workload_rename_denied": True,
    "expected_denial": "ERROR_ACCESS_DENIED",
    "source_unchanged": True,
    "destination_absent": True,
    "stable_running_observations": 5,
}
CASES["start_and_running"] = {"status": "passed", "pid": 10}
FILE_ENTRY_OWNER = "windows-scm-integration-owner"
CASES["file_entry_service_restart"] = {
    "status": "passed",
    "owner": FILE_ENTRY_OWNER,
    "service_pid_before": 10,
    "service_pid_after": 12,
    "entry_a_id": 4,
    "entry_b_id": 5,
    "entry_a_revision": 3,
    "entry_b_revision": 4,
    "lookup": {
        "entry_id": 4,
        "path": "/scm/a",
        "item": "scm-entry-a",
        "item_revision": 3,
    },
    "lookup_after_restart": {
        "entry_id": 4,
        "path": "/scm/a",
        "item": "scm-entry-a",
        "item_revision": 3,
    },
    "feed_first": {
        "watermark": 2,
        "entries": [
            {
                "sequence": 1,
                "kind": "created",
                "entry_id": 4,
                "old_path": None,
                "path": "/scm/a",
                "item": "scm-entry-a",
                "item_revision": 3,
                "replaced_entry_id": None,
            }
        ],
        "next": {
            "owner": FILE_ENTRY_OWNER,
            "watermark": 2,
            "after_sequence": 1,
        },
    },
    "feed_resumed": {
        "watermark": 2,
        "entries": [
            {
                "sequence": 2,
                "kind": "created",
                "entry_id": 5,
                "old_path": None,
                "path": "/scm/b",
                "item": "scm-entry-b",
                "item_revision": 4,
                "replaced_entry_id": None,
            }
        ],
        "next": None,
    },
    "snapshot_first": {
        "entry_sequence": 2,
        "content_sequence": 4,
        "entries": [
            {"entry_id": 4, "path": "/scm/a", "item": "scm-entry-a", "item_revision": 3}
        ],
        "next": {
            "owner": FILE_ENTRY_OWNER,
            "entry_sequence": 2,
            "content_sequence": 4,
            "after_path": "/scm/a",
        },
    },
    "snapshot_resumed": {
        "entry_sequence": 2,
        "content_sequence": 4,
        "entries": [
            {"entry_id": 5, "path": "/scm/b", "item": "scm-entry-b", "item_revision": 4}
        ],
        "next": None,
    },
}
_mutation_create_payload = {"item": "scm-entry-a", "path": "/scm/mutation-created", "replace": False}
_mutation_move_payload = {"from": "/scm/mutation-created", "to": "/scm/mutation-moved", "replace": False}
_mutation_create_id = hashlib.sha256(json.dumps(
    ("ozma_fs_entry_create", _mutation_create_payload), separators=(",", ":"),
    ensure_ascii=False, sort_keys=True,
).encode("utf-8")).hexdigest()
_mutation_move_id = hashlib.sha256(json.dumps(
    ("ozma_fs_entry_move", _mutation_move_payload), separators=(",", ":"),
    ensure_ascii=False, sort_keys=True,
).encode("utf-8")).hexdigest()
_mutation_created = {"entry_id": 7, "path": "/scm/mutation-created", "item": "scm-entry-a", "item_revision": 8}
_mutation_moved = {**_mutation_created, "path": "/scm/mutation-moved"}
_mutation_baseline_entries = [[4, "/scm/a", "scm-entry-a"], [5, "/scm/b", "scm-entry-b"], [6, "/scm/c", "scm-entry-c"]]
_mutation_baseline_changes = [
    [1, "created", 4, None, "/scm/a", "scm-entry-a", 3, None],
    [2, "created", 5, None, "/scm/b", "scm-entry-b", 4, None],
    [3, "created", 6, None, "/scm/c", "scm-entry-c", 5, None],
]

def _mutation_state(entry_rows: list, change_rows: list, receipt_rows: list) -> dict:
    def digest(rows: list) -> str:
        return hashlib.sha256(json.dumps(rows, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    return {
        "owner": FILE_ENTRY_OWNER, "integrity_check": "ok", "foreign_key_violations": 0,
        "entry_count": len(entry_rows), "entry_rows_sha256": digest(entry_rows), "entry_rows": entry_rows,
        "change_count": len(change_rows), "change_rows_sha256": digest(change_rows), "change_rows": change_rows,
        "receipt_count": len(receipt_rows), "receipt_rows_sha256": digest(receipt_rows), "receipt_rows": receipt_rows,
    }

_mutation_baseline = _mutation_state(_mutation_baseline_entries, _mutation_baseline_changes, [])
_mutation_create_receipt = [
    FILE_ENTRY_OWNER, _mutation_create_id, "ozma_fs_entry_create", _mutation_create_id,
    json.dumps(_mutation_created, separators=(",", ":")),
]
_mutation_move_receipt = [
    FILE_ENTRY_OWNER, _mutation_move_id, "ozma_fs_entry_move", _mutation_move_id,
    json.dumps(_mutation_moved, separators=(",", ":")),
]
_mutation_after_create = _mutation_state(
    _mutation_baseline_entries + [[7, "/scm/mutation-created", "scm-entry-a"]],
    _mutation_baseline_changes + [[4, "created", 7, None, "/scm/mutation-created", "scm-entry-a", 8, None]],
    [_mutation_create_receipt],
)
_mutation_after_move = _mutation_state(
    _mutation_baseline_entries + [[7, "/scm/mutation-moved", "scm-entry-a"]],
    _mutation_baseline_changes + [
        [4, "created", 7, None, "/scm/mutation-created", "scm-entry-a", 8, None],
        [5, "moved", 7, "/scm/mutation-created", "/scm/mutation-moved", "scm-entry-a", 8, None],
    ],
    sorted([_mutation_create_receipt, _mutation_move_receipt], key=lambda row: row[1]),
)
CASES["file_entry_mutation_receipts"] = {
    "status": "passed", "owner": FILE_ENTRY_OWNER,
    "write_capability": "org.ozma.fs.write", "allowed_operations": [46, 47],
    "create_request_id": _mutation_create_id, "create_payload": _mutation_create_payload,
    "move_request_id": _mutation_move_id, "move_payload": _mutation_move_payload,
    "cut_point": "entry_mutation_before_receipt", "crash_config_sha256": "b" * 64,
    "transport_error": "pipe peer disconnected after service crash",
    "absent_after_crash_error": "pipe operation ozma_fs_entry_lookup failed: not_found",
    "move_cut_point": "entry_mutation_before_receipt", "move_crash_config_sha256": "c" * 64,
    "move_transport_error": "pipe peer disconnected after service crash",
    "old_path_after_move_crash": deepcopy(_mutation_created),
    "absent_move_destination_after_crash_error": "pipe operation ozma_fs_entry_lookup failed: not_found",
    "service_pid_before": 12, "service_pid_at_cut": 13,
    "service_pid_after_recovery": 14, "service_pid_at_move_cut": 15,
    "service_pid_after_move_recovery": 16, "service_pid_after_move_restart": 17,
    "baseline": _mutation_baseline, "after_crash": deepcopy(_mutation_baseline),
    "after_create": _mutation_after_create,
    "before_move_crash": deepcopy(_mutation_after_create),
    "after_move_crash": deepcopy(_mutation_after_create),
    "after_move": _mutation_after_move,
    "after_replay": deepcopy(_mutation_after_move),
    "create_response": _mutation_created, "create_exact_replay": deepcopy(_mutation_created),
    "create_replay_after_restart": deepcopy(_mutation_created),
    "move_response": _mutation_moved, "move_replay_after_restart": deepcopy(_mutation_moved),
    "feed_after_restart": {
        "watermark": 5,
        "entries": [
            {"sequence": 1, "kind": "created", "entry_id": 4, "old_path": None, "path": "/scm/a", "item": "scm-entry-a", "item_revision": 3, "replaced_entry_id": None},
            {"sequence": 2, "kind": "created", "entry_id": 5, "old_path": None, "path": "/scm/b", "item": "scm-entry-b", "item_revision": 4, "replaced_entry_id": None},
            {"sequence": 3, "kind": "created", "entry_id": 6, "old_path": None, "path": "/scm/c", "item": "scm-entry-c", "item_revision": 5, "replaced_entry_id": None},
            {"sequence": 4, "kind": "created", "entry_id": 7, "old_path": None, "path": "/scm/mutation-created", "item": "scm-entry-a", "item_revision": 8, "replaced_entry_id": None},
            {"sequence": 5, "kind": "moved", "entry_id": 7, "old_path": "/scm/mutation-created", "path": "/scm/mutation-moved", "item": "scm-entry-a", "item_revision": 8, "replaced_entry_id": None},
        ],
        "next": None,
    },
    "exact_replays_added_no_rows": True,
}
_file_entry_capacity_state = {
    "integrity_check": "ok",
    "foreign_key_violations": 0,
    "tables": {
        "file_entries": {"row_count": 4, "rows_sha256": "1" * 64},
        "file_entry_changes": {"row_count": 6, "rows_sha256": "2" * 64},
        "file_entry_mutation_receipts": {"row_count": 2, "rows_sha256": "3" * 64},
        "revisions": {"row_count": 8, "rows_sha256": "4" * 64},
        "heads": {"row_count": 4, "rows_sha256": "5" * 64},
        "receipts": {"row_count": 7, "rows_sha256": "6" * 64},
        "committed_feed": {"row_count": 4, "rows_sha256": "7" * 64},
        "sqlite_sequence": {"row_count": 3, "rows_sha256": "8" * 64},
    },
}
CASES["file_entry_capacity_boundary"] = {
    "status": "passed", "owner": FILE_ENTRY_OWNER,
    "owner_counts": {"entries": 3, "global_entries": 4, "changes": 5, "global_changes": 6},
    "global_limit_phase": {
        "scope": "global",
        "limits": {
            "owner_entries": 4, "global_entries": 4,
            "owner_changes": 6, "global_changes": 6,
        },
        "create_fault": "resource_exhausted", "move_fault": "resource_exhausted",
        "state_before": deepcopy(_file_entry_capacity_state),
        "state_after_denials": deepcopy(_file_entry_capacity_state),
        "state_after_restore": deepcopy(_file_entry_capacity_state),
        "service_pid_before": 20, "service_pid_with_capacity": 21,
        "service_pid_after_restore": 22, "capacity_override_restored": True,
    },
    "owner_limit_phase": {
        "scope": "owner",
        "limits": {
            "owner_entries": 3, "global_entries": 5,
            "owner_changes": 5, "global_changes": 7,
        },
        "create_fault": "resource_exhausted", "move_fault": "resource_exhausted",
        "state_before": deepcopy(_file_entry_capacity_state),
        "state_after_denials": deepcopy(_file_entry_capacity_state),
        "state_after_restore": deepcopy(_file_entry_capacity_state),
        "service_pid_before": 22, "service_pid_with_capacity": 23,
        "service_pid_after_restore": 24, "capacity_override_restored": True,
    },
    "service_pid_before": 20,
    "service_pid_after_capacity_restore": 24,
    "capacity_override_restored": True,
}
_crash_payload = {"item": "scm-entry-a", "bytes": list(b"scm-entry-a-crash"), "expected_revision": 3}
_crash_request_id = hashlib.sha256(json.dumps(["ozma_fs_put", _crash_payload], separators=(",", ":"), sort_keys=True).encode()).hexdigest()
_crash_payload_hash = hashlib.sha256(json.dumps(_crash_payload, separators=(",", ":"), sort_keys=True).encode()).hexdigest()
def _crash_state(*, revision_count: int, receipt_count: int, revision_digest: str, head_digest: str, receipt_digest: str, head_revision: int, head_payload: str, receipt: bool) -> dict:
    return {
        "owner": FILE_ENTRY_OWNER, "item": "scm-entry-a", "integrity_check": "ok", "foreign_key_violations": 0,
        "revision_count": revision_count, "revision_rows_sha256": revision_digest,
        "head_count": 2, "head_rows_sha256": head_digest,
        "receipt_count": receipt_count, "receipt_rows_sha256": receipt_digest,
        "entry_count": 2, "entry_rows_sha256": "1" * 64,
        "change_count": 2, "change_rows_sha256": "2" * 64,
        "item_head": {"revision": head_revision, "digest": "3" * 64, "payload_sha256": head_payload, "payload_bytes": 18},
        "request_receipt_present": receipt,
    }
_crash_baseline = _crash_state(revision_count=4, receipt_count=3, revision_digest="4" * 64, head_digest="5" * 64, receipt_digest="6" * 64, head_revision=3, head_payload="7" * 64, receipt=False)
_crash_committed = _crash_state(revision_count=5, receipt_count=4, revision_digest="8" * 64, head_digest="9" * 64, receipt_digest="a" * 64, head_revision=4, head_payload=hashlib.sha256(bytes(_crash_payload["bytes"])).hexdigest(), receipt=True)
_crash_lookup_before = {"entry_id": 4, "path": "/scm/a", "item": "scm-entry-a", "item_revision": 3}
_crash_feed = {
    "watermark": 2,
    "entries": [{"sequence": 1, "kind": "created", "entry_id": 4, "old_path": None, "path": "/scm/a", "item": "scm-entry-a", "item_revision": 3, "replaced_entry_id": None}],
    "next": {"owner": FILE_ENTRY_OWNER, "watermark": 2, "after_sequence": 1},
}
_crash_feed_resumed = {
    "watermark": 2,
    "entries": [{"sequence": 2, "kind": "created", "entry_id": 5, "old_path": None, "path": "/scm/b", "item": "scm-entry-b", "item_revision": 4, "replaced_entry_id": None}],
    "next": None,
}
_crash_snapshot_before = {
    "entry_sequence": 2,
    "content_sequence": 4,
    "entries": [{"entry_id": 4, "path": "/scm/a", "item": "scm-entry-a", "item_revision": 3}],
    "next": {"owner": FILE_ENTRY_OWNER, "entry_sequence": 2, "content_sequence": 4, "after_path": "/scm/a"},
}
_crash_snapshot_resumed = {
    "entry_sequence": 2,
    "content_sequence": 4,
    "entries": [{"entry_id": 5, "path": "/scm/b", "item": "scm-entry-b", "item_revision": 4}],
    "next": None,
}
CASES["file_entry_interrupted_write_recovery"] = {
    "status": "passed", "owner": FILE_ENTRY_OWNER, "item": "scm-entry-a", "path": "/scm/a",
    "cut_point": "item_put_after_head", "request_id": _crash_request_id, "put_payload": _crash_payload,
    "payload_sha256": _crash_payload_hash, "crash_config_sha256": "b" * 64,
    "transport_error": "pipe peer disconnected after service crash", "cursor_error_after_commit": "invalid_request: stale content cursor",
    "service_pid_before_cut": 12, "service_pid_at_cut": 13, "service_pid_after_recovery": 14,
    "service_stopped_after_cut": True, "exact_replay_added_no_rows": True,
    "state_before": _crash_baseline, "state_after_crash": deepcopy(_crash_baseline), "state_before_retry": deepcopy(_crash_baseline),
    "state_after_retry": _crash_committed, "state_after_exact_replay": deepcopy(_crash_committed),
    "lookup_before": _crash_lookup_before, "lookup_after_crash": deepcopy(_crash_lookup_before),
    "lookup_after_retry": {**_crash_lookup_before, "item_revision": 4},
    "feed_before": _crash_feed, "feed_after_crash": _crash_feed_resumed, "feed_after_retry": deepcopy(_crash_feed_resumed),
    "snapshot_before": _crash_snapshot_before, "snapshot_after_crash": _crash_snapshot_resumed,
    "snapshot_after_retry": {"entry_sequence": 2, "content_sequence": 5, "entries": [{"entry_id": 4, "path": "/scm/a", "item": "scm-entry-a", "item_revision": 4}], "next": None},
    "put_retry": {"request_id": _crash_request_id, "outcome": "committed", "revision": 4},
    "put_exact_replay": {"request_id": _crash_request_id, "outcome": "committed", "revision": 4},
}
_create_item = "scm-item-create-crash"
_create_bytes = list(b"scm-item-create-crash")
_create_payload = {"item": _create_item, "bytes": _create_bytes, "expected_revision": 0}
_create_request_id = hashlib.sha256(json.dumps(["ozma_fs_put", _create_payload], separators=(",", ":"), sort_keys=True).encode()).hexdigest()
_create_payload_hash = hashlib.sha256(json.dumps(_create_payload, separators=(",", ":"), sort_keys=True).encode()).hexdigest()
_create_before = {
    "owner": FILE_ENTRY_OWNER, "item": _create_item, "integrity_check": "ok", "foreign_key_violations": 0,
    "revision_count": 4, "max_revision": 9, "revision_rows_sha256": "1" * 64, "head_count": 4, "head_rows_sha256": "2" * 64,
    "receipt_count": 3, "receipt_rows_sha256": "3" * 64, "entry_count": 2, "entry_rows_sha256": "4" * 64,
    "change_count": 2, "change_rows_sha256": "5" * 64, "item_head": None, "request_receipt_present": False,
}
_create_committed = {
    **_create_before, "revision_count": 5, "max_revision": 10, "revision_rows_sha256": "6" * 64, "head_count": 5,
    "head_rows_sha256": "7" * 64, "receipt_count": 4, "receipt_rows_sha256": "8" * 64,
    "item_head": {"revision": 10, "digest": hashlib.sha256(bytes(_create_bytes)).hexdigest(),
                   "payload_sha256": hashlib.sha256(bytes(_create_bytes)).hexdigest(), "payload_bytes": len(_create_bytes)},
    "request_receipt_present": True,
}
CASES["ozmafs_item_create_interrupted_write_recovery"] = {
    "status": "passed", "owner": FILE_ENTRY_OWNER, "item": _create_item,
    "cut_point": "item_put_after_head", "request_id": _create_request_id, "payload": _create_payload,
    "payload_sha256": _create_payload_hash, "crash_config_sha256": "9" * 64,
    "transport_error": "pipe disconnected after process termination", "missing_before": "not_found",
    "missing_after_crash": "not_found", "service_pid_before_cut": 21, "service_pid_at_cut": 22,
    "service_pid_after_recovery": 23, "state_before": _create_before,
    "state_after_crash": deepcopy(_create_before), "state_before_retry": deepcopy(_create_before),
    "state_after_retry": _create_committed, "state_after_exact_replay": deepcopy(_create_committed),
    "state_after_cleanup": deepcopy(_create_before),
    "retry": {"request_id": _create_request_id, "outcome": "committed", "revision": 10},
    "replay": {"request_id": _create_request_id, "outcome": "committed", "revision": 10},
    "created_item": {"revision": 10, "bytes": _create_bytes},
}
CASES["file_entry_cursor_authorization"] = {
    "status": "passed",
    "owner": FILE_ENTRY_OWNER,
    "valid_owner_cursor_resume": "passed",
    "entry_a_id": 4,
    "entry_b_id": 5,
    "entry_b_revision": 4,
    "foreign_owner": {
        "feed_error": "invalid_request",
        "snapshot_error": "invalid_request",
        "rows_before": {"entries": 2, "changes": 2},
        "rows_after": {"entries": 2, "changes": 2},
        "foreign_rows_before": {"entries": 2, "changes": 2},
        "foreign_rows_after": {"entries": 2, "changes": 2},
        "cursor_owner": "foreign-scm-integration-owner",
        "service_pid_before": 12,
        "service_pid_as_foreign_owner": 13,
        "service_pid_after_owner_restore": 14,
    },
    "stale": {
        "feed_error": "invalid_request",
        "snapshot_error": "invalid_request",
        "rows_before": {"entries": 3, "changes": 3},
        "rows_after": {"entries": 3, "changes": 3},
    },
    "content_revision_update": {
        "snapshot_error": "invalid_request",
        "rows_before": {"entries": 2, "changes": 2},
        "rows_after": {"entries": 2, "changes": 2},
        "put_outcome": "committed",
        "old_item_revision": 3,
        "new_item_revision": 5,
        "committed_feed": {
            "before_sequence": 1,
            "after_crash": {"next_sequence": 1, "has_more": False, "entries": []},
            "after_retry": {
                "next_sequence": 2,
                "has_more": False,
                "entries": [{"sequence": 2, "item": "scm-entry-a", "revision": 5, "digest": "4a48319e826738dcbf0f6fcb0beebd4e457db4ee98d5fd02114508205afb7572", "bytes": 17}],
            },
            "after_replay": {
                "next_sequence": 2,
                "has_more": False,
                "entries": [{"sequence": 2, "item": "scm-entry-a", "revision": 5, "digest": "4a48319e826738dcbf0f6fcb0beebd4e457db4ee98d5fd02114508205afb7572", "bytes": 17}],
            },
            "after_commit_cursor": {"next_sequence": 2, "has_more": False, "entries": []},
            "foreign_owner_page": {"next_sequence": 0, "has_more": False, "entries": []},
        },
        "lookup_before": {"entry_id": 4, "path": "/scm/a", "item": "scm-entry-a", "item_revision": 3},
        "lookup_after": {"entry_id": 4, "path": "/scm/a", "item": "scm-entry-a", "item_revision": 5},
        "snapshot_before": {
            "entry_sequence": 2,
            "content_sequence": 4,
            "entries": [{"entry_id": 4, "path": "/scm/a", "item": "scm-entry-a", "item_revision": 3}],
            "next": {"owner": FILE_ENTRY_OWNER, "entry_sequence": 2, "content_sequence": 4, "after_path": "/scm/a"},
        },
        "snapshot_after": {
            "entry_sequence": 2,
            "content_sequence": 5,
            "entries": [{"entry_id": 4, "path": "/scm/a", "item": "scm-entry-a", "item_revision": 5}],
            "next": {"owner": FILE_ENTRY_OWNER, "entry_sequence": 2, "content_sequence": 5, "after_path": "/scm/a"},
        },
    },
    "catalog_revocation": {
        "removed_capability": "org.ozma.fs.read",
        "revoked_catalog_sha256": "d" * 64,
        "service_pid_before": 12,
        "service_pid_without_read": 13,
        "service_pid_after_restore": 14,
        "feed_error": "denied",
        "snapshot_error": "denied",
        "rows_before": {"entries": 3, "changes": 3},
        "rows_after": {"entries": 3, "changes": 3},
        "restored_capability_requests_succeeded": True,
        "restored_feed_entries": [
            {
                "sequence": 2,
                "kind": "created",
                "entry_id": 5,
                "old_path": None,
                "path": "/scm/b",
                "item": "scm-entry-b",
                "item_revision": 4,
                "replaced_entry_id": None,
            }
        ],
        "restored_snapshot_entries": [
            {"entry_id": 5, "path": "/scm/b", "item": "scm-entry-b", "item_revision": 4}
        ],
    },
}
CASES["pipe_windows_logs"] = {
    "status": "passed",
    "provider": "sqlite",
    "durability": "service-restart",
    "append": {
        "sequence": 1,
        "digest": hashlib.sha256(bytes([111, 107, 49])).hexdigest(),
        "replayed": False,
    },
    "schema_migration": {
        "status": "passed",
        "schema_before_seed": 2,
        "schema_seeded": 1,
        "schema_after_startup": 2,
        "sequenced_table_absent_before_start": True,
        "legacy_receipts_before_seed": 2,
        "legacy_receipts_after_migration": 2,
        "sequenced_receipts_after_migration": 0,
        "request_id": LOG_MIGRATION_REQUEST_ID,
        "replay": {
            "sequence": 1,
            "digest": hashlib.sha256(bytes([111, 107, 49])).hexdigest(),
            "replayed": True,
        },
        "head": {"latest_sequence": 1},
        "service_pid_before": 11,
        "service_pid_after": 12,
    },
    "sequenced_head_before_append": {"latest_sequence": 3},
    "sequenced_append": {
        "sequence": 4,
        "digest": hashlib.sha256(bytes([77])).hexdigest(),
        "replayed": False,
    },
    "quota_errors": {
        "record_size": "resource_exhausted",
        "byte_rate": "resource_exhausted",
        "record_rate": "resource_exhausted",
    },
    "dropped_records": 3,
    "dropped_bytes": 15,
    "export_sha256": hashlib.sha256(LOG_NDJSON.encode("utf-8")).hexdigest(),
    "export_ndjson": LOG_NDJSON,
    "records_after_restart": 4,
    "restart_replay": {
        "sequence": 1,
        "digest": hashlib.sha256(bytes([111, 107, 49])).hexdigest(),
        "replayed": True,
    },
    "sequenced_restart_replay": {
        "sequence": 4,
        "digest": hashlib.sha256(bytes([77])).hexdigest(),
        "replayed": True,
    },
    "sequenced_head_after_restart": {"latest_sequence": 4},
    "stale_sequence_error": "conflict",
    "legacy_receipt_cap_transition": {
        "status": "passed",
        "legacy_append_operation": 20,
        "head_operation": 45,
        "sequenced_append_operation": 44,
        "legacy_receipts_before_seed": 4,
        "legacy_receipts_at_cap": 4096,
        "legacy_append_error": "resource_exhausted",
        "legacy_receipts_after_rejection": 4096,
        "head_before_sequenced_append": {"latest_sequence": 4},
        "sequenced_append": {
            "sequence": 5,
            "digest": hashlib.sha256(bytes([88])).hexdigest(),
            "replayed": False,
        },
        "sequenced_receipts_after_append": 1,
        "service_running_after_operations": True,
        "rate_window_expired_by_fixture_reset_while_stopped": True,
        "sequenced_restart_replay": {
            "sequence": 5,
            "digest": hashlib.sha256(bytes([88])).hexdigest(),
            "replayed": True,
        },
        "head_after_restart": {"latest_sequence": 5},
        "tail_after_restart": {
            "latest_sequence": 5,
            "dropped_records": 4,
            "dropped_bytes": 16,
        },
        "legacy_receipts_after_restart": 4096,
        "sequenced_receipts_after_restart": 1,
        "service_pid_before": 10,
        "service_pid_at_cap": 11,
        "service_pid_after_replay_restart": 12,
    },
}
CASES["workload_overlap_lifecycle"] = {
    "status": "passed",
    "normal_stop": {
        "overlapping_workloads": 2,
        "stopped_workload": "lifecycle-overlap",
        "stopped_workload_observation": "running",
        "surviving_workload": "lifecycle-ping",
        "surviving_workload_observation": "running",
    },
}
CASES["stale_peer_authorization"] = {
    "status": "passed",
    "signature_verified_by_service_start": True,
    "stale_catalog_sha256": "c" * 64,
    "actual_process_created_filetime": 100,
    "actual_process_id": 500,
    "bound_process_id": 500,
    "bound_process_created_filetime": 101,
    "service_pid_before": 10,
    "service_pid_with_stale_catalog": 11,
    "service_running_after_denial": True,
    "service_pid_after_catalog_restore": 12,
    "settings_denial": "pipe-authorization-rejected",
    "ozmafs_denial": "pipe-authorization-rejected",
    "settings_effects_after_denial": {"revision": None, "receipt_present": False},
    "ozmafs_effects_after_denial": {"revision": None, "receipt_present": False},
    "settings_effects_after_authorized_retry": {"revision": 1, "receipt_present": True},
    "ozmafs_effects_after_authorized_retry": {"revision": 2, "receipt_present": True},
    "ozmafs_global_revisions_before_denial": {"count": 1, "max": 1},
    "ozmafs_global_revisions_after_denial": {"count": 1, "max": 1},
    "ozmafs_global_revisions_after_authorized_retry": {"count": 2, "max": 2},
    "settings_authorized_retry_revision": 1,
    "ozmafs_expected_item_revision": 0,
    "ozmafs_authorized_retry_global_revision": 2,
}
CASES["workload_resource_limits"] = {
    "status": "passed",
    "authorized_artifact_sha256": HASH,
    "restricted_config_sha256": "d" * 64,
    "restored_config_sha256": HASH,
    "service_pid_before": 10,
    "service_pid_limited": 11,
    "service_pid_restored": 12,
    "submit_store_revision": 11,
    "submit_workload_revision": 1,
    "configured_readback_marker": (
        "submit:process:job:resource-limits:readback:cpu_rate_basis_points=10000:"
        "job_memory_limit_bytes=67108864:active_process_limit=1:verified=true"
    ),
    "process_limit_exit_marker": "get:process-exit:code=0xe2000718",
    "observed": "lost",
    "failure": "process_exited",
    "error": "ERROR_NOT_ENOUGH_QUOTA",
    "root_exited": True,
    "descendant_created": False,
    "stop_workload_revision": 2,
    "stop_store_revision": 12,
    "restored_active_process_limit": 2,
}
CASES["service_stop_workload_drain"] = {
    "status": "passed",
    "workload_id": "lifecycle-shutdown-drain",
    "starting_active_processes": 1,
    "process_signaled": True,
    "job_empty": True,
    "bridge_dropped_after_drain": True,
    "owned_station_aces_removed": 2,
    "owned_desktop_aces_removed": 2,
    "dacl_readback_verified": True,
    "baseline_acl_preserved": True,
    "cleanup_before_bridge_drop": True,
}
CASES["keeper_release_outbox_crash"] = {
    "status": "passed",
    "workload_id": "lifecycle-shutdown-drain",
    "job_name_sha256": HASH,
    "service_pid_before": 10,
    "service_pid_after": 11,
    "service_terminated_after_cut": True,
    "starting_active_processes": 1,
    "pre_release_job_empty_marker": "shutdown:job:drained:active_processes=0",
    "pre_release_marker_precedes_pending": True,
    "job_empty_before_release_commit": True,
    "record_after_cut": {"desired": "running", "observation": "lost", "job_name": None},
    "release_pending_before_restart": 1,
    "release_pending_after_restart": 0,
    "release_signal_marker": f"workload-keeper-release:signaled:name_sha256={HASH}:event=present:outbox=deleted",
    "release_before_listener_ready": True,
    "lost_get_after_restart": {"observed": {"phase": "lost"}},
    "exact_submit_replay": {"replayed": True, "workload_revision": 1},
    "exact_replay_did_not_relaunch": True,
}
CASES["keeper_release_outbox_signaled_crash"] = {
    "status": "passed",
    "workload_id": "lifecycle-shutdown-cleanup",
    "job_name_sha256": HASH,
    "service_pid_before": 11,
    "service_pid_after": 12,
    "service_terminated_after_cut": True,
    "event_signaled_before_cut": True,
    "signaled_cut_marker": f"shutdown:keeper-release:signaled:name_sha256={HASH}:event=present:keeper_exited=true",
    "pending_marker_precedes_signaled_cut": True,
    "keeper_exit_wait_timeout_ms": 10_000,
    "keeper_exited_before_abort": True,
    "record_after_cut": {
        "desired": "running", "observation": "lost", "job_name": None,
        "outbox_state": "release_pending",
    },
    "release_pending_before_restart": 1,
    "release_pending_after_restart": 0,
    "missing_event_recovery_marker": f"workload-keeper-release:reconciled:name_sha256={HASH}:event=missing:outbox=deleted",
    "missing_event_before_listener_ready": True,
    "lost_get_after_restart": {"observed": {"phase": "lost"}},
    "exact_submit_replay": {"replayed": True, "workload_revision": 1},
    "exact_replay_did_not_relaunch": True,
}
JOB_NAME = r"Global\Ozma-Workload-0123456789abcdef"
CASES["crash_recovery"] = {
    "status": "passed",
    "pid_terminated": 20,
    "pid_after": 21,
    "live_workload_id": "lifecycle-hard-crash",
    "root_pid": 100,
    "descendant_pid": 101,
    "root_alive_after_service_termination": True,
    "descendant_alive_after_service_termination": True,
    "root_exited_after_recovery": True,
    "descendant_exited_after_recovery": True,
    "named_job_identity_sha256": hashlib.sha256(JOB_NAME.encode()).hexdigest(),
    "persisted_job_identity_marker": f"submit:job-identity:persisted:name={JOB_NAME}:hex_safe=true",
    "workload_job_access_denied_marker": f"submit:process:job:restricted-token-open:denied:name={JOB_NAME}:win32=5",
    "submit_launch_order": [
        f"submit:process:job:restricted-token-open:denied:name={JOB_NAME}:win32=5",
        f"submit:job-identity:persisted:name={JOB_NAME}:hex_safe=true",
        "submit:process:resume:ready",
    ],
    "job_empty_before_ace_pruning": True,
    "recovered_observation": "lost",
    "exact_submit_replay_did_not_relaunch": True,
    "startup_trace": [
        f"startup:workload-job:recovered:name={JOB_NAME}:object=present:active_processes_before=2:terminated=true:active_processes_after=0",
        "startup:workload-jobs:drained:count=1",
        "startup:window-station:ace-journal=stale-object-absent:object=Service-0x0-1$",
    ],
}
_ping_submit_request_id = VALIDATOR._workload_request_id("workload_submit", {
    "workload_id": "lifecycle-ping", "expected_store_revision": 0,
    "backend": "native_process", "artifact_digest": HASH,
})
_hard_crash_submit_request_id = VALIDATOR._workload_request_id("workload_submit", {
    "workload_id": "lifecycle-hard-crash", "expected_store_revision": 8,
    "backend": "native_process", "artifact_digest": HASH,
})
_hard_crash_stop_request_id = VALIDATOR._workload_request_id("workload_stop", {
    "workload_id": "lifecycle-hard-crash", "expected_workload_revision": 1,
})
_stop_overflow_request_id = VALIDATOR._workload_request_id("workload_submit", {
    "workload_id": "lifecycle-stop-cap-overflow", "expected_store_revision": 10,
    "backend": "native_process", "artifact_digest": HASH,
})
CASES["workload_stop_receipt_capacity"] = {
    "status": "passed",
    "receipt_capacity": 4096,
    "seed_scope": {"owner": "windows-scm-integration-owner", "app_instance": "windows-scm-integration-instance", "session": "windows-scm-integration-session"},
    "seed_operation": "submit",
    "seed_rows_validated": True,
    "seed_receipt_prefix": "scm-stop-reserve-seed-",
    "service_pid_terminated": 20,
    "service_pid_after_crash_recovery": 21,
    "service_pid_after_stop_replay": 22,
    "service_pid_after_seed_cleanup": 23,
    "receipt_count_before_seed": 5,
    "seed_receipts_added": 4091,
    "receipt_count_at_submit_capacity": 4096,
    "record_count_before_seed": 3,
    "record_count_at_submit_capacity": 3,
    "store_revision_before_seed": 9,
    "preserved_lifecycle_ping": {
        "workload_id": "lifecycle-ping",
        "receipt": {"request_id": _ping_submit_request_id, "operation": "submit", "store_revision": 1, "workload_revision": 1, "request_hash_sha256": HASH},
        "replay_request_id": _ping_submit_request_id,
        "record_after_crash": {"desired": "stopped", "observed": "stopped", "workload_revision": 2},
        "record_after_replay": {"desired": "stopped", "observed": "stopped", "workload_revision": 2},
        "exact_replay": {"replayed": True, "store_revision": 1, "workload_revision": 1},
        "replay_did_not_launch": True,
    },
    "hard_crash_submit_replay": {
        "workload_id": "lifecycle-hard-crash",
        "replay_request_id": _hard_crash_submit_request_id,
        "get_after_restart": {"desired": "running", "observed": "lost"},
        "exact_replay": {"replayed": True, "store_revision": 9, "workload_revision": 1},
        "replay_did_not_launch": True,
    },
    "resume_markers_before_replay": 2,
    "resume_markers_after_replay": 2,
    "stop_request_id": _hard_crash_stop_request_id,
    "stop_at_capacity": {"disposition": "desired_committed", "execution": "pending", "store_revision": 10, "workload_revision": 2, "replayed": False},
    "receipt_count_after_stop": 4097,
    "stop_replay_after_restart": {"disposition": "desired_committed", "execution": "pending", "store_revision": 10, "workload_revision": 2, "replayed": True},
    "receipt_count_after_stop_replay": 4097,
    "record_after_stop": {"desired": "stopped", "observed": "lost", "workload_revision": 2},
    "stop_replay_exact": True,
    "stop_replay_preserved_state": True,
    "resume_markers_after_stop_replay": 2,
    "service_running_after_stop": True,
    "service_running_after_stop_replay": True,
    "overflow_request_id": _stop_overflow_request_id,
    "overflow_fault": "resource_exhausted",
    "overflow_record_present": False,
    "overflow_receipt_present": False,
    "receipt_count_after_overflow": 4097,
    "record_count_after_overflow": 3,
    "resume_markers_after_overflow": 2,
    "service_running_after_overflow": True,
    "receipt_seed_rows_removed_after_case": 4091,
    "receipt_count_after_seed_cleanup": 6,
    "record_count_after_seed_cleanup": 3,
}
_record_cap_baseline = {
    "store_revision": 6,
    "record_count": 3,
    "receipt_count": 5,
    "records_sha256": "1" * 64,
    "receipts_sha256": "2" * 64,
    "integrity": "ok",
}
_record_cap_full = {
    **_record_cap_baseline,
    "record_count": 4096,
    "records_sha256": "3" * 64,
}
_record_cap_ping_replay = VALIDATOR._workload_request_id("workload_submit", {
    "workload_id": "lifecycle-ping", "expected_store_revision": 0,
    "backend": "native_process", "artifact_digest": HASH,
})
_record_cap_overflow_payload = {
    "workload_id": "lifecycle-record-cap-overflow", "expected_store_revision": 6,
    "backend": "native_process", "artifact_digest": HASH,
}
CASES["workload_record_capacity"] = {
    "status": "passed",
    "record_capacity": 4096,
    "seed_scope": {"owner": "windows-scm-integration-owner", "app_instance": "windows-scm-integration-instance", "session": "windows-scm-integration-session"},
    "seed_prefix": "scm-record-cap-seed-",
    "seed_operation": "stopped_record",
    "seed_rows_validated": True,
    "seed_rows_added": 4093,
    "seed_rows_removed": 4093,
    "service_pid_before_seed": 30,
    "service_pid_at_capacity": 31,
    "service_pid_after_cleanup": 32,
    "baseline": deepcopy(_record_cap_baseline),
    "capacity": deepcopy(_record_cap_full),
    "state_after_exact_replay": deepcopy(_record_cap_full),
    "state_after_denial": deepcopy(_record_cap_full),
    "state_after_cleanup": deepcopy(_record_cap_baseline),
    "exact_replay": {
        "workload_id": "lifecycle-ping", "request_id": _record_cap_ping_replay,
        "response": {"disposition": "desired_committed", "execution": "pending", "store_revision": 1, "workload_revision": 1, "replayed": True},
        "did_not_launch": True,
    },
    "overflow": {
        "payload": _record_cap_overflow_payload,
        "request_id": VALIDATOR._workload_request_id("workload_submit", _record_cap_overflow_payload),
        "fault": "resource_exhausted", "record_present": False, "receipt_present": False,
    },
    "resume_markers_before": 2,
    "resume_markers_after_replay": 2,
    "resume_markers_after_denial": 2,
    "service_running_after_denial": True,
}

_revision_capacity = 8192
_revision_seed_count = 8186
_revision_seed_max = _revision_seed_count + 6
_revision_item = "scm-revision-cap-2c6"
_revision_head_bytes = _revision_capacity.to_bytes(8, "big")
_revision_original_bytes = b"ozma"
_revision_original = {
    "item": "lifecycle/item", "revision": 1,
    "digest_sha256": hashlib.sha256(_revision_original_bytes).hexdigest(),
    "bytes_sha256": hashlib.sha256(_revision_original_bytes).hexdigest(), "bytes_length": len(_revision_original_bytes),
}
_revision_head = {
    "revision": _revision_capacity,
    "digest_sha256": hashlib.sha256(_revision_head_bytes).hexdigest(),
    "bytes_sha256": hashlib.sha256(_revision_head_bytes).hexdigest(), "bytes_length": 8,
}

def _revision_state(*, owner_count: int, total_count: int, max_revision: int, payload_total: int,
                    payload_owner: int, receipts_total: int, receipts_owner: int,
                    head: dict | None) -> dict:
    return {
        "revision_count_total": total_count, "revision_count_owner": owner_count,
        "max_revision": max_revision, "payload_bytes_total": payload_total,
        "payload_bytes_owner": payload_owner, "receipt_count_total": receipts_total,
        "receipt_count_owner": receipts_owner,
        "synthetic_item_head": head,
        "original_item_snapshot": deepcopy(_revision_original),
    }

_revision_baseline_state = _revision_state(
    owner_count=4, total_count=6, max_revision=6, payload_total=24, payload_owner=16,
    receipts_total=7, receipts_owner=5, head=None,
)
_revision_capacity_state = _revision_state(
    owner_count=8190, total_count=8192, max_revision=8192,
    payload_total=24 + _revision_seed_count * 8,
    payload_owner=16 + _revision_seed_count * 8,
    receipts_total=7, receipts_owner=5, head=_revision_head,
)
_revision_first_payload = {"item": _revision_item, "bytes": list(b"revision-cap-v1"), "expected_revision": _revision_capacity}
_revision_second_payload = {"item": _revision_item, "bytes": list(b"revision-cap-v2"), "expected_revision": _revision_capacity}

def _revision_request(payload: dict) -> dict:
    request_id = hashlib.sha256(json.dumps(("ozma_fs_put", payload), separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    response = {"request_id": request_id, "outcome": "quota_exceeded", "revision": None}
    return {"payload": payload, "request_id": request_id, "initial_response": response, "replay_response": deepcopy(response)}

CASES["ozmafs_revision_capacity"] = {
    "status": "passed", "revision_capacity": _revision_capacity,
    "seed_scope": {"owner": "windows-scm-integration-owner", "app_instance": "windows-scm-integration-instance", "session": "windows-scm-integration-session"},
    "seed_operation": "direct_sqlite_while_service_stopped", "seed_rows_validated": True,
    "synthetic_item": _revision_item,
    "service_pid_seeded": 30, "service_pid_after_first_replay": 31,
    "service_pid_after_distinct_replay": 32, "service_pid_after_cleanup": 33,
    "baseline_state": deepcopy(_revision_baseline_state),
    "capacity_state": deepcopy(_revision_capacity_state),
    "first_request": _revision_request(_revision_first_payload),
    "state_after_first": _revision_state(owner_count=8190,total_count=8192,max_revision=8192,payload_total=24+_revision_seed_count*8,payload_owner=16+_revision_seed_count*8,receipts_total=8,receipts_owner=6,head=_revision_head),
    "state_after_first_replay": _revision_state(owner_count=8190,total_count=8192,max_revision=8192,payload_total=24+_revision_seed_count*8,payload_owner=16+_revision_seed_count*8,receipts_total=8,receipts_owner=6,head=_revision_head),
    "distinct_request": _revision_request(_revision_second_payload),
    "state_after_distinct": _revision_state(owner_count=8190,total_count=8192,max_revision=8192,payload_total=24+_revision_seed_count*8,payload_owner=16+_revision_seed_count*8,receipts_total=9,receipts_owner=7,head=_revision_head),
    "state_after_distinct_replay": _revision_state(owner_count=8190,total_count=8192,max_revision=8192,payload_total=24+_revision_seed_count*8,payload_owner=16+_revision_seed_count*8,receipts_total=9,receipts_owner=7,head=_revision_head),
    "cleanup": {"revision_rows_removed": _revision_seed_count, "head_rows_removed": 1, "receipt_rows_removed": 2, "seed_scope_rows_only": True},
    "state_after_cleanup": deepcopy(_revision_baseline_state),
    "original_item_snapshot_after_cleanup": deepcopy(_revision_original),
}

_item_capacity = 2048
_item_seed_prefix = "scm-item-cap-2c6-seed-"
_item_seed_count = 2040
_item_seed = {
    "item": f"{_item_seed_prefix}{_item_seed_count:04}",
    "revision": 2049,
    "digest_sha256": hashlib.sha256(b"seed").hexdigest(),
    "bytes_sha256": hashlib.sha256(b"seed").hexdigest(),
    "bytes_length": 4,
}
_item_replay_head = {
    "item": "scm-item-cap-2c6-replay",
    "revision": 9,
    "digest_sha256": hashlib.sha256(b"item-cap-replay").hexdigest(),
    "bytes_sha256": hashlib.sha256(b"item-cap-replay").hexdigest(),
    "bytes_length": len(b"item-cap-replay"),
}

def _item_state(*, total_items: int, owner_items: int, total_revisions: int,
                owner_revisions: int, max_revision: int, payload_total: int,
                payload_owner: int, receipts_total: int, receipts_owner: int,
                seed_count: int, seed_head: dict | None) -> dict:
    return {
        "item_count_total": total_items, "item_count_owner": owner_items,
        "foreign_heads_sha256": hashlib.sha256(b"foreign-owner-head-fixture").hexdigest(),
        "revision_count_total": total_revisions, "revision_count_owner": owner_revisions,
        "max_revision": max_revision, "payload_bytes_total": payload_total,
        "payload_bytes_owner": payload_owner, "receipt_count_total": receipts_total,
        "receipt_count_owner": receipts_owner, "seed_item_count": seed_count,
        "seed_item_head": deepcopy(seed_head), "replay_item_head": deepcopy(_item_replay_head),
        "overflow_item_present": False,
    }

_item_baseline_state = _item_state(
    total_items=8, owner_items=6, total_revisions=9, owner_revisions=7, max_revision=9,
    payload_total=89, payload_owner=71, receipts_total=9, receipts_owner=7,
    seed_count=0, seed_head=None,
)
_item_capacity_state = _item_state(
    total_items=2048, owner_items=2046, total_revisions=2049, owner_revisions=2047,
    max_revision=2049, payload_total=8249,
    payload_owner=8231, receipts_total=9, receipts_owner=7,
    seed_count=_item_seed_count, seed_head=_item_seed,
)
_item_committed_payload = {
    "item": "scm-item-cap-2c6-replay", "bytes": list(b"item-cap-replay"),
    "expected_revision": 0,
}
_item_overflow_payload = {
    "item": "scm-item-cap-2c6-overflow", "bytes": list(b"item-cap-overflow"),
    "expected_revision": 0,
}

def _item_request(payload: dict, *, outcome: str, revision: int | None) -> dict:
    request_id = hashlib.sha256(json.dumps(
        ("ozma_fs_put", payload), separators=(",", ":"), ensure_ascii=False, sort_keys=True,
    ).encode()).hexdigest()
    response = {"request_id": request_id, "revision": revision, "outcome": outcome}
    return {
        "payload": deepcopy(payload), "request_id": request_id,
        "initial_response": deepcopy(response), "replay_response": deepcopy(response),
    }

CASES["ozmafs_item_capacity"] = {
    "status": "passed", "item_capacity": _item_capacity,
    "seed_scope": {
        "owner": "windows-scm-integration-owner",
        "app_instance": "windows-scm-integration-instance",
        "session": "windows-scm-integration-session",
    },
    "seed_operation": "direct_sqlite_while_service_stopped",
    "seed_items_added": _item_seed_count, "seed_rows_validated": True,
    "seed_prefix": _item_seed_prefix,
    "other_quota_headroom": {
        "revision_count_total": 2049, "revision_count_owner": 2047,
        "receipt_count_total": 9, "receipt_count_owner": 7,
        "stored_payload_bytes_total": 8288, "stored_payload_bytes_owner": 8270,
        "database_bytes": 2 * 1024 * 1024, "page_size": 4096,
        "overflow_payload_bytes": len(b"item-cap-overflow"),
    },
    "integrity_after_seed": "ok", "integrity_after_cleanup": "ok",
    "service_pid_seeded": 40, "service_pid_after_overflow_replay": 41,
    "service_pid_after_cleanup": 42,
    "baseline_state": deepcopy(_item_baseline_state),
    "capacity_state": deepcopy(_item_capacity_state),
    "committed_request": _item_request(
        _item_committed_payload, outcome="committed", revision=_item_replay_head["revision"],
    ),
    "state_after_committed_replay": deepcopy(_item_capacity_state),
    "overflow_request": _item_request(
        _item_overflow_payload, outcome="quota_exceeded", revision=None,
    ),
    "state_after_overflow": _item_state(
        total_items=2048, owner_items=2046, total_revisions=2049, owner_revisions=2047,
        max_revision=2049, payload_total=8249,
        payload_owner=8231, receipts_total=10, receipts_owner=8,
        seed_count=_item_seed_count, seed_head=_item_seed,
    ),
    "state_after_overflow_replay": _item_state(
        total_items=2048, owner_items=2046, total_revisions=2049, owner_revisions=2047,
        max_revision=2049, payload_total=8249,
        payload_owner=8231, receipts_total=10, receipts_owner=8,
        seed_count=_item_seed_count, seed_head=_item_seed,
    ),
    "cleanup": {
        "item_rows_removed": _item_seed_count,
        "revision_rows_removed": _item_seed_count,
        "receipt_rows_removed": 1,
        "seed_scope_rows_only": True,
    },
    "state_after_cleanup": deepcopy(_item_baseline_state),
}

_receipt_known_payload = {
    "item": "scm-ozmafs-receipt-cap-2c6-replay",
    "bytes": list(b"receipt-cap-original"), "expected_revision": 0,
}
_receipt_overflow_payload = {
    "item": "scm-ozmafs-receipt-cap-2c6-overflow",
    "bytes": list(b"receipt-cap-overflow"), "expected_revision": 0,
}
_receipt_known_id = hashlib.sha256(json.dumps(
    ("ozma_fs_put", _receipt_known_payload), separators=(",", ":"),
    ensure_ascii=False, sort_keys=True,
).encode()).hexdigest()
_receipt_overflow_id = hashlib.sha256(json.dumps(
    ("ozma_fs_put", _receipt_overflow_payload), separators=(",", ":"),
    ensure_ascii=False, sort_keys=True,
).encode()).hexdigest()
_receipt_seed_count = 4086
_receipt_known_head = {
    "item": _receipt_known_payload["item"], "revision": 6,
    "digest_sha256": hashlib.sha256(bytes(_receipt_known_payload["bytes"])).hexdigest(),
    "bytes_sha256": hashlib.sha256(bytes(_receipt_known_payload["bytes"])).hexdigest(),
    "bytes_length": len(bytes(_receipt_known_payload["bytes"])),
}

def _receipt_state(*, seeded: bool, committed: bool = False) -> dict:
    state = {
        "item_count_total": 5, "item_count_owner": 3,
        "revision_count_total": 6, "revision_count_owner": 4,
        "max_revision": 6, "payload_bytes_total": 90, "payload_bytes_owner": 55,
        "receipt_count_total": 10, "receipt_count_owner": 7,
        "receipt_payload_bytes_total": 90, "receipt_payload_bytes_owner": 55,
        "seed_receipt_count_total": 0, "seed_receipt_count_owner": 0,
        "non_seed_receipts_sha256": "a" * 64,
        "known_item_head": deepcopy(_receipt_known_head), "overflow_item_head": None,
        "known_receipt_present": True, "overflow_receipt_present": False,
    }
    if seeded:
        for field in ("receipt_count_total", "receipt_count_owner"):
            state[field] += _receipt_seed_count
        state["seed_receipt_count_total"] = _receipt_seed_count
        state["seed_receipt_count_owner"] = _receipt_seed_count
    if committed:
        size = len(bytes(_receipt_overflow_payload["bytes"]))
        for field in ("item_count_total", "item_count_owner", "revision_count_total", "revision_count_owner", "receipt_count_total", "receipt_count_owner"):
            state[field] += 1
        state["max_revision"] = 7
        for field in ("payload_bytes_total", "payload_bytes_owner", "receipt_payload_bytes_total", "receipt_payload_bytes_owner"):
            state[field] += size
        digest = hashlib.sha256(bytes(_receipt_overflow_payload["bytes"])).hexdigest()
        state["overflow_item_head"] = {
            "item": _receipt_overflow_payload["item"], "revision": 7,
            "digest_sha256": digest, "bytes_sha256": digest, "bytes_length": size,
        }
        state["overflow_receipt_present"] = True
        state["non_seed_receipts_sha256"] = "b" * 64
    return state

_receipt_baseline = _receipt_state(seeded=False)
_receipt_capacity_state = _receipt_state(seeded=True)
_receipt_post_commit = _receipt_state(seeded=False, committed=True)
_receipt_response = {"request_id": _receipt_overflow_id, "revision": 7, "outcome": "committed"}
CASES["ozmafs_receipt_capacity"] = {
    "status": "passed", "receipt_capacity": 4096,
    "seed_scope": {"owner": "windows-scm-integration-owner", "app_instance": "windows-scm-integration-instance", "session": "windows-scm-integration-session"},
    "seed_operation": "direct_sqlite_while_service_stopped",
    "seed_prefix": "scm-ozmafs-receipt-cap-2c6-seed-",
    "seed_receipts_added": _receipt_seed_count, "seed_rows_validated": True,
    "seed_receipts_removed": _receipt_seed_count,
    "other_quota_headroom": {
        "item_count_total": 5, "item_count_owner": 3,
        "revision_count_total": 6, "revision_count_owner": 4,
        "receipt_count_total": 4096, "receipt_count_owner": 4093,
        "stored_payload_bytes_total": 180, "stored_payload_bytes_owner": 110,
        "database_bytes": 2 * 1024 * 1024, "page_size": 4096,
        "overflow_payload_bytes": len(bytes(_receipt_overflow_payload["bytes"])),
    },
    "integrity_after_seed": "ok", "integrity_after_capacity_reclaim": "ok", "integrity_after_cleanup": "ok",
    "service_pid_at_capacity": 40, "service_pid_after_full_restart": 41,
    "service_pid_after_reclaim": 42, "service_pid_after_cleanup": 43,
    "baseline_state": deepcopy(_receipt_baseline), "capacity_state": deepcopy(_receipt_capacity_state),
    "existing_request": {
        "payload": deepcopy(_receipt_known_payload), "request_id": _receipt_known_id,
        "initial_response": {"request_id": _receipt_known_id, "revision": 6, "outcome": "committed"},
        "response_at_capacity": {"request_id": _receipt_known_id, "revision": 6, "outcome": "committed"},
    },
    "state_after_existing_replay": deepcopy(_receipt_capacity_state),
    "unseen_request": {
        "payload": deepcopy(_receipt_overflow_payload), "request_id": _receipt_overflow_id,
        "fault_at_capacity": "resource_exhausted", "receipt_present_at_capacity": False,
        "item_present_at_capacity": False, "fault_after_restart_while_full": "resource_exhausted",
        "receipt_present_after_restart": False, "post_reclaim_response": deepcopy(_receipt_response),
    },
    "state_after_denial": deepcopy(_receipt_capacity_state),
    "state_after_full_restart_retry": deepcopy(_receipt_capacity_state),
    "state_after_capacity_reclaim": deepcopy(_receipt_baseline),
    "state_after_reclaimed_commit": deepcopy(_receipt_post_commit),
    "cleanup": {"seed_receipts_removed": 0, "overflow_receipts_removed": 1, "overflow_heads_removed": 1, "overflow_revisions_removed": 1, "seed_scope_rows_only": True},
    "state_after_cleanup": deepcopy(_receipt_baseline),
}

_byte_vector = json.loads((VALIDATOR.PROJECT_ROOT / "docs/test-vectors/ozmafs-byte-capacity-v1.json").read_text())
_byte_item = "scm-byte-capacity-item"
_byte_first_payload = {"item": _byte_item, "bytes": list(bytes.fromhex(_byte_vector["commits"][0]["payload_hex"])), "expected_revision": 0}
_byte_second_payload = {"item": _byte_item, "bytes": list(bytes.fromhex(_byte_vector["commits"][1]["payload_hex"])), "expected_revision": 1}
_byte_conflict_payload = {"item": _byte_item, "bytes": list(bytes.fromhex(_byte_vector["conflict_put"]["payload_hex"])), "expected_revision": 0}
_byte_overflow_payload = {"item": _byte_vector["overflow_put"]["item"], "bytes": list(bytes.fromhex(_byte_vector["overflow_put"]["payload_hex"])), "expected_revision": 0}
_byte_first_id = VALIDATOR._workload_request_id("ozma_fs_put", _byte_first_payload)
_byte_second_id = VALIDATOR._workload_request_id("ozma_fs_put", _byte_second_payload)
_byte_conflict_id = VALIDATOR._workload_request_id("ozma_fs_put", _byte_conflict_payload)
_byte_overflow_id = VALIDATOR._workload_request_id("ozma_fs_put", _byte_overflow_payload)
_byte_owner = "windows-scm-integration-owner"


def _byte_state(*, revision_count: int, head_count: int, receipt_count: int, revision_bytes: int, receipt_bytes: int, revision_digest: str, head_digest: str, receipt_digest: str, item_head: dict | None, receipt_present: bool) -> dict:
    return {
        "owner": _byte_owner, "item": _byte_item, "integrity_check": "ok", "foreign_key_violations": 0,
        "revision_count": revision_count, "revision_rows_sha256": revision_digest,
        "head_count": head_count, "head_rows_sha256": head_digest,
        "receipt_count": receipt_count, "receipt_rows_sha256": receipt_digest,
        "entry_count": 2, "entry_rows_sha256": "d" * 64,
        "change_count": 4, "change_rows_sha256": "e" * 64,
        "item_head": deepcopy(item_head), "request_receipt_present": receipt_present,
        "revision_payload_bytes": revision_bytes, "receipt_payload_bytes": receipt_bytes,
        "logical_charged_bytes": revision_bytes + receipt_bytes,
        "revision_payload_bytes_owner": revision_bytes - 10,
        "receipt_payload_bytes_owner": receipt_bytes - 20,
        "logical_charged_bytes_owner": revision_bytes + receipt_bytes - 30,
    }


_byte_baseline = _byte_state(revision_count=3, head_count=2, receipt_count=5, revision_bytes=100, receipt_bytes=200, revision_digest="a" * 64, head_digest="b" * 64, receipt_digest="c" * 64, item_head=None, receipt_present=False)
_byte_committed_head = {
    "revision": 2,
    "digest": hashlib.sha256(bytes(_byte_second_payload["bytes"])).hexdigest(),
    "payload_sha256": hashlib.sha256(bytes(_byte_second_payload["bytes"])).hexdigest(),
    "payload_bytes": 3,
}
_byte_at_limit = _byte_state(revision_count=5, head_count=3, receipt_count=7, revision_bytes=106, receipt_bytes=206, revision_digest="1" * 64, head_digest="2" * 64, receipt_digest="3" * 64, item_head=_byte_committed_head, receipt_present=True)
_byte_after_conflict = _byte_state(revision_count=5, head_count=3, receipt_count=8, revision_bytes=106, receipt_bytes=208, revision_digest="1" * 64, head_digest="2" * 64, receipt_digest="4" * 64, item_head=_byte_committed_head, receipt_present=True)
_byte_after_quota = _byte_state(revision_count=5, head_count=3, receipt_count=9, revision_bytes=106, receipt_bytes=209, revision_digest="1" * 64, head_digest="2" * 64, receipt_digest="5" * 64, item_head=_byte_committed_head, receipt_present=True)
_byte_commit_responses = [
    {"request_id": _byte_first_id, "revision": 1, "outcome": "committed"},
    {"request_id": _byte_second_id, "revision": 2, "outcome": "committed"},
]
_byte_quota_response = {"request_id": _byte_overflow_id, "revision": None, "outcome": "quota_exceeded"}
CASES["ozmafs_logical_byte_capacity"] = {
    "status": "passed",
    "vector_sha256": hashlib.sha256((VALIDATOR.PROJECT_ROOT / "docs/test-vectors/ozmafs-byte-capacity-v1.json").read_bytes()).hexdigest(),
    "signed_scope": {"owner": _byte_owner, "app_instance": "windows-scm-integration-instance", "session": "windows-scm-integration-session"},
    "logical_limit": 312,
    "baseline_state": deepcopy(_byte_baseline),
    "initial_config_sha256": HASH,
    "test_config_sha256": HASH, "test_config_matches_limit": True,
    "restored_config_sha256": HASH, "restored_config_has_no_test_limit": True,
    "service_pid_before": 20, "service_pid_at_limit": 21,
    "service_pid_after_replay_restart": 22, "service_pid_after_cleanup": 23,
    "commit_requests": [
        {"payload": deepcopy(_byte_first_payload), "request_id": _byte_first_id},
        {"payload": deepcopy(_byte_second_payload), "request_id": _byte_second_id},
    ],
    "commit_responses": deepcopy(_byte_commit_responses),
    "state_at_exact_limit": deepcopy(_byte_at_limit),
    "committed_replay": deepcopy(_byte_commit_responses[1]),
    "state_after_committed_replay": deepcopy(_byte_at_limit),
    "conflict_request": {
        "payload": deepcopy(_byte_conflict_payload), "request_id": _byte_conflict_id,
        "response": {"request_id": _byte_conflict_id, "revision": None, "outcome": {"conflict": {"current_revision": 2}}},
    },
    "state_after_conflict": deepcopy(_byte_after_conflict),
    "overflow_request": {"payload": deepcopy(_byte_overflow_payload), "request_id": _byte_overflow_id, "response": deepcopy(_byte_quota_response)},
    "state_after_quota_receipt": deepcopy(_byte_after_quota),
    "quota_receipt_replay_after_restart": deepcopy(_byte_quota_response),
    "state_after_replay": deepcopy(_byte_after_quota),
    "committed_replay_after_restart": deepcopy(_byte_commit_responses[1]),
    "state_after_committed_replay_after_restart": deepcopy(_byte_after_quota),
    "cleanup_rows": {"heads_removed": 1, "revisions_removed": 2, "receipts_removed": 4},
    "state_after_cleanup": deepcopy(_byte_baseline),
}

CASES["durable_receipts_after_hard_crash"] = {
    "status": "passed",
    "settings": {
        "request_id": SETTINGS_PUT_REQUEST_ID,
        "revision": 1,
        "value_after_replay": "blue",
    },
    "ozmafs": {
        "request_id": OZMA_FS_PUT_REQUEST_ID,
        "revision": 4,
        "bytes_after_replay": [111, 122, 109, 97],
    },
    "logs": {
        "replayed": True,
        "sequence": 1,
        "digest": hashlib.sha256(bytes([111, 107, 49])).hexdigest(),
        "head_after_replay": 5,
        "tail_after_replay": {
            "latest_sequence": 5,
            "dropped_records": 4,
            "dropped_bytes": 16,
        },
    },
}
CASES["window_object_lifecycle"] = {
    "status": "passed",
    "normal_stop": {
        "overlapping_workloads": 2,
        "stopped_workload": "lifecycle-overlap",
        "stopped_workload_observation": "running",
        "surviving_workload": "lifecycle-ping",
        "surviving_workload_observation": "running",
        "station_absent": True,
        "desktop_absent": True,
        "trace": "stop:private-window-objects:release=passed:station=OzmaStation-1-2-3:desktop=OzmaDesktop-1-2-3:station_absent=true:desktop_absent=true",
    },
}
for phase in ("pending_persisted", "dacl_written"):
    reconciliation = "startup:window-station:ace-journal=stale-object-absent"
    CASES[f"ace_journal_crash_{phase}"] = {
        "status": "passed",
        "phase": phase,
        "pid_before": 10,
        "pid_after": 11,
        "restart_observed": True,
        "crash_request_error": "pipe closed after service crash",
        "crash_config_sha256": HASH,
        "recovery_config_sha256": "c" * 64,
        "stale_station_name": "Service-0x0-1$",
        "submit_after_restart": {"workload_revision": 1},
        "get_after_restart": {"observed": {"phase": "running"}},
        "reconciliation_marker": reconciliation,
        "pipe_ready_before_submit": True,
        "recovered_setting_revision": 1,
        "crash_trace_markers": (
            [
                "process:create:window-station:ace-journal=pending",
                "process:create:window-station:ace-readback=passed",
            ]
            if phase == "dacl_written"
            else ["process:create:window-station:ace-journal=pending"]
        ),
        "recovery_trace_markers": [reconciliation],
    }
CASES["ace_journal_crash_recovery"] = {"status": "passed"}
CASES["restart_and_durable_replay"] = {
    "status": "passed",
    "pid_before": 10,
    "pid_after": 11,
    "settings_replay_request_id": "e" * 64,
    "settings_replay_revision": 1,
    "settings_stale_cas_request_id": "f" * 64,
    "settings_stale_cas_conflict": True,
    "settings_stale_cas_error": 'pipe operation settings_put failed: {"Err":"conflict"}',
    "settings_value_after_stale_cas": "blue",
    "settings_revision_after_stale_cas": 1,
    "settings_receipt_cap": {
        "status": "passed",
        "app_id": "org.ozma.scm-test",
        "namespace": "org.ozma.scm-test.private",
        "receipt_count_before": 2,
        "receipt_count_added": 4094,
        "receipt_count_at_capacity": 4096,
        "receipt_count_after_rejected_put": 4096,
        "original_request_id": "e" * 64,
        "original_replay_request_id": "e" * 64,
        "original_replay_revision": 1,
        "original_replay_exact": True,
        "overflow_request_id": "d" * 64,
        "overflow_error": 'pipe operation settings_put failed: {"Err":"resource_exhausted"}',
        "setting_revision_after_rejected_put": 1,
        "setting_value_after_rejected_put": "blue",
        "original_receipt_present": True,
        "overflow_receipt_present": False,
        "pid_before_seed": 10,
        "pid_after_restart": 11,
        "pid_after_requests": 11,
        "service_running_after_requests": True,
    },
}


def report() -> dict:
    return {
        "schema_version": 2,
        "evidence_level": "native-windows-scm-integration",
        "qualified": False,
        "qualification": "none",
        "commit_sha": "b" * 40,
        "run_id": "1234567890",
        "run_attempt": "1",
        "os_build": "{\"Caption\":\"Windows Server\",\"BuildNumber\":\"20348\"}",
        "service_name": "OzmaScm123",
        "fixture_root": "C:\\Program Files\\OzmaScmFixture-123",
        "service_binary_sha256": HASH,
        "launch_artifact_sha256": HASH,
        "catalog_sha256": HASH,
        "config_sha256": HASH,
        "command": "cargo test -p ozmaos-windows-host --features scm-test-failpoints --test windows_service_scm_lifecycle -- --nocapture",
        "cases": deepcopy(CASES),
        "deferred": ["full provider suite remains open"],
        "cleanup": "passed",
        "failure": None,
        "failure_stage": None,
    }


def candidate_probe() -> dict:
    candidate = "builtin-users"
    private_sid = "01044f5a4d41000101000000020000000300000004000000:0x00000007"
    users_sid = VALIDATOR.CANDIDATE_RESTRICTION_SIDS[candidate]
    lines = [
        f"process:create:system-dll-access:{candidate}:candidate-restricted-sids:entries={private_sid},{users_sid}:0x00000007"
    ]
    lines.extend(
        f"process:create:system-dll-access:{dll}:restricted=(api=true,allowed=false,granted=0x00000000,error=0):service=(api=true,allowed=true,granted=0x00000020,error=0):candidate-restrictions=[{candidate}=(api=true,allowed=true,granted=0x00000021,error=0)]"
        for dll in VALIDATOR.SYSTEM_DLLS
    )
    identity = "volume=12345678,index=1234567890abcdef"
    paths = {
        "launch-image": r"C:\Program Files\OzmaScmFixture-123\launch\workload-fixture.exe",
        "launch-directory": r"C:\Program Files\OzmaScmFixture-123\launch",
        "workload-journal-file": r"C:\Program Files\OzmaScmFixture-123\state\workload.sqlite",
        "workload-journal-parent": r"C:\Program Files\OzmaScmFixture-123\state",
    }
    rights = {
        "launch-image": {
            "read-data": "allow", "execute": "allow", "write-data": "deny",
            "append-data": "deny", "write-attributes": "deny", "write-ea": "deny",
            "delete": "deny", "write-dac": "deny", "write-owner": "deny",
        },
        "launch-directory": {
            "traverse": "allow", "read-attributes": "allow", "write-attributes": "deny",
            "add-file": "deny", "add-subdirectory": "deny", "delete-child": "deny",
            "delete": "deny", "write-dac": "deny", "write-owner": "deny",
        },
        "workload-journal-file": {
            "read-data": "deny", "write-data": "deny", "append-data": "deny",
            "write-attributes": "deny", "write-ea": "deny", "delete": "deny",
            "write-dac": "deny", "write-owner": "deny",
        },
        "workload-journal-parent": {
            "list-directory": "deny", "write-attributes": "deny", "write-ea": "deny",
            "add-file": "deny", "add-subdirectory": "deny", "delete-child": "deny",
            "delete": "deny", "write-dac": "deny", "write-owner": "deny",
        },
    }
    for object_name, path in paths.items():
        right_results = ",".join(
            f"{right}=(expected={expected},api=true,allowed={'true' if expected == 'allow' else 'false'},granted=0x00000001,error=0,met=true)"
            for right, expected in rights[object_name].items()
        )
        lines.append(
            f"process:create:system-dll-access:{candidate}:{object_name}:path={path}:identity={identity}:expectations-met=true:{right_results}"
        )
    for object_name in ("window-station", "desktop"):
        lines.append(
            f"process:create:candidate-boundary:builtin-users:{object_name}=(expected=allow,actual=allowed,api=true,allowed=true,granted=0x000f01ff,error=0,met=true):object=WinSta0\\Default"
        )
    lines.append(
        "process:create:candidate-boundary:builtin-users:launch=(expected=alive,actual=alive,create-error=0,job-assigned=true,resumed=true,wait=timeout,exit-query=true,exit-code=259,terminated=true,waited=true)"
    )
    lines.append(
        "process:create:candidate-boundary:builtin-users:pipe:service=OzmaScm123:sddl-sha256="
        + "a" * 64
        + ":read=(expected=denied,api=true,allowed=false,granted=0x00000000,error=0,met=true):write=(expected=denied,api=true,allowed=false,granted=0x00000000,error=0,met=true)"
    )
    lines.extend(
        f"process:create:candidate-boundary:builtin-users:scm:{action}=(expected=denied,actual=access-denied,error=Some(5),met=true):service=OzmaScm123"
        for action in ("stop", "start", "change-config", "delete", "write-dac", "write-owner")
    )
    lines.append(
        "process:create:candidate-boundary:builtin-users:scm:connect=(expected=record,actual=allowed,error=0):service=OzmaScm123"
    )
    lines.append(
        "process:create:candidate-boundary:builtin-users:scm:revert-to-self=true:service=OzmaScm123"
    )
    return {
        "raw_trace_lines": lines,
        "boundary_checks": "diagnostic-only-unqualified",
    }


def candidate_probe_scm_connect_denied() -> dict:
    probe = candidate_probe()
    changed = []
    for line in probe["raw_trace_lines"]:
        if ":scm:connect=" in line:
            continue
        if ":scm:" in line and any(f":scm:{action}=" in line for action in (
            "stop", "start", "change-config", "delete", "write-dac", "write-owner"
        )):
            line = line.replace(
                "expected=denied,actual=access-denied,error=Some(5),met=true",
                "expected=denied,actual=blocked-manager-denial,met=true,manager-error=Some(5)",
            )
        changed.append(line)
    changed.append(
        "process:create:candidate-boundary:builtin-users:scm:connect=(expected=record,actual=access-denied,error=Some(5),control-denial-met=true):service=OzmaScm123"
    )
    probe["raw_trace_lines"] = changed
    return probe


class WindowsServiceReportTests(unittest.TestCase):
    def test_accepts_portable_manifest_bound_dashboard_session(self) -> None:
        VALIDATOR.validate(report())

    def test_rejects_dashboard_manifest_session_mutations(self) -> None:
        mutations = [
            ("manifest_digest", lambda c: c.__setitem__("manifest_sha256", "f" * 64)),
            ("deployment_digest", lambda c: c.__setitem__("deployment_sha256", "f" * 64)),
            ("runtime_digest", lambda c: c.__setitem__("runtime_manifest_sha256", "f" * 64)),
            ("dashboard_pid", lambda c: c["dashboard_identity"].__setitem__("pid", 10)),
            ("dashboard_sid", lambda c: c["dashboard_identity"].__setitem__("token_user_sid", "S-1-5-18")),
            ("app_id", lambda c: c.__setitem__("app_id", "org.ozma.other")),
            ("package_digest", lambda c: c.__setitem__("package_digest", "sha256:" + "f" * 64)),
            ("required_grant", lambda c: c["granted_capabilities"].remove("org.ozma.status.read")),
            ("filesystem_read_grant", lambda c: c["granted_capabilities"].remove("org.ozma.fs.read")),
            ("missing_workload_selection", lambda c: c["selected_optional_capabilities"].remove("org.ozma.workload.get")),
            ("missing_workload_grant", lambda c: c["granted_capabilities"].remove("org.ozma.workload.get")),
            ("missing_workload_operation", lambda c: c["allowed_operations"].remove(3)),
            ("workload_call", lambda c: c["calls"].__setitem__("workload_get", "denied")),
            ("workload_identity", lambda c: c["workload_get_observation"].__setitem__("workload_id", "other")),
            ("workload_unobserved", lambda c: c["workload_get_observation"].__setitem__("client_selected_process_fields", True)),
            ("extra_admin_grant", lambda c: c["granted_capabilities"].append("org.ozma.fs.write")),
            ("operation_allowlist", lambda c: c["allowed_operations"].append(35)),
            ("settings_namespace", lambda c: c["settings"].__setitem__("namespace", "org.ozma.other")),
            ("settings_limit", lambda c: c["settings"].__setitem__("max_value_bytes", 1)),
            ("log_limits", lambda c: c["log_limits"].__setitem__("max_total_bytes_per_minute", 1)),
            ("status_source", lambda c: c["status_snapshot"].__setitem__("source", "production")),
            ("status_generation", lambda c: c["status_snapshot"].__setitem__("generation", 8)),
            ("status_timestamp", lambda c: c["status_snapshot"].__setitem__("captured_at_ms", 0)),
            ("status_flags", lambda c: c["status_snapshot"]["flags"].__setitem__("charging", False)),
            ("catalog_child_binding", lambda c: c.__setitem__("catalog_entry_bound_to_child", False)),
            ("installed_catalog_digest", lambda c: c.__setitem__("installed_catalog_sha256", "f" * 64)),
            ("catalog_entry_process", lambda c: c["catalog_entry_binding"].__setitem__("process_id", 999)),
            ("catalog_entry_sid", lambda c: c["catalog_entry_binding"].__setitem__("token_user_sid_hex", "00")),
            ("catalog_entry_digest", lambda c: c["catalog_entry_binding"].__setitem__("artifact_sha256", "f" * 64)),
            ("catalog_entry_scope", lambda c: c["catalog_entry_binding"]["settings"].__setitem__("namespace", "org.ozma.other")),
            ("catalog_entry_operations", lambda c: c["catalog_entry_binding"]["allowed_operations"].append(35)),
            ("missing_file_operation", lambda c: c["allowed_operations"].remove(36)),
            ("file_entry_foreign_owner", lambda c: c["file_entry_reads"].__setitem__("foreign_owner", c["owner"])),
            ("file_entry_rows_changed", lambda c: c["file_entry_reads"]["foreign_rows_after"].__setitem__("entries", 2)),
            ("file_entry_page", lambda c: c["file_entry_reads"]["feed_first"]["entries"][0].__setitem__("item", "foreign-item")),
            ("file_entry_cursor", lambda c: c["file_entry_reads"]["snapshot_first"]["next"].__setitem__("after_path", "/dashboard/b")),
        ]
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"]["dashboard_service_session"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_status_read_requires_denial_without_grant_and_positive_dashboard_read(self) -> None:
        VALIDATOR.validate(report())
        mutations = (
            ("grant", lambda c: c.__setitem__("capability_granted", True)),
            ("operation", lambda c: c.__setitem__("operation_allowed", True)),
            ("fault", lambda c: c.__setitem__("fault", "unavailable")),
            ("profile", lambda c: c.__setitem__("requested_profile", "org.ozma.other/1")),
            ("caller", lambda c: c.__setitem__("caller_pid", 99)),
            ("admin_grant", lambda c: c["cases"]["dashboard_service_session"]["administrative_identity"]["granted_capabilities"].append("org.ozma.status.read")),
            ("admin_operation", lambda c: c["cases"]["dashboard_service_session"]["administrative_identity"]["allowed_operations"].append(30)),
            ("missing_case", lambda c: c["cases"].pop("status_read_authorization")),
            ("positive_path", lambda c: c["cases"]["dashboard_service_session"]["calls"].__setitem__("status_read", "denied")),
        )
        report_mutations = {"admin_grant", "admin_operation", "missing_case", "positive_path"}
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value if name in report_mutations else value["cases"]["status_read_authorization"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_status_read_unavailable_requires_authorized_caller_and_absent_source(self) -> None:
        VALIDATOR.validate(report())
        mutations = (
            ("missing_case", lambda c: c.pop("status_read_unavailable_source")),
            ("catalog_digest", lambda c: c.__setitem__("installed_catalog_sha256", "bad")),
            ("grant_flag", lambda c: c.__setitem__("capability_granted", False)),
            ("missing_catalog_grant", lambda c: c["catalog_entry_granted_capabilities"].remove("org.ozma.status.read")),
            ("operation_flag", lambda c: c.__setitem__("operation_allowed", False)),
            ("missing_catalog_operation", lambda c: c["catalog_entry_allowed_operations"].remove(30)),
            ("source_configured", lambda c: c.__setitem__("status_source_configured", True)),
            ("fallback", lambda c: c.__setitem__("fallback_used", True)),
            ("wrong_result", lambda c: c.__setitem__("result", {"Ok": {"profile": "org.ozma.indicators/1"}})),
            ("wrong_fault", lambda c: c.__setitem__("fault", "denied")),
            ("service_stopped", lambda c: c.__setitem__("service_state", "stopped")),
            ("caller_pid", lambda c: c.__setitem__("caller_pid", 99)),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"] if name == "missing_case" else value["cases"]["status_read_unavailable_source"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_rejects_dashboard_restart_replay_mutations(self) -> None:
        mutations = (
            ("app_instance", lambda c: c.__setitem__("app_instance", "other")),
            ("settings_id", lambda c: c.__setitem__("settings_request_id", "f" * 64)),
            ("settings_replay", lambda c: c.__setitem__("settings_replayed", False)),
            ("settings_receipts", lambda c: c.__setitem__("settings_receipts", 2)),
            ("log_id", lambda c: c.__setitem__("log_request_id", "f" * 64)),
            ("log_replay", lambda c: c.__setitem__("log_replayed", False)),
            ("log_digest", lambda c: c.__setitem__("log_digest", "f" * 64)),
            ("same_pid", lambda c: c["new_identity"].__setitem__("pid", c["old_identity"]["pid"])),
            ("package", lambda c: c.__setitem__("package_digest", "sha256:" + "f" * 64)),
            ("status_snapshot", lambda c: c["status_snapshot"].__setitem__("sequence", 12)),
            ("workload_get_call", lambda c: c["calls"].__setitem__("workload_get", "denied")),
            ("workload_get_identity", lambda c: c["workload_get_observation"].__setitem__("workload_id", "other")),
            ("file_entry_missing_owner", lambda c: c["file_entry_resume"].pop("owner")),
            ("file_entry_foreign_owner", lambda c: c["file_entry_resume"]["feed_cursor"].__setitem__("owner", "foreign-owner")),
            ("file_entry_page", lambda c: c["file_entry_resume"]["feed_page"]["entries"][0].__setitem__("item_revision", 2)),
            ("file_entry_cursor", lambda c: c["file_entry_resume"]["snapshot_cursor"].__setitem__("content_sequence", 4)),
            ("file_entry_same_pid", lambda c: c["file_entry_resume"].__setitem__("service_pid_after_restart", c["file_entry_resume"]["service_pid_before"])),
            ("file_entry_binding", lambda c: c["file_entry_resume"].__setitem__("session", "foreign-session")),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"]["dashboard_service_restart_replay"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_accepts_complete_unqualified_report(self) -> None:
        VALIDATOR.validate(report())

    def test_file_entry_interrupted_write_recovery_rejects_weakened_evidence(self) -> None:
        mutations = (
            ("cut_point", lambda c: c.__setitem__("cut_point", "before_transaction")),
            ("owner", lambda c: c.__setitem__("owner", "foreign-owner")),
            ("item", lambda c: c.__setitem__("item", "foreign-item")),
            ("request_id", lambda c: c.__setitem__("request_id", "f" * 64)),
            ("payload", lambda c: c["put_payload"]["bytes"].__setitem__(0, 0)),
            ("rollback", lambda c: c["state_after_crash"].__setitem__("receipt_count", 99)),
            ("pre_retry", lambda c: c["state_before_retry"].__setitem__("revision_rows_sha256", "f" * 64)),
            ("revision_count", lambda c: c["state_after_retry"].__setitem__("revision_count", c["state_before"]["revision_count"] + 2)),
            ("receipt_count", lambda c: c["state_after_retry"].__setitem__("receipt_count", c["state_before"]["receipt_count"])),
            ("entry_digest", lambda c: c["state_after_retry"].__setitem__("entry_rows_sha256", "f" * 64)),
            ("replay_state", lambda c: c["state_after_exact_replay"].__setitem__("receipt_count", 99)),
            ("pid", lambda c: c.__setitem__("service_pid_after_recovery", c["service_pid_at_cut"])),
            ("lookup", lambda c: c["lookup_after_retry"].__setitem__("item_revision", 3)),
            ("feed", lambda c: c["feed_after_retry"].__setitem__("watermark", 99)),
            ("snapshot", lambda c: c["snapshot_after_retry"]["entries"][0].__setitem__("item_revision", 3)),
            ("stale_cursor", lambda c: c.__setitem__("cursor_error_after_commit", "accepted")),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"]["file_entry_interrupted_write_recovery"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_ozmafs_item_create_interruption_rejects_weakened_evidence(self) -> None:
        mutations = (
            ("wrong_request", lambda c: c.__setitem__("request_id", "f" * 64)),
            ("rollback", lambda c: c["state_after_crash"].__setitem__("head_count", 99)),
            ("not_absent", lambda c: c.__setitem__("missing_after_crash", "accepted")),
            ("no_head", lambda c: c["state_after_retry"].__setitem__("head_count", c["state_before"]["head_count"])),
            ("unchanged_revision_digest", lambda c: c["state_after_retry"].__setitem__("revision_rows_sha256", c["state_before"]["revision_rows_sha256"])),
            ("unchanged_head_digest", lambda c: c["state_after_retry"].__setitem__("head_rows_sha256", c["state_before"]["head_rows_sha256"])),
            ("unchanged_receipt_digest", lambda c: c["state_after_retry"].__setitem__("receipt_rows_sha256", c["state_before"]["receipt_rows_sha256"])),
            ("extra_entry", lambda c: c["state_after_retry"].__setitem__("entry_count", c["state_before"]["entry_count"] + 1)),
            ("unstable_replay", lambda c: c["replay"].__setitem__("revision", 2)),
            ("cleanup", lambda c: c["state_after_cleanup"].__setitem__("head_count", 99)),
            ("same_pid", lambda c: c.__setitem__("service_pid_after_recovery", c["service_pid_at_cut"])),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"]["ozmafs_item_create_interrupted_write_recovery"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_file_entry_service_restart_binds_owner_cursors_and_service_pid(self) -> None:
        mutations = (
            ("owner", lambda case: case.__setitem__("owner", "foreign-owner")),
            ("entry_a_id_wrong", lambda case: case.__setitem__("entry_a_id", 1)),
            ("entry_b_id_wrong", lambda case: case.__setitem__("entry_b_id", 3)),
            ("entry_a_revision_wrong", lambda case: case.__setitem__("entry_a_revision", 0)),
            ("entry_b_revision_wrong", lambda case: case.__setitem__("entry_b_revision", 0)),
            (
                "same_service_pid",
                lambda case: case.__setitem__("service_pid_after", case["service_pid_before"]),
            ),
            (
                "lookup_path",
                lambda case: case["lookup"].__setitem__("path", "/other/a"),
            ),
            (
                "lookup_item",
                lambda case: case["lookup"].__setitem__("item", "foreign-item"),
            ),
            ("lookup_missing_entry_id", lambda case: case["lookup"].pop("entry_id")),
            ("lookup_wrong_entry_id", lambda case: case["lookup"].__setitem__("entry_id", 1)),
            (
                "lookup_after_restart_changed",
                lambda case: case["lookup_after_restart"].__setitem__("item_revision", 2),
            ),
            (
                "feed_watermark_changed",
                lambda case: case["feed_resumed"].__setitem__("watermark", 3),
            ),
            (
                "feed_first_sequence",
                lambda case: case["feed_first"]["entries"][0].__setitem__("sequence", 2),
            ),
            ("feed_first_missing_entry_id", lambda case: case["feed_first"]["entries"][0].pop("entry_id")),
            ("feed_missing_kind", lambda case: case["feed_first"]["entries"][0].pop("kind")),
            ("feed_missing_item_revision", lambda case: case["feed_first"]["entries"][0].pop("item_revision")),
            ("feed_missing_old_path", lambda case: case["feed_first"]["entries"][0].pop("old_path")),
            ("feed_missing_replaced_entry_id", lambda case: case["feed_first"]["entries"][0].pop("replaced_entry_id")),
            ("feed_resume_wrong_entry_id", lambda case: case["feed_resumed"]["entries"][0].__setitem__("entry_id", 1)),
            ("feed_kind", lambda case: case["feed_first"]["entries"][0].__setitem__("kind", "deleted")),
            ("feed_item_revision", lambda case: case["feed_resumed"]["entries"][0].__setitem__("item_revision", 2)),
            ("feed_old_path", lambda case: case["feed_first"]["entries"][0].__setitem__("old_path", "/prior")),
            ("feed_replaced_entry_id", lambda case: case["feed_resumed"]["entries"][0].__setitem__("replaced_entry_id", 1)),
            (
                "feed_resume_path",
                lambda case: case["feed_resumed"]["entries"][0].__setitem__("path", "/wrong"),
            ),
            (
                "feed_cursor_owner",
                lambda case: case["feed_first"]["next"].__setitem__("owner", "foreign-owner"),
            ),
            (
                "feed_cursor_watermark",
                lambda case: case["feed_first"]["next"].__setitem__("watermark", 3),
            ),
            (
                "feed_cursor_sequence",
                lambda case: case["feed_first"]["next"].__setitem__("after_sequence", 2),
            ),
            (
                "feed_resume_not_terminal",
                lambda case: case["feed_resumed"].__setitem__("next", {}),
            ),
            (
                "snapshot_sequence_changed",
                lambda case: case["snapshot_resumed"].__setitem__("entry_sequence", 3),
            ),
            (
                "snapshot_content_changed",
                lambda case: case["snapshot_resumed"].__setitem__("content_sequence", 5),
            ),
            (
                "snapshot_first_path",
                lambda case: case["snapshot_first"]["entries"][0].__setitem__("path", "/wrong"),
            ),
            ("snapshot_missing_entry_id", lambda case: case["snapshot_first"]["entries"][0].pop("entry_id")),
            ("snapshot_missing_item_revision", lambda case: case["snapshot_first"]["entries"][0].pop("item_revision")),
            ("snapshot_resume_wrong_entry_id", lambda case: case["snapshot_resumed"]["entries"][0].__setitem__("entry_id", 1)),
            ("snapshot_item_revision", lambda case: case["snapshot_resumed"]["entries"][0].__setitem__("item_revision", 2)),
            (
                "snapshot_cursor_owner",
                lambda case: case["snapshot_first"]["next"].__setitem__("owner", "foreign-owner"),
            ),
            (
                "snapshot_cursor_path",
                lambda case: case["snapshot_first"]["next"].__setitem__("after_path", "/wrong"),
            ),
            (
                "snapshot_resume_not_terminal",
                lambda case: case["snapshot_resumed"].__setitem__("next", {}),
            ),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"]["file_entry_service_restart"])
                with self.assertRaisesRegex(
                    ValueError, "file_entry_service_restart must prove"
                ):
                    VALIDATOR.validate(value)

    def test_file_entry_mutation_receipts_require_atomic_durable_create_and_move(self) -> None:
        VALIDATOR.validate_file_entry_mutation_receipts(
            deepcopy(CASES["file_entry_mutation_receipts"]),
            CASES["file_entry_service_restart"],
        )
        mutations = (
            ("case_omitted", lambda value: value["cases"].pop("file_entry_mutation_receipts")),
            ("write_capability", lambda case: case.__setitem__("write_capability", "org.ozma.fs.read")),
            ("operation_grants", lambda case: case.__setitem__("allowed_operations", [46])),
            ("create_request_id", lambda case: case.__setitem__("create_request_id", "f" * 64)),
            ("create_body", lambda case: case["create_payload"].__setitem__("path", "/other")),
            ("cut_point", lambda case: case.__setitem__("cut_point", "after_receipt")),
            ("crash_partial_entry", lambda case: case["after_crash"].__setitem__("entry_count", 4)),
            ("crash_receipt_present", lambda case: case["after_crash"].__setitem__("receipt_count", 1)),
            ("move_cut_point", lambda case: case.__setitem__("move_cut_point", "after_receipt")),
            ("move_crash_config_missing", lambda case: case.pop("move_crash_config_sha256")),
            ("move_crash_partial_path", lambda case: case["after_move_crash"]["entry_rows"][-1].__setitem__(1, "/scm/mutation-moved")),
            ("move_crash_receipt_present", lambda case: case["after_move_crash"].__setitem__("receipt_count", 2)),
            ("move_old_path_missing", lambda case: case["old_path_after_move_crash"].__setitem__("path", "/wrong")),
            ("move_destination_present", lambda case: case.__setitem__("absent_move_destination_after_crash_error", "allowed")),
            ("move_crash_pid_reused", lambda case: case.__setitem__("service_pid_after_move_recovery", case["service_pid_at_move_cut"])),
            ("create_receipt_hash", lambda case: case["after_create"]["receipt_rows"][0].__setitem__(3, "f" * 64)),
            ("create_response_changed", lambda case: case["create_replay_after_restart"].__setitem__("entry_id", 9)),
            ("move_response_changed", lambda case: case["move_replay_after_restart"].__setitem__("path", "/other")),
            ("replay_mutated_state", lambda case: case["after_replay"].__setitem__("change_count", 6)),
            ("feed_missing_move", lambda case: case["feed_after_restart"]["entries"].pop()),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                if name == "case_omitted":
                    mutate(value)
                else:
                    mutate(value["cases"]["file_entry_mutation_receipts"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_file_entry_capacity_boundary_requires_signed_denials_and_full_state_stability(self) -> None:
        VALIDATOR.validate_file_entry_capacity_boundary(
            deepcopy(CASES["file_entry_capacity_boundary"])
        )
        mutations = (
            ("case_omitted", lambda value: value["cases"].pop("file_entry_capacity_boundary")),
            ("wrong_create_fault", lambda case: case["global_limit_phase"].__setitem__("create_fault", "allowed")),
            ("wrong_move_fault", lambda case: case["owner_limit_phase"].__setitem__("move_fault", "unavailable")),
            ("owner_limit_not_full", lambda case: case["owner_limit_phase"]["limits"].__setitem__("owner_entries", 2)),
            ("global_has_no_headroom", lambda case: case["owner_limit_phase"]["limits"].__setitem__("global_entries", 3)),
            ("partial_file_entry_rows", lambda case: case["global_limit_phase"]["state_after_denials"]["tables"]["file_entries"].__setitem__("rows_sha256", "f" * 64)),
            ("mutation_receipt_inserted", lambda case: case["owner_limit_phase"]["state_after_denials"]["tables"]["file_entry_mutation_receipts"].__setitem__("row_count", 3)),
            ("integrity_failure", lambda case: case["owner_limit_phase"]["state_after_restore"].__setitem__("integrity_check", "corrupt")),
            ("override_not_restored", lambda case: case.__setitem__("capacity_override_restored", False)),
            ("service_process_reused", lambda case: case["owner_limit_phase"].__setitem__("service_pid_after_restore", case["owner_limit_phase"]["service_pid_with_capacity"])),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                if name == "case_omitted":
                    mutate(value)
                else:
                    mutate(value["cases"]["file_entry_capacity_boundary"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_file_entry_cursor_authorization_requires_no_effect_denials_and_restart(self) -> None:
        mutations = (
            ("foreign_feed_allowed", lambda case: case["foreign_owner"].__setitem__("feed_error", "allowed")),
            ("foreign_rows_changed", lambda case: case["foreign_owner"]["rows_after"].__setitem__("changes", 3)),
            ("foreign_count_missing", lambda case: case["foreign_owner"]["rows_before"].pop("entries")),
            ("foreign_owner_cursor_mismatch", lambda case: case["foreign_owner"].__setitem__("cursor_owner", FILE_ENTRY_OWNER)),
            ("foreign_rows_changed_by_denial", lambda case: case["foreign_owner"]["foreign_rows_after"].__setitem__("changes", 3)),
            ("stale_snapshot_allowed", lambda case: case["stale"].__setitem__("snapshot_error", "allowed")),
            ("stale_rows_changed", lambda case: case["stale"]["rows_after"].__setitem__("entries", 4)),
            ("content_cursor_allowed", lambda case: case["content_revision_update"].__setitem__("snapshot_error", "allowed")),
            ("content_rows_changed", lambda case: case["content_revision_update"]["rows_after"].__setitem__("entries", 3)),
            ("content_path_changed", lambda case: case["content_revision_update"]["lookup_after"].__setitem__("path", "/scm/changed")),
            ("content_revision_not_advanced", lambda case: case["content_revision_update"]["snapshot_after"]["entries"][0].__setitem__("item_revision", 3)),
            ("content_sequence_not_advanced", lambda case: case["content_revision_update"]["snapshot_after"].__setitem__("content_sequence", 4)),
            ("content_old_revision_missing", lambda case: case["content_revision_update"].pop("old_item_revision")),
            ("committed_feed_missing", lambda case: case["content_revision_update"].pop("committed_feed")),
            ("committed_feed_crash_has_partial_write", lambda case: case["content_revision_update"]["committed_feed"]["after_crash"].__setitem__("entries", [{"sequence": 2, "item": "scm-entry-a", "revision": 5, "digest": "e" * 64, "bytes": 17}])),
            ("committed_feed_retry_missing_record", lambda case: case["content_revision_update"]["committed_feed"]["after_retry"].__setitem__("entries", [])),
            ("committed_feed_retry_wrong_revision", lambda case: case["content_revision_update"]["committed_feed"]["after_retry"]["entries"][0].__setitem__("revision", 4)),
            ("committed_feed_retry_wrong_digest", lambda case: case["content_revision_update"]["committed_feed"]["after_retry"]["entries"][0].__setitem__("digest", "f" * 64)),
            ("committed_feed_wrong_byte_count", lambda case: case["content_revision_update"]["committed_feed"]["after_retry"]["entries"][0].__setitem__("bytes", 18)),
            ("committed_feed_replay_changed", lambda case: case["content_revision_update"]["committed_feed"]["after_replay"]["entries"][0].__setitem__("digest", "f" * 64)),
            ("committed_feed_cursor_repeats_record", lambda case: case["content_revision_update"]["committed_feed"]["after_commit_cursor"]["entries"].append({"sequence": 2, "item": "scm-entry-a", "revision": 5, "digest": "e" * 64, "bytes": 17})),
            ("committed_feed_foreign_owner_leaks_item", lambda case: case["content_revision_update"]["committed_feed"]["foreign_owner_page"]["entries"].append({"sequence": 1, "item": "scm-entry-a", "revision": 5, "digest": "e" * 64, "bytes": 17})),
            ("committed_feed_unknown_field", lambda case: case["content_revision_update"]["committed_feed"].__setitem__("unexpected", True)),
            ("catalog_feed_allowed", lambda case: case["catalog_revocation"].__setitem__("feed_error", "allowed")),
            ("catalog_snapshot_allowed", lambda case: case["catalog_revocation"].__setitem__("snapshot_error", "allowed")),
            ("catalog_rows_changed", lambda case: case["catalog_revocation"]["rows_after"].__setitem__("changes", 4)),
            ("catalog_count_zero", lambda case: case["catalog_revocation"]["rows_before"].__setitem__("entries", 0)),
            ("catalog_hash_missing", lambda case: case["catalog_revocation"].pop("revoked_catalog_sha256")),
            ("entry_a_id_missing", lambda case: case.pop("entry_a_id")),
            ("entry_b_id_missing", lambda case: case.pop("entry_b_id")),
            ("entry_b_revision_missing", lambda case: case.pop("entry_b_revision")),
            ("entry_b_revision_mismatch", lambda case: case.__setitem__("entry_b_revision", 5)),
            ("entry_b_id_boolean", lambda case: case.__setitem__("entry_b_id", True)),
            ("same_service_pid", lambda case: case["catalog_revocation"].__setitem__("service_pid_without_read", 12)),
            ("restore_not_proven", lambda case: case["catalog_revocation"].__setitem__("restored_capability_requests_succeeded", False)),
            ("restored_feed_path", lambda case: case["catalog_revocation"]["restored_feed_entries"][0].__setitem__("path", "/wrong")),
            ("restored_snapshot_item", lambda case: case["catalog_revocation"]["restored_snapshot_entries"][0].__setitem__("item", "wrong-item")),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"]["file_entry_cursor_authorization"])
                with self.assertRaisesRegex(
                    ValueError, "file_entry_cursor_authorization must prove"
                ):
                    VALIDATOR.validate(value)

    def test_rejects_service_stop_without_confirmed_job_drain(self) -> None:
        value = report()
        value["cases"]["service_stop_workload_drain"]["job_empty"] = False
        with self.assertRaisesRegex(ValueError, "service_stop_workload_drain"):
            VALIDATOR.validate(value)

    def test_rejects_invalid_keeper_release_outbox_crash_evidence(self) -> None:
        mutations = (
            ("pending row absent", lambda case: case.__setitem__("release_pending_before_restart", 0)),
            ("release marker missing", lambda case: case.__setitem__("release_signal_marker", "")),
            ("release marker identity mismatch", lambda case: case.__setitem__("release_signal_marker", "workload-keeper-release:signaled:name_sha256=" + "f" * 64 + ":outbox=deleted")),
            ("release marker after ready", lambda case: case.__setitem__("release_before_listener_ready", False)),
            ("outbox remains", lambda case: case.__setitem__("release_pending_after_restart", 1)),
            ("replay incorrect", lambda case: case["exact_submit_replay"].__setitem__("replayed", False)),
            ("cut before drain", lambda case: case.__setitem__("job_empty_before_release_commit", False)),
            ("missing pre-release Job Object observation", lambda case: case.__setitem__("pre_release_job_empty_marker", "")),
            ("pending marker precedes drain", lambda case: case.__setitem__("pre_release_marker_precedes_pending", False)),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"]["keeper_release_outbox_crash"])
                with self.assertRaisesRegex(ValueError, "keeper_release_outbox_crash must prove"):
                    VALIDATOR.validate(value)

    def test_rejects_invalid_keeper_release_outbox_signaled_crash_evidence(self) -> None:
        mutations = (
            ("event not signaled before cut", lambda case: case.__setitem__("event_signaled_before_cut", False)),
            ("bad signaled marker", lambda case: case.__setitem__("signaled_cut_marker", "")),
            ("pending trace follows signal", lambda case: case.__setitem__("pending_marker_precedes_signaled_cut", False)),
            ("keeper exit not observed", lambda case: case.__setitem__("keeper_exited_before_abort", False)),
            ("unbounded or changed wait", lambda case: case.__setitem__("keeper_exit_wait_timeout_ms", 0)),
            ("missing durable outbox row", lambda case: case.__setitem__("release_pending_before_restart", 0)),
            ("event did not go missing", lambda case: case.__setitem__("missing_event_recovery_marker", case["missing_event_recovery_marker"].replace("event=missing", "event=present"))),
            ("late missing-event recovery", lambda case: case.__setitem__("missing_event_before_listener_ready", False)),
            ("outbox remains", lambda case: case.__setitem__("release_pending_after_restart", 1)),
            ("incorrect replay", lambda case: case["exact_submit_replay"].__setitem__("replayed", False)),
            ("replay relaunches", lambda case: case.__setitem__("exact_replay_did_not_relaunch", False)),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"]["keeper_release_outbox_signaled_crash"])
                with self.assertRaisesRegex(ValueError, "keeper_release_outbox_signaled_crash must prove"):
                    VALIDATOR.validate(value)

    def test_rejects_service_stop_without_owned_ace_readback_cleanup(self) -> None:
        value = report()
        value["cases"]["service_stop_workload_drain"]["baseline_acl_preserved"] = False
        with self.assertRaisesRegex(ValueError, "service_stop_workload_drain"):
            VALIDATOR.validate(value)

    def test_rejects_resource_limit_case_without_exact_native_readback(self) -> None:
        value = report()
        value["cases"]["workload_resource_limits"]["configured_readback_marker"] = (
            "job:resource-limits:ready"
        )
        with self.assertRaisesRegex(ValueError, "workload_resource_limits must prove"):
            VALIDATOR.validate(value)

    def test_rejects_resource_limit_case_without_enforced_cap_or_cleanup(self) -> None:
        for field, bad_value in (
            ("process_limit_exit_marker", "get:process-exit:code=0x00000000"),
            ("observed", "stopped"),
            ("failure", None),
            ("root_exited", False),
            ("descendant_created", True),
            ("stop_workload_revision", 1),
            ("restored_active_process_limit", 1),
        ):
            with self.subTest(field=field):
                value = report()
                value["cases"]["workload_resource_limits"][field] = bad_value
                with self.assertRaisesRegex(ValueError, "workload_resource_limits must prove"):
                    VALIDATOR.validate(value)

    def test_rejects_missing_ace_journal_reconciliation_marker(self) -> None:
        value = report()
        value["cases"]["ace_journal_crash_dacl_written"]["recovery_trace_markers"].remove(
            "startup:window-station:ace-journal=stale-object-absent"
        )
        with self.assertRaisesRegex(ValueError, "ACE journal crash case dacl_written"):
            VALIDATOR.validate(value)

    def test_rejects_ace_journal_crash_without_service_restart(self) -> None:
        value = report()
        value["cases"]["ace_journal_crash_pending_persisted"]["pid_after"] = 10
        with self.assertRaisesRegex(ValueError, "ACE journal crash case pending_persisted"):
            VALIDATOR.validate(value)

    def test_rejects_ace_journal_submit_before_pipe_readiness(self) -> None:
        value = report()
        value["cases"]["ace_journal_crash_dacl_written"]["pipe_ready_before_submit"] = False
        with self.assertRaisesRegex(ValueError, "ACE journal crash case dacl_written"):
            VALIDATOR.validate(value)

    def test_accepts_submit_nested_candidate_trace_prefix(self) -> None:
        value = report()
        probe = candidate_probe()
        restricted_sid = VALIDATOR.CANDIDATE_RESTRICTION_SIDS["nt-authority-restricted"]
        nested_lines = []
        for line in probe["raw_trace_lines"]:
            line = line.replace("builtin-users", "builtin-users-plus-restricted")
            if ":candidate-restricted-sids:entries=" in line:
                line = line.replace(
                    f",{VALIDATOR.CANDIDATE_RESTRICTION_SIDS['builtin-users']}:0x00000007",
                    f",{VALIDATOR.CANDIDATE_RESTRICTION_SIDS['builtin-users']}:0x00000007,{restricted_sid}:0x00000007",
                )
            nested_lines.append(f"submit:process:{line}")
        probe["raw_trace_lines"] = nested_lines
        value["cases"]["workload_submit_running"] = {
            "status": "passed",
            "candidate_sid_probe": probe,
        }
        VALIDATOR.validate(value)

    def test_rejects_missing_required_case(self) -> None:
        value = report()
        del value["cases"]["crash_recovery"]
        with self.assertRaisesRegex(ValueError, "missing required lifecycle cases"):
            VALIDATOR.validate(value)

        value = report()
        del value["cases"]["durable_receipts_after_hard_crash"]
        with self.assertRaisesRegex(ValueError, "missing required lifecycle cases"):
            VALIDATOR.validate(value)

    def test_hard_crash_requires_exact_app_receipt_replay_without_mutation(self) -> None:
        mutations = (
            ("settings request ID", ("settings", "request_id"), "f" * 64),
            ("settings revision", ("settings", "revision"), 2),
            ("settings readback", ("settings", "value_after_replay"), "red"),
            ("OzmaFS request ID", ("ozmafs", "request_id"), "d" * 64),
            ("OzmaFS revision", ("ozmafs", "revision"), 2),
            ("OzmaFS bytes", ("ozmafs", "bytes_after_replay"), [9]),
            ("log replay", ("logs", "replayed"), False),
            ("log sequence", ("logs", "sequence"), 2),
            ("log digest", ("logs", "digest"), "f" * 64),
            ("log head", ("logs", "head_after_replay"), 6),
            (
                "tail sequence",
                ("logs", "tail_after_replay", "latest_sequence"),
                6,
            ),
            (
                "dropped records",
                ("logs", "tail_after_replay", "dropped_records"),
                5,
            ),
            (
                "dropped bytes",
                ("logs", "tail_after_replay", "dropped_bytes"),
                17,
            ),
        )
        for name, path, invalid in mutations:
            with self.subTest(mutation=name):
                value = report()
                target = value["cases"]["durable_receipts_after_hard_crash"]
                for field in path[:-1]:
                    target = target[field]
                target[path[-1]] = invalid
                with self.assertRaisesRegex(
                    ValueError, "durable_receipts_after_hard_crash must prove"
                ):
                    VALIDATOR.validate(value)

    def test_hard_crash_receipt_report_shape_is_closed(self) -> None:
        mutations = (
            lambda case: case["settings"].pop("request_id"),
            lambda case: case["ozmafs"].pop("revision"),
            lambda case: case["logs"].pop("replayed"),
            lambda case: case["logs"].pop("tail_after_replay"),
            lambda case: case["settings"].__setitem__("extra", True),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                value = report()
                mutate(value["cases"]["durable_receipts_after_hard_crash"])
                with self.assertRaisesRegex(
                    ValueError, "durable_receipts_after_hard_crash must prove"
                ):
                    VALIDATOR.validate(value)

    def test_workload_stop_receipt_capacity_requires_reserved_stop_and_exact_replay(self) -> None:
        VALIDATOR.validate(report())
        valid_lost_observation = report()
        valid_lost_observation["cases"]["workload_stop_receipt_capacity"]["preserved_lifecycle_ping"]["record_after_crash"]["observed"] = "lost"
        valid_lost_observation["cases"]["workload_stop_receipt_capacity"]["preserved_lifecycle_ping"]["record_after_replay"]["observed"] = "lost"
        VALIDATOR.validate(valid_lost_observation)
        mutations = (
            ("missing_case", lambda c: c.pop("workload_stop_receipt_capacity")),
            ("capacity", lambda c: c.__setitem__("receipt_capacity", 4095)),
            ("scope", lambda c: c["seed_scope"].__setitem__("owner", "other-owner")),
            ("seed_operation", lambda c: c.__setitem__("seed_operation", "stop")),
            ("seed_not_validated", lambda c: c.__setitem__("seed_rows_validated", False)),
            ("wrong_seed_count", lambda c: c.__setitem__("seed_receipts_added", 1)),
            ("submit_count", lambda c: c.__setitem__("receipt_count_at_submit_capacity", 4095)),
            ("record_count_changed", lambda c: c.__setitem__("record_count_at_submit_capacity", 4)),
            ("ping_request", lambda c: c["preserved_lifecycle_ping"]["receipt"].__setitem__("request_id", "f" * 64)),
            ("ping_replay_request_id", lambda c: c["preserved_lifecycle_ping"].__setitem__("replay_request_id", "f" * 64)),
            ("ping_receipt_hash", lambda c: c["preserved_lifecycle_ping"]["receipt"].__setitem__("request_hash_sha256", "bad")),
            ("ping_record", lambda c: c["preserved_lifecycle_ping"]["record_after_crash"].__setitem__("desired", "running")),
            ("ping_observation", lambda c: c["preserved_lifecycle_ping"]["record_after_crash"].__setitem__("observed", "running")),
            ("ping_record_changed_after_replay", lambda c: c["preserved_lifecycle_ping"]["record_after_replay"].__setitem__("observed", "lost")),
            ("ping_replay", lambda c: c["preserved_lifecycle_ping"]["exact_replay"].__setitem__("replayed", False)),
            ("hard_crash_get", lambda c: c["hard_crash_submit_replay"]["get_after_restart"].__setitem__("observed", "running")),
            ("hard_crash_replay", lambda c: c["hard_crash_submit_replay"]["exact_replay"].__setitem__("replayed", False)),
            ("hard_crash_replay_request_id", lambda c: c["hard_crash_submit_replay"].__setitem__("replay_request_id", "f" * 64)),
            ("resume_launch", lambda c: c.__setitem__("resume_markers_after_replay", 3)),
            ("stop_id", lambda c: c.__setitem__("stop_request_id", "e" * 64)),
            ("stop_receipt", lambda c: c["stop_at_capacity"].__setitem__("store_revision", 7)),
            ("stop_count", lambda c: c.__setitem__("receipt_count_after_stop", 4096)),
            ("stop_replay", lambda c: c["stop_replay_after_restart"].__setitem__("replayed", False)),
            ("stopped_record", lambda c: c["record_after_stop"].__setitem__("observed", "stopped")),
            ("service_after_stop", lambda c: c.__setitem__("service_running_after_stop_replay", False)),
            ("overflow_fault", lambda c: c.__setitem__("overflow_fault", "denied")),
            ("overflow_record", lambda c: c.__setitem__("overflow_record_present", True)),
            ("overflow_receipt", lambda c: c.__setitem__("overflow_receipt_present", True)),
            ("overflow_count", lambda c: c.__setitem__("receipt_count_after_overflow", 4098)),
            ("cleanup_count", lambda c: c.__setitem__("receipt_seed_rows_removed_after_case", 1)),
            ("cleanup_prefix", lambda c: c.__setitem__("seed_receipt_prefix", "other-prefix-")),
            ("cleanup_receipts", lambda c: c.__setitem__("receipt_count_after_seed_cleanup", 4096)),
            ("cleanup_records", lambda c: c.__setitem__("record_count_after_seed_cleanup", 4)),
            ("extra_field", lambda c: c.__setitem__("extra", True)),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"] if name == "missing_case" else value["cases"]["workload_stop_receipt_capacity"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_workload_record_capacity_requires_non_mutating_denial_and_exact_cleanup(self) -> None:
        VALIDATOR.validate(report())
        mutations = (
            ("missing_case", lambda c: c.pop("workload_record_capacity")),
            ("capacity", lambda c: c.__setitem__("record_capacity", 4095)),
            ("scope", lambda c: c["seed_scope"].__setitem__("session", "other-session")),
            ("seed_prefix", lambda c: c.__setitem__("seed_prefix", "%")),
            ("seed_operation", lambda c: c.__setitem__("seed_operation", "active_record")),
            ("seed_count", lambda c: c.__setitem__("seed_rows_added", 1)),
            ("capacity_record_count", lambda c: c["capacity"].__setitem__("record_count", 4095)),
            ("capacity_meta_revision", lambda c: c["capacity"].__setitem__("store_revision", 7)),
            ("receipt_mutation", lambda c: c["capacity"].__setitem__("receipts_sha256", "4" * 64)),
            ("replay_mutation", lambda c: c["state_after_exact_replay"].__setitem__("records_sha256", "5" * 64)),
            ("denial_mutation", lambda c: c["state_after_denial"].__setitem__("receipt_count", 6)),
            ("cleanup_drift", lambda c: c["state_after_cleanup"].__setitem__("records_sha256", "6" * 64)),
            ("bad_integrity", lambda c: c["capacity"].__setitem__("integrity", "corrupt")),
            ("ping_request", lambda c: c["exact_replay"].__setitem__("request_id", "f" * 64)),
            ("ping_launch", lambda c: c["exact_replay"].__setitem__("did_not_launch", False)),
            ("ping_not_replayed", lambda c: c["exact_replay"]["response"].__setitem__("replayed", False)),
            ("ping_disposition", lambda c: c["exact_replay"]["response"].__setitem__("disposition", "denied")),
            ("ping_execution", lambda c: c["exact_replay"]["response"].__setitem__("execution", "running")),
            ("overflow_payload", lambda c: c["overflow"]["payload"].__setitem__("expected_store_revision", 7)),
            ("overflow_fault", lambda c: c["overflow"].__setitem__("fault", "denied")),
            ("overflow_record", lambda c: c["overflow"].__setitem__("record_present", True)),
            ("overflow_receipt", lambda c: c["overflow"].__setitem__("receipt_present", True)),
            ("service_stopped", lambda c: c.__setitem__("service_running_after_denial", False)),
            ("launch_marker_changed", lambda c: c.__setitem__("resume_markers_after_denial", 3)),
            ("extra_field", lambda c: c.__setitem__("extra", True)),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"] if name == "missing_case" else value["cases"]["workload_record_capacity"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_ozmafs_revision_capacity_requires_signed_quota_receipts_and_scoped_cleanup(self) -> None:
        VALIDATOR.validate(report())
        mutations = (
            ("missing_case", lambda c: c.pop("ozmafs_revision_capacity")),
            ("capacity", lambda c: c.__setitem__("revision_capacity", 8191)),
            ("scope", lambda c: c["seed_scope"].__setitem__("owner", "other-owner")),
            ("seed_operation", lambda c: c.__setitem__("seed_operation", "direct_sqlite_while_running")),
            ("seed_unchecked", lambda c: c.__setitem__("seed_rows_validated", False)),
            ("seed_prefix", lambda c: c.__setitem__("seed_prefix", "%")),
            ("integrity_seed", lambda c: c.__setitem__("integrity_after_seed", "corrupt")),
            ("owner_count", lambda c: c["capacity_state"].__setitem__("revision_count_owner", 8191)),
            ("global_count", lambda c: c["capacity_state"].__setitem__("revision_count_total", 8191)),
            ("max_revision", lambda c: c["capacity_state"].__setitem__("max_revision", 8191)),
            ("payload_bytes", lambda c: c["capacity_state"].__setitem__("payload_bytes_owner", 65519)),
            ("head_changed", lambda c: c["state_after_first"]["synthetic_item_head"].__setitem__("revision", 8191)),
            ("first_request_id", lambda c: c["first_request"].__setitem__("request_id", "f" * 64)),
            ("first_response", lambda c: c["first_request"]["initial_response"].__setitem__("revision", 8192)),
            ("first_replay", lambda c: c["first_request"]["replay_response"].__setitem__("outcome", "committed")),
            ("first_payload", lambda c: c["first_request"]["payload"].__setitem__("expected_revision", 8191)),
            ("distinct_request_id", lambda c: c["distinct_request"].__setitem__("request_id", "e" * 64)),
            ("distinct_response", lambda c: c["distinct_request"]["initial_response"].__setitem__("outcome", "conflict")),
            ("receipt_count", lambda c: c["state_after_distinct"].__setitem__("receipt_count_owner", 8)),
            ("original_changed", lambda c: c["state_after_first_replay"]["original_item_snapshot"].__setitem__("revision", 3)),
            ("cleanup_scope", lambda c: c["cleanup"].__setitem__("seed_scope_rows_only", False)),
            ("cleanup_rows", lambda c: c["cleanup"].__setitem__("revision_rows_removed", 1)),
            ("not_restored", lambda c: c["state_after_cleanup"].__setitem__("revision_count_total", 1)),
            ("original_after_cleanup", lambda c: c["original_item_snapshot_after_cleanup"].__setitem__("bytes_sha256", "f" * 64)),
            ("service_pid_reused", lambda c: c.__setitem__("service_pid_after_distinct_replay", c["service_pid_after_first_replay"])),
            ("extra_field", lambda c: c.__setitem__("extra", True)),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"] if name == "missing_case" else value["cases"]["ozmafs_revision_capacity"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_ozmafs_item_capacity_requires_signed_quota_replay_and_scoped_cleanup(self) -> None:
        VALIDATOR.validate(report())
        mutations = (
            ("missing_case", lambda c: c.pop("ozmafs_item_capacity")),
            ("capacity", lambda c: c.__setitem__("item_capacity", 2047)),
            ("scope", lambda c: c["seed_scope"].__setitem__("owner", "other-owner")),
            ("seed_operation", lambda c: c.__setitem__("seed_operation", "direct_sqlite_while_running")),
            ("seed_unchecked", lambda c: c.__setitem__("seed_rows_validated", False)),
            ("seed_count", lambda c: c["capacity_state"].__setitem__("seed_item_count", 2045)),
            ("global_item_count", lambda c: c["capacity_state"].__setitem__("item_count_total", 2047)),
            ("owner_item_count", lambda c: c["capacity_state"].__setitem__("item_count_owner", 2047)),
            ("foreign_owner_content", lambda c: c["state_after_overflow"].__setitem__("foreign_heads_sha256", "f" * 64)),
            ("revision_quota", lambda c: c["other_quota_headroom"].__setitem__("revision_count_total", 8192)),
            ("receipt_quota", lambda c: c["other_quota_headroom"].__setitem__("receipt_count_owner", 4096)),
            ("payload_quota", lambda c: c["other_quota_headroom"].__setitem__("stored_payload_bytes_total", 64 * 1024 * 1024)),
            ("database_quota", lambda c: c["other_quota_headroom"].__setitem__("database_bytes", 64 * 1024 * 1024)),
            ("seed_head", lambda c: c["capacity_state"]["seed_item_head"].__setitem__("digest_sha256", "f" * 64)),
            ("committed_request_id", lambda c: c["committed_request"].__setitem__("request_id", "f" * 64)),
            ("committed_payload", lambda c: c["committed_request"]["payload"].__setitem__("expected_revision", 1)),
            ("committed_replay", lambda c: c["committed_request"]["replay_response"].__setitem__("revision", 999)),
            ("overflow_request_id", lambda c: c["overflow_request"].__setitem__("request_id", "e" * 64)),
            ("overflow_outcome", lambda c: c["overflow_request"]["initial_response"].__setitem__("outcome", "committed")),
            ("overflow_receipt_delta", lambda c: c["state_after_overflow"].__setitem__("receipt_count_owner", 7)),
            ("overflow_item_created", lambda c: c["state_after_overflow"].__setitem__("overflow_item_present", True)),
            ("restart_replay_mutated", lambda c: c["state_after_overflow_replay"].__setitem__("revision_count_total", 2053)),
            ("cleanup_scope", lambda c: c["cleanup"].__setitem__("seed_scope_rows_only", False)),
            ("cleanup_items", lambda c: c["cleanup"].__setitem__("item_rows_removed", 1)),
            ("cleanup_receipt", lambda c: c["cleanup"].__setitem__("receipt_rows_removed", 0)),
            ("not_restored", lambda c: c["state_after_cleanup"].__setitem__("item_count_total", 2048)),
            ("integrity", lambda c: c.__setitem__("integrity_after_cleanup", "corrupt")),
            ("service_pid_reused", lambda c: c.__setitem__("service_pid_after_cleanup", c["service_pid_seeded"])),
            ("extra_field", lambda c: c.__setitem__("extra", True)),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"] if name == "missing_case" else value["cases"]["ozmafs_item_capacity"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_ozmafs_receipt_capacity_requires_nonterminal_denial_and_reclaim(self) -> None:
        VALIDATOR.validate(report())
        mutations = (
            ("missing_case", lambda c: c.pop("ozmafs_receipt_capacity")),
            ("capacity", lambda c: c.__setitem__("receipt_capacity", 4095)),
            ("scope", lambda c: c["seed_scope"].__setitem__("owner", "other-owner")),
            ("seed_count", lambda c: c.__setitem__("seed_receipts_added", 1)),
            ("forged_total_headroom", lambda c: c["other_quota_headroom"].__setitem__("stored_payload_bytes_total", c["other_quota_headroom"]["stored_payload_bytes_total"] + 1)),
            ("forged_owner_headroom", lambda c: c["other_quota_headroom"].__setitem__("stored_payload_bytes_owner", c["other_quota_headroom"]["stored_payload_bytes_owner"] + 1)),
            ("payload_state_over_cap", lambda c: c["capacity_state"].__setitem__("payload_bytes_total", 64 * 1024 * 1024)),
            ("receipt_payload_state_over_cap", lambda c: c["capacity_state"].__setitem__("receipt_payload_bytes_total", 64 * 1024 * 1024)),
            ("seed_unchecked", lambda c: c.__setitem__("seed_rows_validated", False)),
            ("global_capacity", lambda c: c["capacity_state"].__setitem__("receipt_count_total", 4095)),
            ("owner_capacity", lambda c: c["capacity_state"].__setitem__("receipt_count_owner", 4092)),
            ("receipt_persisted", lambda c: c["state_after_denial"].__setitem__("overflow_receipt_present", True)),
            ("item_created", lambda c: c["state_after_denial"].__setitem__("overflow_item_head", {"bad": True})),
            ("wrong_fault", lambda c: c["unseen_request"].__setitem__("fault_at_capacity", "quota_exceeded")),
            ("restart_retry_mutated", lambda c: c["state_after_full_restart_retry"].__setitem__("receipt_count_total", 4097)),
            ("reclaim_not_baseline", lambda c: c["state_after_capacity_reclaim"].__setitem__("receipt_count_total", 4096)),
            ("forged_receipt_set", lambda c: c["state_after_denial"].__setitem__("non_seed_receipts_sha256", "f" * 64)),
            ("unchanged_digest_after_commit", lambda c: c["state_after_reclaimed_commit"].__setitem__("non_seed_receipts_sha256", c["baseline_state"]["non_seed_receipts_sha256"])),
            ("unbound_head_digest", lambda c: c["baseline_state"]["known_item_head"].__setitem__("digest_sha256", "f" * 64)),
            ("no_post_reclaim_commit", lambda c: c["unseen_request"]["post_reclaim_response"].__setitem__("outcome", "resource_exhausted")),
            ("cleanup_seed_rows", lambda c: c["cleanup"].__setitem__("seed_receipts_removed", 1)),
            ("not_restored", lambda c: c["state_after_cleanup"].__setitem__("receipt_count_total", 4097)),
            ("integrity", lambda c: c.__setitem__("integrity_after_capacity_reclaim", "corrupt")),
            ("pid_reused", lambda c: c.__setitem__("service_pid_after_cleanup", c["service_pid_at_capacity"])),
            ("extra_field", lambda c: c.__setitem__("extra", True)),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"] if name == "missing_case" else value["cases"]["ozmafs_receipt_capacity"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_ozmafs_logical_byte_capacity_requires_signed_replay_and_exact_cleanup(self) -> None:
        VALIDATOR.validate(report())
        mutations = (
            ("missing_case", lambda c: c.pop("ozmafs_logical_byte_capacity")),
            ("wrong_vector", lambda c: c.__setitem__("vector_sha256", "f" * 64)),
            ("scope", lambda c: c["signed_scope"].__setitem__("owner", "other-owner")),
            ("baseline_item_not_isolated", lambda c: c["baseline_state"].__setitem__("item_head", {
                "revision": 9, "digest": "a" * 64, "payload_sha256": "b" * 64, "payload_bytes": 3,
            })),
            ("missing_test_limit", lambda c: c.__setitem__("test_config_matches_limit", False)),
            ("config_not_restored", lambda c: c.__setitem__("restored_config_sha256", "f" * 64)),
            ("wrong_limit", lambda c: c.__setitem__("logical_limit", c["logical_limit"] + 1)),
            ("commit_request", lambda c: c["commit_requests"][0]["payload"].__setitem__("expected_revision", 1)),
            ("exact_replay_response", lambda c: c["committed_replay"].__setitem__("revision", 3)),
            ("exact_replay_mutation", lambda c: c["state_after_committed_replay"].__setitem__("receipt_count", c["state_after_committed_replay"]["receipt_count"] + 1)),
            ("conflict_response", lambda c: c["conflict_request"]["response"]["outcome"]["conflict"].__setitem__("current_revision", 1)),
            ("conflict_mutated_head", lambda c: c["state_after_conflict"].__setitem__("head_rows_sha256", "f" * 64)),
            ("quota_response", lambda c: c["overflow_request"]["response"].__setitem__("outcome", "committed")),
            ("quota_state_revision_mutation", lambda c: c["state_after_quota_receipt"].__setitem__("revision_count", c["state_after_quota_receipt"]["revision_count"] + 1)),
            ("quota_replay", lambda c: c["quota_receipt_replay_after_restart"].__setitem__("request_id", "f" * 64)),
            ("post_restart_committed_replay", lambda c: c["committed_replay_after_restart"].__setitem__("outcome", "quota_exceeded")),
            ("cleanup", lambda c: c["cleanup_rows"].__setitem__("receipts_removed", 3)),
            ("not_restored", lambda c: c["state_after_cleanup"].__setitem__("receipt_count", 99)),
            ("bad_integrity", lambda c: c["state_after_replay"].__setitem__("integrity_check", "corrupt")),
            ("owner_charge_over_total", lambda c: c["state_at_exact_limit"].__setitem__("logical_charged_bytes_owner", c["state_at_exact_limit"]["logical_charged_bytes"] + 1)),
            ("pid_reused", lambda c: c.__setitem__("service_pid_after_cleanup", c["service_pid_at_limit"])),
            ("extra_field", lambda c: c.__setitem__("unexpected", True)),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"] if name == "missing_case" else value["cases"]["ozmafs_logical_byte_capacity"])
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_hard_crash_receipt_ids_match_the_original_puts(self) -> None:
        for case_name, receipt_name, field in (
            ("restart_and_durable_replay", "settings", "request_id"),
            ("pipe_settings_and_ozmafs_put", "ozmafs", "request_id"),
        ):
            with self.subTest(case=case_name):
                value = report()
                original = value["cases"][case_name]
                expected = (
                    original["settings_replay_request_id"]
                    if receipt_name == "settings"
                    else original["ozma_fs_put_request_id"]
                )
                value["cases"]["durable_receipts_after_hard_crash"][receipt_name][
                    field
                ] = "f" * 64 if expected != "f" * 64 else "d" * 64
                with self.assertRaisesRegex(
                    ValueError, "durable_receipts_after_hard_crash must prove"
                ):
                    VALIDATOR.validate(value)

    def test_hard_crash_receipts_must_match_original_put_ids(self) -> None:
        for case_name, field in (
            ("restart_and_durable_replay", "settings_replay_request_id"),
            ("pipe_settings_and_ozmafs_put", "ozma_fs_put_request_id"),
        ):
            with self.subTest(case=case_name):
                value = report()
                value["cases"][case_name][field] = "b" * 64
                if case_name == "restart_and_durable_replay":
                    cap = value["cases"][case_name]["settings_receipt_cap"]
                    cap["original_request_id"] = "b" * 64
                    cap["original_replay_request_id"] = "b" * 64
                with self.assertRaisesRegex(
                    ValueError, "durable_receipts_after_hard_crash must prove"
                ):
                    VALIDATOR.validate(value)

    def test_settings_restart_requires_distinct_id_stale_cas_conflict_and_no_effect(self) -> None:
        mutations = (
            ("settings_replay_request_id", "not-a-sha256"),
            ("settings_replay_revision", 2),
            ("settings_stale_cas_request_id", "not-a-sha256"),
            ("settings_stale_cas_request_id", "e" * 64),
            ("settings_stale_cas_conflict", False),
            ("settings_stale_cas_error", 'pipe operation settings_put failed: {"Err":"denied"}'),
            ("settings_value_after_stale_cas", "red"),
            ("settings_revision_after_stale_cas", 2),
        )
        for field, invalid in mutations:
            with self.subTest(field=field):
                value = report()
                value["cases"]["restart_and_durable_replay"][field] = invalid
                with self.assertRaisesRegex(ValueError, "settings restart case must prove"):
                    VALIDATOR.validate(value)

    def test_settings_receipt_cap_requires_replay_typed_denial_and_unchanged_state(self) -> None:
        mutations = (
            ("receipt_count_before", 0),
            ("receipt_count_at_capacity", 4095),
            ("receipt_count_after_rejected_put", 4095),
            ("receipt_count_added", 4093),
            ("original_replay_exact", False),
            ("original_replay_request_id", "c" * 64),
            ("overflow_request_id", "e" * 64),
            ("overflow_error", 'pipe operation settings_put failed: {"Err":"conflict"}'),
            ("setting_revision_after_rejected_put", 2),
            ("setting_value_after_rejected_put", "red"),
            ("original_receipt_present", False),
            ("overflow_receipt_present", True),
            ("pid_after_restart", 10),
            ("pid_after_requests", 12),
            ("service_running_after_requests", False),
        )
        for field, invalid in mutations:
            with self.subTest(field=field):
                value = report()
                value["cases"]["restart_and_durable_replay"]["settings_receipt_cap"][
                    field
                ] = invalid
                with self.assertRaisesRegex(ValueError, "settings receipt-cap case must prove"):
                    VALIDATOR.validate(value)

    def test_settings_receipt_cap_rejects_missing_or_extra_evidence(self) -> None:
        for field in ("overflow_error", "original_replay_exact"):
            with self.subTest(missing=field):
                value = report()
                del value["cases"]["restart_and_durable_replay"]["settings_receipt_cap"][field]
                with self.assertRaisesRegex(ValueError, "settings receipt-cap case must include"):
                    VALIDATOR.validate(value)
        value = report()
        value["cases"]["restart_and_durable_replay"]["settings_receipt_cap"]["extra"] = True
        with self.assertRaisesRegex(ValueError, "settings receipt-cap case must include"):
            VALIDATOR.validate(value)

    def test_rejects_malformed_case_status(self) -> None:
        value = report()
        value["cases"]["remove"] = "complete"
        with self.assertRaisesRegex(ValueError, "case remove must be passed"):
            VALIDATOR.validate(value)

    def test_rejects_deferred_required_lifecycle_case(self) -> None:
        for case in (
            "install",
            "start_and_running",
            "pipe_settings_and_ozmafs_put",
            "stale_peer_authorization",
            "restart_and_durable_replay",
            "workload_overlap_lifecycle",
            "crash_recovery",
            "ace_journal_crash_recovery",
            "stop",
            "remove",
            "cleanup",
        ):
            with self.subTest(case=case):
                value = report()
                value["cases"][case] = "deferred: unavailable"
                with self.assertRaisesRegex(ValueError, f"case {case} must be passed"):
                    VALIDATOR.validate(value)

    def test_setup_cases_may_be_exercised(self) -> None:
        value = report()
        value["cases"]["fixture_and_signed_catalog"] = "exercised"
        value["cases"]["service_account_acl_setup"]["status"] = "exercised"
        VALIDATOR.validate(value)

    def test_service_acl_setup_requires_trusted_launch_root_readback(self) -> None:
        mutations = (
            ("missing_root", lambda root: root.pop("trusted_launch_root")),
            ("missing_owner_sid", lambda root: root["trusted_launch_root"].pop("owner_sid")),
            (
                "wrong_owner_sid",
                lambda root: root["trusted_launch_root"].__setitem__("owner_sid", "S-1-5-32-544"),
            ),
            (
                "missing_dacl_protection",
                lambda root: root["trusted_launch_root"].pop("dacl_protected"),
            ),
            (
                "unprotected_dacl",
                lambda root: root["trusted_launch_root"].__setitem__("dacl_protected", False),
            ),
            (
                "missing_service_sid",
                lambda root: root["trusted_launch_root"].pop("service_sid"),
            ),
            (
                "mismatched_service_sid",
                lambda root: root["trusted_launch_root"].__setitem__("service_sid", "S-1-5-80-1-2-3-4-5"),
            ),
            (
                "invalid_case_service_sid",
                lambda root: root.__setitem__("service_sid", "not-a-sid"),
            ),
            (
                "missing_case_service_sid",
                lambda root: root.pop("service_sid"),
            ),
            (
                "missing_service_read_execute",
                lambda root: root["trusted_launch_root"].pop("service_read_execute"),
            ),
            (
                "service_read_execute_denied",
                lambda root: root["trusted_launch_root"].__setitem__("service_read_execute", False),
            ),
            (
                "missing_workload_sid",
                lambda root: root["trusted_launch_root"].pop("workload_sid"),
            ),
            (
                "invalid_workload_sid",
                lambda root: root["trusted_launch_root"].__setitem__("workload_sid", "not-a-sid"),
            ),
            (
                "wrong_valid_workload_sid",
                lambda root: root["trusted_launch_root"].__setitem__("workload_sid", "S-1-5-18"),
            ),
            (
                "missing_workload_traverse_read_attributes",
                lambda root: root["trusted_launch_root"].pop("workload_traverse_read_attributes"),
            ),
            (
                "workload_traverse_read_attributes_denied",
                lambda root: root["trusted_launch_root"].__setitem__(
                    "workload_traverse_read_attributes", False
                ),
            ),
        )
        for name, mutate in mutations:
            with self.subTest(mutation=name):
                value = report()
                mutate(value["cases"]["service_account_acl_setup"])
                with self.assertRaisesRegex(
                    ValueError, "service_account_acl_setup must prove"
                ):
                    VALIDATOR.validate(value)

    def test_stale_peer_service_denial_requires_empty_provider_effects(self) -> None:
        value = report()
        value["cases"]["stale_peer_authorization"]["settings_effects_after_denial"] = {
            "revision": 1,
            "receipt_present": True,
        }
        with self.assertRaisesRegex(ValueError, "stale_peer_authorization must prove"):
            VALIDATOR.validate(value)

    def test_stale_peer_service_denial_requires_validly_signed_stale_binding(self) -> None:
        value = report()
        stale_case = value["cases"]["stale_peer_authorization"]
        stale_case["signature_verified_by_service_start"] = False
        stale_case["bound_process_created_filetime"] = 100
        with self.assertRaisesRegex(ValueError, "stale_peer_authorization must prove"):
            VALIDATOR.validate(value)

    def test_stale_peer_service_denial_requires_service_to_remain_running(self) -> None:
        value = report()
        value["cases"]["stale_peer_authorization"]["service_running_after_denial"] = False
        with self.assertRaisesRegex(ValueError, "stale_peer_authorization must prove"):
            VALIDATOR.validate(value)

    def test_stale_peer_denial_requires_global_ozmafs_revisions_unchanged(self) -> None:
        value = report()
        value["cases"]["stale_peer_authorization"]["ozmafs_global_revisions_after_denial"]["count"] += 1
        with self.assertRaisesRegex(ValueError, "stale_peer_authorization must prove"):
            VALIDATOR.validate(value)

    def test_stale_peer_authorized_retry_requires_one_global_ozmafs_revision(self) -> None:
        value = report()
        value["cases"]["stale_peer_authorization"]["ozmafs_global_revisions_after_authorized_retry"]["count"] += 1
        with self.assertRaisesRegex(ValueError, "stale_peer_authorization must prove"):
            VALIDATOR.validate(value)

    def test_crash_recovery_requires_a_live_root_and_descendant(self) -> None:
        value = report()
        value["cases"]["crash_recovery"]["descendant_alive_after_service_termination"] = False
        with self.assertRaisesRegex(ValueError, "crash_recovery must prove"):
            VALIDATOR.validate(value)

    def test_crash_recovery_requires_both_processes_to_exit_after_startup_drain(self) -> None:
        for field in ("root_exited_after_recovery", "descendant_exited_after_recovery"):
            with self.subTest(field=field):
                value = report()
                value["cases"]["crash_recovery"][field] = False
                with self.assertRaisesRegex(ValueError, "crash_recovery must prove"):
                    VALIDATOR.validate(value)

    def test_crash_recovery_requires_root_to_survive_service_termination(self) -> None:
        value = report()
        value["cases"]["crash_recovery"]["root_alive_after_service_termination"] = False
        with self.assertRaisesRegex(ValueError, "crash_recovery must prove"):
            VALIDATOR.validate(value)

    def test_crash_recovery_requires_job_drain_before_ace_pruning(self) -> None:
        value = report()
        value["cases"]["crash_recovery"]["startup_trace"].reverse()
        with self.assertRaisesRegex(ValueError, "correlated and drained before ACE pruning"):
            VALIDATOR.validate(value)

    def test_crash_recovery_correlates_exact_named_job_identity(self) -> None:
        value = report()
        value["cases"]["crash_recovery"]["startup_trace"][0] = (
            "startup:workload-job:recovered:name=Global\\Ozma-Other-Job:"
            "active_processes_before=2:terminated=true:active_processes_after=0"
        )
        with self.assertRaisesRegex(ValueError, "correlated and drained before ACE pruning"):
            VALIDATOR.validate(value)

    def test_crash_recovery_requires_live_job_members_to_be_terminated(self) -> None:
        for fields in (
            "object=missing:active_processes_before=2:terminated=true:active_processes_after=0",
            "active_processes_before=0:terminated=false:active_processes_after=0",
            "active_processes_before=1:terminated=true:active_processes_after=0",
            "active_processes_before=2:terminated=false:active_processes_after=0",
        ):
            with self.subTest(fields=fields):
                value = report()
                value["cases"]["crash_recovery"]["startup_trace"][0] = (
                    f"startup:workload-job:recovered:name={JOB_NAME}:{fields}"
                )
                with self.assertRaisesRegex(
                    ValueError, "correlated and drained before ACE pruning"
                ):
                    VALIDATOR.validate(value)

    def test_crash_recovery_requires_workload_token_job_access_denial(self) -> None:
        value = report()
        value["cases"]["crash_recovery"]["workload_job_access_denied_marker"] = (
            f"submit:process:job:restricted-token-open:allowed:name={JOB_NAME}:win32=0"
        )
        with self.assertRaisesRegex(ValueError, "crash_recovery must prove"):
            VALIDATOR.validate(value)

    def test_crash_recovery_requires_durable_identity_before_resume(self) -> None:
        value = report()
        value["cases"]["crash_recovery"]["persisted_job_identity_marker"] = (
            f"submit:job-identity:pending:name={JOB_NAME}"
        )
        with self.assertRaisesRegex(ValueError, "crash_recovery must prove"):
            VALIDATOR.validate(value)

    def test_window_object_cleanup_requires_both_names_to_be_absent(self) -> None:
        value = report()
        value["cases"]["window_object_lifecycle"]["normal_stop"]["desktop_absent"] = False
        with self.assertRaisesRegex(ValueError, "window_object_lifecycle must prove"):
            VALIDATOR.validate(value)

    def test_window_object_cleanup_requires_expected_workload_identity(self) -> None:
        value = report()
        value["cases"]["window_object_lifecycle"]["normal_stop"]["stopped_workload"] = "other"
        with self.assertRaisesRegex(ValueError, "window_object_lifecycle must prove"):
            VALIDATOR.validate(value)

    def test_private_window_object_case_is_optional_for_shared_station_runs(self) -> None:
        value = report()
        del value["cases"]["window_object_lifecycle"]
        VALIDATOR.validate(value)

    def test_non_setup_cases_may_not_be_exercised(self) -> None:
        value = report()
        value["cases"]["install"] = "exercised"
        with self.assertRaisesRegex(ValueError, "case install must be passed"):
            VALIDATOR.validate(value)

    def test_rejects_missing_or_malformed_provenance_hash(self) -> None:
        value = report()
        value["catalog_sha256"] = "bad"
        with self.assertRaisesRegex(ValueError, "catalog_sha256"):
            VALIDATOR.validate(value)

    def test_rejects_qualification_claim(self) -> None:
        value = report()
        value["qualified"] = True
        with self.assertRaisesRegex(ValueError, "must remain unqualified"):
            VALIDATOR.validate(value)

    def test_rejects_missing_cleanup(self) -> None:
        value = report()
        value["cleanup"] = "failed"
        with self.assertRaisesRegex(ValueError, "cleanup did not pass"):
            VALIDATOR.validate(value)

    def test_failure_stage_is_required_for_failed_reports(self) -> None:
        value = report()
        value["failure"] = "StartServiceW failed"
        del value["failure_stage"]
        with self.assertRaisesRegex(ValueError, "failure_stage"):
            VALIDATOR.validate(value)
        value["failure_stage"] = "settings_receipt_capacity_restart"
        VALIDATOR.validate(value)

    def test_schema_v1_failure_artifact_remains_readable_without_failure_stage(self) -> None:
        value = report()
        value["schema_version"] = 1
        value["failure"] = "service stop timed out"
        del value["failure_stage"]
        VALIDATOR.validate(value)

    def test_schema_v2_requires_failure_stage_field_even_on_success(self) -> None:
        value = report()
        del value["failure_stage"]
        with self.assertRaisesRegex(ValueError, "schema v2 report must include failure_stage"):
            VALIDATOR.validate(value)

    def test_successful_report_cannot_claim_a_failure_stage(self) -> None:
        value = report()
        value["failure_stage"] = "cleanup"
        with self.assertRaisesRegex(ValueError, "failure_stage must be null"):
            VALIDATOR.validate(value)

    def test_accepts_retained_candidate_probe(self) -> None:
        value = report()
        value["cases"]["workload_submit_running"] = {
            "status": "passed",
            "candidate_sid_probe": candidate_probe(),
        }
        VALIDATOR.validate(value)

    def test_sidecar_acl_case_requires_native_denials_and_unchanged_sentinel(self) -> None:
        for field in (
            "restricted_workload_create_denied",
            "restricted_workload_rename_denied",
            "source_unchanged",
            "destination_absent",
        ):
            with self.subTest(field=field):
                value = report()
                value["cases"]["sqlite_sidecar_path_acl"][field] = False
                with self.assertRaisesRegex(ValueError, "sqlite_sidecar_path_acl must prove"):
                    VALIDATOR.validate(value)

    def test_sidecar_acl_case_rejects_paths_outside_fixture_state(self) -> None:
        value = report()
        value["cases"]["sqlite_sidecar_path_acl"]["rename_source"] = (
            r"C:\Program Files\OzmaScmFixture-123\launch\sentinel"
        )
        with self.assertRaisesRegex(ValueError, "escaped the fixture state directory"):
            VALIDATOR.validate(value)

    def test_sidecar_acl_case_requires_access_denied_and_stable_observations(self) -> None:
        value = report()
        value["cases"]["sqlite_sidecar_path_acl"]["expected_denial"] = "ERROR_PATH_NOT_FOUND"
        with self.assertRaisesRegex(ValueError, "must retain the Windows access-denied result"):
            VALIDATOR.validate(value)
        value = report()
        value["cases"]["sqlite_sidecar_path_acl"]["stable_running_observations"] = 4
        with self.assertRaisesRegex(ValueError, "five stable workload observations"):
            VALIDATOR.validate(value)

    def test_passed_workload_requires_candidate_probe(self) -> None:
        value = report()
        value["cases"]["workload_submit_running"] = {"status": "passed"}
        with self.assertRaisesRegex(ValueError, "must retain candidate_sid_probe"):
            VALIDATOR.validate(value)

    def test_failed_workload_can_retain_probe_but_remains_unaccepted(self) -> None:
        value = report()
        value["cases"]["workload_submit_running"] = {
            "status": "exercised",
            "candidate_sid_probe": candidate_probe(),
        }
        with self.assertRaisesRegex(ValueError, "case workload_submit_running must be passed"):
            VALIDATOR.validate(value)

    def test_candidate_probe_requires_private_sid_membership(self) -> None:
        value = report()
        probe = candidate_probe()
        probe["raw_trace_lines"][0] = probe["raw_trace_lines"][0].replace(
            "01044f5a4d41000101000000020000000300000004000000:", ""
        )
        value["cases"]["workload_submit_running"] = {
            "status": "passed",
            "candidate_sid_probe": probe,
        }
        with self.assertRaisesRegex(ValueError, "candidate token summary"):
            VALIDATOR.validate(value)

    def test_candidate_probe_requires_enabled_restriction_sid_attributes(self) -> None:
        value = report()
        probe = candidate_probe()
        probe["raw_trace_lines"][0] = probe["raw_trace_lines"][0].replace(
            ":0x00000007", ":0x00000000", 1
        )
        value["cases"]["workload_submit_running"] = {
            "status": "passed",
            "candidate_sid_probe": probe,
        }
        with self.assertRaisesRegex(ValueError, "not enabled in TokenRestrictedSids"):
            VALIDATOR.validate(value)

    def test_candidate_probe_requires_dll_access_outputs(self) -> None:
        value = report()
        probe = candidate_probe()
        probe["raw_trace_lines"] = [
            line for line in probe["raw_trace_lines"] if "kernelbase.dll" not in line
        ]
        value["cases"]["workload_submit_running"] = {
            "status": "passed",
            "candidate_sid_probe": probe,
        }
        with self.assertRaisesRegex(ValueError, "actual ACL result for kernelbase.dll"):
            VALIDATOR.validate(value)

    def test_candidate_probe_requires_all_boundary_check_classes(self) -> None:
        mutations = {
            "token summary": lambda lines: lines.__setitem__(
                slice(None),
                [line for line in lines if "candidate-restricted-sids" not in line],
            ),
            "launch image": lambda lines: lines.__setitem__(
                slice(None), [line for line in lines if ":launch-image:" not in line]
            ),
            "journal parent": lambda lines: lines.__setitem__(
                slice(None), [line for line in lines if ":workload-journal-parent:" not in line]
            ),
            "pipe": lambda lines: lines.__setitem__(
                slice(None), [line for line in lines if ":pipe:" not in line]
            ),
            "SCM write owner": lambda lines: lines.__setitem__(
                slice(None), [line for line in lines if ":scm:write-owner=" not in line]
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                value = report()
                probe = candidate_probe()
                mutate(probe["raw_trace_lines"])
                value["cases"]["workload_submit_running"] = {
                    "status": "passed",
                    "candidate_sid_probe": probe,
                }
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_log_case_requires_sqlite_restart_receipt_recovery(self) -> None:
        value = report()
        value["cases"]["pipe_windows_logs"]["restart_replay"]["replayed"] = False
        with self.assertRaisesRegex(ValueError, "SQLite receipt recovery"):
            VALIDATOR.validate(value)

    def test_log_case_requires_service_startup_schema_migration_and_replay(self) -> None:
        mutations = (
            ("schema_after_startup", 1),
            ("sequenced_table_absent_before_start", False),
            ("legacy_receipts_after_migration", 0),
            ("sequenced_receipts_after_migration", 1),
            ("request_id", "not-a-request-id"),
            ("service_pid_after", 11),
        )
        for field, invalid in mutations:
            with self.subTest(field=field):
                value = report()
                value["cases"]["pipe_windows_logs"]["schema_migration"][field] = invalid
                with self.assertRaisesRegex(
                    ValueError, "schema_migration must prove service-startup migration"
                ):
                    VALIDATOR.validate(value)
        value = report()
        value["cases"]["pipe_windows_logs"]["schema_migration"]["replay"][
            "replayed"
        ] = False
        with self.assertRaisesRegex(
            ValueError, "schema_migration must prove service-startup migration"
        ):
            VALIDATOR.validate(value)

    def test_log_case_requires_sequenced_append_replay_and_head(self) -> None:
        mutations = (
            ("sequenced_head_before_append", {"latest_sequence": 2}),
            ("sequenced_append", {"sequence": 3, "digest": HASH, "replayed": False}),
            ("sequenced_restart_replay", {"sequence": 4, "digest": HASH, "replayed": True}),
            ("sequenced_head_after_restart", {"latest_sequence": 3}),
            ("stale_sequence_error", "resource_exhausted"),
        )
        for field, invalid in mutations:
            with self.subTest(field=field):
                value = report()
                value["cases"]["pipe_windows_logs"][field] = invalid
                with self.assertRaisesRegex(ValueError, "SQLite receipt recovery"):
                    VALIDATOR.validate(value)

    def test_log_case_requires_drop_counts_and_export_digest(self) -> None:
        for field, invalid in (
            ("dropped_bytes", 0),
            ("export_sha256", "not-a-digest"),
            ("quota_errors", {"record_size": "denied"}),
        ):
            with self.subTest(field=field):
                value = report()
                value["cases"]["pipe_windows_logs"][field] = invalid
                with self.assertRaisesRegex(ValueError, "native record/byte/rate quotas"):
                    VALIDATOR.validate(value)

    def test_log_case_requires_legacy_receipt_cap_transition(self) -> None:
        mutations = (
            ("legacy_append_operation", 19),
            ("head_operation", 44),
            ("sequenced_append_operation", 45),
            ("legacy_receipts_at_cap", 4095),
            ("legacy_append_error", "conflict"),
            ("service_running_after_operations", False),
            ("rate_window_expired_by_fixture_reset_while_stopped", False),
            ("sequenced_receipts_after_restart", 0),
            ("service_pid_after_replay_restart", 11),
        )
        for field, invalid in mutations:
            with self.subTest(field=field):
                value = report()
                value["cases"]["pipe_windows_logs"]["legacy_receipt_cap_transition"][
                    field
                ] = invalid
                with self.assertRaisesRegex(
                    ValueError, "legacy_receipt_cap_transition must prove"
                ):
                    VALIDATOR.validate(value)

    def test_log_case_rejects_export_content_not_bound_by_digest(self) -> None:
        value = report()
        value["cases"]["pipe_windows_logs"]["export_ndjson"] = LOG_NDJSON.replace(
            "[111,107,49]", "[9]", 1
        )
        with self.assertRaisesRegex(ValueError, "native record/byte/rate quotas"):
            VALIDATOR.validate(value)

    def test_candidate_probe_accepts_scm_connect_denial_with_blocked_service_rights(self) -> None:
        value = report()
        value["cases"]["workload_submit_running"] = {
            "status": "passed",
            "candidate_sid_probe": candidate_probe_scm_connect_denied(),
        }
        VALIDATOR.validate(value)

    def test_candidate_probe_rejects_incomplete_scm_connect_denial(self) -> None:
        value = report()
        probe = candidate_probe_scm_connect_denied()
        probe["raw_trace_lines"] = [
            line.replace("actual=blocked-manager-denial,met=true", "actual=blocked-manager-denial,met=false")
            if ":scm:write-owner=" in line
            else line
            for line in probe["raw_trace_lines"]
        ]
        value["cases"]["workload_submit_running"] = {
            "status": "passed",
            "candidate_sid_probe": probe,
        }
        with self.assertRaisesRegex(ValueError, "denied directly or blocked by denied SCM CONNECT"):
            VALIDATOR.validate(value)

    def test_candidate_probe_rejects_pipe_absolute_error(self) -> None:
        value = report()
        probe = candidate_probe()
        probe["raw_trace_lines"] = [
            line.replace(
                ":pipe:service=OzmaScm123:sddl-sha256=" + "a" * 64,
                ":pipe:service=OzmaScm123:absolute-error=Denied",
            )
            if ":pipe:" in line
            else line
            for line in probe["raw_trace_lines"]
        ]
        value["cases"]["workload_submit_running"] = {
            "status": "passed",
            "candidate_sid_probe": probe,
        }
        with self.assertRaisesRegex(ValueError, "configured pipe must report"):
            VALIDATOR.validate(value)

    def test_candidate_probe_rejects_window_station_or_desktop_denial(self) -> None:
        for object_name in ("window-station", "desktop"):
            with self.subTest(object_name=object_name):
                value = report()
                probe = candidate_probe()
                probe["raw_trace_lines"] = [
                    line.replace(
                        "actual=allowed,api=true,allowed=true",
                        "actual=denied,api=true,allowed=false",
                    )
                    if f":builtin-users:{object_name}=" in line
                    else line
                    for line in probe["raw_trace_lines"]
                ]
                value["cases"]["workload_submit_running"] = {
                    "status": "passed",
                    "candidate_sid_probe": probe,
                }
                with self.assertRaisesRegex(ValueError, f"must pass {object_name} access"):
                    VALIDATOR.validate(value)

    def test_candidate_probe_rejects_child_that_does_not_remain_alive(self) -> None:
        value = report()
        probe = candidate_probe()
        probe["raw_trace_lines"] = [
            line.replace("actual=alive", "actual=exited")
            if ":builtin-users:launch=" in line
            else line
            for line in probe["raw_trace_lines"]
        ]
        value["cases"]["workload_submit_running"] = {
            "status": "passed",
            "candidate_sid_probe": probe,
        }
        with self.assertRaisesRegex(ValueError, "must launch, stay alive, and be reaped"):
            VALIDATOR.validate(value)

    def test_candidate_probe_rejects_unexpected_allow_on_each_boundary_class(self) -> None:
        mutations = {
            "ntdll.dll": lambda line: line.replace("allowed=true", "allowed=false"),
            "launch image access bit": lambda line: line.replace(
                "execute=(expected=allow,api=true,allowed=true",
                "execute=(expected=allow,api=true,allowed=false",
            ),
            "journal file": lambda line: line.replace("expectations-met=true", "expectations-met=false"),
            "pipe read": lambda line: line.replace("read=(expected=denied,api=true,allowed=false", "read=(expected=denied,api=true,allowed=true"),
            "SCM stop": lambda line: line.replace("actual=access-denied", "actual=allowed"),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                value = report()
                probe = candidate_probe()
                for index, line in enumerate(probe["raw_trace_lines"]):
                    target = {
                        "ntdll.dll": "ntdll.dll",
                        "launch image access bit": ":launch-image:",
                        "journal file": ":workload-journal-file:",
                        "pipe read": ":pipe:",
                        "SCM stop": ":scm:stop=",
                    }[name]
                    if target in line:
                        probe["raw_trace_lines"][index] = mutate(line)
                        break
                value["cases"]["workload_submit_running"] = {
                    "status": "passed",
                    "candidate_sid_probe": probe,
                }
                with self.assertRaises(ValueError):
                    VALIDATOR.validate(value)

    def test_failed_workload_keeps_partial_probe_without_full_boundary_matrix(self) -> None:
        value = report()
        value["cases"]["workload_submit_running"] = {
            "status": "exercised",
            "candidate_sid_probe": {
                "raw_trace_lines": ["submit:process:creation-started"],
                "boundary_checks": "diagnostic-only-unqualified",
            },
        }
        with self.assertRaisesRegex(ValueError, "case workload_submit_running must be passed"):
            VALIDATOR.validate(value)

    def test_candidate_probe_rejects_out_of_root_path(self) -> None:
        value = report()
        probe = candidate_probe()
        for index, line in enumerate(probe["raw_trace_lines"]):
            if ":launch-image:" in line:
                probe["raw_trace_lines"][index] = line.replace(
                    r"C:\Program Files\OzmaScmFixture-123\launch\workload-fixture.exe",
                    r"C:\OtherRoot\workload-fixture.exe",
                )
                break
        value["cases"]["workload_submit_running"] = {
            "status": "passed",
            "candidate_sid_probe": probe,
        }
        with self.assertRaisesRegex(ValueError, "outside its required fixture root"):
            VALIDATOR.validate(value)


if __name__ == "__main__":
    unittest.main()
