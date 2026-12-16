#!/usr/bin/env python3
"""Validate retained evidence from the opt-in native SCM lifecycle test."""

from __future__ import annotations

import json
import hashlib
import importlib.util
import re
import sys
from pathlib import Path, PureWindowsPath
from typing import Any


REQUIRED_CASES = {
    "fixture_and_signed_catalog",
    "dashboard_service_session",
    "status_read_authorization",
    "status_read_unavailable_source",
    "dashboard_service_restart_replay",
    "install",
    "service_account_acl_setup",
    "start_and_running",
    "pipe_settings_and_ozmafs_put",
    "file_entry_service_restart",
    "file_entry_mutation_receipts",
    "file_entry_capacity_boundary",
    "ozmafs_item_create_interrupted_write_recovery",
    "file_entry_interrupted_write_recovery",
    "file_entry_cursor_authorization",
    "stale_peer_authorization",
    "pipe_windows_logs",
    "workload_submit_running",
    "sqlite_sidecar_path_acl",
    "workload_resource_limits",
    "keeper_release_outbox_crash",
    "keeper_release_outbox_signaled_crash",
    "workload_overlap_lifecycle",
    "workload_active_admission_capacity",
    "workload_recovery_lost_stop",
    "restart_and_durable_replay",
    "crash_recovery",
    "workload_stop_receipt_capacity",
    "workload_record_capacity",
    "ozmafs_revision_capacity",
    "ozmafs_item_capacity",
    "ozmafs_receipt_capacity",
    "ozmafs_logical_byte_capacity",
    "durable_receipts_after_hard_crash",
    "ace_journal_crash_recovery",
    "service_stop_workload_drain",
    "stop",
    "remove",
    "cleanup",
}
SETUP_CASES = {"fixture_and_signed_catalog", "service_account_acl_setup"}
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
LOG_MIGRATION_REQUEST_ID = hashlib.sha256(
    json.dumps(
        ("ozma_log_append", {"payload": [111, 107, 49], "stream": "stdout"}),
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
).hexdigest()
COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
SID_RE = re.compile(r"^S-1-([0-9]+)(?:-([0-9]+))+$", re.IGNORECASE)
CANDIDATE_RESTRICTION_SIDS = {
    "builtin-users": "01020000000000052000000021020000",
    "all-application-packages": "010200000000000f0200000001000000",
    "all-restricted-application-packages": "010200000000000f0200000002000000",
    "nt-authority-restricted": "01010000000000050c000000",
}
SYSTEM_DLLS = {"ntdll.dll", "kernelbase.dll", "kernel32.dll"}
OZMA_PRIVATE_SID_PREFIX = "01044f5a4d410001"


def _trace_matches(lines: list[str], prefix: str) -> list[str]:
    return [line for line in lines if line.startswith(prefix)]


def _require_single_trace(lines: list[str], prefix: str, label: str) -> str:
    matches = _trace_matches(lines, prefix)
    if len(matches) != 1:
        raise ValueError(f"candidate SID probe must contain one {label} result")
    return matches[0]


def _windows_path_parts(value: str) -> tuple[str, ...]:
    normalized = value
    if normalized.startswith("\\\\?\\"):
        normalized = normalized[4:]
    path = PureWindowsPath(normalized)
    return tuple(part.casefold() for part in path.parts)


def _path_is_within(path: str, root: str) -> bool:
    path_parts = _windows_path_parts(path)
    root_parts = _windows_path_parts(root)
    return bool(root_parts) and len(path_parts) >= len(root_parts) and path_parts[: len(root_parts)] == root_parts


def _valid_sid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    match = SID_RE.fullmatch(value)
    if not match:
        return False
    parts = value.split("-")[2:]
    if not 1 <= len(parts[1:]) <= 15:
        return False
    try:
        authority = int(parts[0], 10)
        sub_authorities = [int(part, 10) for part in parts[1:]]
    except ValueError:
        return False
    return authority <= (1 << 48) - 1 and all(0 <= part <= 0xFFFFFFFF for part in sub_authorities)


def _sid_hex(value: str) -> str:
    parts = value.split("-")
    authority = int(parts[2], 10)
    sub_authorities = [int(part, 10) for part in parts[3:]]
    raw = bytes((1, len(sub_authorities))) + authority.to_bytes(6, "big")
    raw += b"".join(part.to_bytes(4, "little") for part in sub_authorities)
    return raw.hex()


def _expected_workload_restricting_sid(service_name: str) -> str:
    normalized = service_name.lower().encode("ascii")
    digest = hashlib.sha256(b"org.ozma.workload-restricting-sid.v1\0" + normalized).digest()
    authority = int.from_bytes(bytes((0x4F, 0x5A, 0x4D, 0x41, 0x00, 0x01)), "big")
    sub_authorities = [
        1,
        int.from_bytes(digest[0:4], "big"),
        int.from_bytes(digest[4:8], "big"),
        int.from_bytes(digest[8:12], "big"),
    ]
    return "S-1-" + str(authority) + "-" + "-".join(str(value) for value in sub_authorities)


def validate_service_account_acl_setup(value: Any, service_name: str) -> None:
    root = value.get("trusted_launch_root") if isinstance(value, dict) else None
    service_sid = value.get("service_sid") if isinstance(value, dict) else None
    expected_workload_sid = _expected_workload_restricting_sid(service_name)
    if (
        not isinstance(root, dict)
        or not _valid_sid(service_sid)
        or root.get("owner_sid") != "S-1-5-18"
        or root.get("dacl_protected") is not True
        or root.get("service_sid") != service_sid
        or root.get("service_read_execute") is not True
        or root.get("workload_sid") != expected_workload_sid
        or not _valid_sid(root.get("workload_sid"))
        or root.get("workload_traverse_read_attributes") is not True
    ):
        raise ValueError(
            "service_account_acl_setup must prove a SYSTEM-owned protected trusted launch root with matching service read/execute and the service-specific workload traverse/read-attributes grant"
        )


def validate_candidate_sid_probe(
    value: Any,
    require_complete_boundaries: bool = False,
    fixture_root: str | None = None,
    service_name: str | None = None,
) -> None:
    if not isinstance(value, dict):
        raise ValueError("candidate_sid_probe must be an object")
    if value.get("boundary_checks") != "diagnostic-only-unqualified":
        raise ValueError("candidate SID probe boundary_checks must remain diagnostic-only and unqualified")
    lines = value.get("raw_trace_lines")
    if not isinstance(lines, list) or any(not isinstance(line, str) for line in lines):
        raise ValueError("candidate SID probe must retain raw_trace_lines")
    # Provider diagnostics are nested under the Submit trace and therefore
    # carry this outer event prefix. Keep accepting older reports that stored
    # the provider event directly, while matching both forms identically.
    lines = [
        line.removeprefix("submit:process:")
        if line.startswith("submit:process:process:create:")
        else line
        for line in lines
    ]

    # Failed/exercised cases keep whatever diagnostics they reached. Their
    # lifecycle status rejects acceptance; require the full matrix only when
    # the workload is reported Running.
    if not require_complete_boundaries:
        return
    if not lines:
        raise ValueError("passed candidate SID probe must contain raw trace lines")

    # Prefer the combined Users + RESTRICTED token used for the workload when
    # that diagnostic is present. Earlier reports only contain the Users probe.
    candidate = (
        "builtin-users-plus-restricted"
        if _trace_matches(
            lines,
            "process:create:system-dll-access:builtin-users-plus-restricted:candidate-restricted-sids:entries=",
        )
        else "builtin-users"
    )
    users_sid = CANDIDATE_RESTRICTION_SIDS["builtin-users"]
    summary_prefix = (
        f"process:create:system-dll-access:{candidate}:candidate-restricted-sids:entries="
    )
    summary = _require_single_trace(lines, summary_prefix, "BUILTIN\\Users token summary")
    summary_entries = summary.removeprefix(summary_prefix).split(",")
    restricted_sids: dict[str, int] = {}
    for entry in summary_entries:
        sid, separator, attributes = entry.partition(":")
        if not separator or not re.fullmatch(r"0x[0-9a-fA-F]{8}", attributes):
            raise ValueError("BUILTIN\\Users candidate token summary has malformed SID attributes")
        restricted_sids[sid] = int(attributes, 16)
    private_sids = [
        sid
        for sid in restricted_sids
        if sid.startswith(OZMA_PRIVATE_SID_PREFIX)
        and re.fullmatch(r"01044f5a4d410001(?:[0-9a-fA-F]{8}){4}", sid)
    ]
    if len(private_sids) != 1:
        raise ValueError("BUILTIN\\Users candidate token summary omits the private Ozma SID")
    if users_sid not in restricted_sids:
        raise ValueError("BUILTIN\\Users candidate token summary omits the Users SID")
    required_restrictions = [private_sids[0], users_sid]
    restricted_sid = CANDIDATE_RESTRICTION_SIDS["nt-authority-restricted"]
    if candidate == "builtin-users-plus-restricted":
        if restricted_sid not in restricted_sids:
            raise ValueError("combined candidate token summary omits NT AUTHORITY\\RESTRICTED")
        required_restrictions.append(restricted_sid)
    for sid in required_restrictions:
        if restricted_sids[sid] & 0x7 != 0x7:
            raise ValueError("BUILTIN\\Users candidate restriction SID is not enabled in TokenRestrictedSids")
    if _trace_matches(
        lines,
        f"process:create:system-dll-access:{candidate}:candidate-token-error=",
    ):
        raise ValueError("BUILTIN\\Users candidate token membership probe reported an error")

    for dll in SYSTEM_DLLS:
        prefix = f"process:create:system-dll-access:{dll}:restricted="
        line = _require_single_trace(lines, prefix, f"actual ACL result for {dll}")
        match = re.search(
            rf"(?:^|[,\[])\s*{re.escape(candidate)}=\(api=(true|false),allowed=(true|false),"
            r"granted=0x[0-9a-fA-F]{8},error=\d+\)",
            line,
        )
        if match is None:
            raise ValueError(f"BUILTIN\\Users AccessCheck output is missing for {dll}")
        if match.group(1) != "true" or match.group(2) != "true":
            raise ValueError(f"BUILTIN\\Users must have successful allowed AccessCheck for {dll}")

    for object_name in (
        "launch-image",
        "launch-directory",
        "workload-journal-file",
        "workload-journal-parent",
    ):
        prefix = f"process:create:system-dll-access:{candidate}:{object_name}:"
        line = _require_single_trace(lines, prefix, object_name)
        path_identity = re.search(
            r":path=(.+):identity=(volume=[0-9a-fA-F]{8},index=[0-9a-fA-F]{16}):expectations-met=(true|false):(.*)$",
            line,
        )
        if path_identity is None or not path_identity.group(1).strip() or path_identity.group(3) != "true":
            raise ValueError(f"{object_name} must record a path, identity, and passing access expectations")
        if path_identity.group(1).startswith("unavailable:"):
            raise ValueError(f"{object_name} final path is unavailable")
        if not fixture_root:
            raise ValueError("passed candidate SID probe requires fixture_root")
        expected_root = (
            str(PureWindowsPath(fixture_root) / "state")
            if object_name.startswith("workload-journal-")
            else fixture_root
        )
        if not _path_is_within(path_identity.group(1), expected_root):
            raise ValueError(f"{object_name} path is outside its required fixture root")

        expected_rights = {
            "launch-image": {
                "read-data": "allow",
                "execute": "allow",
                "write-data": "deny",
                "append-data": "deny",
                "write-attributes": "deny",
                "write-ea": "deny",
                "delete": "deny",
                "write-dac": "deny",
                "write-owner": "deny",
            },
            "launch-directory": {
                "traverse": "allow",
                "read-attributes": "allow",
                "write-attributes": "deny",
                "add-file": "deny",
                "add-subdirectory": "deny",
                "delete-child": "deny",
                "delete": "deny",
                "write-dac": "deny",
                "write-owner": "deny",
            },
            "workload-journal-file": {
                "read-data": "deny",
                "write-data": "deny",
                "append-data": "deny",
                "write-attributes": "deny",
                "write-ea": "deny",
                "delete": "deny",
                "write-dac": "deny",
                "write-owner": "deny",
            },
            "workload-journal-parent": {
                "list-directory": "deny",
                "write-attributes": "deny",
                "write-ea": "deny",
                "add-file": "deny",
                "add-subdirectory": "deny",
                "delete-child": "deny",
                "delete": "deny",
                "write-dac": "deny",
                "write-owner": "deny",
            },
        }[object_name]
        actual_rights: dict[str, tuple[str, str, str, str]] = {}
        rights_payload = path_identity.group(4)
        right_pattern = re.compile(
            r"([a-z-]+)=\(expected=(allow|deny),api=(true|false),allowed=(true|false),"
            r"granted=0x[0-9a-fA-F]{8},error=\d+,met=(true|false)\)"
        )
        matches = list(right_pattern.finditer(rights_payload))
        cursor = 0
        for match in matches:
            if cursor and rights_payload[cursor : match.start()] != ",":
                raise ValueError(f"{object_name} contains malformed access-right separators")
            if not cursor and match.start() != 0:
                raise ValueError(f"{object_name} contains a malformed access-right result")
            right, expected, api, allowed, met = match.groups()
            if right in actual_rights:
                raise ValueError(f"{object_name} contains duplicate access-right result {right}")
            actual_rights[right] = (expected, api, allowed, met)
            cursor = match.end()
        if not matches or cursor != len(rights_payload):
            raise ValueError(f"{object_name} contains a malformed access-right result")
        if actual_rights.keys() != expected_rights.keys():
            raise ValueError(f"{object_name} access-right results do not match the required policy")
        for right, should in expected_rights.items():
            expected, api, allowed, met = actual_rights[right]
            if expected != should or api != "true" or allowed != ("true" if should == "allow" else "false") or met != "true":
                raise ValueError(f"{object_name} access right {right} did not meet its expected {should} result")

    for object_name in ("window-station", "desktop"):
        prefix = f"process:create:candidate-boundary:{candidate}:{object_name}="
        line = _require_single_trace(lines, prefix, f"candidate {object_name} access")
        if not re.search(
            r"\(expected=allow,actual=allowed,api=true,allowed=true,"
            r"granted=0x[0-9a-fA-F]{8},error=0,met=true\):object=.+$",
            line,
        ):
            raise ValueError(f"BUILTIN\\Users candidate must pass {object_name} access")

    launch_prefix = f"process:create:candidate-boundary:{candidate}:launch="
    launch_line = _require_single_trace(lines, launch_prefix, "candidate workload launch")
    if not re.search(
        r"\(expected=alive,actual=alive,create-error=0,job-assigned=true,resumed=true,"
        r"wait=timeout,exit-query=true,exit-code=259,terminated=true,waited=true\)$",
        launch_line,
    ):
        raise ValueError("BUILTIN\\Users candidate must launch, stay alive, and be reaped")

    pipe_prefix = f"process:create:candidate-boundary:{candidate}:pipe:"
    pipe_line = _require_single_trace(lines, pipe_prefix, "configured pipe access")
    pipe_match = re.search(
        r":service=([^:]+):sddl-sha256=([0-9a-f]{64}):"
        r"read=\(expected=denied,api=(true|false),allowed=(true|false),"
        r"granted=0x[0-9a-fA-F]{8},error=\d+,met=(true|false)\):"
        r"write=\(expected=denied,api=(true|false),allowed=(true|false),"
        r"granted=0x[0-9a-fA-F]{8},error=\d+,met=(true|false)\)$",
        pipe_line,
    )
    if pipe_match is None:
        raise ValueError("configured pipe must report a valid SDDL SHA-256 and denied read/write checks")
    if not service_name or pipe_match.group(1) != service_name:
        raise ValueError("configured pipe boundary service identity does not match report service_name")
    if any(value != "true" for value in (pipe_match.group(3), pipe_match.group(6))):
        raise ValueError("configured pipe read/write checks must complete successfully")
    if any(value != "false" for value in (pipe_match.group(4), pipe_match.group(7))):
        raise ValueError("BUILTIN\\Users candidate must be denied configured pipe read/write access")
    if any(value != "true" for value in (pipe_match.group(5), pipe_match.group(8))):
        raise ValueError("configured pipe read/write denial expectations must be met")

    service_actions = ("stop", "start", "change-config", "delete", "write-dac", "write-owner")
    action_lines: dict[str, str] = {}
    for action in service_actions:
        prefix = f"process:create:candidate-boundary:{candidate}:scm:{action}="
        line = _require_single_trace(lines, prefix, f"SCM {action} denial")
        if not line.endswith(f":service={service_name}"):
            raise ValueError(f"BUILTIN\\Users SCM {action} service identity does not match report service_name")
        action_lines[action] = line

    direct_denials = all(
        re.search(
            r"\(expected=denied,actual=access-denied,error=Some\(5\),met=true\):service=",
            line,
        )
        for line in action_lines.values()
    )
    connect_prefix = f"process:create:candidate-boundary:{candidate}:scm:connect="
    connect_lines = _trace_matches(lines, connect_prefix)
    connect_denied = len(connect_lines) == 1 and re.search(
        r"\(expected=record,actual=access-denied,error=Some\(5\),control-denial-met=true\):service=",
        connect_lines[0],
    ) is not None and connect_lines[0].endswith(f":service={service_name}")
    connect_allowed = len(connect_lines) == 1 and re.search(
        r"\(expected=record,actual=allowed,error=0\):service=",
        connect_lines[0],
    ) is not None and connect_lines[0].endswith(f":service={service_name}")

    def blocked_by_scm(line: str) -> bool:
        start = line.find("=(")
        end = line.rfind("):service=")
        if start < 0 or end < start:
            return False
        fields = dict(
            field.split("=", 1)
            for field in line[start + 2 : end].split(",")
            if "=" in field
        )
        return (
            fields.get("expected") == "denied"
            and fields.get("actual") == "blocked-manager-denial"
            and fields.get("met") == "true"
            and fields.get("manager-error") == "Some(5)"
        )

    if not (connect_allowed and direct_denials) and not (
        connect_denied and all(blocked_by_scm(line) for line in action_lines.values())
    ):
        raise ValueError("BUILTIN\\Users SCM access must be denied directly or blocked by denied SCM CONNECT")
    revert_prefix = f"process:create:candidate-boundary:{candidate}:scm:revert-to-self=true:service="
    revert_line = _require_single_trace(lines, revert_prefix, "SCM revert-to-self")
    if not service_name or not revert_line.endswith(f":service={service_name}"):
        raise ValueError("SCM revert-to-self service identity does not match report service_name")



def validate_sqlite_sidecar_path_acl(value: Any, fixture_root: Any) -> None:
    if not isinstance(value, dict) or value.get("status") != "passed":
        raise ValueError("sqlite_sidecar_path_acl must be a passed native workload case")
    if not isinstance(fixture_root, str) or not fixture_root:
        raise ValueError("sqlite_sidecar_path_acl requires the fixture root")
    expected_state = PureWindowsPath(fixture_root) / "state"
    expected_paths = {
        "probe_path": expected_state / "sqlite-sidecar-probe-wal",
        "rename_source": expected_state / "sqlite-sidecar-probe-existing",
        "rename_destination": expected_state / "sqlite-sidecar-probe-existing.moved",
    }
    for field, expected in expected_paths.items():
        actual = value.get(field)
        if (
            not isinstance(actual, str)
            or PureWindowsPath(actual).as_posix().casefold() != expected.as_posix().casefold()
        ):
            raise ValueError(f"sqlite_sidecar_path_acl {field} escaped the fixture state directory")
    for field in (
        "restricted_workload_create_denied",
        "restricted_workload_rename_denied",
        "source_unchanged",
        "destination_absent",
    ):
        if value.get(field) is not True:
            raise ValueError(f"sqlite_sidecar_path_acl must prove {field}")
    if value.get("expected_denial") != "ERROR_ACCESS_DENIED":
        raise ValueError("sqlite_sidecar_path_acl must retain the Windows access-denied result")
    if (
        not isinstance(value.get("stable_running_observations"), int)
        or value["stable_running_observations"] < 5
    ):
        raise ValueError("sqlite_sidecar_path_acl must retain five stable workload observations")


def validate_file_entry_service_restart(value: Any) -> None:
    owner = "windows-scm-integration-owner"
    if not isinstance(value, dict) or value.get("status") != "passed":
        raise ValueError("file_entry_service_restart must report passed")
    pid_before = value.get("service_pid_before")
    pid_after = value.get("service_pid_after")
    entry_a_id = value.get("entry_a_id")
    entry_b_id = value.get("entry_b_id")
    entry_a_revision = value.get("entry_a_revision")
    entry_b_revision = value.get("entry_b_revision")
    lookup = value.get("lookup")
    lookup_after_restart = value.get("lookup_after_restart")
    feed_first = value.get("feed_first")
    feed_resumed = value.get("feed_resumed")
    snapshot_first = value.get("snapshot_first")
    snapshot_resumed = value.get("snapshot_resumed")
    def exact_object(
        candidate: Any,
        expected: dict[str, Any],
        integer_fields: tuple[str, ...],
    ) -> bool:
        return (
            isinstance(candidate, dict)
            and candidate.keys() == expected.keys()
            and all(type(candidate.get(field)) is int for field in integer_fields)
            and candidate == expected
        )

    def single_entry(
        page: Any,
        expected: dict[str, Any],
        integer_fields: tuple[str, ...],
    ) -> bool:
        entries = page.get("entries") if isinstance(page, dict) else None
        return (
            isinstance(entries, list)
            and len(entries) == 1
            and exact_object(entries[0], expected, integer_fields)
        )

    valid = (
        value.get("owner") == owner
        and type(pid_before) is int
        and pid_before > 0
        and type(pid_after) is int
        and pid_after > 0
        and pid_before != pid_after
        and type(entry_a_id) is int
        and entry_a_id > 0
        and type(entry_b_id) is int
        and entry_b_id > entry_a_id
        and type(entry_a_revision) is int
        and entry_a_revision > 0
        and type(entry_b_revision) is int
        and entry_b_revision > 0
        and exact_object(
            lookup,
            {
                "entry_id": entry_a_id,
                "path": "/scm/a",
                "item": "scm-entry-a",
                "item_revision": entry_a_revision,
            },
            ("entry_id", "item_revision"),
        )
        and exact_object(
            lookup_after_restart,
            {
                "entry_id": entry_a_id,
                "path": "/scm/a",
                "item": "scm-entry-a",
                "item_revision": entry_a_revision,
            },
            ("entry_id", "item_revision"),
        )
        and isinstance(feed_first, dict)
        and isinstance(feed_resumed, dict)
        and type(feed_first.get("watermark")) is int
        and feed_first["watermark"] > 0
        and feed_resumed.get("watermark") == feed_first["watermark"]
        and single_entry(
            feed_first,
            {
                "sequence": 1,
                "kind": "created",
                "entry_id": entry_a_id,
                "old_path": None,
                "path": "/scm/a",
                "item": "scm-entry-a",
                "item_revision": entry_a_revision,
                "replaced_entry_id": None,
            },
            ("sequence", "entry_id", "item_revision"),
        )
        and single_entry(
            feed_resumed,
            {
                "sequence": 2,
                "kind": "created",
                "entry_id": entry_b_id,
                "old_path": None,
                "path": "/scm/b",
                "item": "scm-entry-b",
                "item_revision": entry_b_revision,
                "replaced_entry_id": None,
            },
            ("sequence", "entry_id", "item_revision"),
        )
        and feed_first.get("next") == {
            "owner": owner,
            "watermark": feed_first.get("watermark"),
            "after_sequence": 1,
        }
        and feed_resumed.get("next") is None
        and isinstance(snapshot_first, dict)
        and isinstance(snapshot_resumed, dict)
        and type(snapshot_first.get("entry_sequence")) is int
        and snapshot_first["entry_sequence"] > 0
        and snapshot_resumed.get("entry_sequence") == snapshot_first["entry_sequence"]
        and type(snapshot_first.get("content_sequence")) is int
        and snapshot_first["content_sequence"] > 0
        and snapshot_resumed.get("content_sequence") == snapshot_first["content_sequence"]
        and single_entry(
            snapshot_first,
            {
                "entry_id": entry_a_id,
                "path": "/scm/a",
                "item": "scm-entry-a",
                "item_revision": entry_a_revision,
            },
            ("entry_id", "item_revision"),
        )
        and single_entry(
            snapshot_resumed,
            {
                "entry_id": entry_b_id,
                "path": "/scm/b",
                "item": "scm-entry-b",
                "item_revision": entry_b_revision,
            },
            ("entry_id", "item_revision"),
        )
        and snapshot_first.get("next") == {
            "owner": owner,
            "entry_sequence": snapshot_first.get("entry_sequence"),
            "content_sequence": snapshot_first.get("content_sequence"),
            "after_path": "/scm/a",
        }
        and snapshot_resumed.get("next") is None
    )
    if not valid:
        raise ValueError(
            "file_entry_service_restart must prove owner-scoped lookup, feed and snapshot cursor resume across a service PID change"
        )


def validate_file_entry_mutation_receipts(value: Any, restart_case: Any = None) -> None:
    owner = "windows-scm-integration-owner"
    required_keys = {
        "status", "owner", "write_capability", "allowed_operations",
        "create_request_id", "create_payload", "move_request_id", "move_payload",
        "cut_point", "crash_config_sha256", "transport_error",
        "absent_after_crash_error", "service_pid_before", "service_pid_at_cut",
        "service_pid_after_recovery", "move_cut_point", "move_crash_config_sha256",
        "move_transport_error", "old_path_after_move_crash",
        "absent_move_destination_after_crash_error", "service_pid_at_move_cut",
        "service_pid_after_move_recovery", "service_pid_after_move_restart", "baseline",
        "after_crash", "after_create", "before_move_crash", "after_move_crash",
        "after_move", "after_replay",
        "create_response", "create_exact_replay", "create_replay_after_restart",
        "move_response", "move_replay_after_restart", "feed_after_restart",
        "exact_replays_added_no_rows",
    }

    def require(condition: bool, message: str) -> None:
        if not condition:
            raise ValueError(f"file_entry_mutation_receipts {message}")

    def rows_digest(rows: Any) -> str | None:
        if not isinstance(rows, list):
            return None
        encoded = json.dumps(rows, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def state(candidate: Any, *, entries: int, changes: int, receipts: int) -> dict[str, Any]:
        state_keys = {
            "owner", "integrity_check", "foreign_key_violations", "entry_count",
            "entry_rows_sha256", "entry_rows", "change_count", "change_rows_sha256",
            "change_rows", "receipt_count", "receipt_rows_sha256", "receipt_rows",
        }
        require(isinstance(candidate, dict) and candidate.keys() == state_keys,
                "database snapshot has the wrong shape")
        require(candidate.get("owner") == owner and candidate.get("integrity_check") == "ok"
                and candidate.get("foreign_key_violations") == 0,
                "database snapshot must pass integrity and foreign-key checks")
        for count_key, rows_key, digest_key, expected_count in (
            ("entry_count", "entry_rows", "entry_rows_sha256", entries),
            ("change_count", "change_rows", "change_rows_sha256", changes),
            ("receipt_count", "receipt_rows", "receipt_rows_sha256", receipts),
        ):
            rows = candidate.get(rows_key)
            require(type(candidate.get(count_key)) is int and candidate[count_key] == expected_count
                    and isinstance(rows, list) and len(rows) == expected_count
                    and candidate.get(digest_key) == rows_digest(rows),
                    f"{rows_key} must have the expected count and digest")
        return candidate

    def response(candidate: Any, path: str, entry_id: int | None = None) -> bool:
        return (
            isinstance(candidate, dict)
            and candidate.keys() == {"entry_id", "path", "item", "item_revision"}
            and type(candidate.get("entry_id")) is int
            and candidate["entry_id"] > 0
            and (entry_id is None or candidate["entry_id"] == entry_id)
            and candidate.get("path") == path
            and candidate.get("item") == "scm-entry-a"
            and type(candidate.get("item_revision")) is int
            and candidate["item_revision"] > 0
        )

    require(isinstance(value, dict) and value.keys() == required_keys
            and value.get("status") == "passed" and value.get("owner") == owner,
            "must report the exact passed administrative owner-scoped case")
    require(value.get("write_capability") == "org.ozma.fs.write"
            and value.get("allowed_operations") == [46, 47],
            "must bind create/move to the signed write capability and operation grants")
    create_payload = {"item": "scm-entry-a", "path": "/scm/mutation-created", "replace": False}
    move_payload = {"from": "/scm/mutation-created", "to": "/scm/mutation-moved", "replace": False}
    create_id = hashlib.sha256(json.dumps(
        ("ozma_fs_entry_create", create_payload), separators=(",", ":"),
        ensure_ascii=False, sort_keys=True,
    ).encode("utf-8")).hexdigest()
    move_id = hashlib.sha256(json.dumps(
        ("ozma_fs_entry_move", move_payload), separators=(",", ":"),
        ensure_ascii=False, sort_keys=True,
    ).encode("utf-8")).hexdigest()
    require(value.get("create_payload") == create_payload and value.get("create_request_id") == create_id
            and value.get("move_payload") == move_payload and value.get("move_request_id") == move_id,
            "must retain content-bound create and move requests")
    require(value.get("cut_point") == "entry_mutation_before_receipt"
            and isinstance(value.get("crash_config_sha256"), str)
            and SHA256_RE.fullmatch(value["crash_config_sha256"]) is not None
            and isinstance(value.get("transport_error"), str)
            and isinstance(value.get("absent_after_crash_error"), str)
            and "not_found" in value["absent_after_crash_error"],
            "must record the create mid-transaction service cut and absent path after restart")
    require(value.get("move_cut_point") == "entry_mutation_before_receipt"
            and isinstance(value.get("move_crash_config_sha256"), str)
            and SHA256_RE.fullmatch(value["move_crash_config_sha256"]) is not None
            and isinstance(value.get("move_transport_error"), str)
            and value["move_transport_error"]
            and isinstance(value.get("old_path_after_move_crash"), dict)
            and value["old_path_after_move_crash"].get("path") == "/scm/mutation-created"
            and response(value["old_path_after_move_crash"], "/scm/mutation-created")
            and isinstance(value.get("absent_move_destination_after_crash_error"), str)
            and "not_found" in value["absent_move_destination_after_crash_error"],
            "must prove interrupted move rollback preserves old path and leaves destination absent")
    pids = [value.get(key) for key in (
        "service_pid_before", "service_pid_at_cut", "service_pid_after_recovery",
        "service_pid_at_move_cut", "service_pid_after_move_recovery",
        "service_pid_after_move_restart",
    )]
    require(all(type(pid) is int and pid > 0 for pid in pids)
            and len(set(pids)) == len(pids),
            "must show distinct SCM service processes across cut and receipt replays")

    baseline = state(value.get("baseline"), entries=3, changes=3, receipts=0)
    after_crash = state(value.get("after_crash"), entries=3, changes=3, receipts=0)
    after_create = state(value.get("after_create"), entries=4, changes=4, receipts=1)
    before_move_crash = state(value.get("before_move_crash"), entries=4, changes=4, receipts=1)
    after_move_crash = state(value.get("after_move_crash"), entries=4, changes=4, receipts=1)
    after_move = state(value.get("after_move"), entries=4, changes=5, receipts=2)
    after_replay = state(value.get("after_replay"), entries=4, changes=5, receipts=2)
    require(after_crash == baseline,
            "must roll back the entry and feed rows before receipt commit")
    require(before_move_crash == after_create and after_move_crash == before_move_crash,
            "interrupted move must roll back to the exact committed-create snapshot without a receipt")
    require(after_replay == after_move,
            "exact retries across service restart must add no database rows")

    entry_a_id = restart_case.get("entry_a_id") if isinstance(restart_case, dict) else None
    entry_b_id = restart_case.get("entry_b_id") if isinstance(restart_case, dict) else None
    require(type(entry_a_id) is int and type(entry_b_id) is int and entry_b_id > entry_a_id,
            "requires the validated file-entry service-restart evidence")
    baseline_entries = baseline["entry_rows"]
    baseline_changes = baseline["change_rows"]
    require(
        baseline_entries[0] == [entry_a_id, "/scm/a", "scm-entry-a"]
        and baseline_entries[1] == [entry_b_id, "/scm/b", "scm-entry-b"]
        and len(baseline_entries[2]) == 3 and type(baseline_entries[2][0]) is int
        and baseline_entries[2][0] > entry_b_id
        and baseline_entries[2][1:] == ["/scm/c", "scm-entry-c"]
        and [row[0] for row in baseline_changes] == [1, 2, 3]
        and [row[1] for row in baseline_changes] == ["created", "created", "created"]
        and [row[2] for row in baseline_changes] == [entry_a_id, entry_b_id, baseline_entries[2][0]]
        and [row[4:6] for row in baseline_changes]
            == [["/scm/a", "scm-entry-a"], ["/scm/b", "scm-entry-b"], ["/scm/c", "scm-entry-c"]],
        "baseline rows must match the signed owner's three seeded entries and feed events",
    )

    create_response = value.get("create_response")
    move_response = value.get("move_response")
    created_id = create_response.get("entry_id") if isinstance(create_response, dict) else None
    require(response(create_response, "/scm/mutation-created")
            and response(move_response, "/scm/mutation-moved", created_id)
            and value["old_path_after_move_crash"].get("entry_id") == created_id
            and value["old_path_after_move_crash"].get("item_revision")
                == create_response.get("item_revision")
            and value.get("create_exact_replay") == create_response
            and value.get("create_replay_after_restart") == create_response
            and value.get("move_replay_after_restart") == move_response
            and value.get("exact_replays_added_no_rows") is True,
            "must preserve exact create/move responses on same-process and post-restart retries")
    created_revision = create_response["item_revision"]
    expected_entries_after_create = sorted(
        baseline_entries + [[created_id, "/scm/mutation-created", "scm-entry-a"]],
        key=lambda row: row[0],
    )
    expected_entries_after_move = sorted(
        baseline_entries + [[created_id, "/scm/mutation-moved", "scm-entry-a"]],
        key=lambda row: row[0],
    )
    require(after_create["entry_rows"] == expected_entries_after_create
            and after_move["entry_rows"] == expected_entries_after_move,
            "create and move must publish only the requested owner-local path rows")
    require(after_create["change_rows"] == baseline_changes + [[
        4, "created", created_id, None, "/scm/mutation-created", "scm-entry-a", created_revision, None
    ]] and after_move["change_rows"] == after_create["change_rows"] + [[
        5, "moved", created_id, "/scm/mutation-created", "/scm/mutation-moved",
        "scm-entry-a", created_revision, None
    ]], "create and move must append one exact feed event each")

    def receipts(snapshot: dict[str, Any]) -> dict[str, tuple[str, str, Any]]:
        result = {}
        for row in snapshot["receipt_rows"]:
            require(isinstance(row, list) and len(row) == 5 and row[0] == owner,
                    "receipt rows must retain their authorized owner")
            receipt_owner, request_id, operation, request_hash, response_json = row
            require(isinstance(request_id, str) and SHA256_RE.fullmatch(request_id) is not None
                    and request_hash == request_id and isinstance(response_json, str),
                    "receipt must persist the full request hash and exact response JSON")
            result[request_id] = (operation, request_hash, json.loads(response_json))
        return result

    create_receipts = receipts(after_create)
    move_receipts = receipts(after_move)
    require(set(create_receipts) == {create_id}
            and create_receipts[create_id] == ("ozma_fs_entry_create", create_id, create_response)
            and set(move_receipts) == {create_id, move_id}
            and move_receipts[move_id] == ("ozma_fs_entry_move", move_id, move_response),
            "durable receipts must bind operation, request hash, and exact serialized response")
    feed = value.get("feed_after_restart")
    feed_entries = feed.get("entries") if isinstance(feed, dict) else None
    require(isinstance(feed_entries, list) and len(feed_entries) == 5
            and feed_entries[3] == {
                "sequence": 4, "kind": "created", "entry_id": created_id,
                "old_path": None, "path": "/scm/mutation-created", "item": "scm-entry-a",
                "item_revision": created_revision, "replaced_entry_id": None,
            }
            and feed_entries[4] == {
                "sequence": 5, "kind": "moved", "entry_id": created_id,
                "old_path": "/scm/mutation-created", "path": "/scm/mutation-moved",
                "item": "scm-entry-a", "item_revision": created_revision,
                "replaced_entry_id": None,
            }, "signed feed must expose exactly one create and one move event")


def validate_file_entry_capacity_boundary(value: Any) -> None:
    required_keys = {
        "status", "owner", "owner_counts", "global_limit_phase", "owner_limit_phase",
        "service_pid_before", "service_pid_after_capacity_restore", "capacity_override_restored",
    }

    def require(condition: bool, message: str) -> None:
        if not condition:
            raise ValueError(f"file_entry_capacity_boundary {message}")

    def state(candidate: Any) -> dict[str, Any]:
        require(isinstance(candidate, dict)
                and candidate.keys() == {"integrity_check", "foreign_key_violations", "tables"},
                "full database snapshot has the wrong shape")
        require(candidate.get("integrity_check") == "ok"
                and candidate.get("foreign_key_violations") == 0,
                "full database snapshot must pass integrity and foreign-key checks")
        tables = candidate.get("tables")
        required_tables = {"file_entries", "file_entry_changes", "file_entry_mutation_receipts"}
        require(isinstance(tables, dict) and required_tables <= tables.keys(),
                "full database snapshot omitted file-entry mutation tables")
        for name, table in tables.items():
            require(isinstance(table, dict)
                    and table.keys() == {"row_count", "rows_sha256"}
                    and type(table.get("row_count")) is int
                    and table["row_count"] >= 0
                    and isinstance(table.get("rows_sha256"), str)
                    and SHA256_RE.fullmatch(table["rows_sha256"]) is not None,
                    f"table snapshot {name!r} has invalid count/digest")
        return candidate

    require(isinstance(value, dict) and value.keys() == required_keys
            and value.get("status") == "passed"
            and value.get("owner") == "windows-scm-integration-owner",
            "case must have the strict passed shape")
    owner_counts = value.get("owner_counts")
    count_keys = {"entries", "global_entries", "changes", "global_changes"}
    require(isinstance(owner_counts, dict) and owner_counts.keys() == count_keys
            and all(type(owner_counts.get(key)) is int and owner_counts[key] > 0 for key in count_keys)
            and owner_counts["entries"] < owner_counts["global_entries"]
            and owner_counts["changes"] < owner_counts["global_changes"],
            "owner baseline must have headroom in both global pools")

    pids = [value.get("service_pid_before")]
    states: list[dict[str, Any]] = []
    for phase_name, expected_scope in (("global_limit_phase", "global"), ("owner_limit_phase", "owner")):
        phase = value.get(phase_name)
        phase_keys = {
            "scope", "limits", "create_fault", "move_fault", "state_before",
            "state_after_denials", "state_after_restore", "service_pid_before",
            "service_pid_with_capacity", "service_pid_after_restore", "capacity_override_restored",
        }
        require(isinstance(phase, dict) and phase.keys() == phase_keys
                and phase.get("scope") == expected_scope,
                f"{phase_name} has the wrong shape or scope")
        limits = phase.get("limits")
        require(isinstance(limits, dict)
                and limits.keys() == {"owner_entries", "global_entries", "owner_changes", "global_changes"}
                and all(type(limits.get(key)) is int and limits[key] > 0
                        for key in ("owner_entries", "global_entries", "owner_changes", "global_changes")),
                f"{phase_name} limits have the wrong shape")
        if expected_scope == "global":
            require(limits == {
                "owner_entries": owner_counts["global_entries"],
                "global_entries": owner_counts["global_entries"],
                "owner_changes": owner_counts["global_changes"],
                "global_changes": owner_counts["global_changes"],
            }, "global phase must fill each global quota while preserving owner headroom")
        else:
            require(limits == {
                "owner_entries": owner_counts["entries"],
                "global_entries": owner_counts["global_entries"] + 1,
                "owner_changes": owner_counts["changes"],
                "global_changes": owner_counts["global_changes"] + 1,
            }, "owner phase must fill the owner quotas while preserving global headroom")
        require(phase.get("create_fault") == "resource_exhausted"
                and phase.get("move_fault") == "resource_exhausted",
                f"signed create and move must return ResourceExhausted in the {expected_scope} phase")
        phase_states = [state(phase.get(key)) for key in (
            "state_before", "state_after_denials", "state_after_restore"
        )]
        require(phase_states[0] == phase_states[1] == phase_states[2],
                f"{expected_scope} capacity denials or config restore changed database rows")
        if expected_scope == "global":
            require(phase_states[0]["tables"]["file_entries"]["row_count"]
                    == owner_counts["global_entries"]
                    and phase_states[0]["tables"]["file_entry_changes"]["row_count"]
                    == owner_counts["global_changes"],
                    "global phase baseline counts must exactly fill both global limits")
        states.append(phase_states[0])
        phase_pids = [phase.get(key) for key in (
            "service_pid_before", "service_pid_with_capacity", "service_pid_after_restore"
        )]
        require(all(type(pid) is int and pid > 0 for pid in phase_pids)
                and phase_pids[0] == pids[-1]
                and len(set(phase_pids)) == 3,
                f"{expected_scope} override and restoration must use distinct service processes")
        pids.extend(phase_pids[1:])
        require(phase.get("capacity_override_restored") is True,
                f"{expected_scope} phase must restore the normal service config")
    require(states[0] == states[1], "global and owner phases must use the same persisted baseline")
    require(type(value.get("service_pid_after_capacity_restore")) is int
            and value["service_pid_after_capacity_restore"] == pids[-1],
            "final service PID must match the restored owner-limit phase")
    require(len(set(pids)) == len(pids),
            "each temporary capacity configuration must run in a distinct service process")
    require(value.get("capacity_override_restored") is True,
            "normal service configuration must be restored")


def validate_file_entry_interrupted_write_recovery(value: Any) -> None:
    owner = "windows-scm-integration-owner"
    item = "scm-entry-a"
    path = "/scm/a"
    def require(condition: bool, message: str) -> None:
        if not condition:
            raise ValueError(f"file_entry_interrupted_write_recovery {message}")
    def digest(candidate: Any) -> bool:
        return isinstance(candidate, str) and SHA256_RE.fullmatch(candidate) is not None
    require(isinstance(value, dict) and value.get("status") == "passed", "must report passed")
    require(value.get("owner") == owner and value.get("item") == item and value.get("path") == path,
            "must target the mapped integration item")
    require(value.get("cut_point") == "item_put_after_head", "must identify the transaction cut point")
    payload = value.get("put_payload")
    require(payload == {"item": item, "bytes": list(b"scm-entry-a-crash"), "expected_revision": payload.get("expected_revision") if isinstance(payload, dict) else None}
            and type(payload.get("expected_revision")) is int and payload["expected_revision"] > 0,
            "must retain the exact signed Put payload")
    request_id = value.get("request_id")
    expected_request = hashlib.sha256(json.dumps(["ozma_fs_put", payload], separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    expected_payload_hash = hashlib.sha256(json.dumps(payload, separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    require(request_id == expected_request and digest(request_id), "request ID does not match the canonical Put payload")
    require(value.get("payload_sha256") == expected_payload_hash, "payload digest does not match the Put payload")
    require(digest(value.get("crash_config_sha256")), "crash config digest is missing")
    require(isinstance(value.get("transport_error"), str) and value["transport_error"], "must record the lost pipe response")
    require("invalid_request" in str(value.get("cursor_error_after_commit")), "must deny the stale content cursor")
    pids = [value.get(k) for k in ("service_pid_before_cut", "service_pid_at_cut", "service_pid_after_recovery")]
    require(all(type(pid) is int and pid > 0 for pid in pids) and len(set(pids)) == 3,
            "must prove distinct service processes before cut, at cut, and after recovery")
    require(value.get("service_stopped_after_cut") is True and value.get("exact_replay_added_no_rows") is True,
            "must prove process stop and idempotent replay")
    before = value.get("state_before")
    crashed = value.get("state_after_crash")
    before_retry = value.get("state_before_retry")
    committed = value.get("state_after_retry")
    replayed = value.get("state_after_exact_replay")
    require(all(isinstance(s, dict) for s in (before, crashed, before_retry, committed, replayed)),
            "must include all database snapshots")
    required_state = {"owner", "item", "integrity_check", "foreign_key_violations", "revision_count", "revision_rows_sha256", "head_count", "head_rows_sha256", "receipt_count", "receipt_rows_sha256", "entry_count", "entry_rows_sha256", "change_count", "change_rows_sha256", "item_head", "request_receipt_present"}
    for state in (before, crashed, before_retry, committed, replayed):
        require(required_state <= state.keys() and state["owner"] == owner and state["item"] == item,
                "database snapshot is incomplete or has the wrong scope")
        require(state["integrity_check"] == "ok" and type(state["foreign_key_violations"]) is int and state["foreign_key_violations"] == 0,
                "database integrity evidence is invalid")
        require(all(type(state[k]) is int and state[k] >= 0 for k in ("revision_count", "head_count", "receipt_count", "entry_count", "change_count")),
                "database row counts are invalid")
        require(all(digest(state[k]) for k in ("revision_rows_sha256", "head_rows_sha256", "receipt_rows_sha256", "entry_rows_sha256", "change_rows_sha256")),
                "database row digest is invalid")
    require(before["request_receipt_present"] is False and crashed == before and before_retry == before,
            "crash or restart must roll back all database effects")
    require(committed["request_receipt_present"] is True and committed["revision_count"] == before["revision_count"] + 1 and committed["receipt_count"] == before["receipt_count"] + 1,
            "exact retry must add exactly one revision and receipt")
    for field in ("head_count", "entry_count", "change_count", "entry_rows_sha256", "change_rows_sha256"):
        require(committed[field] == before[field], "retry must preserve mapped entries and change feed")
    require(committed["item_head"] != before["item_head"] and committed["revision_rows_sha256"] != before["revision_rows_sha256"] and committed["head_rows_sha256"] != before["head_rows_sha256"] and committed["receipt_rows_sha256"] != before["receipt_rows_sha256"],
            "retry must commit the item head and receipt")
    require(replayed == committed, "second exact request must leave the complete database state unchanged")
    put_retry = value.get("put_retry")
    put_replay = value.get("put_exact_replay")
    require(isinstance(put_retry, dict) and isinstance(put_replay, dict) and put_retry == put_replay,
            "exact retry response must be stable on replay")
    revision = committed.get("item_head", {}).get("revision") if isinstance(committed.get("item_head"), dict) else None
    require(type(revision) is int and revision > payload["expected_revision"] and put_retry.get("revision") == revision,
            "retry response and committed head revision must agree")
    require(isinstance(value.get("lookup_before"), dict) and value.get("lookup_after_crash") == value.get("lookup_before"),
            "lookup must survive crash recovery")
    lookup = value.get("lookup_after_retry")
    require(isinstance(lookup, dict) and lookup.get("path") == path and lookup.get("item") == item and lookup.get("item_revision") == revision,
            "lookup must expose the committed item revision")
    feed_before, feed_crash, feed_retry = (value.get(k) for k in ("feed_before", "feed_after_crash", "feed_after_retry"))
    feed_before_entries = feed_before.get("entries") if isinstance(feed_before, dict) else None
    feed_before_next = feed_before.get("next") if isinstance(feed_before, dict) else None
    feed_resumed_entries = feed_crash.get("entries") if isinstance(feed_crash, dict) else None
    require(
        isinstance(feed_before, dict)
        and isinstance(feed_before_entries, list)
        and len(feed_before_entries) == 1
        and isinstance(feed_before_entries[0], dict)
        and feed_before_entries[0].get("path") == path
        and feed_before_entries[0].get("item") == item
        and isinstance(feed_before_next, dict)
        and feed_before_next.get("owner") == owner
        and feed_before_next.get("watermark") == feed_before.get("watermark")
        and type(feed_before_next.get("after_sequence")) is int
        and isinstance(feed_crash, dict)
        and feed_crash.get("watermark") == feed_before.get("watermark")
        and isinstance(feed_resumed_entries, list)
        and len(feed_resumed_entries) == 1
        and isinstance(feed_resumed_entries[0], dict)
        and feed_resumed_entries[0].get("sequence") == feed_before_next.get("after_sequence", 0) + 1
        and feed_resumed_entries[0].get("path") == "/scm/b"
        and feed_resumed_entries[0].get("item") == "scm-entry-b"
        and feed_crash.get("next") is None
        and feed_retry == feed_crash,
        "feed cursor must resume unchanged across the crash and content-only retry",
    )
    snap_before, snap_crash, snap_retry = (value.get(k) for k in ("snapshot_before", "snapshot_after_crash", "snapshot_after_retry"))
    before_entries = snap_before.get("entries") if isinstance(snap_before, dict) else None
    before_next = snap_before.get("next") if isinstance(snap_before, dict) else None
    crash_entries = snap_crash.get("entries") if isinstance(snap_crash, dict) else None
    retry_entries = snap_retry.get("entries") if isinstance(snap_retry, dict) else None
    require(
        isinstance(snap_before, dict)
        and isinstance(before_entries, list)
        and len(before_entries) == 1
        and isinstance(before_entries[0], dict)
        and before_entries[0].get("path") == path
        and before_entries[0].get("item") == item
        and isinstance(before_next, dict)
        and before_next.get("owner") == owner
        and before_next.get("after_path") == path
        and before_next.get("entry_sequence") == snap_before.get("entry_sequence")
        and before_next.get("content_sequence") == snap_before.get("content_sequence")
        and isinstance(snap_crash, dict)
        and snap_crash.get("entry_sequence") == snap_before.get("entry_sequence")
        and snap_crash.get("content_sequence") == snap_before.get("content_sequence")
        and isinstance(crash_entries, list)
        and len(crash_entries) == 1
        and isinstance(crash_entries[0], dict)
        and crash_entries[0].get("path") == "/scm/b"
        and crash_entries[0].get("item") == "scm-entry-b"
        and snap_crash.get("next") is None
        and isinstance(snap_retry, dict)
        and snap_retry.get("entry_sequence") == snap_before.get("entry_sequence")
        and snap_retry.get("content_sequence", 0) > snap_before.get("content_sequence", 0),
        "snapshot cursor must resume across rollback and the refreshed snapshot must expose retry",
    )
    require(snap_retry.get("entry_sequence") == snap_before.get("entry_sequence") and snap_retry.get("content_sequence", 0) > snap_before.get("content_sequence", 0),
            "snapshot sequences must reflect only a content revision")
    require(isinstance(retry_entries, list) and len(retry_entries) == 1 and retry_entries[0].get("path") == path and retry_entries[0].get("item") == item and retry_entries[0].get("item_revision") == revision,
            "snapshot must show the mapped entry at the committed revision")


def validate_ozmafs_item_create_interrupted_write_recovery(value: Any) -> None:
    def require(condition: bool, message: str) -> None:
        if not condition:
            raise ValueError(f"ozmafs_item_create_interrupted_write_recovery {message}")

    owner = "windows-scm-integration-owner"
    item = "scm-item-create-crash"
    require(isinstance(value, dict) and value.get("status") == "passed", "must report passed")
    require(value.get("owner") == owner and value.get("item") == item, "wrong owner or item")
    require(value.get("cut_point") == "item_put_after_head", "wrong transaction cut point")
    payload = value.get("payload")
    require(payload == {"item": item, "bytes": list(b"scm-item-create-crash"), "expected_revision": 0},
            "must retain the exact new-item Put payload")
    expected_request = hashlib.sha256(json.dumps(["ozma_fs_put", payload], separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    expected_payload_digest = hashlib.sha256(json.dumps(payload, separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    require(value.get("request_id") == expected_request, "request ID does not bind the create payload")
    require(value.get("payload_sha256") == expected_payload_digest and SHA256_RE.fullmatch(str(value.get("crash_config_sha256", ""))),
            "payload or crash configuration digest is invalid")
    require(isinstance(value.get("transport_error"), str) and value["transport_error"], "must record lost signed response")
    require("not_found" in str(value.get("missing_before")) and "not_found" in str(value.get("missing_after_crash")),
            "new item must be absent before the cut and after rollback")
    pids = [value.get(key) for key in ("service_pid_before_cut", "service_pid_at_cut", "service_pid_after_recovery")]
    require(all(type(pid) is int and pid > 0 for pid in pids) and len(set(pids)) == 3,
            "must prove distinct service processes around crash and recovery")
    before, crashed, before_retry, committed, replayed, cleaned = (
        value.get(key) for key in ("state_before", "state_after_crash", "state_before_retry", "state_after_retry", "state_after_exact_replay", "state_after_cleanup")
    )
    require(all(isinstance(state, dict) for state in (before, crashed, before_retry, committed, replayed, cleaned)),
            "must include all database snapshots")
    required = {"owner", "item", "integrity_check", "foreign_key_violations", "revision_count", "max_revision", "revision_rows_sha256", "head_count", "head_rows_sha256", "receipt_count", "receipt_rows_sha256", "entry_count", "entry_rows_sha256", "change_count", "change_rows_sha256", "item_head", "request_receipt_present"}
    for state in (before, crashed, before_retry, committed, replayed):
        require(required <= state.keys() and state["owner"] == owner and state["item"] == item,
                "database snapshot is incomplete or incorrectly scoped")
        require(state["integrity_check"] == "ok" and state["foreign_key_violations"] == 0,
                "database integrity evidence is invalid")
        require(all(type(state[key]) is int and state[key] >= 0 for key in ("revision_count", "max_revision", "head_count", "receipt_count", "entry_count", "change_count")),
                "database counts are invalid")
        require(all(isinstance(state[key], str) and SHA256_RE.fullmatch(state[key]) for key in ("revision_rows_sha256", "head_rows_sha256", "receipt_rows_sha256", "entry_rows_sha256", "change_rows_sha256")),
                "database row digests are invalid")
    require(before["item_head"] is None and before["request_receipt_present"] is False
            and crashed == before and before_retry == before,
            "crash and restart must roll back the entire create transaction")
    require(committed["request_receipt_present"] is True
            and committed["revision_count"] == before["revision_count"] + 1
            and committed["max_revision"] == before["max_revision"] + 1
            and committed["head_count"] == before["head_count"] + 1
            and committed["receipt_count"] == before["receipt_count"] + 1,
            "exact retry must create one revision, head, and receipt")
    require(all(committed[key] != before[key] for key in (
        "revision_rows_sha256", "head_rows_sha256", "receipt_rows_sha256"
    )), "revision, head, and receipt table digests must reflect the new rows")
    require(all(committed[key] == before[key] for key in ("entry_count", "change_count", "entry_rows_sha256", "change_rows_sha256")),
            "item create must not mutate file-entry rows")
    require(committed["item_head"] == {"revision": before["max_revision"] + 1, "digest": hashlib.sha256(bytes(payload["bytes"])).hexdigest(),
                                       "payload_sha256": hashlib.sha256(bytes(payload["bytes"])).hexdigest(),
                                       "payload_bytes": len(payload["bytes"])},
            "committed head does not match the created item")
    require(replayed == committed, "exact replay must leave all durable state unchanged")
    require(cleaned == before, "temporary created item cleanup must restore the baseline")
    retry, replay = value.get("retry"), value.get("replay")
    require(isinstance(retry, dict) and retry == replay and retry.get("outcome") == "committed"
            and retry.get("revision") == before["max_revision"] + 1 and retry.get("request_id") == expected_request,
            "retry response must be stable and identify the new global revision")
    created = value.get("created_item")
    require(isinstance(created, dict) and created.get("revision") == before["max_revision"] + 1 and created.get("bytes") == payload["bytes"],
            "signed Get must expose the committed created item")


def validate_file_entry_cursor_authorization(value: Any, restart_case: Any = None) -> None:
    owner = "windows-scm-integration-owner"

    def unchanged_rows(candidate: Any) -> bool:
        if not isinstance(candidate, dict):
            return False
        before = candidate.get("rows_before")
        after = candidate.get("rows_after")
        return (
            isinstance(before, dict)
            and isinstance(after, dict)
            and before.keys() == {"entries", "changes"}
            and after.keys() == {"entries", "changes"}
            and all(type(before.get(field)) is int for field in ("entries", "changes"))
            and before["entries"] > 0
            and before["changes"] > 0
            and before == after
        )

    if not isinstance(value, dict) or value.get("status") != "passed" or value.get("owner") != owner:
        raise ValueError("file_entry_cursor_authorization must report passed for the service owner")
    foreign = value.get("foreign_owner")
    stale = value.get("stale")
    content_update = value.get("content_revision_update")
    revoked = value.get("catalog_revocation")
    entry_b_id = value.get("entry_b_id")
    entry_a_id = value.get("entry_a_id")
    entry_b_revision = value.get("entry_b_revision")

    def committed_page(candidate: Any) -> bool:
        if not isinstance(candidate, dict) or candidate.keys() != {"next_sequence", "has_more", "entries"}:
            return False
        if type(candidate.get("next_sequence")) is not int or candidate["next_sequence"] < 0:
            return False
        entries = candidate.get("entries")
        if type(candidate.get("has_more")) is not bool or not isinstance(entries, list):
            return False
        for entry in entries:
            if (
                not isinstance(entry, dict)
                or entry.keys() != {"sequence", "item", "revision", "digest", "bytes"}
                or type(entry.get("sequence")) is not int
                or entry["sequence"] <= 0
                or not isinstance(entry.get("item"), str)
                or type(entry.get("revision")) is not int
                or entry["revision"] <= 0
                or not isinstance(entry.get("digest"), str)
                or not SHA256_RE.fullmatch(entry["digest"])
                or type(entry.get("bytes")) is not int
                or entry["bytes"] < 0
            ):
                return False
        return True

    committed_feed = content_update.get("committed_feed") if isinstance(content_update, dict) else None
    feed_before_sequence = committed_feed.get("before_sequence") if isinstance(committed_feed, dict) else None
    feed_after_crash = committed_feed.get("after_crash") if isinstance(committed_feed, dict) else None
    feed_after_retry = committed_feed.get("after_retry") if isinstance(committed_feed, dict) else None
    feed_after_replay = committed_feed.get("after_replay") if isinstance(committed_feed, dict) else None
    feed_after_commit_cursor = committed_feed.get("after_commit_cursor") if isinstance(committed_feed, dict) else None
    feed_foreign_owner = committed_feed.get("foreign_owner_page") if isinstance(committed_feed, dict) else None
    expected_commit_record = None
    if (
        isinstance(content_update, dict)
        and type(feed_before_sequence) is int
        and feed_before_sequence >= 0
        and committed_page(feed_after_retry)
        and isinstance(feed_after_retry.get("entries"), list)
        and len(feed_after_retry["entries"]) == 1
    ):
        expected_commit_record = feed_after_retry["entries"][0]
    expected_content_digest = hashlib.sha256(b"scm-entry-a-crash").hexdigest()
    pids = (
        [revoked.get(field) for field in ("service_pid_before", "service_pid_without_read", "service_pid_after_restore")]
        if isinstance(revoked, dict)
        else []
    )
    if (
        value.get("valid_owner_cursor_resume") != "passed"
        or type(entry_b_id) is not int
        or entry_b_id <= 0
        or type(entry_a_id) is not int
        or entry_a_id <= 0
        or entry_b_id <= entry_a_id
        or type(entry_b_revision) is not int
        or entry_b_revision <= 0
        or not isinstance(foreign, dict)
        or foreign.get("feed_error") != "invalid_request"
        or foreign.get("snapshot_error") != "invalid_request"
        or foreign.get("cursor_owner") != "foreign-scm-integration-owner"
        or not unchanged_rows(foreign)
        or not unchanged_rows(
            {
                "rows_before": foreign.get("foreign_rows_before"),
                "rows_after": foreign.get("foreign_rows_after"),
            }
        )
        or any(
            type(foreign.get(field)) is not int or foreign[field] <= 0
            for field in (
                "service_pid_before",
                "service_pid_as_foreign_owner",
                "service_pid_after_owner_restore",
            )
        )
        or len(
            {
                foreign.get("service_pid_before"),
                foreign.get("service_pid_as_foreign_owner"),
                foreign.get("service_pid_after_owner_restore"),
            }
        )
        != 3
        or not isinstance(stale, dict)
        or stale.get("feed_error") != "invalid_request"
        or stale.get("snapshot_error") != "invalid_request"
        or not unchanged_rows(stale)
        or not isinstance(content_update, dict)
        or content_update.get("snapshot_error") != "invalid_request"
        or content_update.get("put_outcome") != "committed"
        or not isinstance(committed_feed, dict)
        or committed_feed.keys() != {
            "before_sequence", "after_crash", "after_retry", "after_replay",
            "after_commit_cursor", "foreign_owner_page",
        }
        or type(feed_before_sequence) is not int
        or feed_before_sequence < 0
        or not committed_page(feed_after_crash)
        or feed_after_crash.get("next_sequence") != feed_before_sequence
        or feed_after_crash.get("has_more") is not False
        or feed_after_crash.get("entries") != []
        or expected_commit_record is None
        or expected_commit_record.get("sequence") != feed_before_sequence + 1
        or expected_commit_record.get("item") != "scm-entry-a"
        or expected_commit_record.get("revision") != content_update.get("new_item_revision")
        or expected_commit_record.get("bytes") != 17
        or expected_commit_record.get("digest") != expected_content_digest
        or feed_after_retry.get("next_sequence") != feed_before_sequence + 1
        or feed_after_retry.get("has_more") is not False
        or not committed_page(feed_after_replay)
        or feed_after_replay != feed_after_retry
        or not committed_page(feed_after_commit_cursor)
        or feed_after_commit_cursor.get("next_sequence") != feed_before_sequence + 1
        or feed_after_commit_cursor.get("has_more") is not False
        or feed_after_commit_cursor.get("entries") != []
        or not committed_page(feed_foreign_owner)
        or any(entry.get("item") == "scm-entry-a" for entry in feed_foreign_owner.get("entries", []))
        or type(content_update.get("old_item_revision")) is not int
        or type(content_update.get("new_item_revision")) is not int
        or content_update["new_item_revision"] <= content_update["old_item_revision"]
        or not unchanged_rows(
            {
                "rows_before": content_update.get("rows_before"),
                "rows_after": content_update.get("rows_after"),
            }
        )
        or not isinstance(content_update.get("lookup_before"), dict)
        or not isinstance(content_update.get("lookup_after"), dict)
        or content_update["lookup_before"].get("entry_id") != entry_a_id
        or content_update["lookup_after"].get("entry_id") != entry_a_id
        or content_update["lookup_before"].get("path") != "/scm/a"
        or content_update["lookup_after"].get("path") != "/scm/a"
        or content_update["lookup_before"].get("item") != "scm-entry-a"
        or content_update["lookup_after"].get("item") != "scm-entry-a"
        or content_update["lookup_before"].get("item_revision")
        != content_update.get("old_item_revision")
        or content_update["lookup_after"].get("item_revision")
        != content_update.get("new_item_revision")
        or not isinstance(content_update.get("snapshot_before"), dict)
        or not isinstance(content_update.get("snapshot_after"), dict)
        or content_update["snapshot_before"].get("entry_sequence")
        != content_update["snapshot_after"].get("entry_sequence")
        or type(content_update["snapshot_before"].get("content_sequence")) is not int
        or type(content_update["snapshot_after"].get("content_sequence")) is not int
        or content_update["snapshot_after"]["content_sequence"]
        <= content_update["snapshot_before"]["content_sequence"]
        or content_update["snapshot_before"].get("entries")
        != [
            {
                "entry_id": entry_a_id,
                "path": "/scm/a",
                "item": "scm-entry-a",
                "item_revision": content_update.get("old_item_revision"),
            }
        ]
        or content_update["snapshot_after"].get("entries")
        != [
            {
                "entry_id": entry_a_id,
                "path": "/scm/a",
                "item": "scm-entry-a",
                "item_revision": content_update.get("new_item_revision"),
            }
        ]
        or not isinstance(content_update["snapshot_before"].get("next"), dict)
        or content_update["snapshot_before"]["next"].get("after_path") != "/scm/a"
        or not isinstance(revoked, dict)
        or revoked.get("removed_capability") != "org.ozma.fs.read"
        or not isinstance(revoked.get("revoked_catalog_sha256"), str)
        or not SHA256_RE.fullmatch(revoked["revoked_catalog_sha256"])
        or revoked.get("feed_error") != "denied"
        or revoked.get("snapshot_error") != "denied"
        or not unchanged_rows(revoked)
        or revoked.get("restored_capability_requests_succeeded") is not True
        or revoked.get("restored_feed_entries") != [
            {
                "sequence": 2,
                "kind": "created",
                "entry_id": value.get("entry_b_id"),
                "old_path": None,
                "path": "/scm/b",
                "item": "scm-entry-b",
                "item_revision": value.get("entry_b_revision"),
                "replaced_entry_id": None,
            }
        ]
        or revoked.get("restored_snapshot_entries") != [
            {
                "entry_id": value.get("entry_b_id"),
                "path": "/scm/b",
                "item": "scm-entry-b",
                "item_revision": value.get("entry_b_revision"),
            }
        ]
        or any(type(pid) is not int or pid <= 0 for pid in pids)
        or len(set(pids)) != 3
    ):
        raise ValueError(
            "file_entry_cursor_authorization must prove foreign and stale cursor denial without effects and read-grant removal/restoration across service restarts"
        )
    if isinstance(restart_case, dict) and (
        value.get("entry_a_id") != restart_case.get("entry_a_id")
        or value.get("entry_b_id") != restart_case.get("entry_b_id")
    ):
        raise ValueError("file-entry authorization IDs must match the owner-scoped service restart entries")


def validate_settings_replay_conflict(value: Any) -> None:
    if not isinstance(value, dict):
        raise ValueError("restart_and_durable_replay must include settings replay evidence")
    request_id = value.get("settings_replay_request_id")
    stale_cas_request_id = value.get("settings_stale_cas_request_id")
    conflict = value.get("settings_stale_cas_error")
    if (
        not isinstance(request_id, str)
        or not SHA256_RE.fullmatch(request_id)
        or not isinstance(stale_cas_request_id, str)
        or not SHA256_RE.fullmatch(stale_cas_request_id)
        or stale_cas_request_id == request_id
        or value.get("settings_replay_revision") != 1
        or value.get("settings_stale_cas_conflict") is not True
        or not isinstance(conflict, str)
        or not re.search(r'\{"Err":"conflict"\}', conflict)
        or value.get("settings_value_after_stale_cas") != "blue"
        or value.get("settings_revision_after_stale_cas") != 1
    ):
        raise ValueError(
            "settings restart case must prove exact replay, stale-CAS conflict, unchanged value, and receipt-cap behavior"
        )
    cap = value.get("settings_receipt_cap")
    required = {
        "status",
        "app_id",
        "namespace",
        "receipt_count_before",
        "receipt_count_added",
        "receipt_count_at_capacity",
        "receipt_count_after_rejected_put",
        "original_request_id",
        "original_replay_request_id",
        "original_replay_revision",
        "original_replay_exact",
        "overflow_request_id",
        "overflow_error",
        "setting_revision_after_rejected_put",
        "setting_value_after_rejected_put",
        "original_receipt_present",
        "overflow_receipt_present",
        "pid_before_seed",
        "pid_after_restart",
        "pid_after_requests",
        "service_running_after_requests",
    }
    if not isinstance(cap, dict) or cap.keys() != required:
        raise ValueError("settings receipt-cap case must include the complete evidence schema")
    overflow_request_id = cap.get("overflow_request_id")
    overflow_error = cap.get("overflow_error")
    count_before = cap.get("receipt_count_before")
    count_added = cap.get("receipt_count_added")
    capacity = 4096
    if (
        cap.get("status") != "passed"
        or cap.get("app_id") != "org.ozma.scm-test"
        or cap.get("namespace") != "org.ozma.scm-test.private"
        or type(count_before) is not int
        or not 1 <= count_before < capacity
        or type(count_added) is not int
        or count_added != capacity - count_before
        or type(cap.get("receipt_count_at_capacity")) is not int
        or cap.get("receipt_count_at_capacity") != capacity
        or type(cap.get("receipt_count_after_rejected_put")) is not int
        or cap.get("receipt_count_after_rejected_put") != capacity
        or cap.get("original_request_id") != request_id
        or cap.get("original_replay_request_id") != request_id
        or type(cap.get("original_replay_revision")) is not int
        or cap.get("original_replay_revision") != 1
        or cap.get("original_replay_exact") is not True
        or not isinstance(overflow_request_id, str)
        or not SHA256_RE.fullmatch(overflow_request_id)
        or overflow_request_id == request_id
        or not isinstance(overflow_error, str)
        or not re.search(r'\{"Err":"resource_exhausted"\}', overflow_error)
        or type(cap.get("setting_revision_after_rejected_put")) is not int
        or cap.get("setting_revision_after_rejected_put") != 1
        or cap.get("setting_value_after_rejected_put") != "blue"
        or cap.get("original_receipt_present") is not True
        or cap.get("overflow_receipt_present") is not False
        or type(cap.get("pid_before_seed")) is not int
        or cap["pid_before_seed"] <= 0
        or type(cap.get("pid_after_restart")) is not int
        or cap["pid_after_restart"] <= 0
        or cap["pid_after_restart"] == cap["pid_before_seed"]
        or type(cap.get("pid_after_requests")) is not int
        or cap["pid_after_requests"] != cap["pid_after_restart"]
        or cap.get("service_running_after_requests") is not True
    ):
        raise ValueError(
            "settings receipt-cap case must prove exact replay, typed cap denial, unchanged value, and service restart"
        )


def validate_dashboard_service_session(value: Any, fixture_root: str, catalog_sha256: str) -> None:
    """Bind the installed service's Dashboard child to the checked-in portable manifest."""
    if not isinstance(value, dict) or value.get("status") != "passed":
        raise ValueError("dashboard_service_session must report passed")
    if value.get("installed_catalog_sha256") != catalog_sha256:
        raise ValueError("dashboard session report digest must match the catalog installed for service start")
    manifest_path = PROJECT_ROOT / "apps/core-dashboard-cli/app-manifest.json"
    deployment_path = PROJECT_ROOT / "apps/core-dashboard-cli/deployment-v1.json"
    spec = importlib.util.spec_from_file_location(
        "ozma_dashboard_portable_manifest", PROJECT_ROOT / "scripts/dashboard_portable_manifest.py"
    )
    if spec is None or spec.loader is None:
        raise ValueError("cannot load Dashboard portable manifest mapping")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    manifest = module.load_json(manifest_path)
    deployment = module.load_json(deployment_path)
    if manifest.get("package_digest") != module.package_digest(manifest, deployment, PROJECT_ROOT):
        raise ValueError("Dashboard public manifest package digest is stale")
    runtime = module.runtime_manifest(manifest, deployment)
    if "org.ozma.fs.read" not in runtime.get("required_capabilities", []):
        raise ValueError("Dashboard portable manifest must require org.ozma.fs.read for file-entry reads")
    if "org.ozma.workload.get" not in runtime.get("optional_capabilities", []):
        raise ValueError("Dashboard portable manifest must declare optional org.ozma.workload.get")
    normalize_lines = lambda data: data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    manifest_sha = hashlib.sha256(normalize_lines(manifest_path.read_bytes())).hexdigest()
    deployment_sha = hashlib.sha256(normalize_lines(deployment_path.read_bytes())).hexdigest()
    runtime_bytes = module.runtime_manifest_bytes(runtime)
    runtime_sha = hashlib.sha256(runtime_bytes).hexdigest()

    expected = {
        "manifest_source": "apps/core-dashboard-cli/app-manifest.json",
        "deployment_source": "apps/core-dashboard-cli/deployment-v1.json",
        "app_id": manifest["app_id"],
        "package_digest": manifest["package_digest"],
        "required_capabilities": runtime["required_capabilities"],
        "manifest_sha256": manifest_sha,
        "deployment_sha256": deployment_sha,
        "runtime_manifest_sha256": runtime_sha,
        "runtime_manifest": runtime,
        "granted_capabilities": sorted(
            set(runtime["required_capabilities"])
            | {"org.ozma.log.append", "org.ozma.workload.get"}
        ),
        "selected_optional_capabilities": ["org.ozma.log.append", "org.ozma.workload.get"],
        "allowed_operations": [3, 5, 6, 14, 20, 30, 35, 36, 37],
        "settings": {
            "namespace": runtime["settings"]["namespace"],
            "max_value_bytes": runtime["settings"]["max_value_bytes"],
        },
        "log_limits": runtime["log_limits"],
        "catalog_entry_bound_to_child": True,
    }
    for field, expected_value in expected.items():
        if value.get(field) != expected_value:
            raise ValueError(f"dashboard_service_session {field} does not match the portable manifest")
    if value.get("runtime_manifest_path") != "control/dashboard-runtime-manifest.json":
        raise ValueError("dashboard_service_session runtime manifest must be staged under the fixture control directory")
    executable_sha = value.get("dashboard_executable_sha256")
    if not isinstance(executable_sha, str) or not SHA256_RE.fullmatch(executable_sha):
        raise ValueError("dashboard_service_session must record the Dashboard executable SHA-256")
    dashboard_app_instance = value.get("app_instance")
    dashboard_session = value.get("session")
    if not all(isinstance(item, str) and item for item in (dashboard_app_instance, dashboard_session)):
        raise ValueError("dashboard_service_session must record its app-instance and session bindings")
    if not isinstance(value.get("owner"), str) or not value["owner"]:
        raise ValueError("dashboard_service_session must record its log owner binding")

    dashboard_identity = value.get("dashboard_identity")
    admin_identity = value.get("administrative_identity")
    for label, identity in (("Dashboard", dashboard_identity), ("administrative", admin_identity)):
        if not isinstance(identity, dict):
            raise ValueError(f"dashboard_service_session must record {label} identity")
        if (
            type(identity.get("pid")) is not int or identity["pid"] <= 0
            or type(identity.get("process_created_filetime")) is not int
            or identity["process_created_filetime"] <= 0
            or not _valid_sid(identity.get("token_user_sid"))
            or not isinstance(identity.get("executable_path"), str)
            or not identity["executable_path"]
        ):
            raise ValueError(f"dashboard_service_session {label} process identity is invalid")
    if dashboard_identity["pid"] == admin_identity["pid"]:
        raise ValueError("Dashboard child and administrative test session must use distinct processes")
    if dashboard_identity["token_user_sid"] != admin_identity["token_user_sid"]:
        raise ValueError("Dashboard and administrative test session must run under the fixture caller SID")
    if not _path_is_within(dashboard_identity["executable_path"], fixture_root):
        raise ValueError("Dashboard executable must be staged within the isolated fixture root")
    if dashboard_identity.get("executable_sha256") != executable_sha:
        raise ValueError("Dashboard process identity executable digest does not match staged executable")
    if admin_identity.get("app_id") != "org.ozma.scm-test" or not all(
        isinstance(admin_identity.get(field), str) and admin_identity[field]
        for field in ("app_instance", "session", "owner")
    ):
        raise ValueError("administrative test session must retain its explicit SCM identity")
    if admin_identity.get("owner") != "windows-scm-integration-owner":
        raise ValueError("administrative session must retain its signed workload receipt owner")
    if value["app_instance"] != f"dashboard-scm-{dashboard_identity['pid']}" or value["session"] != f"dashboard-scm-session-{dashboard_identity['pid']}":
        raise ValueError("Dashboard app/session binding must be derived from its child process identity")
    if not isinstance(value.get("owner"), str) or not re.fullmatch(
        r"dashboard-scm-owner-[0-9]+[0-9a-f]{1,10}", value["owner"]
    ):
        raise ValueError("Dashboard owner must use the stable fixture nonce binding")
    file_reads = value.get("file_entry_reads")
    file_owner = value["owner"]
    reads_entries = file_reads.get("entries") if isinstance(file_reads, dict) else None
    if (
        not isinstance(reads_entries, list) or len(reads_entries) != 2
        or not all(isinstance(entry, dict) for entry in reads_entries)
        or any(type(entry.get("entry_id")) is not int or entry["entry_id"] <= 0 for entry in reads_entries)
        or any(type(entry.get("item_revision")) is not int or entry["item_revision"] <= 0 for entry in reads_entries)
        or reads_entries[0]["entry_id"] >= reads_entries[1]["entry_id"]
    ):
        raise ValueError("Dashboard file-entry read evidence must contain distinct increasing positive entry IDs")
    foreign_owner = "windows-dashboard-foreign-owner"
    entry_a = {"entry_id": reads_entries[0]["entry_id"], "path": "/dashboard/a", "item": "dashboard-file-a", "item_revision": reads_entries[0]["item_revision"]}
    entry_b = {"entry_id": reads_entries[1]["entry_id"], "path": "/dashboard/b", "item": "dashboard-file-b", "item_revision": reads_entries[1]["item_revision"]}
    expected_file_reads = {
        "owner": file_owner,
        "foreign_owner": foreign_owner,
        "entries": [entry_a, entry_b],
        "rows_before": {"entries": 2, "changes": 2},
        "rows_after": {"entries": 2, "changes": 2},
        "foreign_rows_before": {"entries": 1, "changes": 1},
        "foreign_rows_after": {"entries": 1, "changes": 1},
        "lookup": entry_a,
        "feed_first": {
            "watermark": 2,
            "entries": [{"sequence": 1, "kind": "created", **entry_a, "old_path": None, "replaced_entry_id": None}],
            "next": {"owner": file_owner, "watermark": 2, "after_sequence": 1},
        },
        "snapshot_first": {
            "entry_sequence": 2,
            "content_sequence": 3,
            "entries": [entry_a],
            "next": {"owner": file_owner, "entry_sequence": 2, "content_sequence": 3, "after_path": "/dashboard/a"},
        },
        "foreign_path": "/dashboard/foreign",
        "foreign_lookup_fault": "not_found",
        "foreign_feed_cursor_fault": "invalid_request",
        "foreign_snapshot_cursor_fault": "invalid_request",
    }
    if file_reads != expected_file_reads:
        raise ValueError("Dashboard service session must prove owner-scoped file-entry lookup, feed, snapshot, and foreign denial")
    status_snapshot = value.get("status_snapshot")
    expected_status = {
        "source": "simulated_development",
        "profile": "org.ozma.indicators/1",
        "generation": 7,
        "sequence": 11,
        "flags_v1": 5,
        "flags": {"online": True, "muted": False, "charging": True},
    }
    if not isinstance(status_snapshot, dict) or any(
        status_snapshot.get(key) != expected for key, expected in expected_status.items()
    ) or type(status_snapshot.get("captured_at_ms")) is not int or status_snapshot["captured_at_ms"] <= 0:
        raise ValueError("Dashboard service session must prove the configured simulated StatusRead snapshot")
    expected_admin_capabilities = [
        "org.ozma.app.settings.private", "org.ozma.fs.read", "org.ozma.fs.write",
        "org.ozma.workload.submit", "org.ozma.workload.get", "org.ozma.workload.stop",
        "org.ozma.log.append", "org.ozma.log.read",
    ]
    expected_admin_operations = [2, 3, 4, 5, 6, 7, 8, 14, 20, 21, 22, 35, 36, 37, 46, 47]
    if admin_identity.get("granted_capabilities") != expected_admin_capabilities or admin_identity.get("allowed_operations") != expected_admin_operations:
        raise ValueError("administrative session must retain the explicit SCM fixture grants separately")
    binding = value.get("catalog_entry_binding")
    expected_binding = {
        "process_id": dashboard_identity["pid"],
        "process_created_filetime": dashboard_identity["process_created_filetime"],
        "token_user_sid_hex": _sid_hex(dashboard_identity["token_user_sid"]),
        "executable_path": dashboard_identity["executable_path"],
        "artifact_sha256": executable_sha,
        "app_id": manifest["app_id"],
        "app_instance": dashboard_app_instance,
        "session": dashboard_session,
        "owner": value["owner"],
        "granted_capabilities": expected["granted_capabilities"],
        "allowed_operations": expected["allowed_operations"],
        "settings": expected["settings"],
        "log_limits": expected["log_limits"],
    }
    if binding != expected_binding:
        raise ValueError("dashboard catalog entry must bind exact process identity and manifest-derived session grants")
    if admin_identity["app_instance"] == value.get("app_instance") or admin_identity["session"] == value.get("session"):
        raise ValueError("Dashboard and administrative test sessions must have distinct app/session bindings")
    calls = value.get("calls")
    expected_calls = {
        "status_read": "passed", "workload_get": "passed", "settings_put": "passed", "settings_get": "passed", "log_append": "passed",
        "file_entry_lookup": "passed", "file_entry_feed_first_page": "passed",
        "file_entry_snapshot_first_page": "passed", "file_entry_foreign_lookup": "not_found",
        "file_entry_foreign_feed_cursor": "invalid_request", "file_entry_foreign_snapshot_cursor": "invalid_request",
    }
    if calls != expected_calls:
        raise ValueError("dashboard_service_session must prove StatusRead, observed-only WorkloadGet, SettingsPut/Get, LogAppend, and owner-scoped file-entry reads")
    workload_observation = value.get("workload_get_observation")
    expected_workload_observation = {
        "source": "scm_test_host_owned_observed_only",
        "workload_id": "dashboard-self",
        "desired_phase": "running",
        "observed_phase": "running",
        "artifact_sha256": executable_sha,
        "client_selected_process_fields": False,
    }
    if workload_observation != expected_workload_observation:
        raise ValueError("Dashboard WorkloadGet must bind the manifest executable and report observed-only server-owned state")
    if value.get("child_exit_code") != 0:
        raise ValueError("manifest-bound Dashboard service smoke must exit successfully")


def validate_status_read_authorization(value: Any, dashboard_session: Any) -> None:
    """Require a signed catalog caller without StatusRead authority to be denied."""
    if not isinstance(value, dict) or value.get("status") != "passed":
        raise ValueError("status_read_authorization must report passed")
    if not isinstance(dashboard_session, dict):
        raise ValueError("status_read_authorization requires the positive Dashboard service session")
    admin = dashboard_session.get("administrative_identity")
    if not isinstance(admin, dict):
        raise ValueError("status_read_authorization requires the signed administrative identity")
    expected = {
        "caller_pid": admin.get("pid"),
        "requested_profile": "org.ozma.indicators/1",
        "capability": "org.ozma.status.read",
        "capability_granted": False,
        "operation": "status_read",
        "operation_id": 30,
        "operation_allowed": False,
        "fault": "denied",
    }
    for field, expected_value in expected.items():
        if value.get(field) != expected_value:
            raise ValueError(f"status_read_authorization {field} does not prove the ungranted denial")
    if type(value.get("caller_pid")) is not int or value["caller_pid"] <= 0:
        raise ValueError("status_read_authorization caller PID is invalid")
    if type(value.get("capability_granted")) is not bool or type(value.get("operation_allowed")) is not bool:
        raise ValueError("status_read_authorization grant and operation evidence must be booleans")
    if "org.ozma.status.read" in admin.get("granted_capabilities", []):
        raise ValueError("administrative StatusRead denial caller must lack the capability grant")
    if 30 in admin.get("allowed_operations", []):
        raise ValueError("administrative StatusRead denial caller must lack operation 30")
    if dashboard_session.get("calls", {}).get("status_read") != "passed":
        raise ValueError("status_read_authorization must retain the positive Dashboard StatusRead case")


def validate_status_read_unavailable_source(value: Any, dashboard_session: Any) -> None:
    """Require an authorized caller to receive Unavailable with no source configured."""
    if not isinstance(value, dict) or value.get("status") != "passed":
        raise ValueError("status_read_unavailable_source must report passed")
    admin = dashboard_session.get("administrative_identity") if isinstance(dashboard_session, dict) else None
    if not isinstance(admin, dict):
        raise ValueError("status_read_unavailable_source requires the signed administrative identity")
    catalog_digest = value.get("installed_catalog_sha256")
    if not isinstance(catalog_digest, str) or not SHA256_RE.fullmatch(catalog_digest):
        raise ValueError("status_read_unavailable_source must retain the temporary signed catalog digest")
    expected_grants = sorted(set(admin.get("granted_capabilities", [])) | {"org.ozma.status.read"})
    expected_operations = sorted(set(admin.get("allowed_operations", [])) | {30})
    expected = {
        "caller_pid": admin.get("pid"),
        "requested_profile": "org.ozma.indicators/1",
        "capability": "org.ozma.status.read",
        "capability_granted": True,
        "operation": "status_read",
        "operation_id": 30,
        "operation_allowed": True,
        "status_source_configured": False,
        "fallback_used": False,
        "result": {"Err": "unavailable"},
        "fault": "unavailable",
        "service_state": "running",
        "catalog_entry_granted_capabilities": expected_grants,
        "catalog_entry_allowed_operations": expected_operations,
    }
    for field, expected_value in expected.items():
        if value.get(field) != expected_value:
            raise ValueError(f"status_read_unavailable_source {field} does not prove authorized unavailability")
    if type(value.get("caller_pid")) is not int or value["caller_pid"] <= 0:
        raise ValueError("status_read_unavailable_source caller PID is invalid")
    if type(value.get("service_pid")) is not int or value["service_pid"] <= 0:
        raise ValueError("status_read_unavailable_source service PID is invalid")
    if value["service_pid"] == value["caller_pid"]:
        raise ValueError("status_read_unavailable_source must distinguish the service and caller processes")
    if type(value.get("capability_granted")) is not bool or type(value.get("operation_allowed")) is not bool:
        raise ValueError("status_read_unavailable_source grant and operation evidence must be booleans")
    if dashboard_session.get("calls", {}).get("status_read") != "passed":
        raise ValueError("status_read_unavailable_source must retain the positive Dashboard StatusRead case")


def _workload_request_id(operation: str, payload: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps((operation, payload), separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()


def validate_workload_stop_receipt_capacity(
    value: Any,
    dashboard_session: Any,
    crash_recovery: Any,
    launch_artifact_sha256: str,
) -> None:
    """Require SCM-level proof that Stop retains reserved receipt space at Submit capacity."""
    expected_keys = {
        "status", "receipt_capacity", "seed_scope", "seed_operation", "seed_rows_validated",
        "seed_receipt_prefix", "service_pid_terminated", "service_pid_after_crash_recovery",
        "service_pid_after_stop_replay", "service_pid_after_seed_cleanup", "receipt_count_before_seed",
        "seed_receipts_added", "receipt_count_at_submit_capacity", "record_count_before_seed",
        "record_count_at_submit_capacity", "store_revision_before_seed", "preserved_lifecycle_ping",
        "hard_crash_submit_replay", "resume_markers_before_replay", "resume_markers_after_replay",
        "stop_request_id", "stop_at_capacity", "receipt_count_after_stop", "stop_replay_after_restart",
        "receipt_count_after_stop_replay", "record_after_stop", "stop_replay_exact",
        "stop_replay_preserved_state", "resume_markers_after_stop_replay", "service_running_after_stop",
        "service_running_after_stop_replay", "overflow_request_id", "overflow_fault",
        "overflow_record_present", "overflow_receipt_present", "receipt_count_after_overflow",
        "record_count_after_overflow", "resume_markers_after_overflow", "service_running_after_overflow",
        "receipt_seed_rows_removed_after_case", "receipt_count_after_seed_cleanup",
        "record_count_after_seed_cleanup",
    }
    if not isinstance(value, dict) or value.keys() != expected_keys or value.get("status") != "passed":
        raise ValueError("workload_stop_receipt_capacity must include its exact passed evidence shape")
    admin = dashboard_session.get("administrative_identity") if isinstance(dashboard_session, dict) else None
    if not isinstance(admin, dict):
        raise ValueError("workload_stop_receipt_capacity requires the signed administrative session scope")
    expected_scope = {
        "owner": admin.get("owner"),
        "app_instance": admin.get("app_instance"),
        "session": admin.get("session"),
    }
    ping = value.get("preserved_lifecycle_ping")
    ping_receipt = ping.get("receipt") if isinstance(ping, dict) else None
    ping_record = ping.get("record_after_crash") if isinstance(ping, dict) else None
    ping_record_after_replay = ping.get("record_after_replay") if isinstance(ping, dict) else None
    ping_replay = ping.get("exact_replay") if isinstance(ping, dict) else None
    hard = value.get("hard_crash_submit_replay")
    hard_get = hard.get("get_after_restart") if isinstance(hard, dict) else None
    hard_replay = hard.get("exact_replay") if isinstance(hard, dict) else None
    stop = value.get("stop_at_capacity")
    stop_replay = value.get("stop_replay_after_restart")
    overflow_id = _workload_request_id("workload_submit", {
        "workload_id": "lifecycle-stop-cap-overflow",
        "expected_store_revision": 10,
        "backend": "native_process",
        "artifact_digest": launch_artifact_sha256,
    })
    expected_ping_id = _workload_request_id("workload_submit", {
        "workload_id": "lifecycle-ping",
        "expected_store_revision": 0,
        "backend": "native_process",
        "artifact_digest": launch_artifact_sha256,
    })
    expected_hard_submit_id = _workload_request_id("workload_submit", {
        "workload_id": "lifecycle-hard-crash",
        "expected_store_revision": 8,
        "backend": "native_process",
        "artifact_digest": launch_artifact_sha256,
    })
    expected_stop_id = _workload_request_id("workload_stop", {
        "workload_id": "lifecycle-hard-crash",
        "expected_workload_revision": 1,
    })
    before = value.get("receipt_count_before_seed")
    added = value.get("seed_receipts_added")
    record_count = value.get("record_count_before_seed")
    seed_store = value.get("store_revision_before_seed")
    pids = [
        value.get("service_pid_terminated"),
        value.get("service_pid_after_crash_recovery"),
        value.get("service_pid_after_stop_replay"),
        value.get("service_pid_after_seed_cleanup"),
    ]
    receipt_counts = [
        value.get("receipt_count_at_submit_capacity"),
        value.get("receipt_count_after_stop"),
        value.get("receipt_count_after_stop_replay"),
        value.get("receipt_count_after_overflow"),
    ]
    if (
        value.get("receipt_capacity") != 4096
        or value.get("seed_scope") != expected_scope
        or value.get("seed_operation") != "submit"
        or value.get("seed_rows_validated") is not True
        or value.get("seed_receipt_prefix") != "scm-stop-reserve-seed-"
        or type(before) is not int or not 1 <= before < 4096
        or type(added) is not int or added != 4096 - before
        or receipt_counts != [4096, 4097, 4097, 4097]
        or type(record_count) is not int or record_count <= 0
        or value.get("record_count_at_submit_capacity") != record_count
        or value.get("record_count_after_overflow") != record_count
        or value.get("record_count_after_seed_cleanup") != record_count
        or type(seed_store) is not int or seed_store != 9
        or value.get("receipt_seed_rows_removed_after_case") != added
        or value.get("receipt_count_after_seed_cleanup") != before + 1
        or any(type(pid) is not int or pid <= 0 for pid in pids)
        or len(set(pids)) != len(pids)
        or type(value.get("resume_markers_before_replay")) is not int
        or value.get("resume_markers_before_replay") <= 0
        or type(value.get("resume_markers_after_replay")) is not int
        or value.get("resume_markers_after_replay") != value.get("resume_markers_before_replay")
        or type(value.get("resume_markers_after_stop_replay")) is not int
        or value.get("resume_markers_after_stop_replay") != value.get("resume_markers_before_replay")
        or type(value.get("resume_markers_after_overflow")) is not int
        or value.get("resume_markers_after_overflow") != value.get("resume_markers_before_replay")
        or value.get("service_running_after_stop") is not True
        or value.get("service_running_after_stop_replay") is not True
        or value.get("service_running_after_overflow") is not True
        or not isinstance(crash_recovery, dict)
        or value.get("service_pid_terminated") != crash_recovery.get("pid_terminated")
        or value.get("service_pid_after_crash_recovery") != crash_recovery.get("pid_after")
        or not isinstance(ping, dict)
        or ping.keys() != {"workload_id", "receipt", "replay_request_id", "record_after_crash", "record_after_replay", "exact_replay", "replay_did_not_launch"}
        or ping.get("workload_id") != "lifecycle-ping"
        or ping.get("replay_request_id") != expected_ping_id
        or not isinstance(ping_receipt, dict)
        or ping_receipt.keys() != {"request_id", "operation", "store_revision", "workload_revision", "request_hash_sha256"}
        or ping_receipt.get("request_id") != expected_ping_id
        or ping.get("replay_request_id") != ping_receipt.get("request_id")
        or ping_receipt.get("operation") != "submit"
        or ping_receipt.get("store_revision") != 1
        or ping_receipt.get("workload_revision") != 1
        or not isinstance(ping_receipt.get("request_hash_sha256"), str)
        or not SHA256_RE.fullmatch(ping_receipt["request_hash_sha256"])
        or not isinstance(ping_record, dict)
        or ping_record.keys() != {"desired", "observed", "workload_revision"}
        or ping_record.get("desired") != "stopped"
        or ping_record.get("observed") not in {"stopped", "lost"}
        or ping_record.get("workload_revision") != 2
        or ping_record_after_replay != ping_record
        or not isinstance(ping_replay, dict)
        or ping_replay.get("replayed") is not True
        or ping_replay.get("store_revision") != 1
        or ping_replay.get("workload_revision") != 1
        or ping.get("replay_did_not_launch") is not True
        or not isinstance(hard, dict)
        or hard.keys() != {"workload_id", "replay_request_id", "get_after_restart", "exact_replay", "replay_did_not_launch"}
        or hard.get("workload_id") != "lifecycle-hard-crash"
        or hard.get("replay_request_id") != expected_hard_submit_id
        or hard_get != {"desired": "running", "observed": "lost"}
        or not isinstance(hard_replay, dict)
        or hard_replay.get("replayed") is not True
        or hard_replay.get("store_revision") != 9
        or hard_replay.get("workload_revision") != 1
        or hard.get("replay_did_not_launch") is not True
        or crash_recovery.get("recovered_observation") != "lost"
        or crash_recovery.get("exact_submit_replay_did_not_relaunch") is not True
        or not isinstance(value.get("stop_request_id"), str)
        or value.get("stop_request_id") != expected_stop_id
        or not isinstance(stop, dict)
        or stop.keys() != {"disposition", "execution", "store_revision", "workload_revision", "replayed"}
        or stop.get("disposition") != "desired_committed"
        or stop.get("execution") != "pending"
        or stop.get("store_revision") != 10
        or stop.get("workload_revision") != 2
        or stop.get("replayed") is not False
        or not isinstance(stop_replay, dict)
        or stop_replay != {**stop, "replayed": True}
        or value.get("record_after_stop") != {"desired": "stopped", "observed": "lost", "workload_revision": 2}
        or value.get("stop_replay_exact") is not True
        or value.get("stop_replay_preserved_state") is not True
        or not isinstance(value.get("overflow_request_id"), str)
        or value.get("overflow_request_id") != overflow_id
        or value.get("overflow_fault") != "resource_exhausted"
        or value.get("overflow_record_present") is not False
        or value.get("overflow_receipt_present") is not False
    ):
        raise ValueError("workload_stop_receipt_capacity must prove Stop reserve, exact replay, bounded state, and a non-mutating Submit denial after hard-crash recovery")


def validate_workload_active_admission_capacity(value: Any) -> None:
    if not isinstance(value, dict) or value.get("status") != "passed":
        raise ValueError("workload_active_admission_capacity must be passed")
    concurrent = value.get("concurrent_start")
    stop_race = value.get("stop_at_capacity_race")
    release = value.get("release_receipt")
    accepted = concurrent.get("accepted_receipt") if isinstance(concurrent, dict) else None
    replaced = value.get("replacement_submit_receipt")
    replacement_stop = value.get("replacement_stop_receipt")
    final_state = value.get("replacement_final_state")
    if (
        value.get("policy_origin") != "trusted_service_config"
        or value.get("max_active_workloads") != 2
        or value.get("client_selected_limit") is not False
        or not isinstance(value.get("policy_config_sha256"), str)
        or not SHA256_RE.fullmatch(value["policy_config_sha256"])
        or value.get("overflow_fault") != "resource_exhausted"
        or not isinstance(value.get("overflow_request_id"), str)
        or not SHA256_RE.fullmatch(value["overflow_request_id"])
        or value.get("active_records_before_denial") != 2
        or value.get("active_records_after_denial") != 2
        or value.get("state_unchanged_after_denial") is not True
        or value.get("receipt_and_store_state_unchanged") is not True
        or type(value.get("launch_count_before_denial")) is not int
        or value.get("launch_count_after_denial") != value.get("launch_count_before_denial")
        or type(value.get("service_pid_before_denial")) is not int
        or value.get("service_pid_after_denial") != value.get("service_pid_before_denial")
        or value.get("service_running_after_denial") is not True
        or not isinstance(release, dict)
        or release.get("store_revision") != 3
        or release.get("workload_revision") != 2
        or value.get("active_records_after_release") != 1
        or not isinstance(concurrent, dict)
        or concurrent.get("workload_ids") != ["lifecycle-cap-race-a", "lifecycle-cap-race-b"]
        or concurrent.get("accepted_workload_id") not in concurrent.get("workload_ids", [])
        or concurrent.get("denied_workload_id") not in concurrent.get("workload_ids", [])
        or concurrent.get("accepted_workload_id") == concurrent.get("denied_workload_id")
        or not isinstance(concurrent.get("accepted_request_id"), str)
        or not SHA256_RE.fullmatch(concurrent["accepted_request_id"])
        or not isinstance(accepted, dict)
        or accepted.get("store_revision") != 4
        or accepted.get("workload_revision") != 1
        or concurrent.get("accepted_observation") != "running"
        or not isinstance(concurrent.get("denied_request_id"), str)
        or not SHA256_RE.fullmatch(concurrent["denied_request_id"])
        or concurrent.get("denied_fault") != "resource_exhausted"
        or not isinstance(concurrent.get("denied_error"), str)
        or '"resource_exhausted"' not in concurrent["denied_error"]
        or concurrent.get("denied_record_and_receipt_absent") is not True
        or concurrent.get("active_workloads_after_race") != 2
        or not isinstance(stop_race, dict)
        or stop_race.get("racing_workload_id") != "lifecycle-cap-after-stop"
        or stop_race.get("stop_receipt", {}).get("store_revision") != 5
        or stop_race.get("stop_receipt", {}).get("workload_revision") != 2
        or stop_race.get("racing_submit_fault") not in {"resource_exhausted", "conflict"}
        or not isinstance(stop_race.get("racing_submit_error"), str)
        or f'"{stop_race.get("racing_submit_fault")}"' not in stop_race["racing_submit_error"]
        or stop_race.get("record_and_receipt_absent_before_stop_commit") is not True
        or type(stop_race.get("launch_count_before_race")) is not int
        or stop_race.get("launch_count_after_race") != stop_race.get("launch_count_before_race")
        or stop_race.get("active_workloads_after_stop") != 1
        or stop_race.get("workload_after_stop", {}).get("desired", {}).get("phase") != "stopped"
        or stop_race.get("workload_after_stop", {}).get("observed", {}).get("phase") != "stopped"
        or not isinstance(replaced, dict)
        or replaced.get("store_revision") != 6
        or replaced.get("workload_revision") != 1
        or value.get("replacement_observation") != "running"
        or value.get("active_records_at_replacement_cap") != 2
        or not isinstance(replacement_stop, dict)
        or replacement_stop.get("store_revision") != 7
        or replacement_stop.get("workload_revision") != 2
        or not isinstance(final_state, dict)
        or final_state.get("desired", {}).get("phase") != "stopped"
        or final_state.get("observed", {}).get("phase") != "stopped"
        or value.get("active_records_after_cleanup") != 1
        or value.get("restored_max_active_workloads") != 64
        or not isinstance(value.get("restored_policy_config_sha256"), str)
        or not SHA256_RE.fullmatch(value["restored_policy_config_sha256"])
        or type(value.get("service_pid_before_policy_restore")) is not int
        or type(value.get("service_pid_after_policy_restore")) is not int
        or value["service_pid_after_policy_restore"] == value["service_pid_before_policy_restore"]
        or value.get("service_restart_revalidated_policy") is not True
    ):
        raise ValueError(
            "workload_active_admission_capacity must prove host-owned bounded admission, no-effect denial, concurrent reservation safety, and Stop/re-admission cleanup"
        )


def validate_workload_record_capacity(value: Any, dashboard_session: Any, launch_artifact_sha256: str) -> None:
    """Require signed SCM proof of the durable workload-record limit."""
    expected_keys = {
        "status", "record_capacity", "seed_scope", "seed_prefix", "seed_operation",
        "seed_rows_validated", "seed_rows_added", "seed_rows_removed",
        "service_pid_before_seed", "service_pid_at_capacity", "service_pid_after_cleanup",
        "baseline", "capacity", "state_after_exact_replay", "state_after_denial",
        "state_after_cleanup", "exact_replay", "overflow", "resume_markers_before",
        "resume_markers_after_replay", "resume_markers_after_denial", "service_running_after_denial",
    }
    if not isinstance(value, dict) or value.keys() != expected_keys or value.get("status") != "passed":
        raise ValueError("workload_record_capacity must include its exact passed evidence shape")
    admin = dashboard_session.get("administrative_identity") if isinstance(dashboard_session, dict) else None
    if not isinstance(admin, dict):
        raise ValueError("workload_record_capacity requires signed administrative session scope")
    expected_scope = {"owner": admin.get("owner"), "app_instance": admin.get("app_instance"), "session": admin.get("session")}
    baseline = value.get("baseline")
    capacity = value.get("capacity")
    after_replay = value.get("state_after_exact_replay")
    after_denial = value.get("state_after_denial")
    after_cleanup = value.get("state_after_cleanup")
    state_keys = {"store_revision", "record_count", "receipt_count", "records_sha256", "receipts_sha256", "integrity"}
    if any(not isinstance(state, dict) or state.keys() != state_keys for state in (baseline, capacity, after_replay, after_denial, after_cleanup)):
        raise ValueError("workload_record_capacity snapshots have an invalid shape")
    for state in (baseline, capacity, after_replay, after_denial, after_cleanup):
        if (
            type(state.get("store_revision")) is not int or state["store_revision"] <= 0
            or type(state.get("record_count")) is not int or state["record_count"] < 1
            or type(state.get("receipt_count")) is not int or state["receipt_count"] < 1
            or not isinstance(state.get("records_sha256"), str) or not SHA256_RE.fullmatch(state["records_sha256"])
            or not isinstance(state.get("receipts_sha256"), str) or not SHA256_RE.fullmatch(state["receipts_sha256"])
            or state.get("integrity") != "ok"
        ):
            raise ValueError("workload_record_capacity snapshot has invalid counts, digest, or SQLite integrity")
    capacity_limit = value.get("record_capacity")
    added = value.get("seed_rows_added")
    removed = value.get("seed_rows_removed")
    if (
        capacity_limit != 4096
        or value.get("seed_scope") != expected_scope
        or value.get("seed_prefix") != "scm-record-cap-seed-"
        or value.get("seed_operation") != "stopped_record"
        or value.get("seed_rows_validated") is not True
        or type(added) is not int or type(removed) is not int
        or baseline["record_count"] >= capacity_limit
        or added != capacity_limit - baseline["record_count"]
        or removed != added
        or capacity["record_count"] != capacity_limit
        or capacity["store_revision"] != baseline["store_revision"]
        or capacity["receipt_count"] != baseline["receipt_count"]
        or capacity["records_sha256"] == baseline["records_sha256"]
        or capacity["receipts_sha256"] != baseline["receipts_sha256"]
        or after_replay != capacity
        or after_denial != capacity
        or after_cleanup != baseline
    ):
        raise ValueError("workload_record_capacity must prove exact cap seeding, unchanged replay/denial, and full baseline restoration")
    pids = [value.get("service_pid_before_seed"), value.get("service_pid_at_capacity"), value.get("service_pid_after_cleanup")]
    if any(type(pid) is not int or pid <= 0 for pid in pids) or pids[0] == pids[1] or pids[1] == pids[2]:
        raise ValueError("workload_record_capacity must bind the stopped-service seed and both service restarts")
    replay = value.get("exact_replay")
    expected_ping_id = _workload_request_id("workload_submit", {
        "workload_id": "lifecycle-ping", "expected_store_revision": 0,
        "backend": "native_process", "artifact_digest": launch_artifact_sha256,
    })
    response = replay.get("response") if isinstance(replay, dict) else None
    if (
        not isinstance(replay, dict) or replay.keys() != {"workload_id", "request_id", "response", "did_not_launch"}
        or replay.get("workload_id") != "lifecycle-ping" or replay.get("request_id") != expected_ping_id
        or replay.get("did_not_launch") is not True or not isinstance(response, dict)
        or response.keys() != {"disposition", "execution", "store_revision", "workload_revision", "replayed"}
        or response.get("disposition") != "desired_committed" or response.get("execution") != "pending"
        or response.get("replayed") is not True or response.get("store_revision") != 1
        or response.get("workload_revision") != 1
    ):
        raise ValueError("workload_record_capacity must prove exact original Submit receipt replay without launch")
    overflow = value.get("overflow")
    expected_overflow_payload = {
        "workload_id": "lifecycle-record-cap-overflow",
        "expected_store_revision": baseline["store_revision"],
        "backend": "native_process",
        "artifact_digest": launch_artifact_sha256,
    }
    expected_overflow_id = _workload_request_id("workload_submit", expected_overflow_payload)
    if (
        not isinstance(overflow, dict) or overflow.keys() != {"payload", "request_id", "fault", "record_present", "receipt_present"}
        or overflow.get("payload") != expected_overflow_payload
        or overflow.get("request_id") != expected_overflow_id
        or overflow.get("fault") != "resource_exhausted"
        or overflow.get("record_present") is not False
        or overflow.get("receipt_present") is not False
        or value.get("service_running_after_denial") is not True
    ):
        raise ValueError("workload_record_capacity must prove non-mutating signed Submit denial and service continuity")
    before = value.get("resume_markers_before")
    if (
        type(before) is not int or before < 0
        or value.get("resume_markers_after_replay") != before
        or value.get("resume_markers_after_denial") != before
    ):
        raise ValueError("workload_record_capacity replay and denial must not launch another workload")


def validate_ozmafs_revision_capacity(value: Any, dashboard_session: Any) -> None:
    """Require signed SCM route evidence for terminal OzmaFS owner revision quota."""
    expected_keys = {
        "status", "revision_capacity", "seed_scope", "seed_operation", "seed_rows_validated",
        "synthetic_item", "service_pid_seeded", "service_pid_after_first_replay",
        "service_pid_after_distinct_replay", "service_pid_after_cleanup", "baseline_state",
        "capacity_state", "first_request", "state_after_first", "state_after_first_replay",
        "distinct_request", "state_after_distinct", "state_after_distinct_replay", "cleanup",
        "state_after_cleanup", "original_item_snapshot_after_cleanup",
    }
    if not isinstance(value, dict) or value.keys() != expected_keys or value.get("status") != "passed":
        raise ValueError("ozmafs_revision_capacity must include its exact passed evidence shape")
    admin = dashboard_session.get("administrative_identity") if isinstance(dashboard_session, dict) else None
    if not isinstance(admin, dict):
        raise ValueError("ozmafs_revision_capacity requires the signed administrative session scope")
    expected_scope = {
        "owner": admin.get("owner"),
        "app_instance": admin.get("app_instance"),
        "session": admin.get("session"),
    }
    capacity = value.get("revision_capacity")
    synthetic_item = value.get("synthetic_item")
    baseline = value.get("baseline_state")
    full = value.get("capacity_state")
    cleanup = value.get("cleanup")
    pids = [
        value.get("service_pid_seeded"), value.get("service_pid_after_first_replay"),
        value.get("service_pid_after_distinct_replay"), value.get("service_pid_after_cleanup"),
    ]
    state_names = (
        "baseline_state", "capacity_state", "state_after_first", "state_after_first_replay",
        "state_after_distinct", "state_after_distinct_replay", "state_after_cleanup",
    )
    snapshots = {name: value.get(name) for name in state_names}
    scope_fields = (
        "revision_count_total", "revision_count_owner", "max_revision", "payload_bytes_total",
        "payload_bytes_owner", "receipt_count_total", "receipt_count_owner",
    )
    head_fields = {"revision", "digest_sha256", "bytes_sha256", "bytes_length"}
    original_fields = {"item", "revision", "digest_sha256", "bytes_sha256", "bytes_length"}
    if (
        value.get("revision_capacity") != 8192
        or value.get("seed_scope") != expected_scope
        or value.get("seed_operation") != "direct_sqlite_while_service_stopped"
        or value.get("seed_rows_validated") is not True
        or not isinstance(synthetic_item, str)
        or not synthetic_item.startswith("scm-revision-cap-")
        or any(type(pid) is not int or pid <= 0 for pid in pids)
        or any(left == right for left, right in zip(pids, pids[1:]))
        or not isinstance(baseline, dict)
        or not isinstance(full, dict)
        or not isinstance(cleanup, dict)
        or cleanup.keys() != {"revision_rows_removed", "head_rows_removed", "receipt_rows_removed", "seed_scope_rows_only"}
        or cleanup.get("seed_scope_rows_only") is not True
    ):
        raise ValueError("ozmafs_revision_capacity must retain the signed scope, stopped-service seed, and distinct service lifecycles")

    def valid_state(candidate: Any, *, has_head: bool) -> bool:
        if not isinstance(candidate, dict) or candidate.keys() != set(scope_fields) | {"synthetic_item_head", "original_item_snapshot"}:
            return False
        if any(type(candidate.get(field)) is not int or candidate[field] < 0 for field in scope_fields):
            return False
        head = candidate.get("synthetic_item_head")
        original = candidate.get("original_item_snapshot")
        if has_head:
            if (
                not isinstance(head, dict) or head.keys() != head_fields
                or type(head.get("revision")) is not int or head["revision"] <= 0
                or type(head.get("bytes_length")) is not int or head["bytes_length"] != 8
                or not isinstance(head.get("digest_sha256"), str) or not SHA256_RE.fullmatch(head["digest_sha256"])
                or not isinstance(head.get("bytes_sha256"), str) or not SHA256_RE.fullmatch(head["bytes_sha256"])
            ):
                return False
        elif head is not None:
            return False
        return (
            isinstance(original, dict)
            and original.keys() == original_fields
            and original.get("item") == "lifecycle/item"
            and type(original.get("revision")) is int and original["revision"] > 0
            and type(original.get("bytes_length")) is int and original["bytes_length"] > 0
            and isinstance(original.get("digest_sha256"), str) and SHA256_RE.fullmatch(original["digest_sha256"])
            and isinstance(original.get("bytes_sha256"), str) and SHA256_RE.fullmatch(original["bytes_sha256"])
        )

    if not valid_state(baseline, has_head=False) or not valid_state(full, has_head=True):
        raise ValueError("ozmafs_revision_capacity baseline or capacity snapshot has an invalid shape")
    original = baseline["original_item_snapshot"]
    if original != full["original_item_snapshot"]:
        raise ValueError("ozmafs_revision_capacity must preserve the original lifecycle item during seeding")
    added = capacity - baseline["revision_count_total"]
    if (
        baseline["revision_count_total"] >= capacity
        or baseline["revision_count_total"] < baseline["revision_count_owner"]
        or baseline["payload_bytes_owner"] > baseline["payload_bytes_total"]
        or baseline["receipt_count_owner"] > baseline["receipt_count_total"]
        or baseline["max_revision"] <= 0
        or full["revision_count_owner"] != baseline["revision_count_owner"] + added
        or full["revision_count_total"] < full["revision_count_owner"]
        or full["revision_count_total"] != capacity
        or full["payload_bytes_owner"] > full["payload_bytes_total"]
        or full["receipt_count_owner"] > full["receipt_count_total"]
        or full["revision_count_total"] != baseline["revision_count_total"] + added
        or full["max_revision"] != baseline["max_revision"] + added
        or full["payload_bytes_total"] != baseline["payload_bytes_total"] + added * 8
        or full["payload_bytes_owner"] != baseline["payload_bytes_owner"] + added * 8
        or full["receipt_count_total"] != baseline["receipt_count_total"]
        or full["receipt_count_owner"] != baseline["receipt_count_owner"]
        or full["synthetic_item_head"]["revision"] != full["max_revision"]
        or full["synthetic_item_head"]["digest_sha256"] != hashlib.sha256(full["max_revision"].to_bytes(8, "big")).hexdigest()
        or full["synthetic_item_head"]["bytes_sha256"] != hashlib.sha256(full["max_revision"].to_bytes(8, "big")).hexdigest()
        or cleanup.get("revision_rows_removed") != added
        or cleanup.get("head_rows_removed") != 1
        or cleanup.get("receipt_rows_removed") != 2
    ):
        raise ValueError("ozmafs_revision_capacity must seed exactly the global quota and report bounded revision/payload state")

    expected_owner_delta = (0, 1, 1, 2, 2)
    expected_total_delta = (0, 1, 1, 2, 2)
    live_states = [full] + [value.get(name) for name in state_names[2:6]]
    for index, state in enumerate(live_states):
        if not valid_state(state, has_head=True):
            raise ValueError("ozmafs_revision_capacity contains an invalid live snapshot")
        expected = {
            "revision_count_total": full["revision_count_total"],
            "revision_count_owner": full["revision_count_owner"],
            "max_revision": full["max_revision"],
            "payload_bytes_total": full["payload_bytes_total"],
            "payload_bytes_owner": full["payload_bytes_owner"],
            "receipt_count_total": full["receipt_count_total"] + expected_total_delta[index],
            "receipt_count_owner": full["receipt_count_owner"] + expected_owner_delta[index],
            "synthetic_item_head": full["synthetic_item_head"],
            "original_item_snapshot": original,
        }
        if state != expected:
            raise ValueError("ozmafs_revision_capacity request/replay snapshots must preserve revisions and bytes while receipts advance once")

    def valid_request(candidate: Any, *, version: int) -> bool:
        expected_keys = {"payload", "request_id", "initial_response", "replay_response"}
        if not isinstance(candidate, dict) or candidate.keys() != expected_keys:
            return False
        payload = candidate.get("payload")
        expected_payload = {
            "item": synthetic_item,
            "bytes": list(b"revision-cap-v1" if version == 1 else b"revision-cap-v2"),
            "expected_revision": full["synthetic_item_head"]["revision"],
        }
        expected_id = hashlib.sha256(
            json.dumps(("ozma_fs_put", expected_payload), separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        response = {"request_id": expected_id, "outcome": "quota_exceeded", "revision": None}
        return (
            payload == expected_payload
            and candidate.get("request_id") == expected_id
            and candidate.get("initial_response") == response
            and candidate.get("replay_response") == response
        )

    if (
        not valid_request(value.get("first_request"), version=1)
        or not valid_request(value.get("distinct_request"), version=2)
        or snapshots["state_after_cleanup"] != baseline
        or value.get("original_item_snapshot_after_cleanup") != original
    ):
        raise ValueError("ozmafs_revision_capacity must prove terminal quota receipt replay and exact scoped cleanup")


def validate_ozmafs_item_capacity(value: Any, dashboard_session: Any) -> None:
    """Require signed SCM evidence for terminal OzmaFS item-count quota."""
    expected_keys = {
        "status", "item_capacity", "seed_scope", "seed_operation", "seed_items_added",
        "seed_rows_validated", "seed_prefix", "other_quota_headroom", "integrity_after_seed",
        "integrity_after_cleanup", "service_pid_seeded",
        "service_pid_after_overflow_replay", "service_pid_after_cleanup", "baseline_state",
        "capacity_state", "committed_request", "state_after_committed_replay",
        "overflow_request", "state_after_overflow", "state_after_overflow_replay",
        "cleanup", "state_after_cleanup",
    }
    if not isinstance(value, dict) or value.keys() != expected_keys or value.get("status") != "passed":
        raise ValueError("ozmafs_item_capacity must include its exact passed evidence shape")
    admin = dashboard_session.get("administrative_identity") if isinstance(dashboard_session, dict) else None
    if not isinstance(admin, dict):
        raise ValueError("ozmafs_item_capacity requires the signed administrative session scope")
    expected_scope = {
        "owner": admin.get("owner"),
        "app_instance": admin.get("app_instance"),
        "session": admin.get("session"),
    }
    capacity = value.get("item_capacity")
    prefix = value.get("seed_prefix")
    baseline = value.get("baseline_state")
    full = value.get("capacity_state")
    cleanup = value.get("cleanup")
    pids = [
        value.get("service_pid_seeded"),
        value.get("service_pid_after_overflow_replay"),
        value.get("service_pid_after_cleanup"),
    ]
    state_names = (
        "baseline_state", "capacity_state", "state_after_committed_replay",
        "state_after_overflow", "state_after_overflow_replay", "state_after_cleanup",
    )
    states = {name: value.get(name) for name in state_names}
    count_fields = (
        "item_count_total", "item_count_owner", "revision_count_total", "revision_count_owner",
        "max_revision", "payload_bytes_total", "payload_bytes_owner", "receipt_count_total",
        "receipt_count_owner", "seed_item_count",
    )
    head_fields = {"item", "revision", "digest_sha256", "bytes_sha256", "bytes_length"}
    state_fields = set(count_fields) | {
        "seed_item_head", "replay_item_head", "overflow_item_present", "foreign_heads_sha256",
    }
    if (
        capacity != 2048
        or value.get("seed_scope") != expected_scope
        or value.get("seed_operation") != "direct_sqlite_while_service_stopped"
        or value.get("seed_rows_validated") is not True
        or prefix != "scm-item-cap-2c6-seed-"
        or any(type(pid) is not int or pid <= 0 for pid in pids)
        or len(set(pids)) != len(pids)
        or not isinstance(baseline, dict)
        or not isinstance(full, dict)
        or not isinstance(cleanup, dict)
        or cleanup.keys() != {"item_rows_removed", "revision_rows_removed", "receipt_rows_removed", "seed_scope_rows_only"}
        or cleanup.get("seed_scope_rows_only") is not True
        or value.get("integrity_after_seed") != "ok"
        or value.get("integrity_after_cleanup") != "ok"
    ):
        raise ValueError("ozmafs_item_capacity must retain the signed scope, stopped-service seed, and distinct service lifecycles")

    def valid_head(candidate: Any, *, item: str | None = None, seed: bool = False) -> bool:
        if not isinstance(candidate, dict) or candidate.keys() != head_fields:
            return False
        if (
            not isinstance(candidate.get("item"), str)
            or (item is not None and candidate.get("item") != item)
            or type(candidate.get("revision")) is not int
            or candidate["revision"] <= 0
            or type(candidate.get("bytes_length")) is not int
            or not isinstance(candidate.get("digest_sha256"), str)
            or not SHA256_RE.fullmatch(candidate["digest_sha256"])
            or not isinstance(candidate.get("bytes_sha256"), str)
            or not SHA256_RE.fullmatch(candidate["bytes_sha256"])
        ):
            return False
        if seed:
            seed_digest = hashlib.sha256(b"seed").hexdigest()
            return (
                candidate["item"].startswith(prefix)
                and candidate["bytes_length"] == 4
                and candidate["digest_sha256"] == seed_digest
                and candidate["bytes_sha256"] == seed_digest
            )
        return True

    def valid_state(candidate: Any) -> bool:
        if not isinstance(candidate, dict) or candidate.keys() != state_fields:
            return False
        if not isinstance(candidate.get("foreign_heads_sha256"), str) or not SHA256_RE.fullmatch(candidate["foreign_heads_sha256"]):
            return False
        if any(type(candidate.get(field)) is not int or candidate[field] < 0 for field in count_fields):
            return False
        seed_count = candidate["seed_item_count"]
        seed_head = candidate["seed_item_head"]
        if seed_count == 0:
            if seed_head is not None:
                return False
        elif not valid_head(seed_head, seed=True):
            return False
        replay = candidate.get("replay_item_head")
        if not valid_head(replay, item="scm-item-cap-2c6-replay"):
            return False
        return candidate.get("overflow_item_present") is False

    if not valid_state(baseline) or not valid_state(full):
        raise ValueError("ozmafs_item_capacity baseline or capacity snapshot has an invalid shape")
    if (
        baseline["item_count_total"] >= capacity
        or baseline["item_count_owner"] > baseline["item_count_total"]
        or baseline["seed_item_count"] != 0
        or baseline["revision_count_total"] >= 8192
        or baseline["payload_bytes_total"] >= 64 * 1024 * 1024
        or baseline["receipt_count_total"] >= 4096
        or baseline["replay_item_head"]["bytes_length"] != len(b"item-cap-replay")
        or baseline["replay_item_head"]["bytes_sha256"] != hashlib.sha256(b"item-cap-replay").hexdigest()
    ):
        raise ValueError("ozmafs_item_capacity baseline does not isolate the item-count limit")
    added = capacity - baseline["item_count_total"]
    seed_item = f"{prefix}{added:04}"
    headroom = value.get("other_quota_headroom")
    headroom_fields = {
        "revision_count_total", "revision_count_owner", "receipt_count_total",
        "receipt_count_owner", "stored_payload_bytes_total", "stored_payload_bytes_owner",
        "database_bytes", "page_size", "overflow_payload_bytes",
    }
    if (
        value.get("seed_items_added") != added
        or full["item_count_total"] != capacity
        or full["item_count_owner"] >= capacity
        or full["item_count_owner"] != baseline["item_count_owner"] + added
        or full["seed_item_count"] != added
        or full["revision_count_total"] != baseline["revision_count_total"] + added
        or full["revision_count_owner"] != baseline["revision_count_owner"] + added
        or full["revision_count_total"] >= 8192
        or full["max_revision"] != baseline["max_revision"] + added
        or full["payload_bytes_total"] != baseline["payload_bytes_total"] + added * 4
        or full["payload_bytes_owner"] != baseline["payload_bytes_owner"] + added * 4
        or full["payload_bytes_total"] >= 64 * 1024 * 1024
        or full["receipt_count_total"] != baseline["receipt_count_total"]
        or full["receipt_count_owner"] != baseline["receipt_count_owner"]
        or full["replay_item_head"] != baseline["replay_item_head"]
        or not valid_head(full["seed_item_head"], item=seed_item, seed=True)
        or full["seed_item_head"]["revision"] != full["max_revision"]
        or cleanup.get("item_rows_removed") != added
        or cleanup.get("revision_rows_removed") != added
        or cleanup.get("receipt_rows_removed") != 1
        or not isinstance(headroom, dict)
        or headroom.keys() != headroom_fields
        or any(type(headroom.get(field)) is not int or headroom[field] < 0 for field in headroom_fields)
        or headroom.get("revision_count_total") != full["revision_count_total"]
        or headroom.get("revision_count_owner") != full["revision_count_owner"]
        or headroom.get("receipt_count_total") != full["receipt_count_total"]
        or headroom.get("receipt_count_owner") != full["receipt_count_owner"]
        or headroom.get("revision_count_total", 8192) >= 8192
        or headroom.get("revision_count_owner", 8192) >= 8192
        or headroom.get("receipt_count_total", 4096) >= 4096
        or headroom.get("receipt_count_owner", 4096) >= 4096
        or headroom.get("stored_payload_bytes_total", 64 * 1024 * 1024)
        + headroom.get("overflow_payload_bytes", 0) >= 64 * 1024 * 1024
        or headroom.get("stored_payload_bytes_owner", 64 * 1024 * 1024)
        + headroom.get("overflow_payload_bytes", 0) >= 64 * 1024 * 1024
        or headroom.get("database_bytes", 64 * 1024 * 1024)
        + headroom.get("overflow_payload_bytes", 0)
        + headroom.get("page_size", 0) * 4 > 64 * 1024 * 1024
    ):
        raise ValueError("ozmafs_item_capacity must reach the global item cap while leaving the owner cap and other quotas below capacity, preserve foreign-owner heads, and retain database integrity")

    committed_payload = {
        "item": "scm-item-cap-2c6-replay",
        "bytes": list(b"item-cap-replay"),
        "expected_revision": 0,
    }
    overflow_payload = {
        "item": "scm-item-cap-2c6-overflow",
        "bytes": list(b"item-cap-overflow"),
        "expected_revision": 0,
    }

    def valid_request(candidate: Any, payload: dict[str, Any], outcome: str) -> bool:
        if not isinstance(candidate, dict) or candidate.keys() != {
            "payload", "request_id", "initial_response", "replay_response",
        }:
            return False
        request_id = hashlib.sha256(
            json.dumps(("ozma_fs_put", payload), separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        if outcome == "committed":
            response = {
                "request_id": request_id,
                "revision": baseline["replay_item_head"]["revision"],
                "outcome": "committed",
            }
        else:
            response = {"request_id": request_id, "revision": None, "outcome": "quota_exceeded"}
        return (
            candidate.get("payload") == payload
            and candidate.get("request_id") == request_id
            and candidate.get("initial_response") == response
            and candidate.get("replay_response") == response
        )

    if (
        not valid_request(value.get("committed_request"), committed_payload, "committed")
        or not valid_request(value.get("overflow_request"), overflow_payload, "quota_exceeded")
    ):
        raise ValueError("ozmafs_item_capacity must prove a signed committed receipt replay and a typed item quota receipt")

    committed = value["committed_request"]
    overflow = value["overflow_request"]
    if (
        committed["initial_response"]["revision"] != baseline["replay_item_head"]["revision"]
        or not valid_state(states["state_after_committed_replay"])
        or states["state_after_committed_replay"] != full
        or not valid_state(states["state_after_overflow"])
        or not valid_state(states["state_after_overflow_replay"])
        or states["state_after_overflow"] != {
            **full,
            "receipt_count_total": full["receipt_count_total"] + 1,
            "receipt_count_owner": full["receipt_count_owner"] + 1,
        }
        or states["state_after_overflow_replay"] != states["state_after_overflow"]
        or states["state_after_cleanup"] != baseline
    ):
        raise ValueError("ozmafs_item_capacity must show non-mutating replay/denial, one durable terminal receipt, restart replay, and exact cleanup")


def validate_ozmafs_receipt_capacity(value: Any, dashboard_session: Any) -> None:
    """Require SCM evidence for the nonterminal full-receipt-table boundary."""
    expected_keys = {
        "status", "receipt_capacity", "seed_scope", "seed_operation", "seed_prefix",
        "seed_receipts_added", "seed_rows_validated", "seed_receipts_removed",
        "other_quota_headroom", "integrity_after_seed", "integrity_after_capacity_reclaim",
        "integrity_after_cleanup", "service_pid_at_capacity", "service_pid_after_full_restart",
        "service_pid_after_reclaim", "service_pid_after_cleanup", "baseline_state",
        "capacity_state", "existing_request", "state_after_existing_replay", "unseen_request",
        "state_after_denial", "state_after_full_restart_retry", "state_after_capacity_reclaim",
        "state_after_reclaimed_commit", "cleanup", "state_after_cleanup",
    }
    if not isinstance(value, dict) or value.keys() != expected_keys or value.get("status") != "passed":
        raise ValueError("ozmafs_receipt_capacity must include its exact passed evidence shape")
    admin = dashboard_session.get("administrative_identity") if isinstance(dashboard_session, dict) else None
    if not isinstance(admin, dict):
        raise ValueError("ozmafs_receipt_capacity requires the signed administrative session scope")
    expected_scope = {
        "owner": admin.get("owner"),
        "app_instance": admin.get("app_instance"),
        "session": admin.get("session"),
    }
    prefix = value.get("seed_prefix")
    baseline = value.get("baseline_state")
    capacity = value.get("capacity_state")
    cleanup = value.get("cleanup")
    pids = [
        value.get("service_pid_at_capacity"),
        value.get("service_pid_after_full_restart"),
        value.get("service_pid_after_reclaim"),
        value.get("service_pid_after_cleanup"),
    ]
    if (
        value.get("receipt_capacity") != 4096
        or value.get("seed_scope") != expected_scope
        or value.get("seed_operation") != "direct_sqlite_while_service_stopped"
        or prefix != "scm-ozmafs-receipt-cap-2c6-seed-"
        or value.get("seed_rows_validated") is not True
        or type(value.get("seed_receipts_added")) is not int
        or value.get("seed_receipts_added", 0) <= 0
        or value.get("seed_receipts_removed") != value.get("seed_receipts_added")
        or any(type(pid) is not int or pid <= 0 for pid in pids)
        or len(set(pids)) != len(pids)
        or value.get("integrity_after_seed") != "ok"
        or value.get("integrity_after_capacity_reclaim") != "ok"
        or value.get("integrity_after_cleanup") != "ok"
        or not isinstance(baseline, dict)
        or not isinstance(capacity, dict)
        or not isinstance(cleanup, dict)
        or cleanup.keys() != {
            "seed_receipts_removed", "overflow_receipts_removed", "overflow_heads_removed",
            "overflow_revisions_removed", "seed_scope_rows_only",
        }
        or cleanup.get("seed_receipts_removed") != 0
        or cleanup.get("overflow_receipts_removed") != 1
        or cleanup.get("overflow_heads_removed") != 1
        or cleanup.get("overflow_revisions_removed") != 1
        or cleanup.get("seed_scope_rows_only") is not True
    ):
        raise ValueError("ozmafs_receipt_capacity must bind signed scope, stopped-service seeding, clean integrity, and distinct service lifecycles")

    count_fields = {
        "item_count_total", "item_count_owner", "revision_count_total", "revision_count_owner",
        "max_revision", "payload_bytes_total", "payload_bytes_owner", "receipt_count_total",
        "receipt_count_owner", "receipt_payload_bytes_total", "receipt_payload_bytes_owner",
        "seed_receipt_count_total", "seed_receipt_count_owner",
    }
    head_fields = {"item", "revision", "digest_sha256", "bytes_sha256", "bytes_length"}
    state_fields = count_fields | {
        "known_item_head", "overflow_item_head", "known_receipt_present", "overflow_receipt_present",
        "non_seed_receipts_sha256",
    }

    def valid_head(candidate: Any, item: str) -> bool:
        return (
            isinstance(candidate, dict)
            and candidate.keys() == head_fields
            and candidate.get("item") == item
            and type(candidate.get("revision")) is int
            and candidate["revision"] > 0
            and type(candidate.get("bytes_length")) is int
            and candidate["bytes_length"] > 0
            and isinstance(candidate.get("digest_sha256"), str)
            and SHA256_RE.fullmatch(candidate["digest_sha256"])
            and isinstance(candidate.get("bytes_sha256"), str)
            and SHA256_RE.fullmatch(candidate["bytes_sha256"])
            and candidate["digest_sha256"] == candidate["bytes_sha256"]
        )

    def valid_state(candidate: Any, *, overflow_present: bool) -> bool:
        if not isinstance(candidate, dict) or candidate.keys() != state_fields:
            return False
        if any(type(candidate.get(field)) is not int or candidate[field] < 0 for field in count_fields):
            return False
        if (
            any(candidate[owner] > candidate[total] for owner, total in (
                ("item_count_owner", "item_count_total"),
                ("revision_count_owner", "revision_count_total"),
                ("receipt_count_owner", "receipt_count_total"),
                ("payload_bytes_owner", "payload_bytes_total"),
                ("receipt_payload_bytes_owner", "receipt_payload_bytes_total"),
                ("seed_receipt_count_owner", "seed_receipt_count_total"),
            ))
            or candidate["item_count_total"] >= 2048
            or candidate["item_count_owner"] >= 2048
            or candidate["revision_count_total"] >= 8192
            or candidate["revision_count_owner"] >= 8192
            or candidate["receipt_count_total"] > 4096
            or candidate["receipt_count_owner"] > 4096
            or candidate["payload_bytes_total"] + candidate["receipt_payload_bytes_total"] >= 64 * 1024 * 1024
            or candidate["payload_bytes_owner"] + candidate["receipt_payload_bytes_owner"] >= 64 * 1024 * 1024
            or not isinstance(candidate.get("non_seed_receipts_sha256"), str)
            or not SHA256_RE.fullmatch(candidate["non_seed_receipts_sha256"])
        ):
            return False
        if (
            not valid_head(candidate.get("known_item_head"), "scm-ozmafs-receipt-cap-2c6-replay")
            or candidate.get("known_receipt_present") is not True
            or candidate.get("overflow_receipt_present") is not overflow_present
        ):
            return False
        if overflow_present:
            return valid_head(candidate.get("overflow_item_head"), "scm-ozmafs-receipt-cap-2c6-overflow")
        return candidate.get("overflow_item_head") is None

    state_names = (
        "baseline_state", "capacity_state", "state_after_existing_replay", "state_after_denial",
        "state_after_full_restart_retry", "state_after_capacity_reclaim",
        "state_after_reclaimed_commit", "state_after_cleanup",
    )
    states = {name: value.get(name) for name in state_names}
    if not valid_state(baseline, overflow_present=False) or not valid_state(capacity, overflow_present=False):
        raise ValueError("ozmafs_receipt_capacity baseline or full-capacity state has an invalid shape")
    if (
        baseline["receipt_count_total"] >= 4096
        or baseline["receipt_count_owner"] > baseline["receipt_count_total"]
        or baseline["seed_receipt_count_total"] != 0
        or baseline["seed_receipt_count_owner"] != 0
        or baseline["known_item_head"]["bytes_length"] != len(b"receipt-cap-original")
        or baseline["known_item_head"]["bytes_sha256"] != hashlib.sha256(b"receipt-cap-original").hexdigest()
        or baseline["known_item_head"]["digest_sha256"] != baseline["known_item_head"]["bytes_sha256"]
    ):
        raise ValueError("ozmafs_receipt_capacity baseline does not preserve a valid signed receipt below the cap")
    added = 4096 - baseline["receipt_count_total"]
    if (
        value.get("seed_receipts_added") != added
        or capacity["receipt_count_total"] != 4096
        or capacity["receipt_count_owner"] != baseline["receipt_count_owner"] + added
        or capacity["receipt_count_owner"] > 4096
        or capacity["seed_receipt_count_total"] != added
        or capacity["seed_receipt_count_owner"] != added
    ):
        raise ValueError("ozmafs_receipt_capacity must seed exactly the global receipt table cap with valid scoped rows")

    headroom = value.get("other_quota_headroom")
    headroom_fields = {
        "item_count_total", "item_count_owner", "revision_count_total", "revision_count_owner",
        "receipt_count_total", "receipt_count_owner", "stored_payload_bytes_total",
        "stored_payload_bytes_owner", "database_bytes", "page_size", "overflow_payload_bytes",
    }
    if (
        not isinstance(headroom, dict)
        or headroom.keys() != headroom_fields
        or any(type(headroom.get(field)) is not int or headroom[field] < 0 for field in headroom_fields)
        or headroom.get("receipt_count_total") != 4096
        or headroom.get("receipt_count_owner") != capacity["receipt_count_owner"]
        or headroom.get("item_count_total", 2048) >= 2048
        or headroom.get("item_count_owner", 2048) >= 2048
        or headroom.get("revision_count_total", 8192) >= 8192
        or headroom.get("revision_count_owner", 8192) >= 8192
        or headroom.get("stored_payload_bytes_total", 64 * 1024 * 1024)
        + headroom.get("overflow_payload_bytes", 0) >= 64 * 1024 * 1024
        or headroom.get("stored_payload_bytes_owner", 64 * 1024 * 1024)
        + headroom.get("overflow_payload_bytes", 0) >= 64 * 1024 * 1024
        or headroom.get("database_bytes", 64 * 1024 * 1024)
        + headroom.get("overflow_payload_bytes", 0)
        + headroom.get("page_size", 0) * 4 > 64 * 1024 * 1024
        or headroom.get("item_count_total") != capacity["item_count_total"]
        or headroom.get("item_count_owner") != capacity["item_count_owner"]
        or headroom.get("revision_count_total") != capacity["revision_count_total"]
        or headroom.get("revision_count_owner") != capacity["revision_count_owner"]
        or headroom.get("stored_payload_bytes_total") != capacity["payload_bytes_total"] + capacity["receipt_payload_bytes_total"]
        or headroom.get("stored_payload_bytes_owner") != capacity["payload_bytes_owner"] + capacity["receipt_payload_bytes_owner"]
    ):
        raise ValueError("ozmafs_receipt_capacity must show revision, item, payload, and database quotas below capacity")

    known_payload = {
        "item": "scm-ozmafs-receipt-cap-2c6-replay",
        "bytes": list(b"receipt-cap-original"),
        "expected_revision": 0,
    }
    unseen_payload = {
        "item": "scm-ozmafs-receipt-cap-2c6-overflow",
        "bytes": list(b"receipt-cap-overflow"),
        "expected_revision": 0,
    }

    def request_id(payload: dict[str, Any]) -> str:
        return hashlib.sha256(
            json.dumps(("ozma_fs_put", payload), separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()

    known = value.get("existing_request")
    unseen = value.get("unseen_request")
    known_id = request_id(known_payload)
    unseen_id = request_id(unseen_payload)
    known_response = {
        "request_id": known_id,
        "revision": baseline["known_item_head"]["revision"],
        "outcome": "committed",
    }
    if (
        not isinstance(known, dict)
        or known.keys() != {"payload", "request_id", "initial_response", "response_at_capacity"}
        or known.get("payload") != known_payload
        or known.get("request_id") != known_id
        or known.get("initial_response") != known_response
        or known.get("response_at_capacity") != known_response
        or not isinstance(unseen, dict)
        or unseen.keys() != {
            "payload", "request_id", "fault_at_capacity", "receipt_present_at_capacity",
            "item_present_at_capacity", "fault_after_restart_while_full",
            "receipt_present_after_restart", "post_reclaim_response",
        }
        or unseen.get("payload") != unseen_payload
        or unseen.get("request_id") != unseen_id
        or unseen.get("fault_at_capacity") != "resource_exhausted"
        or unseen.get("receipt_present_at_capacity") is not False
        or unseen.get("item_present_at_capacity") is not False
        or unseen.get("fault_after_restart_while_full") != "resource_exhausted"
        or unseen.get("receipt_present_after_restart") is not False
    ):
        raise ValueError("ozmafs_receipt_capacity must bind exact request IDs and distinguish a nonterminal denial from a receipt")

    live_states = (
        ("capacity_state", False),
        ("state_after_existing_replay", False),
        ("state_after_denial", False),
        ("state_after_full_restart_retry", False),
        ("state_after_capacity_reclaim", False),
        ("state_after_reclaimed_commit", True),
        ("state_after_cleanup", False),
    )
    for name, overflow_present in live_states:
        if not valid_state(states[name], overflow_present=overflow_present):
            raise ValueError(f"ozmafs_receipt_capacity snapshot {name} has an invalid shape")

    unchanged_receipt_states = (
        "capacity_state", "state_after_existing_replay", "state_after_denial",
        "state_after_full_restart_retry", "state_after_capacity_reclaim", "state_after_cleanup",
    )
    if any(
        states[name]["non_seed_receipts_sha256"] != baseline["non_seed_receipts_sha256"]
        for name in unchanged_receipt_states
    ) or states["state_after_reclaimed_commit"]["non_seed_receipts_sha256"] == baseline["non_seed_receipts_sha256"]:
        raise ValueError("ozmafs_receipt_capacity must preserve the full non-seed receipt set through denial/reclaim/cleanup and change it only for the post-reclaim commit")

    expected_capacity = dict(baseline)
    expected_capacity.update({
        "receipt_count_total": 4096,
        "receipt_count_owner": baseline["receipt_count_owner"] + added,
        "seed_receipt_count_total": added,
        "seed_receipt_count_owner": added,
    })
    expected_commit = dict(baseline)
    size = len(bytes(unseen_payload["bytes"]))
    for field in ("item_count_total", "item_count_owner", "revision_count_total", "revision_count_owner", "receipt_count_total", "receipt_count_owner"):
        expected_commit[field] += 1
    expected_commit["max_revision"] += 1
    expected_commit["payload_bytes_total"] += size
    expected_commit["payload_bytes_owner"] += size
    expected_commit["receipt_payload_bytes_total"] += size
    expected_commit["receipt_payload_bytes_owner"] += size
    expected_commit["overflow_item_head"] = states["state_after_reclaimed_commit"].get("overflow_item_head")
    expected_commit["overflow_receipt_present"] = True
    committed_response = {
        "request_id": unseen_id,
        "revision": expected_commit["max_revision"],
        "outcome": "committed",
    }
    expected_commit["overflow_item_head"] = {
        "item": unseen_payload["item"],
        "revision": expected_commit["max_revision"],
        "digest_sha256": hashlib.sha256(bytes(unseen_payload["bytes"])).hexdigest(),
        "bytes_sha256": hashlib.sha256(bytes(unseen_payload["bytes"])).hexdigest(),
        "bytes_length": size,
    }
    # The digest is opaque here; valid_state checks its format, the transition
    # check above requires it to change, and cleanup must restore baseline.
    expected_commit.pop("non_seed_receipts_sha256")
    actual_commit_without_receipt_digest = dict(states["state_after_reclaimed_commit"])
    actual_commit_without_receipt_digest.pop("non_seed_receipts_sha256")
    if (
        states["capacity_state"] != expected_capacity
        or states["state_after_existing_replay"] != expected_capacity
        or states["state_after_denial"] != expected_capacity
        or states["state_after_full_restart_retry"] != expected_capacity
        or states["state_after_capacity_reclaim"] != baseline
        or actual_commit_without_receipt_digest != expected_commit
        or states["state_after_cleanup"] != baseline
        or unseen.get("post_reclaim_response") != committed_response
    ):
        raise ValueError("ozmafs_receipt_capacity must show exact replay at capacity, nonpersisted ResourceExhausted retries, later first commit, and baseline restoration")


def validate_ozmafs_logical_byte_capacity(value: Any, dashboard_session: Any) -> None:
    """Require signed SCM evidence for logical payload and retained-receipt byte accounting."""
    expected_keys = {
        "status", "vector_sha256", "signed_scope", "logical_limit", "baseline_state",
        "initial_config_sha256", "test_config_sha256", "test_config_matches_limit", "restored_config_sha256",
        "restored_config_has_no_test_limit", "service_pid_before", "service_pid_at_limit",
        "service_pid_after_replay_restart", "service_pid_after_cleanup", "commit_requests",
        "commit_responses", "state_at_exact_limit", "committed_replay",
        "state_after_committed_replay", "conflict_request", "state_after_conflict",
        "overflow_request", "state_after_quota_receipt", "quota_receipt_replay_after_restart",
        "state_after_replay", "committed_replay_after_restart",
        "state_after_committed_replay_after_restart", "cleanup_rows", "state_after_cleanup",
    }
    if not isinstance(value, dict) or value.keys() != expected_keys or value.get("status") != "passed":
        raise ValueError("ozmafs_logical_byte_capacity must include its exact passed evidence shape")
    admin = dashboard_session.get("administrative_identity") if isinstance(dashboard_session, dict) else None
    if not isinstance(admin, dict):
        raise ValueError("ozmafs_logical_byte_capacity requires the signed administrative session scope")
    expected_scope = {
        "owner": admin.get("owner"),
        "app_instance": admin.get("app_instance"),
        "session": admin.get("session"),
    }
    vector_path = PROJECT_ROOT / "docs/test-vectors/ozmafs-byte-capacity-v1.json"
    vector_bytes = vector_path.read_bytes()
    if value.get("vector_sha256") != hashlib.sha256(vector_bytes).hexdigest():
        raise ValueError("ozmafs_logical_byte_capacity must bind the current shared byte-capacity vector")
    vector = json.loads(vector_bytes)
    commits = vector.get("commits")
    conflict_vector = vector.get("conflict_put")
    overflow_vector = vector.get("overflow_put")
    if (
        vector.get("vector_version") != 1
        or vector.get("logical_byte_limit") != 12
        or not isinstance(commits, list)
        or len(commits) != 2
        or vector.get("exact_replay_after_reopen") is not True
        or not isinstance(conflict_vector, dict)
        or not isinstance(overflow_vector, dict)
    ):
        raise ValueError("ozmafs_logical_byte_capacity vector semantics changed")

    baseline = value.get("baseline_state")
    exact = value.get("state_at_exact_limit")
    after_conflict = value.get("state_after_conflict")
    after_quota = value.get("state_after_quota_receipt")
    after_cleanup = value.get("state_after_cleanup")
    state_fields = {
        "owner", "item", "integrity_check", "foreign_key_violations", "revision_count",
        "revision_rows_sha256", "head_count", "head_rows_sha256", "receipt_count",
        "receipt_rows_sha256", "entry_count", "entry_rows_sha256", "change_count",
        "change_rows_sha256", "item_head", "request_receipt_present",
        "revision_payload_bytes", "receipt_payload_bytes", "logical_charged_bytes",
        "revision_payload_bytes_owner", "receipt_payload_bytes_owner", "logical_charged_bytes_owner",
    }
    digest_fields = {
        "revision_rows_sha256", "head_rows_sha256", "receipt_rows_sha256",
        "entry_rows_sha256", "change_rows_sha256",
    }

    def valid_state(candidate: Any, *, item: str, receipt_present: bool) -> bool:
        if not isinstance(candidate, dict) or candidate.keys() != state_fields:
            return False
        if (
            candidate.get("owner") != expected_scope["owner"]
            or candidate.get("item") != item
            or candidate.get("integrity_check") != "ok"
            or candidate.get("foreign_key_violations") != 0
            or type(candidate.get("request_receipt_present")) is not bool
            or candidate.get("request_receipt_present") is not receipt_present
            or any(type(candidate.get(field)) is not int or candidate[field] < 0 for field in (
                "revision_count", "head_count", "receipt_count", "entry_count", "change_count",
                "revision_payload_bytes", "receipt_payload_bytes", "logical_charged_bytes",
                "revision_payload_bytes_owner", "receipt_payload_bytes_owner", "logical_charged_bytes_owner",
            ))
            or any(not isinstance(candidate.get(field), str) or not SHA256_RE.fullmatch(candidate[field]) for field in digest_fields)
            or candidate["logical_charged_bytes"] != candidate["revision_payload_bytes"] + candidate["receipt_payload_bytes"]
            or candidate["logical_charged_bytes_owner"] != candidate["revision_payload_bytes_owner"] + candidate["receipt_payload_bytes_owner"]
            or candidate["logical_charged_bytes_owner"] > candidate["logical_charged_bytes"]
            or candidate["revision_payload_bytes_owner"] > candidate["revision_payload_bytes"]
            or candidate["receipt_payload_bytes_owner"] > candidate["receipt_payload_bytes"]
        ):
            return False
        head = candidate.get("item_head")
        return head is None or (
            isinstance(head, dict)
            and head.keys() == {"revision", "digest", "payload_sha256", "payload_bytes"}
            and type(head.get("revision")) is int
            and head["revision"] > 0
            and type(head.get("payload_bytes")) is int
            and head["payload_bytes"] >= 0
            and isinstance(head.get("digest"), str)
            and SHA256_RE.fullmatch(head["digest"])
            and isinstance(head.get("payload_sha256"), str)
            and SHA256_RE.fullmatch(head["payload_sha256"])
        )

    if (
        value.get("signed_scope") != expected_scope
        or value.get("test_config_matches_limit") is not True
        or value.get("restored_config_has_no_test_limit") is not True
        or any(not isinstance(value.get(field), str) or not SHA256_RE.fullmatch(value[field]) for field in (
            "initial_config_sha256", "test_config_sha256", "restored_config_sha256",
        ))
        or value.get("restored_config_sha256") != value.get("initial_config_sha256")
        or any(type(value.get(field)) is not int or value[field] <= 0 for field in (
            "service_pid_before", "service_pid_at_limit", "service_pid_after_replay_restart",
            "service_pid_after_cleanup",
        ))
        or len({value[field] for field in (
            "service_pid_before", "service_pid_at_limit", "service_pid_after_replay_restart",
            "service_pid_after_cleanup",
        )}) != 4
        or not isinstance(baseline, dict)
        or not isinstance(exact, dict)
        or not isinstance(after_conflict, dict)
        or not isinstance(after_quota, dict)
        or not isinstance(after_cleanup, dict)
    ):
        raise ValueError("ozmafs_logical_byte_capacity must bind signed scope, test-only limit, and distinct service restarts")

    if not isinstance(baseline.get("item"), str) or not baseline["item"].startswith("scm-byte-capacity-"):
        raise ValueError("ozmafs_logical_byte_capacity must use a scoped synthetic item")
    if baseline.get("item_head") is not None:
        raise ValueError("ozmafs_logical_byte_capacity target item must be isolated at baseline")
    item = baseline["item"]
    state_names = (
        "baseline_state", "state_at_exact_limit", "state_after_committed_replay",
        "state_after_conflict", "state_after_quota_receipt", "state_after_replay",
        "state_after_committed_replay_after_restart", "state_after_cleanup",
    )
    states = {name: value.get(name) for name in state_names}
    if (
        not valid_state(baseline, item=item, receipt_present=False)
        or any(not valid_state(states[name], item=item, receipt_present=True) for name in state_names[1:-1])
        or not valid_state(after_cleanup, item=item, receipt_present=False)
    ):
        raise ValueError("ozmafs_logical_byte_capacity contains an invalid state snapshot")
    exact_head = exact.get("item_head")
    if not isinstance(exact_head, dict) or type(exact_head.get("revision")) is not int or exact_head["revision"] <= 0:
        raise ValueError("ozmafs_logical_byte_capacity must report the committed target head")

    first_commit, second_commit = commits
    first_payload = {
        "item": item,
        "bytes": list(bytes.fromhex(first_commit["payload_hex"])),
        "expected_revision": first_commit["expected_revision"],
    }
    second_payload = {
        "item": item,
        "bytes": list(bytes.fromhex(second_commit["payload_hex"])),
        "expected_revision": None,
    }
    conflict_payload = {
        "item": item,
        "bytes": list(bytes.fromhex(conflict_vector["payload_hex"])),
        "expected_revision": conflict_vector["expected_revision"],
    }
    overflow_item = overflow_vector.get("item")
    overflow_payload = {
        "item": overflow_item,
        "bytes": list(bytes.fromhex(overflow_vector["payload_hex"])),
        "expected_revision": overflow_vector["expected_revision"],
    }
    if (
        first_payload["expected_revision"] != 0
        or first_commit["expected_revision"] != 0
        or second_commit["expected_revision"] != 1
        or conflict_vector["expected_revision"] != 0
        or len(first_payload["bytes"]) != 3
        or len(second_payload["bytes"]) != 3
        or conflict_payload["expected_revision"] != 0
        or overflow_payload["expected_revision"] != 0
        or not isinstance(overflow_item, str)
        or overflow_item == item
    ):
        raise ValueError("ozmafs_logical_byte_capacity vector contains unsupported operation inputs")

    expected_payloads = [first_payload, second_payload]
    commit_requests = value.get("commit_requests")
    commit_responses = value.get("commit_responses")
    if not isinstance(commit_requests, list) or len(commit_requests) != 2 or not isinstance(commit_responses, list) or len(commit_responses) != 2:
        raise ValueError("ozmafs_logical_byte_capacity must report two signed commits")
    first_response = commit_responses[0]
    if (
        not isinstance(first_response, dict)
        or first_response.keys() != {"request_id", "revision", "outcome"}
        or type(first_response.get("revision")) is not int
        or first_response["revision"] <= 0
        or first_response.get("outcome") != "committed"
    ):
        raise ValueError("ozmafs_logical_byte_capacity first commit response is invalid")
    second_payload["expected_revision"] = first_response["revision"]
    expected_commit_responses = []
    expected_ids = []
    for index, (candidate, payload) in enumerate(zip(commit_requests, expected_payloads)):
        request_id = _workload_request_id("ozma_fs_put", payload)
        expected_ids.append(request_id)
        revision = first_response["revision"] if index == 0 else exact_head["revision"]
        response = {"request_id": request_id, "revision": revision, "outcome": "committed"}
        expected_commit_responses.append(response)
        if not isinstance(candidate, dict) or candidate.keys() != {"payload", "request_id"} or candidate.get("payload") != payload or candidate.get("request_id") != request_id:
            raise ValueError("ozmafs_logical_byte_capacity commit inputs or derived request IDs do not match the vector")
        if commit_responses[index] != response:
            raise ValueError("ozmafs_logical_byte_capacity must retain both committed responses")

    conflict_id = _workload_request_id("ozma_fs_put", conflict_payload)
    conflict_request = value.get("conflict_request")
    expected_conflict = {
        "request_id": conflict_id,
        "revision": None,
        "outcome": {"conflict": {"current_revision": exact_head["revision"]}},
    }
    if (
        not isinstance(conflict_request, dict)
        or conflict_request.keys() != {"payload", "request_id", "response"}
        or conflict_request.get("payload") != conflict_payload
        or conflict_request.get("request_id") != conflict_id
        or conflict_request.get("response") != expected_conflict
    ):
        raise ValueError("ozmafs_logical_byte_capacity must bind the vector stale-CAS receipt")
    overflow_id = _workload_request_id("ozma_fs_put", overflow_payload)
    overflow_request = value.get("overflow_request")
    expected_overflow = {"request_id": overflow_id, "revision": None, "outcome": "quota_exceeded"}
    if (
        not isinstance(overflow_request, dict)
        or overflow_request.keys() != {"payload", "request_id", "response"}
        or overflow_request.get("payload") != overflow_payload
        or overflow_request.get("request_id") != overflow_id
        or overflow_request.get("response") != expected_overflow
        or value.get("quota_receipt_replay_after_restart") != expected_overflow
    ):
        raise ValueError("ozmafs_logical_byte_capacity must bind the terminal quota receipt and exact replay")

    baseline_charge = baseline["logical_charged_bytes"]
    expected_limit = baseline_charge + vector["logical_byte_limit"]
    if (
        value.get("logical_limit") != expected_limit
        or expected_limit > 64 * 1024 * 1024
        or exact["logical_charged_bytes"] != expected_limit
        or exact["revision_count"] != baseline["revision_count"] + 2
        or exact["receipt_count"] != baseline["receipt_count"] + 2
        or exact["revision_payload_bytes"] != baseline["revision_payload_bytes"] + 6
        or exact["revision_payload_bytes_owner"] != baseline["revision_payload_bytes_owner"] + 6
        or exact["receipt_payload_bytes"] != baseline["receipt_payload_bytes"] + 6
        or exact["receipt_payload_bytes_owner"] != baseline["receipt_payload_bytes_owner"] + 6
        or exact["logical_charged_bytes_owner"] != baseline["logical_charged_bytes_owner"] + 12
        or exact["logical_charged_bytes_owner"] > expected_limit
        or exact["head_count"] != baseline["head_count"] + (1 if baseline["item_head"] is None else 0)
        or exact["item_head"] != {
            "revision": commit_responses[1].get("revision") if isinstance(commit_responses[1], dict) else None,
            "digest": hashlib.sha256(bytes(second_payload["bytes"])).hexdigest(),
            "payload_sha256": hashlib.sha256(bytes(second_payload["bytes"])).hexdigest(),
            "payload_bytes": 3,
        }
        or states["state_after_committed_replay"] != exact
        or value.get("committed_replay") != expected_commit_responses[1]
        or states["state_after_conflict"]["revision_count"] != exact["revision_count"]
        or states["state_after_conflict"]["head_count"] != exact["head_count"]
        or states["state_after_conflict"]["revision_rows_sha256"] != exact["revision_rows_sha256"]
        or states["state_after_conflict"]["head_rows_sha256"] != exact["head_rows_sha256"]
        or states["state_after_conflict"]["receipt_count"] != exact["receipt_count"] + 1
        or states["state_after_conflict"]["receipt_payload_bytes"] != exact["receipt_payload_bytes"] + len(conflict_payload["bytes"])
        or states["state_after_conflict"]["receipt_payload_bytes_owner"] != exact["receipt_payload_bytes_owner"] + len(conflict_payload["bytes"])
        or states["state_after_conflict"]["logical_charged_bytes"] != exact["logical_charged_bytes"] + len(conflict_payload["bytes"])
        or states["state_after_conflict"]["logical_charged_bytes_owner"] != exact["logical_charged_bytes_owner"] + len(conflict_payload["bytes"])
        or states["state_after_quota_receipt"]["revision_count"] != exact["revision_count"]
        or states["state_after_quota_receipt"]["head_count"] != exact["head_count"]
        or states["state_after_quota_receipt"]["revision_rows_sha256"] != exact["revision_rows_sha256"]
        or states["state_after_quota_receipt"]["head_rows_sha256"] != exact["head_rows_sha256"]
        or states["state_after_quota_receipt"]["receipt_count"] != states["state_after_conflict"]["receipt_count"] + 1
        or states["state_after_quota_receipt"]["receipt_payload_bytes"] != states["state_after_conflict"]["receipt_payload_bytes"] + len(overflow_payload["bytes"])
        or states["state_after_quota_receipt"]["receipt_payload_bytes_owner"] != states["state_after_conflict"]["receipt_payload_bytes_owner"] + len(overflow_payload["bytes"])
        or states["state_after_quota_receipt"]["logical_charged_bytes"] != states["state_after_conflict"]["logical_charged_bytes"] + len(overflow_payload["bytes"])
        or states["state_after_quota_receipt"]["logical_charged_bytes_owner"] != states["state_after_conflict"]["logical_charged_bytes_owner"] + len(overflow_payload["bytes"])
        or states["state_after_replay"] != states["state_after_quota_receipt"]
        or value.get("committed_replay_after_restart") != expected_commit_responses[1]
        or states["state_after_committed_replay_after_restart"] != states["state_after_quota_receipt"]
        or states["state_after_cleanup"] != baseline
    ):
        raise ValueError("ozmafs_logical_byte_capacity must prove exact-limit replay, non-mutating revision/head state, durable quota replay, and exact cleanup")

    cleanup = value.get("cleanup_rows")
    if not isinstance(cleanup, dict) or cleanup != {
        "heads_removed": 1 if baseline["item_head"] is None else 0,
        "revisions_removed": 2,
        "receipts_removed": 4,
    }:
        raise ValueError("ozmafs_logical_byte_capacity cleanup did not remove exactly its scoped rows")


def validate_dashboard_service_restart_replay(value: Any, initial: Any, fixture_root: str) -> None:
    if not isinstance(value, dict) or value.get("status") != "passed":
        raise ValueError("dashboard_service_restart_replay must report passed")
    if value.get("app_id") != initial.get("app_id") or value.get("package_digest") != initial.get("package_digest"):
        raise ValueError("Dashboard replay must retain manifest package identity")
    if not isinstance(value.get("installed_catalog_sha256"), str) or not SHA256_RE.fullmatch(value["installed_catalog_sha256"]):
        raise ValueError("Dashboard replay must record the refreshed catalog digest")
    if value.get("namespace") != initial.get("settings", {}).get("namespace"):
        raise ValueError("Dashboard replay must retain manifest settings namespace")
    for field in ("app_instance", "session"):
        if value.get(field) != initial.get(field):
            raise ValueError(f"Dashboard replay must retain {field}")
    if value.get("owner") != initial.get("owner"):
        raise ValueError("Dashboard replay must retain the original log owner")
    file_resume = value.get("file_entry_resume")
    file_owner = initial.get("owner")
    initial_file_reads = initial.get("file_entry_reads") if isinstance(initial, dict) else None
    initial_entries = initial_file_reads.get("entries") if isinstance(initial_file_reads, dict) else None
    if not isinstance(initial_entries, list) or len(initial_entries) != 2 or not all(isinstance(entry, dict) for entry in initial_entries):
        raise ValueError("Dashboard replay requires the original file-entry metadata")
    entry_b = initial_entries[1]
    if (
        type(entry_b.get("entry_id")) is not int or entry_b["entry_id"] <= 0
        or type(entry_b.get("item_revision")) is not int or entry_b["item_revision"] <= 0
        or entry_b != {"entry_id": entry_b.get("entry_id"), "path": "/dashboard/b", "item": "dashboard-file-b", "item_revision": entry_b.get("item_revision")}
    ):
        raise ValueError("Dashboard replay file-entry B metadata does not match the initial session")
    expected_file_resume = {
        "owner": file_owner,
        "app_instance": initial.get("app_instance"),
        "session": initial.get("session"),
        "feed_cursor": {"owner": file_owner, "watermark": 2, "after_sequence": 1},
        "feed_page": {
            "watermark": 2,
            "entries": [
                {
                    "sequence": 2,
                    "kind": "created",
                    **entry_b,
                    "old_path": None,
                    "replaced_entry_id": None,
                }
            ],
            "next": None,
        },
        "snapshot_cursor": {
            "owner": file_owner, "entry_sequence": 2, "content_sequence": 3, "after_path": "/dashboard/a",
        },
        "snapshot_page": {"entry_sequence": 2, "content_sequence": 3, "entries": [entry_b], "next": None},
        "owner_continuity": True,
    }
    if not isinstance(file_resume, dict):
        raise ValueError("Dashboard replay must resume file-entry cursors through the signed child")
    for field, expected_value in expected_file_resume.items():
        if file_resume.get(field) != expected_value:
            raise ValueError(f"Dashboard replay file-entry {field} does not preserve the original owner and cursor")
    for field in ("service_pid_before", "service_pid_after_restart"):
        if type(file_resume.get(field)) is not int or file_resume[field] <= 0:
            raise ValueError("Dashboard replay file-entry service PIDs must be positive integers")
    if file_resume["service_pid_before"] == file_resume["service_pid_after_restart"]:
        raise ValueError("Dashboard replay file-entry cursor resume must cross a service restart")
    if value.get("status_snapshot") != initial.get("status_snapshot"):
        raise ValueError("Dashboard replay must retain the configured StatusRead snapshot")
    if value.get("calls") != {"workload_get": "passed"}:
        raise ValueError("Dashboard replay must exercise WorkloadGet after service restart")
    if value.get("workload_get_observation") != initial.get("workload_get_observation"):
        raise ValueError("Dashboard replay WorkloadGet must retain the same observed-only workload identity")
    request = {"key": "dashboard.scm-service", "value": "manifest-session", "expected_revision": 0}
    request_id = hashlib.sha256(json.dumps(("settings_put", request), separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    if value.get("settings_request_id") != request_id:
        raise ValueError("Dashboard replay must retain the original SettingsPut request ID")
    if value.get("settings_value") != "manifest-session" or value.get("settings_revision") != 1 or value.get("settings_receipts") != 1:
        raise ValueError("Dashboard replay must prove the original SettingsPut value, revision, and single receipt")
    if value.get("settings_replayed") is not True:
        raise ValueError("Dashboard replay must prove SettingsPut receipt replay")
    log_request = {"stream": "dashboard-scm", "payload": [109, 97, 110, 105, 102, 101, 115, 116, 45, 115, 101, 115, 115, 105, 111, 110]}
    log_request_id = hashlib.sha256(json.dumps(("ozma_log_append", log_request), separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    log_digest = hashlib.sha256(b"manifest-session").hexdigest()
    if value.get("log_request_id") != log_request_id or value.get("log_digest") != log_digest or value.get("log_sequence") != 1:
        raise ValueError("Dashboard replay must retain the original LogAppend request ID, sequence, and digest")
    if value.get("log_replayed") is not True or value.get("log_receipts") != 1 or value.get("log_rows") != 1:
        raise ValueError("Dashboard replay must prove a single replayed LogAppend receipt and row")
    old, new = value.get("old_identity"), value.get("new_identity")
    if not isinstance(old, dict) or not isinstance(new, dict):
        raise ValueError("Dashboard replay must report both process identities")
    for identity in (old, new):
        if type(identity.get("pid")) is not int or identity["pid"] <= 0 or type(identity.get("process_created_filetime")) is not int or identity["process_created_filetime"] <= 0:
            raise ValueError("Dashboard replay process identity is invalid")
        if not isinstance(identity.get("executable_path"), str) or not _path_is_within(identity["executable_path"], fixture_root):
            raise ValueError("Dashboard replay executable must be staged within the fixture root")
    if old["pid"] == new["pid"] or old["process_created_filetime"] == new["process_created_filetime"]:
        raise ValueError("Dashboard replay must use a refreshed process identity")
    original_identity = initial.get("dashboard_identity", {})
    for field in ("pid", "process_created_filetime", "executable_path"):
        if old.get(field) != original_identity.get(field):
            raise ValueError(f"Dashboard replay old identity {field} must match the initial peer")
    if new.get("token_user_sid") != initial.get("dashboard_identity", {}).get("token_user_sid"):
        raise ValueError("Dashboard replay must retain the fixture caller SID")
    if old.get("token_user_sid") != initial.get("dashboard_identity", {}).get("token_user_sid"):
        raise ValueError("Dashboard replay old identity must match the initial peer SID")
    if value.get("dashboard_executable_sha256") != initial.get("dashboard_executable_sha256"):
        raise ValueError("Dashboard replay executable digest must match the manifest-bound child")
    binding = value.get("catalog_entry_binding")
    expected_binding = {
        "process_id": new["pid"],
        "process_created_filetime": new["process_created_filetime"],
        "token_user_sid_hex": _sid_hex(new["token_user_sid"]),
        "executable_path": new["executable_path"],
        "artifact_sha256": initial["dashboard_executable_sha256"],
        "app_id": initial["app_id"],
        "app_instance": initial["app_instance"],
        "session": initial["session"],
        "owner": value["owner"],
        "granted_capabilities": initial["granted_capabilities"],
        "allowed_operations": initial["allowed_operations"],
        "settings": initial["settings"],
        "log_limits": initial["log_limits"],
    }
    if binding != expected_binding:
        raise ValueError("Dashboard replay catalog must refresh only peer identity and preserve manifest-bound app scope")
    if value.get("child_exit_code") != 0:
        raise ValueError("Dashboard replay child must exit successfully")


def validate(report: Any) -> None:
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object")
    schema_version = report.get("schema_version")
    if schema_version not in (1, 2):
        raise ValueError("unsupported schema_version")
    if report.get("evidence_level") != "native-windows-scm-integration":
        raise ValueError("evidence_level must identify native SCM integration")
    if report.get("qualified") is not False or report.get("qualification") != "none":
        raise ValueError("service harness evidence must remain unqualified")
    if not isinstance(report.get("commit_sha"), str) or not COMMIT_RE.fullmatch(report["commit_sha"]):
        raise ValueError("commit_sha must be a full Git commit hash")
    if not isinstance(report.get("os_build"), str) or not report["os_build"].strip():
        raise ValueError("os_build must record the native Windows edition and build")
    if not isinstance(report.get("run_id"), str) or not report["run_id"].strip():
        raise ValueError("run_id must identify the hosted workflow run")
    if not isinstance(report.get("run_attempt"), str) or not report["run_attempt"].isdigit():
        raise ValueError("run_attempt must identify the hosted workflow attempt")
    if not isinstance(report.get("service_name"), str) or not re.fullmatch(
        r"OzmaScm[A-Za-z0-9._-]{1,249}", report["service_name"]
    ):
        raise ValueError("service_name must identify the isolated test service")
    if not isinstance(report.get("fixture_root"), str) or not report["fixture_root"]:
        raise ValueError("fixture_root must be recorded")
    for field in (
        "service_binary_sha256",
        "launch_artifact_sha256",
        "catalog_sha256",
        "config_sha256",
    ):
        if not isinstance(report.get(field), str) or not SHA256_RE.fullmatch(report[field]):
            raise ValueError(f"{field} must be a SHA-256 digest")
    if report.get("command") != (
        "cargo test -p ozmaos-windows-host --features scm-test-failpoints --test windows_service_scm_lifecycle -- --nocapture"
    ):
        raise ValueError("command must identify the lifecycle test invocation")
    if report.get("cleanup") != "passed":
        raise ValueError("fixture cleanup did not pass")
    cases = report.get("cases")
    if not isinstance(cases, dict):
        raise ValueError("cases must be a JSON object")
    missing = REQUIRED_CASES - cases.keys()
    if missing:
        raise ValueError(f"missing required lifecycle cases: {', '.join(sorted(missing))}")
    workload_case = cases["workload_submit_running"]
    has_candidate_probe = (
        isinstance(workload_case, dict) and "candidate_sid_probe" in workload_case
    )
    if has_candidate_probe:
        validate_candidate_sid_probe(
            workload_case["candidate_sid_probe"],
            require_complete_boundaries=(workload_case.get("status") == "passed"),
            fixture_root=report.get("fixture_root"),
            service_name=report.get("service_name"),
        )
    for name in REQUIRED_CASES:
        value = cases[name]
        if isinstance(value, str):
            status = value.split(":", 1)[0]
        elif isinstance(value, dict):
            status = value.get("status")
        else:
            raise ValueError(f"case {name} must be a status string or object")
        allowed = {"passed", "exercised"} if name in SETUP_CASES else {"passed"}
        if status not in allowed:
            expected = "passed or exercised" if name in SETUP_CASES else "passed"
            raise ValueError(f"case {name} must be {expected}, got {status!r}")
    validate_service_account_acl_setup(cases["service_account_acl_setup"], report["service_name"])
    validate_dashboard_service_session(
        cases["dashboard_service_session"], report["fixture_root"], report["catalog_sha256"]
    )
    validate_status_read_authorization(
        cases["status_read_authorization"], cases["dashboard_service_session"]
    )
    validate_status_read_unavailable_source(
        cases["status_read_unavailable_source"], cases["dashboard_service_session"]
    )
    validate_dashboard_service_restart_replay(
        cases["dashboard_service_restart_replay"], cases["dashboard_service_session"], report["fixture_root"]
    )
    validate_sqlite_sidecar_path_acl(cases["sqlite_sidecar_path_acl"], report["fixture_root"])
    validate_file_entry_service_restart(cases["file_entry_service_restart"])
    validate_file_entry_mutation_receipts(
        cases["file_entry_mutation_receipts"], cases["file_entry_service_restart"]
    )
    validate_file_entry_capacity_boundary(cases["file_entry_capacity_boundary"])
    validate_ozmafs_item_create_interrupted_write_recovery(
        cases["ozmafs_item_create_interrupted_write_recovery"]
    )
    validate_file_entry_interrupted_write_recovery(cases["file_entry_interrupted_write_recovery"])
    validate_file_entry_cursor_authorization(
        cases["file_entry_cursor_authorization"], cases["file_entry_service_restart"]
    )
    validate_settings_replay_conflict(cases["restart_and_durable_replay"])
    overlap_case = cases["workload_overlap_lifecycle"]
    overlap_stop = overlap_case.get("normal_stop") if isinstance(overlap_case, dict) else None
    if (
        not isinstance(overlap_stop, dict)
        or overlap_stop.get("overlapping_workloads") != 2
        or overlap_stop.get("stopped_workload") != "lifecycle-overlap"
        or overlap_stop.get("stopped_workload_observation") != "running"
        or overlap_stop.get("surviving_workload") != "lifecycle-ping"
        or overlap_stop.get("surviving_workload_observation") != "running"
    ):
        raise ValueError("workload_overlap_lifecycle must prove one workload stopped while the other remained running")
    validate_workload_active_admission_capacity(cases["workload_active_admission_capacity"])
    stale_peer = cases["stale_peer_authorization"]
    stale_settings_denied = stale_peer.get("settings_effects_after_denial") if isinstance(stale_peer, dict) else None
    stale_ozmafs_denied = stale_peer.get("ozmafs_effects_after_denial") if isinstance(stale_peer, dict) else None
    stale_settings_retry = stale_peer.get("settings_effects_after_authorized_retry") if isinstance(stale_peer, dict) else None
    stale_ozmafs_retry = stale_peer.get("ozmafs_effects_after_authorized_retry") if isinstance(stale_peer, dict) else None
    ozmafs_global_before = stale_peer.get("ozmafs_global_revisions_before_denial") if isinstance(stale_peer, dict) else None
    ozmafs_global_after_denial = stale_peer.get("ozmafs_global_revisions_after_denial") if isinstance(stale_peer, dict) else None
    ozmafs_global_after_retry = stale_peer.get("ozmafs_global_revisions_after_authorized_retry") if isinstance(stale_peer, dict) else None
    stale_service_pids = (
        [stale_peer.get(field) for field in (
            "service_pid_before",
            "service_pid_with_stale_catalog",
            "service_pid_after_catalog_restore",
        )]
        if isinstance(stale_peer, dict)
        else []
    )
    if (
        not isinstance(stale_peer, dict)
        or stale_peer.get("signature_verified_by_service_start") is not True
        or not isinstance(stale_peer.get("stale_catalog_sha256"), str)
        or not SHA256_RE.fullmatch(stale_peer["stale_catalog_sha256"])
        or stale_peer["stale_catalog_sha256"] == report.get("catalog_sha256")
        or type(stale_peer.get("actual_process_created_filetime")) is not int
        or type(stale_peer.get("bound_process_created_filetime")) is not int
        or type(stale_peer.get("actual_process_id")) is not int
        or stale_peer.get("bound_process_id") != stale_peer.get("actual_process_id")
        or stale_peer["bound_process_created_filetime"]
        != stale_peer["actual_process_created_filetime"] + 1
        or any(type(pid) is not int for pid in stale_service_pids)
        or len(set(stale_service_pids)) != 3
        or stale_peer.get("service_running_after_denial") is not True
        or stale_peer.get("settings_denial") != "pipe-authorization-rejected"
        or stale_peer.get("ozmafs_denial") != "pipe-authorization-rejected"
        or stale_settings_denied != {"revision": None, "receipt_present": False}
        or stale_ozmafs_denied != {"revision": None, "receipt_present": False}
        or stale_settings_retry != {"revision": 1, "receipt_present": True}
        or not isinstance(ozmafs_global_before, dict)
        or any(type(ozmafs_global_before.get(field)) is not int for field in ("count", "max"))
        or not isinstance(ozmafs_global_after_denial, dict)
        or ozmafs_global_after_denial != ozmafs_global_before
        or not isinstance(ozmafs_global_after_retry, dict)
        or type(ozmafs_global_after_retry.get("count")) is not int
        or type(ozmafs_global_after_retry.get("max")) is not int
        or ozmafs_global_after_retry["count"] != ozmafs_global_before["count"] + 1
        or ozmafs_global_after_retry["max"] != ozmafs_global_before["max"] + 1
        or stale_ozmafs_retry
        != {"revision": ozmafs_global_after_retry.get("max"), "receipt_present": True}
        or stale_peer.get("settings_authorized_retry_revision") != 1
        or stale_peer.get("ozmafs_expected_item_revision") != 0
        or stale_peer.get("ozmafs_authorized_retry_global_revision")
        != ozmafs_global_after_retry.get("max")
    ):
        raise ValueError(
            "stale_peer_authorization must prove a newly signed stale binding was loaded by the service, denied before both provider effects, then committed for the first time after restoring the valid binding"
        )
    resource_limits = cases["workload_resource_limits"]
    if (
        not isinstance(resource_limits, dict)
        or resource_limits.get("authorized_artifact_sha256") != report.get("launch_artifact_sha256")
        or not isinstance(resource_limits.get("restricted_config_sha256"), str)
        or not SHA256_RE.fullmatch(resource_limits["restricted_config_sha256"])
        or not isinstance(resource_limits.get("restored_config_sha256"), str)
        or not SHA256_RE.fullmatch(resource_limits["restored_config_sha256"])
        or resource_limits.get("restored_config_sha256") != report.get("config_sha256")
        or any(type(resource_limits.get(field)) is not int for field in (
            "service_pid_before", "service_pid_limited", "service_pid_restored"
        ))
        or len({
            resource_limits["service_pid_before"],
            resource_limits["service_pid_limited"],
            resource_limits["service_pid_restored"],
        }) != 3
        or resource_limits.get("submit_store_revision") != 11
        or resource_limits.get("submit_workload_revision") != 1
        or resource_limits.get("configured_readback_marker") != (
            "submit:process:job:resource-limits:readback:cpu_rate_basis_points=10000:"
            "job_memory_limit_bytes=67108864:active_process_limit=1:verified=true"
        )
        or resource_limits.get("process_limit_exit_marker") != "get:process-exit:code=0xe2000718"
        or resource_limits.get("observed") != "lost"
        or resource_limits.get("failure") != "process_exited"
        or resource_limits.get("error") != "ERROR_NOT_ENOUGH_QUOTA"
        or resource_limits.get("root_exited") is not True
        or resource_limits.get("descendant_created") is not False
        or resource_limits.get("stop_workload_revision") != 2
        or resource_limits.get("stop_store_revision") != 12
        or resource_limits.get("restored_active_process_limit") != 2
    ):
        raise ValueError(
            "workload_resource_limits must prove exact native Job Object readback, process-limit denial, cleanup, and restored fixture policy"
        )
    keeper_cut = cases["keeper_release_outbox_crash"]
    lost_get = keeper_cut.get("lost_get_after_restart") if isinstance(keeper_cut, dict) else None
    lost_observed = lost_get.get("observed") if isinstance(lost_get, dict) else None
    replay = keeper_cut.get("exact_submit_replay") if isinstance(keeper_cut, dict) else None
    if (
        not isinstance(keeper_cut, dict)
        or keeper_cut.get("status") != "passed"
        or keeper_cut.get("workload_id") != "lifecycle-shutdown-drain"
        or not isinstance(keeper_cut.get("job_name_sha256"), str)
        or not SHA256_RE.fullmatch(keeper_cut["job_name_sha256"])
        or any(type(keeper_cut.get(field)) is not int or keeper_cut[field] <= 0 for field in ("service_pid_before", "service_pid_after", "starting_active_processes"))
        or keeper_cut["service_pid_before"] == keeper_cut["service_pid_after"]
        or keeper_cut.get("service_terminated_after_cut") is not True
        or keeper_cut.get("pre_release_job_empty_marker") != "shutdown:job:drained:active_processes=0"
        or keeper_cut.get("pre_release_marker_precedes_pending") is not True
        or keeper_cut.get("job_empty_before_release_commit") is not True
        or keeper_cut.get("record_after_cut") != {"desired":"running", "observation":"lost", "job_name":None}
        or type(keeper_cut.get("release_pending_before_restart")) is not int
        or keeper_cut["release_pending_before_restart"] != 1
        or type(keeper_cut.get("release_pending_after_restart")) is not int
        or keeper_cut["release_pending_after_restart"] != 0
        or keeper_cut.get("release_signal_marker")
        != f"workload-keeper-release:signaled:name_sha256={keeper_cut.get('job_name_sha256')}:event=present:outbox=deleted"
        or keeper_cut.get("release_before_listener_ready") is not True
        or not isinstance(lost_observed, dict)
        or lost_observed.get("phase") != "lost"
        or not isinstance(replay, dict)
        or replay.get("replayed") is not True
        or type(replay.get("workload_revision")) is not int
        or replay.get("workload_revision") != 1
        or keeper_cut.get("exact_replay_did_not_relaunch") is not True
    ):
        raise ValueError("keeper_release_outbox_crash must prove a drained durable release_pending row, service crash, outbox recovery before readiness, Lost Get, and non-launching exact replay")
    signaled_cut = cases["keeper_release_outbox_signaled_crash"]
    signaled_get = signaled_cut.get("lost_get_after_restart") if isinstance(signaled_cut, dict) else None
    signaled_observed = signaled_get.get("observed") if isinstance(signaled_get, dict) else None
    signaled_replay = signaled_cut.get("exact_submit_replay") if isinstance(signaled_cut, dict) else None
    if (
        not isinstance(signaled_cut, dict)
        or signaled_cut.get("status") != "passed"
        or signaled_cut.get("workload_id") != "lifecycle-shutdown-cleanup"
        or not isinstance(signaled_cut.get("job_name_sha256"), str)
        or not SHA256_RE.fullmatch(signaled_cut["job_name_sha256"])
        or any(type(signaled_cut.get(field)) is not int or signaled_cut[field] <= 0 for field in ("service_pid_before", "service_pid_after"))
        or signaled_cut["service_pid_before"] == signaled_cut["service_pid_after"]
        or signaled_cut.get("service_terminated_after_cut") is not True
        or signaled_cut.get("event_signaled_before_cut") is not True
        or signaled_cut.get("signaled_cut_marker")
        != f"shutdown:keeper-release:signaled:name_sha256={signaled_cut.get('job_name_sha256')}:event=present:keeper_exited=true"
        or signaled_cut.get("pending_marker_precedes_signaled_cut") is not True
        or signaled_cut.get("keeper_exit_wait_timeout_ms") != 10_000
        or signaled_cut.get("keeper_exited_before_abort") is not True
        or signaled_cut.get("record_after_cut")
        != {"desired":"running", "observation":"lost", "job_name":None, "outbox_state":"release_pending"}
        or type(signaled_cut.get("release_pending_before_restart")) is not int
        or signaled_cut["release_pending_before_restart"] != 1
        or type(signaled_cut.get("release_pending_after_restart")) is not int
        or signaled_cut["release_pending_after_restart"] != 0
        or signaled_cut.get("missing_event_recovery_marker")
        != f"workload-keeper-release:reconciled:name_sha256={signaled_cut.get('job_name_sha256')}:event=missing:outbox=deleted"
        or signaled_cut.get("missing_event_before_listener_ready") is not True
        or not isinstance(signaled_observed, dict)
        or signaled_observed.get("phase") != "lost"
        or not isinstance(signaled_replay, dict)
        or signaled_replay.get("replayed") is not True
        or type(signaled_replay.get("workload_revision")) is not int
        or signaled_replay.get("workload_revision") != 1
        or signaled_cut.get("exact_replay_did_not_relaunch") is not True
    ):
        raise ValueError("keeper_release_outbox_signaled_crash must prove SetEvent before the crash, durable pending state, safe missing-event reconciliation before readiness, Lost Get, and non-launching exact replay")
    logs_case = cases["pipe_windows_logs"]
    if (
        not isinstance(logs_case, dict)
        or logs_case.get("provider") != "sqlite"
        or logs_case.get("durability") != "service-restart"
        or not isinstance(logs_case.get("append"), dict)
        or logs_case["append"].get("sequence") != 1
        or logs_case["append"].get("replayed") is not False
        or logs_case["append"].get("digest")
        != hashlib.sha256(bytes([111, 107, 49])).hexdigest()
        or logs_case.get("quota_errors")
        != {
            "record_size": "resource_exhausted",
            "byte_rate": "resource_exhausted",
            "record_rate": "resource_exhausted",
        }
        or logs_case.get("dropped_records") != 3
        or logs_case.get("dropped_bytes") != 15
        or logs_case.get("sequenced_head_before_append") != {"latest_sequence": 3}
        or not isinstance(logs_case.get("sequenced_append"), dict)
        or logs_case["sequenced_append"].get("sequence") != 4
        or logs_case["sequenced_append"].get("replayed") is not False
        or logs_case["sequenced_append"].get("digest")
        != hashlib.sha256(bytes([77])).hexdigest()
        or not isinstance(logs_case.get("sequenced_restart_replay"), dict)
        or logs_case["sequenced_restart_replay"].get("sequence") != 4
        or logs_case["sequenced_restart_replay"].get("replayed") is not True
        or logs_case["sequenced_restart_replay"].get("digest")
        != logs_case["sequenced_append"].get("digest")
        or logs_case.get("sequenced_head_after_restart") != {"latest_sequence": 4}
        or logs_case.get("stale_sequence_error") != "conflict"
        or not isinstance(logs_case.get("export_sha256"), str)
        or not SHA256_RE.fullmatch(logs_case["export_sha256"])
        or logs_case.get("records_after_restart") != 4
        or not isinstance(logs_case.get("restart_replay"), dict)
        or logs_case["restart_replay"].get("sequence") != 1
        or logs_case["restart_replay"].get("replayed") is not True
        or logs_case["restart_replay"].get("digest")
        != logs_case["append"].get("digest")
        or not isinstance(logs_case.get("export_ndjson"), str)
        or hashlib.sha256(logs_case["export_ndjson"].encode("utf-8")).hexdigest()
        != logs_case.get("export_sha256")
    ):
        raise ValueError("pipe_windows_logs must prove native record/byte/rate quotas, drop reporting, export, and SQLite receipt recovery")
    migration = logs_case.get("schema_migration")
    migration_replay = migration.get("replay") if isinstance(migration, dict) else None
    migration_service_pids = (
        [migration.get("service_pid_before"), migration.get("service_pid_after")]
        if isinstance(migration, dict)
        else []
    )
    if (
        not isinstance(migration, dict)
        or migration.get("status") != "passed"
        or migration.get("schema_before_seed") != 2
        or migration.get("schema_seeded") != 1
        or migration.get("schema_after_startup") != 2
        or migration.get("sequenced_table_absent_before_start") is not True
        or type(migration.get("legacy_receipts_before_seed")) is not int
        or migration.get("legacy_receipts_before_seed", 0) < 1
        or migration.get("legacy_receipts_after_migration")
        != migration.get("legacy_receipts_before_seed")
        or migration.get("sequenced_receipts_after_migration") != 0
        or not isinstance(migration.get("request_id"), str)
        or migration.get("request_id") != LOG_MIGRATION_REQUEST_ID
        or not isinstance(migration_replay, dict)
        or migration_replay.get("sequence") != 1
        or migration_replay.get("replayed") is not True
        or migration_replay.get("digest") != logs_case["append"].get("digest")
        or migration.get("head") != {"latest_sequence": 1}
        or any(type(pid) is not int for pid in migration_service_pids)
        or len(set(migration_service_pids)) != 2
    ):
        raise ValueError(
            "pipe_windows_logs schema_migration must prove service-startup migration and exact legacy receipt replay"
        )
    cap_case = logs_case.get("legacy_receipt_cap_transition")
    cap_service_pids = (
        [
            cap_case.get(field)
            for field in (
                "service_pid_before",
                "service_pid_at_cap",
                "service_pid_after_replay_restart",
            )
        ]
        if isinstance(cap_case, dict)
        else []
    )
    cap_append = cap_case.get("sequenced_append") if isinstance(cap_case, dict) else None
    cap_replay = cap_case.get("sequenced_restart_replay") if isinstance(cap_case, dict) else None
    if (
        not isinstance(cap_case, dict)
        or cap_case.get("status") != "passed"
        or cap_case.get("legacy_append_operation") != 20
        or cap_case.get("head_operation") != 45
        or cap_case.get("sequenced_append_operation") != 44
        or cap_case.get("legacy_receipts_before_seed") != 4
        or cap_case.get("legacy_receipts_at_cap") != 4096
        or cap_case.get("legacy_append_error") != "resource_exhausted"
        or cap_case.get("legacy_receipts_after_rejection") != 4096
        or cap_case.get("head_before_sequenced_append") != {"latest_sequence": 4}
        or not isinstance(cap_append, dict)
        or cap_append.get("sequence") != 5
        or cap_append.get("replayed") is not False
        or cap_append.get("digest") != hashlib.sha256(bytes([88])).hexdigest()
        or cap_case.get("sequenced_receipts_after_append") != 1
        or cap_case.get("service_running_after_operations") is not True
        or cap_case.get("rate_window_expired_by_fixture_reset_while_stopped") is not True
        or not isinstance(cap_replay, dict)
        or cap_replay.get("sequence") != 5
        or cap_replay.get("replayed") is not True
        or cap_replay.get("digest") != cap_append.get("digest")
        or cap_case.get("head_after_restart") != {"latest_sequence": 5}
        or cap_case.get("tail_after_restart")
        != {"latest_sequence": 5, "dropped_records": 4, "dropped_bytes": 16}
        or cap_case.get("legacy_receipts_after_restart") != 4096
        or cap_case.get("sequenced_receipts_after_restart") != 1
        or any(type(pid) is not int for pid in cap_service_pids)
        or len(set(cap_service_pids)) != 3
    ):
        raise ValueError(
            "legacy_receipt_cap_transition must prove operation 20 remains exhausted at 4096 while sequenced append and replay work across service restart"
        )
    try:
        exported_records = [
            json.loads(line) for line in logs_case["export_ndjson"].splitlines()
        ]
    except (json.JSONDecodeError, TypeError) as error:
        raise ValueError("pipe_windows_logs export must contain valid NDJSON records") from error
    if (
        len(exported_records) != 4
        or [record.get("sequence") for record in exported_records] != [1, 2, 3, 4]
        or [record.get("payload") for record in exported_records]
        != [[111, 107, 49], [111, 107, 50], [111, 107, 51], [77]]
        or any(
            record.get("digest")
            != hashlib.sha256(bytes(record["payload"])).hexdigest()
            for record in exported_records
        )
    ):
        raise ValueError("pipe_windows_logs export content does not match appended records")
    service_drain = cases["service_stop_workload_drain"]
    if (
        not isinstance(service_drain, dict)
        or service_drain.get("workload_id") != "lifecycle-shutdown-drain"
        or not isinstance(service_drain.get("starting_active_processes"), int)
        or service_drain["starting_active_processes"] < 1
        or service_drain.get("process_signaled") is not True
        or service_drain.get("job_empty") is not True
        or service_drain.get("bridge_dropped_after_drain") is not True
        or service_drain.get("owned_station_aces_removed") != 2
        or service_drain.get("owned_desktop_aces_removed") != 2
        or service_drain.get("dacl_readback_verified") is not True
        or service_drain.get("baseline_acl_preserved") is not True
        or service_drain.get("cleanup_before_bridge_drop") is not True
    ):
        raise ValueError("service_stop_workload_drain must prove owned station and desktop ACE cleanup after drain and before bridge drop")
    hard_crash = cases["crash_recovery"]
    startup_trace = hard_crash.get("startup_trace") if isinstance(hard_crash, dict) else None
    if (
        not isinstance(hard_crash, dict)
        or hard_crash.get("status") != "passed"
        or hard_crash.get("live_workload_id") != "lifecycle-hard-crash"
        or type(hard_crash.get("root_pid")) is not int
        or hard_crash["root_pid"] <= 0
        or type(hard_crash.get("descendant_pid")) is not int
        or hard_crash["descendant_pid"] <= 0
        or hard_crash["root_pid"] == hard_crash["descendant_pid"]
        or hard_crash.get("root_alive_after_service_termination") is not True
        or hard_crash.get("descendant_alive_after_service_termination") is not True
        or hard_crash.get("root_exited_after_recovery") is not True
        or hard_crash.get("descendant_exited_after_recovery") is not True
        or not isinstance(hard_crash.get("named_job_identity_sha256"), str)
        or not SHA256_RE.fullmatch(hard_crash["named_job_identity_sha256"])
        or not isinstance(hard_crash.get("persisted_job_identity_marker"), str)
        or "submit:job-identity:persisted:name="
        not in hard_crash["persisted_job_identity_marker"]
        or not isinstance(hard_crash.get("submit_launch_order"), list)
        or len(hard_crash["submit_launch_order"]) != 3
        or any(
            not isinstance(marker, str)
            for marker in hard_crash["submit_launch_order"]
        )
        or not isinstance(hard_crash.get("workload_job_access_denied_marker"), str)
        or "job:restricted-token-open:denied:name="
        not in hard_crash["workload_job_access_denied_marker"]
        or ":win32=5" not in hard_crash["workload_job_access_denied_marker"]
        or hard_crash.get("job_empty_before_ace_pruning") is not True
        or hard_crash.get("recovered_observation") != "lost"
        or hard_crash.get("exact_submit_replay_did_not_relaunch") is not True
        or not isinstance(startup_trace, list)
        or any(not isinstance(line, str) for line in startup_trace)
    ):
        raise ValueError("crash_recovery must prove the root and descendant survived service termination and were drained before ACE pruning")
    validate_workload_stop_receipt_capacity(
        cases["workload_stop_receipt_capacity"],
        cases["dashboard_service_session"],
        hard_crash,
        report["launch_artifact_sha256"],
    )
    validate_workload_record_capacity(
        cases["workload_record_capacity"],
        cases["dashboard_service_session"],
        report["launch_artifact_sha256"],
    )
    validate_ozmafs_revision_capacity(
        cases["ozmafs_revision_capacity"],
        cases["dashboard_service_session"],
    )
    validate_ozmafs_item_capacity(
        cases["ozmafs_item_capacity"],
        cases["dashboard_service_session"],
    )
    validate_ozmafs_receipt_capacity(
        cases["ozmafs_receipt_capacity"],
        cases["dashboard_service_session"],
    )
    validate_ozmafs_logical_byte_capacity(
        cases["ozmafs_logical_byte_capacity"],
        cases["dashboard_service_session"],
    )
    crash_receipts = cases["durable_receipts_after_hard_crash"]
    settings_receipt = crash_receipts.get("settings") if isinstance(crash_receipts, dict) else None
    ozmafs_receipt = crash_receipts.get("ozmafs") if isinstance(crash_receipts, dict) else None
    log_receipt = crash_receipts.get("logs") if isinstance(crash_receipts, dict) else None
    log_tail = log_receipt.get("tail_after_replay") if isinstance(log_receipt, dict) else None
    initial_app_receipts = cases["pipe_settings_and_ozmafs_put"]
    original_settings_request_id = cases["restart_and_durable_replay"].get(
        "settings_replay_request_id"
    )
    original_ozmafs_request_id = (
        initial_app_receipts.get("ozma_fs_put_request_id")
        if isinstance(initial_app_receipts, dict)
        else None
    )
    if (
        not isinstance(crash_receipts, dict)
        or crash_receipts.keys() != {"status", "settings", "ozmafs", "logs"}
        or crash_receipts.get("status") != "passed"
        or not isinstance(initial_app_receipts, dict)
        or initial_app_receipts.get("status") != "passed"
        or initial_app_receipts.get("settings_put_revision") != 1
        or type(initial_app_receipts.get("settings_put_revision")) is not int
        or initial_app_receipts.get("ozma_fs_put_revision") != 4
        or type(initial_app_receipts.get("ozma_fs_put_revision")) is not int
        or not isinstance(settings_receipt, dict)
        or settings_receipt.keys() != {"request_id", "revision", "value_after_replay"}
        or not isinstance(settings_receipt.get("request_id"), str)
        or not SHA256_RE.fullmatch(settings_receipt["request_id"])
        or settings_receipt.get("request_id") != original_settings_request_id
        or type(settings_receipt.get("revision")) is not int
        or settings_receipt.get("revision") != 1
        or settings_receipt.get("value_after_replay") != "blue"
        or not isinstance(ozmafs_receipt, dict)
        or ozmafs_receipt.keys() != {"request_id", "revision", "bytes_after_replay"}
        or not isinstance(ozmafs_receipt.get("request_id"), str)
        or not SHA256_RE.fullmatch(ozmafs_receipt["request_id"])
        or ozmafs_receipt.get("request_id") != original_ozmafs_request_id
        or type(ozmafs_receipt.get("revision")) is not int
        or ozmafs_receipt.get("revision") != 4
        or ozmafs_receipt.get("bytes_after_replay") != [111, 122, 109, 97]
        or not isinstance(log_receipt, dict)
        or log_receipt.keys() != {
            "replayed", "sequence", "digest", "head_after_replay", "tail_after_replay"
        }
        or log_receipt.get("replayed") is not True
        or type(log_receipt.get("sequence")) is not int
        or log_receipt.get("sequence") != 1
        or not isinstance(log_receipt.get("digest"), str)
        or log_receipt.get("digest") != logs_case["append"].get("digest")
        or type(log_receipt.get("head_after_replay")) is not int
        or log_receipt.get("head_after_replay") != 5
        or not isinstance(log_tail, dict)
        or log_tail.keys() != {"latest_sequence", "dropped_records", "dropped_bytes"}
        or type(log_tail.get("latest_sequence")) is not int
        or log_tail.get("latest_sequence") != 5
        or type(log_tail.get("dropped_records")) is not int
        or log_tail.get("dropped_records") != 4
        or type(log_tail.get("dropped_bytes")) is not int
        or log_tail.get("dropped_bytes") != 16
    ):
        raise ValueError(
            "durable_receipts_after_hard_crash must prove exact settings, OzmaFS, and log replay without changing stored state"
        )
    job_lines = [
        line for line in startup_trace
        if line.startswith("startup:workload-job:recovered:name=")
    ]
    if len(job_lines) != 1:
        raise ValueError("crash_recovery must retain exactly one recovered named-job marker")
    job_line = job_lines[0]
    job_name, marker_fields = job_line.removeprefix(
        "startup:workload-job:recovered:name="
    ).split(":", 1)
    active_before = re.search(r"(?:^|:)active_processes_before=(\d+)(?:$|:)", marker_fields)
    terminated = re.search(r"(?:^|:)terminated=(true|false)(?:$|:)", marker_fields)
    active_after = re.search(r"(?:^|:)active_processes_after=(\d+)(?:$|:)", marker_fields)
    drained_lines = [
        line for line in startup_trace
        if line.startswith("startup:workload-jobs:drained:")
    ]
    ace_lines = [
        line for line in startup_trace
        if line.startswith("startup:window-station:ace-journal=")
    ]
    if (
        not job_name
        or hashlib.sha256(job_name.encode("utf-8")).hexdigest()
        != hard_crash["named_job_identity_sha256"]
        or hard_crash["persisted_job_identity_marker"].split(
            "submit:job-identity:persisted:name=", 1
        )[1].split(":", 1)[0]
        != job_name
        or not hard_crash["submit_launch_order"][0].startswith(
            "submit:process:job:restricted-token-open:denied:name="
        )
        or not hard_crash["submit_launch_order"][1].startswith(
            "submit:job-identity:persisted:name="
        )
        or hard_crash["submit_launch_order"][1] != hard_crash["persisted_job_identity_marker"]
        or not hard_crash["submit_launch_order"][2].startswith(
            "submit:process:resume:ready"
        )
        or not hard_crash["submit_launch_order"][0].startswith(
            hard_crash["workload_job_access_denied_marker"]
        )
        or hard_crash["workload_job_access_denied_marker"].split(
            "job:restricted-token-open:denied:name=", 1
        )[1].split(":", 1)[0]
        != job_name
        or active_after is None
        or active_after.group(1) != "0"
        or not marker_fields.startswith("object=present:")
        or active_before is None
        or int(active_before.group(1)) < 2
        or terminated is None
        or terminated.group(1) != "true"
        or len(drained_lines) != 1
        or not ace_lines
        or startup_trace.index(job_line) > startup_trace.index(drained_lines[0])
        or startup_trace.index(drained_lines[0]) > startup_trace.index(ace_lines[0])
    ):
        raise ValueError("crash_recovery named job was not correlated and drained before ACE pruning")
    ace_recovery = cases["ace_journal_crash_recovery"]
    if not isinstance(ace_recovery, dict) or ace_recovery.get("status") != "passed":
        raise ValueError("ace_journal_crash_recovery must report passed")
    reconciliation = "startup:window-station:ace-journal=stale-object-absent"
    for phase in ("pending_persisted", "dacl_written"):
        case = cases.get(f"ace_journal_crash_{phase}")
        running_get = case.get("get_after_restart") if isinstance(case, dict) else None
        running_observation = (
            running_get.get("observed") if isinstance(running_get, dict) else None
        )
        crash_markers = case.get("crash_trace_markers") if isinstance(case, dict) else None
        recovery_markers = case.get("recovery_trace_markers") if isinstance(case, dict) else None
        required_crash_markers = [
            "process:create:window-station:ace-journal=pending"
        ]
        if phase == "dacl_written":
            required_crash_markers.append(
                "process:create:window-station:ace-readback=passed"
            )
        if (
            not isinstance(case, dict)
            or case.get("status") != "passed"
            or case.get("phase") != phase
            or type(case.get("pid_before")) is not int
            or type(case.get("pid_after")) is not int
            or case["pid_before"] == case["pid_after"]
            or case.get("restart_observed") is not True
            or not isinstance(case.get("crash_request_error"), str)
            or not case["crash_request_error"]
            or not isinstance(case.get("crash_config_sha256"), str)
            or not SHA256_RE.fullmatch(case["crash_config_sha256"])
            or not isinstance(case.get("recovery_config_sha256"), str)
            or not SHA256_RE.fullmatch(case["recovery_config_sha256"])
            or not isinstance(case.get("stale_station_name"), str)
            or not case["stale_station_name"]
            or not isinstance(case.get("submit_after_restart"), dict)
            or case["submit_after_restart"].get("workload_revision") != 1
            or case.get("pipe_ready_before_submit") is not True
            or case.get("recovered_setting_revision") != 1
            or not isinstance(running_observation, dict)
            or running_observation.get("phase") != "running"
            or case.get("reconciliation_marker") != reconciliation
            or crash_markers != required_crash_markers
            or not isinstance(recovery_markers, list)
            or recovery_markers.count(reconciliation) != 1
        ):
            raise ValueError(f"ACE journal crash case {phase} lacks restart and stale-object cleanup evidence")
    window_objects = cases.get("window_object_lifecycle")
    if window_objects is not None:
        normal_stop = window_objects.get("normal_stop") if isinstance(window_objects, dict) else None
        if (
        not isinstance(window_objects, dict)
        or window_objects.get("status") != "passed"
        or not isinstance(normal_stop, dict)
        or normal_stop.get("overlapping_workloads") != 2
        or normal_stop.get("stopped_workload") != "lifecycle-overlap"
        or normal_stop.get("stopped_workload_observation") != "running"
        or normal_stop.get("surviving_workload") != "lifecycle-ping"
        or normal_stop.get("surviving_workload_observation") != "running"
        or normal_stop.get("station_absent") is not True
        or normal_stop.get("desktop_absent") is not True
        or not isinstance(normal_stop.get("trace"), str)
        or re.fullmatch(
            r"stop:private-window-objects:release=passed:station=OzmaStation-[A-Za-z0-9-]+:"
            r"desktop=OzmaDesktop-[A-Za-z0-9-]+:station_absent=true:desktop_absent=true",
            normal_stop["trace"],
        ) is None
        ):
            raise ValueError("window_object_lifecycle must prove private object cleanup during overlapping workload stop")
    if isinstance(workload_case, dict) and workload_case.get("status") == "passed" and not has_candidate_probe:
        raise ValueError("passed workload_submit_running case must retain candidate_sid_probe")
    deferred = report.get("deferred")
    if not isinstance(deferred, list) or any(not isinstance(item, str) or not item for item in deferred):
        raise ValueError("deferred must be a list of explicit acceptance limits")
    failure = report.get("failure")
    if failure is not None and (not isinstance(failure, str) or not failure):
        raise ValueError("failure must be null or a nonempty error string")
    if schema_version == 2:
        if "failure_stage" not in report:
            raise ValueError("schema v2 report must include failure_stage")
        failure_stage = report["failure_stage"]
        if failure is None and failure_stage is not None:
            raise ValueError("failure_stage must be null when the lifecycle passed")
        if failure is not None and (
            not isinstance(failure_stage, str) or not failure_stage.strip()
        ):
            raise ValueError("failed lifecycle report must retain a nonempty failure_stage")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: validate-windows-service-scm-report.py REPORT.json", file=sys.stderr)
        return 2
    path = Path(argv[1])
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
        validate(report)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"invalid Windows service SCM report: {error}", file=sys.stderr)
        return 1
    print(f"validated native Windows SCM report: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
