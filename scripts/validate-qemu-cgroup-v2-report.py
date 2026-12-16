#!/usr/bin/env python3
"""Validate the closed development report for the QEMU cgroup/P2 probe."""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys
from typing import Any


BASE_MARKERS = [
    "cgroup-v2-root=mounted controllers-enabled=cpu,memory,pids",
    "cgroup-v2-limits=cpu,memory,pids applied cgroup.kill=available",
    "cgroup-v2-pre-exec-placement=passed",
    "cgroup-v2-privilege-drop=uid:65534,gid:65534,nnp:1,caps:0",
    "cgroup-v2-escape=denied",
    "cgroup-v2-pids-limit=denied-extra-fork",
    "cgroup-v2-descendant-cleanup=populated-0",
    "cgroup-v2-native-backend=fd-exec,uid-drop,start-stop-natural-exit-cleanup=passed",
    "cgroup-v2-trusted-launcher=fd-exec,identity-drop,session-grants,stop-natural-cleanup=passed",
]
P2_MARKERS = [
    "p2-cgroup-capability=ProcessTreeContainment:hard",
    "p2-cgroup-prepare=committed,spawned=0",
    "p2-cgroup-o1-capabilities=trusted_artifact_verification:hard,process_tree_containment:hard",
    "p2-cgroup-o1-prepare=trusted-intent,committed,spawned=0",
    "p2-cgroup-start=one-owner,one-effect,populated-1",
    "p2-cgroup-readiness=authenticated,interrupted-reply-replayed,observe=running,uid-drop=nnp:1,caps:0",
    "p2-cgroup-readiness-ack=first-reply-dropped,exact-retry-replayed=true",
    "p2-cgroup-o1-transport=forwarded-unix-socket,bounded-owner-queue,serialized-runtime-owner,peer-policy,persisted-dispatch,ozc1-grant,allowlist=capabilities,prepare,start,observe,reconcile,revoke,stop,cancel",
    "p2-cgroup-o1-receipts=auth-before-receipt,pending-durable,reopen-unresolved,changed-typed-request-conflict,reply-dropped,reopened-exact-response-replay,outer-receipt-replays=1,inner-workload-start-effects=1,owners=1",
    "p2-cgroup-o1-reconcile=recovery-required,readmission-unsupported,replacement-starts=0",
    "p2-cgroup-o1-revoke=signed-snapshot,fence-drain,observed-stopped",
    "p2-cgroup-revoke-stop=one-fence,late-readiness-denied,active-sessions=0",
    "p2-cgroup-cleanup=populated-0,cgroup-removed",
    "p2-cgroup-result=passed",
]
MARKERS = BASE_MARKERS + P2_MARKERS
HEX_256 = re.compile(r"^[0-9a-f]{64}$")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def validate(value: Any, report_path: pathlib.Path) -> None:
    require(isinstance(value, dict), "report must be an object")
    required = {
        "report_version", "classification", "qualification", "result", "kernel_sha256",
        "probe_sha256", "initramfs_sha256", "runner_sha256", "qemu",
        "observation_timeout_seconds", "guest_log", "guest_markers",
    }
    p2_enabled = "capability_p2" in value
    if p2_enabled:
        required.add("capability_p2")
    require(set(value) == required, "report fields differ from the closed schema")
    require(value["report_version"] == 1, "unsupported report version")
    require(value["classification"] == "development-only", "report is not development-only")
    require(value["qualification"] == "none", "report cannot claim qualification")
    require(value["result"] == "passed", "probe result did not pass")
    for field in ("kernel_sha256", "probe_sha256", "initramfs_sha256", "runner_sha256"):
        require(isinstance(value[field], str) and HEX_256.fullmatch(value[field]) is not None,
                f"invalid {field}")
    require(isinstance(value["observation_timeout_seconds"], int)
            and value["observation_timeout_seconds"] > 0, "invalid observation timeout")
    qemu = value["qemu"]
    require(isinstance(qemu, dict) and set(qemu) == {"path", "sha256", "version"}, "invalid QEMU record")
    require(isinstance(qemu["path"], str) and qemu["path"].startswith("/"), "QEMU path must be absolute")
    require(isinstance(qemu["version"], str) and qemu["version"], "QEMU version missing")
    require(isinstance(qemu["sha256"], str) and HEX_256.fullmatch(qemu["sha256"]) is not None,
            "invalid QEMU digest")
    markers = value["guest_markers"]
    expected_markers = MARKERS if p2_enabled else BASE_MARKERS
    require(markers == expected_markers, "guest marker set differs from required evidence")
    guest_log = value["guest_log"]
    require(isinstance(guest_log, dict) and set(guest_log) == {"path", "size_bytes", "sha256"},
            "invalid guest log record")
    log_name = guest_log["path"]
    require(isinstance(log_name, str) and pathlib.Path(log_name).name == log_name,
            "guest log path must be a basename")
    log_path = report_path.parent / log_name
    require(log_path.is_file(), "guest log is missing")
    log_bytes = log_path.read_bytes()
    require(guest_log["size_bytes"] == len(log_bytes), "guest log size mismatch")
    require(guest_log["sha256"] == hashlib.sha256(log_bytes).hexdigest(), "guest log digest mismatch")
    log = log_bytes.decode("utf-8", errors="replace")
    for marker in expected_markers:
        require(marker in log, f"guest log lacks marker: {marker}")
    fixture_matches = re.findall(r"p2-cgroup-fixture-sha256=([0-9a-f]{64})", log)
    if p2_enabled:
        require(len(fixture_matches) == 1, "expected one P2 fixture digest marker")
        p2 = value["capability_p2"]
        expected_p2 = {
            "fixture_sha256": fixture_matches[0],
            "process_tree_containment": "hard",
            "prepare_spawned": False,
            "o1_capabilities": {
                "trusted_artifact_verification": "hard",
                "process_tree_containment": "hard",
            },
            "start_live_owners": 1,
            "start_effects": 1,
            "cgroup_populated_during_run": True,
            "worker_readiness_authenticated": True,
            "interrupted_readiness_replayed": True,
            "worker_readiness_ack_retry": "first_reply_dropped_exact_retry_replayed",
            "readmit_after_restart": "unsupported",
            "replacement_after_readmit_attempt": False,
            "fences": 1,
            "late_readiness_denied": True,
            "active_sessions_after_revoke": 0,
            "cgroup_populated_after_cleanup": False,
            "cgroup_removed_after_cleanup": True,
            "o1_transport": {
                "transport": "forwarded Unix socket + bounded owner queue + serialized runtime owner loop",
                "authorization": "synthetic peer policy + exact persisted dispatch + ozc1 verifier; A4 grant not wired",
                "operations": ["capabilities", "prepare", "start", "observe", "reconcile", "revoke", "stop", "cancel"],
                "qualification": "none",
            },
            "o1_receipts": {
                "scope": "authorized controller/peer/dispatch/provider scope; bearer token excluded",
                "pending_before_handler": True,
                "unauthorized_request_persisted": False,
                "reopened_pending": "unresolved",
                "changed_typed_request": "conflict",
                "start_reply_dropped": True,
                "journal_reopened_before_exact_retry": True,
                "outer_response": "exact_serialized_replay",
                "outer_request_receipt_replays": 1,
                "inner_workload_start_effects": 1,
                "max_live_owners": 1,
                "automatic_pending_reexecution": False,
                "production_endpoint": False,
                "qualification": "none",
            },
            "qualification": "none",
        }
        require(p2 == expected_p2, "P2 report does not preserve required lifecycle/containment findings")
    else:
        require(not fixture_matches, "baseline report unexpectedly contains P2 fixture evidence")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: validate-qemu-cgroup-v2-report.py REPORT", file=sys.stderr)
        return 2
    report_path = pathlib.Path(sys.argv[1]).resolve()
    try:
        value = json.loads(report_path.read_text(encoding="utf-8"))
        validate(value, report_path)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"invalid QEMU cgroup v2 report: {error}", file=sys.stderr)
        return 1
    scope = "cgroup v2 + P2" if "capability_p2" in value else "cgroup v2"
    print(f"QEMU {scope} report: valid; qualification=none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
