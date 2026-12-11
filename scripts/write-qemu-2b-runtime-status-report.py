#!/usr/bin/env python3
"""Write and self-check bounded development evidence for the 2B runtime probe."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: write-qemu-2b-runtime-status-report.py REPO_ROOT OUTPUT_DIR")
    root, out = map(Path, sys.argv[1:])
    candidate = out / "inputs" / "kernel-quic-candidate-report.json"
    candidate_report = json.loads(candidate.read_text(encoding="utf-8"))
    policy = json.loads(
        (out / "client-root/etc/ozma/kernel-quic-status.json").read_text(encoding="utf-8")
    )
    inputs = out / "inputs" / "inputs"
    artifacts = {
        name: sha256(out / name)
        for name in [
            "runtime-client-qemu.log",
            "status-server-qemu.log",
            "inputs/client-initrd.cpio",
            "inputs/server-initrd.cpio",
            "inputs/go-status-server",
            "inputs/server-cert.pem",
            "inputs/ca-certificates.crt",
            "client-root/etc/ozma/kernel-quic-status.json",
        ]
    }
    inputs_hashes = {
        name: sha256(inputs / name)
        for name in ["provisional-vmlinuz", "quic.ko", "libquic.so.1.0.0", "busybox"]
    }
    source_hashes = {
        name: sha256(root / name)
        for name in [
            "core/ozmad/src/bin/qemu-2b-runtime-status-e2e.rs",
            "core/ozmad/src/kernel_quic_status_source.rs",
            "core/ozmad/src/forced_kernel_status_broker.rs",
            "core/ozmad/src/broker_runtime.rs",
            "scripts/quic-independent-peer/go-status-server.go",
            "scripts/qemu-2b-runtime-status-e2e.sh",
        ]
    }
    expected = [
        "runtime_quic_module_load=passed",
        "status_peer_ping=passed",
        "runtime-kernel-quic-status-read=passed",
        "guest-result=passed qualification=none",
    ]
    for marker in expected:
        if marker not in (out / "runtime-client-qemu.log").read_text(errors="replace"):
            raise SystemExit(f"missing runtime guest marker: {marker}")
    for marker in [
        "status_peer_handshake=passed",
        "status_peer_request_validated=passed",
        "status_peer_response_sent=passed",
        "status_peer_clock_ms=",
        "status_peer_captured_at_ms=",
    ]:
        if marker not in (out / "status-server-qemu.log").read_text(errors="replace"):
            raise SystemExit(f"missing peer marker: {marker}")
    source_revision = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()
    dirty = bool(
        subprocess.check_output(["git", "-C", str(root), "status", "--porcelain"], text=True)
    )
    qemu_version = subprocess.check_output(
        ["qemu-system-x86_64", "--version"], text=True
    ).splitlines()[0]
    report = {
        "format": "ozmaos-2b-runtime-status-evidence-v1",
        "gate": "2B-forced-kernel-session-integration",
        "evidence": "guest-tested",
        "classification": "development-only",
        "qualification": "none",
        "passed_gate": False,
        "source_revision": source_revision,
        "source_tree_dirty_at_capture": dirty,
        "candidate_commit": candidate_report["candidate_commit"],
        "candidate_report_sha256": sha256(candidate),
        "candidate_bundle_validation": os.environ.get(
            "OZMA_2B_CANDIDATE_VALIDATION", "not-validated-by-runner"
        ),
        "kernel_release": candidate_report["kernel_release"],
        "qemu_version": qemu_version,
        "command": "scripts/qemu-2b-runtime-status-e2e.sh CANDIDATE_OUTPUT OUTPUT_DIR",
        "guest_network": "two QEMU guests over socket-netdev, 192.168.77.1 to 192.168.77.2",
        "runtime_path": "ForcedKernelStatusBrokerService + RuntimeContext::App + DevelopmentKernelQuicStatusSource",
        "session_authority": "synthetic host-authorized fixture; no app authentication claim",
        "peer": "quic-go v0.48.2, TLS 1.3, ozma-status/1, one bounded StatusRead frame",
        "peer_spki_sha256": policy["trusted_peer_pin_sha256"],
        "expected_markers": expected,
        "actual_outcome": "candidate-backed StatusRead response delivered through the forced-kernel runtime handler",
        "input_sha256": inputs_hashes,
        "source_sha256": source_hashes,
        "artifact_sha256": artifacts,
        "limitations": [
            "provisional candidate kernel/module and development test certificate",
            "development fixture revocation policy is not a live authority",
            "session context is synthetic and does not exercise host catalog authentication",
            "the development peer reports its synthetic sample timestamp five seconds behind its wall clock to tolerate inter-QEMU scheduling skew; it does not establish production clock synchronization or sample freshness",
            "negative peer, invalid pin, live revocation, and authority race cases remain open",
            "production kernel provenance, trust policy, and qualification remain open",
        ],
    }
    path = out / "2b-runtime-status-report.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    json.loads(path.read_text(encoding="utf-8"))
    print(f"2B runtime StatusRead report written and validated: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
