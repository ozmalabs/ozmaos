#!/usr/bin/env python3
"""Write and validate closed development evidence for independent QUIC peers."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPORT_NAME = "quic-independent-peer-report.json"
REPORT_VERSION = 1
CLASSIFICATION = "development-only"
QUALIFICATION = "none"
CANDIDATE_COMMIT = "a8132140d1544fa3a9a0f14081153dda53a5b7d8"
GO_QUIC_VERSION = "v0.48.2"
DIRECTIONS = [
    "kernel-client-to-quic-go-server",
    "quic-go-client-to-kernel-server",
]
MARKERS = {
    "kernel-client-to-quic-go-server-server-qemu.log": [
        "go_server_listening=passed", "go_server_handshake=passed", "go_server_stream=passed", "go_server_datagram=passed",
    ],
    "kernel-client-to-quic-go-server-client-qemu.log": [
        "peer_ping=passed", "quic_module_load=passed", "kernel_client_handshake=passed",
        "kernel_client_stream=passed", "kernel_client_datagram=passed", "kernel_client_rc=0",
    ],
    "quic-go-client-to-kernel-server-server-qemu.log": [
        "quic_module_load=passed", "kernel_server_handshake=passed", "kernel_server_stream_recv=passed",
        "kernel_server_stream_send=passed", "kernel_server_datagram_recv=passed",
        "kernel_server_datagram_send=passed", "kernel_server_rc=0",
    ],
    "quic-go-client-to-kernel-server-client-qemu.log": [
        "peer_ping=passed", "go_client_handshake=passed", "go_client_stream=passed",
        "go_client_datagram=passed", "go_client_rc=0",
    ],
}
LIMITATIONS = [
    "provisional external kernel QUIC candidate and Linux kernel inputs",
    "quic-go v0.48.2 is an independent userspace peer, but its certificate is a generated test-only trust anchor",
    "the Linux client helper uses system trust with the generated test certificate appended for this development run",
    "no OzmaOS broker StatusRead connection correlation or production peer trust",
    "unsigned out-of-tree kernel module taints the provisional guest kernel",
    "development interoperability evidence only; no 0B/2B pass or qualification",
]
DIGEST = re.compile(r"^[0-9a-f]{64}$")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def artifact_manifest(output: Path) -> dict[str, dict[str, Any]]:
    manifest: dict[str, dict[str, Any]] = {}
    for path in sorted(output.rglob("*")):
        if path.relative_to(output).as_posix() == REPORT_NAME or not path.is_file():
            continue
        resolved = path.resolve()
        if not resolved.is_relative_to(output.resolve()):
            raise ValueError(f"artifact escapes report directory: {path}")
        manifest[path.relative_to(output).as_posix()] = {
            "sha256": sha256(path),
            "size_bytes": path.stat().st_size,
        }
    return manifest


def render(output: Path) -> dict[str, Any]:
    candidate_report_path = output / "inputs/candidate/kernel-quic-candidate-report.json"
    candidate_report = json.loads(candidate_report_path.read_text(encoding="utf-8"))
    report = {
        "report_version": REPORT_VERSION,
        "classification": CLASSIFICATION,
        "qualification": QUALIFICATION,
        "result": "passed",
        "candidate_commit": CANDIDATE_COMMIT,
        "kernel_release": candidate_report["kernel_release"],
        "qemu_version": _invocation_value(output, "qemu_version"),
        "go_version": _invocation_value(output, "go_version"),
        "qemu_cpu_model": _invocation_value(output, "cpu_model"),
        "go_quic_version": GO_QUIC_VERSION,
        "peer_mode": "two-guest-socket-netdev",
        "directions": DIRECTIONS,
        "trust_anchor_sha256": sha256(output / "inputs/certs/test-root.pem"),
        "limitations": LIMITATIONS,
        "artifacts": artifact_manifest(output),
    }
    validate(report, output, verify_files=True)
    path = output / REPORT_NAME
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    validate(json.loads(path.read_text(encoding="utf-8")), output, verify_files=True)
    return report


def _invocation_value(output: Path, key: str) -> str:
    for line in (output / "qemu-invocation.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{key}="):
            return line.split("=", 1)[1]
    raise ValueError(f"QEMU invocation missing {key}")


def validate(report: Any, output: Path, verify_files: bool) -> None:
    expected = {
        "report_version", "classification", "qualification", "result", "candidate_commit",
        "kernel_release", "qemu_version", "qemu_cpu_model", "go_version", "go_quic_version", "peer_mode",
        "directions", "trust_anchor_sha256", "limitations", "artifacts",
    }
    if not isinstance(report, dict) or set(report) != expected:
        raise ValueError("independent-peer report fields differ from schema")
    if report["report_version"] != REPORT_VERSION or report["classification"] != CLASSIFICATION:
        raise ValueError("report version or classification is invalid")
    if report["qualification"] != QUALIFICATION or report["result"] != "passed":
        raise ValueError("report must be passed development evidence with qualification=none")
    if report["candidate_commit"] != CANDIDATE_COMMIT or report["go_quic_version"] != GO_QUIC_VERSION:
        raise ValueError("candidate or independent peer version differs from the pin")
    if report["peer_mode"] != "two-guest-socket-netdev" or report["directions"] != DIRECTIONS:
        raise ValueError("both independent peer directions are required")
    if not DIGEST.fullmatch(str(report["trust_anchor_sha256"])):
        raise ValueError("test trust anchor digest is malformed")
    if report["limitations"] != LIMITATIONS:
        raise ValueError("report limitations differ from the development contract")
    expected_paths = set(artifact_manifest(output))
    artifacts = report["artifacts"]
    if not isinstance(artifacts, dict) or set(artifacts) != expected_paths:
        raise ValueError("artifact set differs from closed output files")
    for relative, entry in artifacts.items():
        if not isinstance(entry, dict) or set(entry) != {"sha256", "size_bytes"}:
            raise ValueError(f"invalid artifact metadata for {relative}")
        path = output / relative
        if not DIGEST.fullmatch(str(entry["sha256"])) or not isinstance(entry["size_bytes"], int):
            raise ValueError(f"invalid artifact digest or size for {relative}")
        if verify_files and (not path.is_file() or path.stat().st_size != entry["size_bytes"] or sha256(path) != entry["sha256"]):
            raise ValueError(f"artifact is missing or changed: {relative}")
    if verify_files:
        invocation = (output / "qemu-invocation.txt").read_text(encoding="utf-8")
        if "qualification=none\n" not in invocation or "security=development-test-certificate-trust-anchor\n" not in invocation:
            raise ValueError("QEMU invocation lacks explicit development trust limitations")
        for field, report_field in (
            ("kernel_release", "kernel_release"),
            ("qemu_version", "qemu_version"),
            ("cpu_model", "qemu_cpu_model"),
            ("go_version", "go_version"),
            ("peer_mode", "peer_mode"),
            ("go_quic_version", "go_quic_version"),
        ):
            if _invocation_value(output, field) != report[report_field]:
                raise ValueError(f"report {report_field} differs from the QEMU invocation")
        candidate = output / "inputs/candidate/kernel-quic-candidate-report.json"
        candidate_validator = output / "inputs/candidate/inputs/qemu_kernel_quic_candidate_report.py"
        subprocess.run([sys.executable, str(candidate_validator), "validate", str(candidate), "--verify-files"], check=True)
        if report["kernel_release"] != json.loads(candidate.read_text(encoding="utf-8"))["kernel_release"]:
            raise ValueError("kernel release differs from the pinned candidate report")
        if report["trust_anchor_sha256"] != sha256(output / "inputs/certs/test-root.pem"):
            raise ValueError("test trust anchor digest changed")
        for filename, markers in MARKERS.items():
            text = (output / filename).read_text(encoding="utf-8", errors="replace")
            if any(marker not in text for marker in markers):
                raise ValueError(f"peer log lacks required marker: {filename}")
        for direction in DIRECTIONS:
            status = (output / f"{direction}-exit-status.txt").read_text(encoding="utf-8")
            if "client_qemu_rc=0" not in status or "server_qemu_rc=0" not in status:
                raise ValueError(f"both QEMU guests must exit successfully: {direction}")


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    writer = sub.add_parser("write")
    writer.add_argument("output_dir", type=Path)
    validator = sub.add_parser("validate")
    validator.add_argument("report", type=Path)
    validator.add_argument("--verify-files", action="store_true")
    args = parser.parse_args()
    if args.command == "write":
        output = args.output_dir.resolve()
        report = render(output)
        path = output / REPORT_NAME
        print(f"report_sha256={sha256(path)}")
        print(f"artifact_count={len(report['artifacts'])}")
        return 0
    path = args.report.resolve()
    validate(json.loads(path.read_text(encoding="utf-8")), path.parent, args.verify_files)
    print(f"{path}: valid bidirectional development interop report; qualification=none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
