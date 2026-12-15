#!/usr/bin/env python3
"""Create and validate a closed provisional kernel QUIC QEMU report."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any


REPORT_NAME = "kernel-quic-candidate-report.json"
REPORT_VERSION = 4
CLASSIFICATION = "development-only"
QUALIFICATION = "none"
CANDIDATE_URL = "https://github.com/lxin/quic.git"
CANDIDATE_COMMIT = "a8132140d1544fa3a9a0f14081153dda53a5b7d8"
GUEST_MARKERS = [
    "quic_peer_module_load=passed",
    "HANDSHAKE DONE",
    "test36: PASS (not allowed to send data with FIN on a reset stream set by peer stop_sending)",
    "test26: PASS (send and recv datagram)",
    "test27: PASS (do not allow to send datagram bigger than max_datagram)",
    "quic_peer_client_rc=0",
    "quic_peer_server_rc=0",
    "quic_peer_test=passed",
]
LEGACY_LIMITATIONS = [
    "provisional external experimental candidate built against provisional Linux headers",
    "same-guest loopback client/server with a test PSK fixture",
    "no separate endpoint, role swap, or independent peer identity/trust evidence",
    "no OzmaOS broker StatusRead connection correlation",
    "unsigned out-of-tree module taints the development kernel",
    "no production kernel provenance, signer policy, trust qualification, or 2B pass",
]
LIMITATIONS = [
    "provisional external experimental candidate built against provisional Linux headers",
    "same-guest loopback client/server with a test PSK fixture",
    "patched authenticated client API is compiled but not exercised by this PSK lane",
    "no separate endpoint, role swap, or independent peer identity/trust evidence in this report",
    "no OzmaOS broker StatusRead connection correlation",
    "unsigned out-of-tree module taints the development kernel",
    "no production revocation policy, mutual role authentication, kernel provenance, signer policy, trust qualification, or 2B pass",
]
DIGEST = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_OUTPUTS = {
    "build-provenance.json",
    "initramfs.cpio",
    "qemu-invocation.txt",
    "qemu.log",
}
RUNTIME_HELPER_OUTPUTS = {
    "root/libquic/libquic.so.1.0.0",
    "root/libquic/libquic.so.1",
    "root/libquic/libquic.so",
}
RUNTIME_HELPER = "root/libquic/libquic.so.1.0.0"
REQUIRED_GUEST_MODULES = {
    "inputs/e1000.ko",
    "inputs/udp_tunnel.ko",
    "inputs/ip6_udp_tunnel.ko",
}
RUNTIME_HELPER_ALIASES = {
    "root/libquic/libquic.so.1": "libquic.so.1.0.0",
    "root/libquic/libquic.so": "libquic.so.1.0.0",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def expected_artifact_paths(output: Path, report_version: int = REPORT_VERSION) -> set[str]:
    input_paths = {
        path.relative_to(output).as_posix()
        for path in (output / "inputs").rglob("*")
        if path.is_file()
    }
    runtime_helper_paths = RUNTIME_HELPER_OUTPUTS if report_version >= 3 else set()
    return input_paths | REQUIRED_OUTPUTS | runtime_helper_paths


def artifact_manifest(output: Path) -> dict[str, dict[str, Any]]:
    return {
        relative: {
            "sha256": sha256(output / relative),
            "size_bytes": (output / relative).stat().st_size,
        }
        for relative in sorted(expected_artifact_paths(output))
    }


def validate_runtime_helper_aliases(output: Path) -> None:
    """Require the guest runtime helper and both loader/linker aliases."""
    helper = output / RUNTIME_HELPER
    if not helper.is_file() or helper.is_symlink():
        raise ValueError("runtime libquic helper is missing or not a regular file")
    for relative, target in RUNTIME_HELPER_ALIASES.items():
        alias = output / relative
        if not alias.is_symlink() or alias.readlink().as_posix() != target:
            raise ValueError(f"runtime libquic alias is missing or unexpected: {relative}")
        if not alias.is_file() or sha256(alias) != sha256(helper):
            raise ValueError(f"runtime libquic alias target is missing or changed: {relative}")


def render_report(output: Path, kernel_release: str, qemu_version: str, cpu_model: str) -> dict[str, Any]:
    report = {
        "report_version": REPORT_VERSION,
        "classification": CLASSIFICATION,
        "qualification": QUALIFICATION,
        "result": "passed",
        "candidate_source_url": CANDIDATE_URL,
        "candidate_commit": CANDIDATE_COMMIT,
        "kernel_release": kernel_release,
        "qemu_version": qemu_version,
        "qemu_cpu_model": cpu_model,
        "peer_mode": "same-guest-loopback",
        "guest_markers": GUEST_MARKERS,
        "limitations": LIMITATIONS,
        "artifacts": artifact_manifest(output),
    }
    validate_report(report, output, verify_files=True)
    path = output / REPORT_NAME
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    validate_report(json.loads(path.read_text(encoding="utf-8")), output, verify_files=True)
    return report


def validate_report(report: Any, output: Path, verify_files: bool) -> dict[str, Any]:
    expected_fields = {
        "report_version", "classification", "qualification", "result",
        "candidate_source_url", "candidate_commit", "kernel_release",
        "qemu_version", "qemu_cpu_model", "peer_mode", "guest_markers",
        "limitations", "artifacts",
    }
    if not isinstance(report, dict) or set(report) != expected_fields:
        raise ValueError("report fields differ from the closed candidate schema")
    if report["report_version"] not in (1, 2, 3, REPORT_VERSION):
        raise ValueError("unsupported candidate report version")
    if report["classification"] != CLASSIFICATION or report["qualification"] != QUALIFICATION:
        raise ValueError("candidate evidence must remain development-only and unqualified")
    if report["result"] != "passed":
        raise ValueError("candidate peer result is not passed")
    if report["candidate_source_url"] != CANDIDATE_URL or report["candidate_commit"] != CANDIDATE_COMMIT:
        raise ValueError("candidate source pin differs from the reviewed revision")
    for field in ("kernel_release", "qemu_version", "qemu_cpu_model"):
        if not isinstance(report[field], str) or not report[field]:
            raise ValueError(f"{field} is missing")
    if report["peer_mode"] != "same-guest-loopback":
        raise ValueError("peer mode must state the same-guest loopback limit")
    expected_limitations = LIMITATIONS if report["report_version"] >= 2 else LEGACY_LIMITATIONS
    if report["guest_markers"] != GUEST_MARKERS or report["limitations"] != expected_limitations:
        raise ValueError("candidate markers or limitations differ from the pinned contract")
    expected_paths = expected_artifact_paths(output, report["report_version"])
    if report["report_version"] >= 2 and "inputs/authenticated-client-handshake.patch" not in expected_paths:
        raise ValueError("authenticated handshake patch is missing from the candidate bundle")
    if report["report_version"] >= 4 and not REQUIRED_GUEST_MODULES.issubset(expected_paths):
        missing = ", ".join(sorted(REQUIRED_GUEST_MODULES - expected_paths))
        raise ValueError(f"guest kernel modules are missing from the candidate bundle: {missing}")
    artifacts = report["artifacts"]
    if not isinstance(artifacts, dict) or set(artifacts) != expected_paths:
        raise ValueError("artifact set differs from the closed input/output set")
    if report["report_version"] >= 3:
        validate_runtime_helper_aliases(output)
    for relative, entry in artifacts.items():
        if not isinstance(entry, dict) or set(entry) != {"sha256", "size_bytes"}:
            raise ValueError(f"invalid artifact metadata for {relative}")
        if not DIGEST.fullmatch(str(entry["sha256"])):
            raise ValueError(f"invalid SHA-256 for {relative}")
        if not isinstance(entry["size_bytes"], int) or entry["size_bytes"] <= 0:
            raise ValueError(f"invalid size for {relative}")
        path = output / relative
        if verify_files and (
            not path.is_file()
            or path.stat().st_size != entry["size_bytes"]
            or sha256(path) != entry["sha256"]
        ):
            raise ValueError(f"artifact is missing or changed: {relative}")
    if verify_files:
        log = (output / "qemu.log").read_text(encoding="utf-8", errors="replace")
        if f"quic_peer_kernel_release={report['kernel_release']}" not in log:
            raise ValueError("guest kernel release differs from the report")
        if any(marker not in log for marker in GUEST_MARKERS):
            raise ValueError("guest log lacks required QUIC peer markers")
        provenance = json.loads((output / "build-provenance.json").read_text(encoding="utf-8"))
        if provenance.get("candidate_commit") != CANDIDATE_COMMIT:
            raise ValueError("build provenance source commit differs from the report")
        if provenance.get("kernel_release") != report["kernel_release"]:
            raise ValueError("build provenance kernel differs from the report")
        if provenance.get("headers_release") != report["kernel_release"]:
            raise ValueError("build headers differ from the reported guest kernel")
        patch = output / "inputs/configure-ac.patch"
        if not patch.is_file() or b"OZMA_QUIC_KERNEL_MODULES" not in patch.read_bytes():
            raise ValueError("configure patch does not bind the selected header path")
        if provenance.get("configure_patch_sha256") != artifacts["inputs/configure-ac.patch"]["sha256"]:
            raise ValueError("configure patch digest differs from build provenance")
        if report["report_version"] >= 2:
            auth_patch = output / "inputs/authenticated-client-handshake.patch"
            if not auth_patch.is_file() or b"quic_client_authenticated_handshake" not in auth_patch.read_bytes():
                raise ValueError("authenticated client API patch is missing or unexpected")
            if provenance.get("authenticated_handshake_patch_sha256") != artifacts["inputs/authenticated-client-handshake.patch"]["sha256"]:
                raise ValueError("authenticated handshake patch digest differs from build provenance")
            if provenance.get("authenticated_handshake_symbol") != "quic_client_authenticated_handshake":
                raise ValueError("build provenance lacks the authenticated client symbol")
            if provenance.get("authenticated_handshake_helper_sha256") != artifacts["inputs/libquic.so.1.0.0"]["sha256"]:
                raise ValueError("authenticated helper digest differs from build provenance")
        if provenance.get("module_signer") != "":
            raise ValueError("candidate development module must be unsigned")
        if report["report_version"] >= 4:
            guest_modules = provenance.get("guest_module_sha256")
            expected_module_digests = {
                relative.removeprefix("inputs/"): artifacts[relative]["sha256"]
                for relative in REQUIRED_GUEST_MODULES
            }
            if guest_modules != expected_module_digests:
                raise ValueError("guest module digests differ from the candidate artifact closure")
        invocation = (output / "qemu-invocation.txt").read_text(encoding="utf-8")
        for marker in (
            "machine=q35,accel=tcg\n",
            f"cpu_model={report['qemu_cpu_model']}\n",
            f"kernel_release={report['kernel_release']}\n",
            f"qemu_version={report['qemu_version']}\n",
            "peer_mode=same-guest-loopback\n",
        ):
            if marker not in invocation:
                raise ValueError("QEMU invocation differs from the report")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    writer = subparsers.add_parser("write")
    writer.add_argument("output_dir", type=Path)
    writer.add_argument("kernel_release")
    writer.add_argument("qemu_version")
    writer.add_argument("cpu_model")
    validator = subparsers.add_parser("validate")
    validator.add_argument("report", type=Path)
    validator.add_argument("--verify-files", action="store_true")
    args = parser.parse_args()
    if args.command == "write":
        output = args.output_dir.resolve()
        report = render_report(output, args.kernel_release, args.qemu_version, args.cpu_model)
        path = output / REPORT_NAME
        print(f"report_sha256={sha256(path)}")
        print(f"artifact_count={len(report['artifacts'])}")
        return 0
    path = args.report.resolve()
    report = json.loads(path.read_text(encoding="utf-8"))
    validate_report(report, path.parent, verify_files=args.verify_files)
    print(f"{path}: valid provisional kernel QUIC candidate report; qualification=none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
