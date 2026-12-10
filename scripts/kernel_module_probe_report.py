"""Closed evidence manifest for the provisional kernel module load probe."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any


REPORT_VERSION = 2
CLASSIFICATION = "development-only"
QUALIFICATION = "none"
ARTIFACT_PATHS = {
    "kernel": "inputs/provisional-vmlinuz",
    "matching_module": "inputs/matching.ko",
    "mismatched_module": "inputs/mismatched.ko",
    "busybox": "inputs/busybox",
    "module_source": "inputs/ozmaos_probe.c",
    "module_makefile": "inputs/Makefile",
    "module_build_provenance": "inputs/module-build-provenance.json",
    "build_runner": "inputs/build-kernel-module-probe.sh",
    "qemu_runner": "inputs/qemu-kernel-module-probe.sh",
    "report_writer": "inputs/write-kernel-module-probe-report.py",
    "report_validator": "inputs/validate-kernel-module-probe-report.py",
    "qemu_binary": "inputs/qemu-system-x86_64",
    "qemu_invocation": "qemu-invocation.txt",
    "initramfs": "initramfs.cpio",
    "qemu_log": "qemu.log",
}
LEGACY_ARTIFACT_PATHS = {
    name: relative for name, relative in ARTIFACT_PATHS.items() if name != "qemu_invocation"
}
GUEST_MARKERS = [
    "ozmaos_probe: loaded",
    "module_probe_matching_load=passed",
    "ozmaos_probe: unloaded",
    "module_probe_matching_unload=passed",
    "module_probe_abi_mismatch=module_layout_crc_rejected",
    "module_probe_result=passed",
]
REPORT_KEYS_V1 = {
    "report_version", "classification", "qualification", "result", "kernel_release",
    "matching_vermagic", "mismatched_vermagic", "qemu_version", "guest_markers", "limitations", "artifacts",
}
REPORT_KEYS = REPORT_KEYS_V1 | {"qemu_cpu_model"}
LIMITATIONS = [
    "unsigned harmless no-op development test module",
    "direct QEMU boot without Secure Boot or signer-policy qualification",
    "no QUIC, UAPI, transport, or production-trust claim",
]
DIGEST = re.compile(r"^[0-9a-f]{64}$")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def render_report(
    output: Path,
    kernel_release: str,
    matching_vermagic: str,
    mismatched_vermagic: str,
    qemu_version: str,
    qemu_cpu_model: str,
) -> dict[str, Any]:
    artifacts = {
        name: {"path": relative, "sha256": sha256(output / relative),
               "size_bytes": (output / relative).stat().st_size}
        for name, relative in ARTIFACT_PATHS.items()
    }
    report = {
        "report_version": REPORT_VERSION,
        "classification": CLASSIFICATION,
        "qualification": QUALIFICATION,
        "result": "passed",
        "kernel_release": kernel_release,
        "matching_vermagic": matching_vermagic,
        "mismatched_vermagic": mismatched_vermagic,
        "qemu_version": qemu_version,
        "qemu_cpu_model": qemu_cpu_model,
        "guest_markers": GUEST_MARKERS,
        "limitations": LIMITATIONS,
        "artifacts": artifacts,
    }
    validate_report(report, output)
    path = output / "kernel-module-probe-report.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    validate_report(json.loads(path.read_text(encoding="utf-8")), output)
    return report


def validate_report(report: Any, output: Path, verify_files: bool = True) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise ValueError("kernel module probe report fields differ from the closed schema")
    version = report.get("report_version")
    if (version == 1 and set(report) != REPORT_KEYS_V1) or (version == 2 and set(report) != REPORT_KEYS):
        raise ValueError("kernel module probe report fields differ from the closed schema")
    if version not in (1, REPORT_VERSION) or report["classification"] != CLASSIFICATION:
        raise ValueError("unexpected kernel module probe report identity")
    if report["qualification"] != QUALIFICATION or report["result"] != "passed":
        raise ValueError("probe must remain development-only and qualification=none")
    release = report["kernel_release"]
    matching = report["matching_vermagic"]
    mismatched = report["mismatched_vermagic"]
    if not isinstance(release, str) or not release or not matching.startswith(release + " "):
        raise ValueError("matching module vermagic does not match the reported kernel release")
    if (
        not isinstance(mismatched, str)
        or not mismatched
        or mismatched == matching
        or mismatched.startswith(release + " ")
    ):
        raise ValueError("negative module vermagic must identify a different ABI release")
    if not isinstance(report["qemu_version"], str) or not report["qemu_version"]:
        raise ValueError("QEMU version is missing")
    if version == 2 and (not isinstance(report["qemu_cpu_model"], str) or not report["qemu_cpu_model"]):
        raise ValueError("QEMU CPU model is missing")
    if report["guest_markers"] != GUEST_MARKERS:
        raise ValueError("guest evidence marker set differs from the pinned probe contract")
    if report["limitations"] != LIMITATIONS:
        raise ValueError("explicit development-only limitations differ from the pinned contract")
    artifacts = report["artifacts"]
    artifact_paths = ARTIFACT_PATHS if version == 2 else LEGACY_ARTIFACT_PATHS
    if not isinstance(artifacts, dict) or set(artifacts) != set(artifact_paths):
        raise ValueError("artifact fields differ from the closed evidence set")
    for name, relative in artifact_paths.items():
        artifact = artifacts[name]
        if not isinstance(artifact, dict) or set(artifact) != {"path", "sha256", "size_bytes"}:
            raise ValueError(f"{name} artifact fields differ from the closed schema")
        if artifact["path"] != relative:
            raise ValueError(f"{name} artifact path differs from the closed schema")
        if not DIGEST.fullmatch(str(artifact["sha256"])):
            raise ValueError(f"{name} artifact digest is malformed")
        if not isinstance(artifact["size_bytes"], int) or artifact["size_bytes"] <= 0:
            raise ValueError(f"{name} artifact size is invalid")
        if verify_files:
            path = output / relative
            if not path.is_file() or path.stat().st_size != artifact["size_bytes"] or sha256(path) != artifact["sha256"]:
                raise ValueError(f"{name} artifact is missing or has a hash/size mismatch")
    if verify_files:
        log = (output / ARTIFACT_PATHS["qemu_log"]).read_text(encoding="utf-8", errors="replace")
        expected_release_marker = f"module_probe_kernel_release={release}"
        if expected_release_marker not in log:
            raise ValueError("guest log kernel release differs from the report")
        if any(marker not in log for marker in GUEST_MARKERS):
            raise ValueError("guest log lacks required module load/unload/ABI markers")
        if version == 2:
            invocation = (output / ARTIFACT_PATHS["qemu_invocation"]).read_text(encoding="utf-8")
            if f"cpu_model={report['qemu_cpu_model']}\n" not in invocation:
                raise ValueError("QEMU invocation CPU model differs from the report")
        provenance = json.loads((output / ARTIFACT_PATHS["module_build_provenance"]).read_text(encoding="utf-8"))
        provenance_input_fields = {
            "matching_headers_release", "mismatched_headers_release",
            "matching_module_symvers_sha256", "mismatched_module_symvers_sha256",
        }
        if provenance_input_fields.intersection(provenance):
            if not provenance_input_fields.issubset(provenance):
                raise ValueError("module build provenance contains an incomplete header input set")
            for field in ("matching_module_symvers_sha256", "mismatched_module_symvers_sha256"):
                if not DIGEST.fullmatch(str(provenance[field])):
                    raise ValueError(f"module build provenance has an invalid {field}")
            if provenance["matching_headers_release"] != release:
                raise ValueError("matching header release differs from the booted kernel")
            if provenance["mismatched_headers_release"] == release:
                raise ValueError("negative header release unexpectedly matches the booted kernel")
        if provenance.get("matching_module_layout_crc") == provenance.get("mismatched_module_layout_crc"):
            raise ValueError("module build provenance does not show a module_layout CRC mismatch")
        if provenance.get("matching_module_sha256") != artifacts["matching_module"]["sha256"]:
            raise ValueError("module build provenance matching module hash differs from the artifact")
        if provenance.get("mismatched_module_sha256") != artifacts["mismatched_module"]["sha256"]:
            raise ValueError("module build provenance mismatched module hash differs from the artifact")
    return report
