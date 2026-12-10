"""Closed manifest for the provisional Core Appliance image/boot slice."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any


REPORT_VERSION = 1
FAMILY_ID = "family-core-appliance"
PROFILE_ID = "core-appliance-dev-x86_64"
CLASSIFICATION = "development-only"
QUALIFICATION = "none"
GUEST_MARKERS = [
    "ozmaos-dev-initramfs: starting ozmad (development image)",
    "ozmad: supervisor role=forked-child",
    "ozmad: reconcile generation=1 desired_workloads=0 workload_backend=unconfigured",
    "ozmad-broker: owner-UID read-only health socket ready",
]
ARTIFACT_PATHS = {
    "kernel": "inputs/kernel",
    "ozmad": "inputs/ozmad",
    "busybox": "inputs/busybox",
    "qemu_binary": "inputs/qemu-system-x86_64",
    "family_profile": "inputs/core-appliance-dev.json",
    "capability_manifest": "inputs/core-appliance-dev-capabilities.json",
    "family_provenance_declaration": "inputs/core-appliance-dev-provenance.json",
    "wrapper": "inputs/qemu-core-appliance-dev-smoke.sh",
    "report_renderer": "inputs/render-core-appliance-image-report.py",
    "guest_runner": "inputs/qemu-dev-initramfs-smoke.sh",
    "build_runner": "inputs/build-qemu-dev-initramfs.sh",
    "initramfs_cpio": "guest/initramfs.cpio",
    "initramfs_gzip": "guest/initramfs.cpio.gz",
    "image_provenance": "guest/provenance.json",
    "sbom": "guest/ozmaos-dev-initramfs.spdx.json",
    "qemu_log": "guest/qemu.log",
    "guest_boot_report": "guest/boot-report.json",
}
REPORT_FIELDS = {
    "report_version",
    "family_id",
    "profile_id",
    "classification",
    "qualification",
    "result",
    "board_id",
    "architecture",
    "inputs",
    "build_executed",
    "boot_executed",
    "guest_markers",
    "execution",
    "artifacts",
    "limitations",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_artifact(source: Path, output: Path, relative: str) -> dict[str, Any]:
    source = source.resolve(strict=True)
    target = output / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    return {"path": relative, "sha256": sha256(target), "size_bytes": target.stat().st_size}


def render_report(output: Path, qemu_path: Path, qemu_version: str) -> dict[str, Any]:
    artifacts = {
        name: {"path": relative, "sha256": sha256(output / relative),
               "size_bytes": (output / relative).stat().st_size}
        for name, relative in ARTIFACT_PATHS.items()
    }
    log = (output / ARTIFACT_PATHS["qemu_log"]).read_text(encoding="utf-8", errors="replace")
    missing = [marker for marker in GUEST_MARKERS if marker not in log]
    if missing:
        raise ValueError(f"Core guest log lacks readiness markers: {missing}")
    guest_boot = json.loads((output / ARTIFACT_PATHS["guest_boot_report"]).read_text(encoding="utf-8"))
    provenance = json.loads((output / ARTIFACT_PATHS["image_provenance"]).read_text(encoding="utf-8"))
    if guest_boot.get("result") != "passed" or guest_boot.get("qualification") != "none":
        raise ValueError("underlying QEMU report is not a passing development-only boot")
    if provenance.get("classification") != "development-only" or provenance.get("qualification") != "none":
        raise ValueError("underlying image provenance overstates qualification")
    _validate_family_declarations(output)
    provenance_inputs = provenance.get("inputs", {})
    for name in ("kernel", "ozmad", "busybox"):
        if provenance_inputs.get(name, {}).get("sha256") != sha256(output / ARTIFACT_PATHS[name]):
            raise ValueError(f"staged {name} does not match image build provenance")
    for filename in ("initramfs.cpio", "initramfs.cpio.gz"):
        if provenance.get("outputs", {}).get(filename, {}).get("sha256") != sha256(output / f"guest/{filename}"):
            raise ValueError(f"built {filename} does not match image provenance")
    if guest_boot.get("kernel_sha256") != provenance_inputs.get("kernel", {}).get("sha256"):
        raise ValueError("QEMU boot kernel does not match image build provenance")
    if guest_boot.get("provenance_sha256") != sha256(output / ARTIFACT_PATHS["image_provenance"]):
        raise ValueError("QEMU boot report does not bind image provenance")
    if guest_boot.get("guest_log", {}).get("sha256") != sha256(output / ARTIFACT_PATHS["qemu_log"]):
        raise ValueError("QEMU boot report does not bind the guest log")

    report: dict[str, Any] = {
        "report_version": REPORT_VERSION,
        "family_id": FAMILY_ID,
        "profile_id": PROFILE_ID,
        "classification": CLASSIFICATION,
        "qualification": QUALIFICATION,
        "result": "passed",
        "board_id": None,
        "architecture": "x86_64",
        "inputs": {"kernel": "provisional", "image": "development-initramfs"},
        "build_executed": True,
        "boot_executed": True,
        "guest_markers": GUEST_MARKERS,
        "execution": {
            "qemu_path": str(qemu_path.resolve()),
            "qemu_sha256": sha256(qemu_path.resolve()),
            "qemu_version": qemu_version,
            "evidence_level": "guest-tested",
        },
        "artifacts": artifacts,
        "limitations": [
            "Arbitrary provisional kernel and development initramfs inputs; no production trust claim",
            "No board, firmware, Secure Boot, signed update, recovery, or hardware qualification",
            "Capability declarations remain unknown where no appliance evidence exists",
        ],
    }
    validate_report(report, output)
    destination = output / "core-appliance-image-report.json"
    destination.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    reopened = json.loads(destination.read_text(encoding="utf-8"))
    validate_report(reopened, output)
    return report


def validate_report(report: dict[str, Any], output: Path) -> None:
    if not isinstance(report, dict) or set(report) != REPORT_FIELDS:
        raise ValueError("report fields do not match the closed Core Appliance schema")
    if report["report_version"] != REPORT_VERSION or report["family_id"] != FAMILY_ID or report["profile_id"] != PROFILE_ID:
        raise ValueError("unexpected Core Appliance report identity")
    if report["classification"] != CLASSIFICATION or report["qualification"] != QUALIFICATION or report["result"] != "passed":
        raise ValueError("Core Appliance result must remain a passing development-only report")
    if report["board_id"] is not None or report["architecture"] != "x86_64":
        raise ValueError("unexpected board or architecture declaration")
    if report["inputs"] != {"kernel": "provisional", "image": "development-initramfs"}:
        raise ValueError("report must identify provisional development inputs")
    if report["build_executed"] is not True or report["boot_executed"] is not True:
        raise ValueError("report must record both build and guest boot")
    if report["guest_markers"] != GUEST_MARKERS:
        raise ValueError("Core readiness marker set differs from the pinned report contract")
    execution = report["execution"]
    if not isinstance(execution, dict) or set(execution) != {
        "qemu_path", "qemu_sha256", "qemu_version", "evidence_level"
    }:
        raise ValueError("execution fields do not match the closed schema")
    if execution["evidence_level"] != "guest-tested" or not isinstance(execution["qemu_version"], str):
        raise ValueError("unexpected QEMU evidence declaration")
    qemu_hash = execution["qemu_sha256"]
    if not isinstance(qemu_hash, str) or len(qemu_hash) != 64 or any(c not in "0123456789abcdef" for c in qemu_hash):
        raise ValueError("QEMU SHA-256 is malformed")
    if qemu_hash != sha256(output / ARTIFACT_PATHS["qemu_binary"]):
        raise ValueError("recorded QEMU does not match the staged QEMU executable")
    artifacts = report["artifacts"]
    if not isinstance(artifacts, dict) or set(artifacts) != set(ARTIFACT_PATHS):
        raise ValueError("artifact fields do not match the closed Core Appliance evidence set")
    for name, artifact in artifacts.items():
        if not isinstance(artifact, dict) or set(artifact) != {"path", "sha256", "size_bytes"}:
            raise ValueError(f"{name} artifact fields do not match the closed schema")
        relative = ARTIFACT_PATHS[name]
        if artifact["path"] != relative:
            raise ValueError(f"{name} artifact path does not match the closed schema")
        path = output / relative
        if not path.is_file() or sha256(path) != artifact["sha256"] or path.stat().st_size != artifact["size_bytes"]:
            raise ValueError(f"{name} artifact is missing or has a hash/size mismatch")
    log = (output / ARTIFACT_PATHS["qemu_log"]).read_text(encoding="utf-8", errors="replace")
    if any(marker not in log for marker in GUEST_MARKERS):
        raise ValueError("guest log does not contain all Core readiness markers")
    provenance = json.loads((output / ARTIFACT_PATHS["image_provenance"]).read_text(encoding="utf-8"))
    guest_boot = json.loads((output / ARTIFACT_PATHS["guest_boot_report"]).read_text(encoding="utf-8"))
    _validate_family_declarations(output)
    for name in ("kernel", "ozmad", "busybox"):
        if provenance.get("inputs", {}).get(name, {}).get("sha256") != sha256(output / ARTIFACT_PATHS[name]):
            raise ValueError(f"staged {name} does not match image build provenance")
    for filename in ("initramfs.cpio", "initramfs.cpio.gz"):
        if provenance.get("outputs", {}).get(filename, {}).get("sha256") != sha256(output / f"guest/{filename}"):
            raise ValueError(f"built {filename} does not match image provenance")
    if (
        guest_boot.get("provenance_sha256") != sha256(output / ARTIFACT_PATHS["image_provenance"])
        or guest_boot.get("guest_log", {}).get("sha256") != sha256(output / ARTIFACT_PATHS["qemu_log"])
        or guest_boot.get("kernel_sha256") != provenance.get("inputs", {}).get("kernel", {}).get("sha256")
    ):
        raise ValueError("guest boot report does not bind its kernel, provenance, and log")
    limitations = report["limitations"]
    if limitations != [
        "Arbitrary provisional kernel and development initramfs inputs; no production trust claim",
        "No board, firmware, Secure Boot, signed update, recovery, or hardware qualification",
        "Capability declarations remain unknown where no appliance evidence exists",
    ]:
        raise ValueError("limitations do not match the closed development claim set")


def _validate_family_declarations(output: Path) -> None:
    profile = json.loads((output / ARTIFACT_PATHS["family_profile"]).read_text(encoding="utf-8"))
    capabilities = json.loads((output / ARTIFACT_PATHS["capability_manifest"]).read_text(encoding="utf-8"))
    if (
        profile.get("family_id") != FAMILY_ID
        or profile.get("profile_id") != PROFILE_ID
        or profile.get("classification") != CLASSIFICATION
        or profile.get("qualification") != QUALIFICATION
        or profile.get("board_id") is not None
    ):
        raise ValueError("family profile identity or qualification changed")
    if any(profile.get("inputs", {}).get(key, {}).get("status") != "unknown" for key in ("kernel", "image")):
        raise ValueError("family profile must keep transitive kernel/image capability unknown")
    if capabilities.get("profile_id") != PROFILE_ID or capabilities.get("classification") != CLASSIFICATION:
        raise ValueError("capability manifest identity changed")
    records = capabilities.get("capabilities")
    if not isinstance(records, list):
        raise ValueError("capability manifest has no capability list")
    by_id = {item.get("id"): item for item in records if isinstance(item, dict)}
    for capability_id in ("appliance-hardware", "kernel-and-image-inputs", "secure-boot-and-recovery"):
        if by_id.get(capability_id, {}).get("status") != "unknown":
            raise ValueError(f"{capability_id} must remain unknown without qualification evidence")


def prepare_output(output: Path, root: Path, kernel: Path, ozmad: Path, busybox: Path, qemu: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    input_dir = output / "inputs"
    guest_dir = output / "guest"
    input_dir.mkdir(exist_ok=True)
    guest_dir.mkdir(exist_ok=True)
    for name, source in (("kernel", kernel), ("ozmad", ozmad), ("busybox", busybox), ("qemu_binary", qemu)):
        _copy_artifact(source, output, ARTIFACT_PATHS[name])
    for name, source in (
        ("family_profile", root / "core/ozmad/profiles/core-appliance-dev.json"),
        ("capability_manifest", root / "core/ozmad/profiles/core-appliance-dev-capabilities.json"),
        ("family_provenance_declaration", root / "core/ozmad/profiles/core-appliance-dev-provenance.json"),
        ("wrapper", root / "scripts/qemu-core-appliance-dev-smoke.sh"),
        ("report_renderer", root / "scripts/render-core-appliance-image-report.py"),
        ("guest_runner", root / "scripts/qemu-dev-initramfs-smoke.sh"),
        ("build_runner", root / "scripts/build-qemu-dev-initramfs.sh"),
    ):
        _copy_artifact(source, output, ARTIFACT_PATHS[name])
