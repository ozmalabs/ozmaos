"""Closed development evidence wrapper for the Core Edge base-image slice."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
from typing import Any

try:
    from scripts.core_appliance_image_report import (
        ARTIFACT_PATHS as BASE_ARTIFACT_PATHS,
        validate_report as validate_base_report,
    )
except ModuleNotFoundError:  # script execution puts scripts/ on sys.path
    from core_appliance_image_report import (  # type: ignore[no-redef]
        ARTIFACT_PATHS as BASE_ARTIFACT_PATHS,
        validate_report as validate_base_report,
    )

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "core/ozmad/profiles/core-edge-dev.json"
CAPABILITIES = ROOT / "core/ozmad/profiles/core-edge-dev-capabilities.json"
PROVENANCE = ROOT / "core/ozmad/profiles/core-edge-dev-provenance.json"
FAMILY_ID = "family-core-edge"
PROFILE_ID = "core-edge-dev-x86_64"
REPORT_FIELDS = {
    "report_version", "family_id", "profile_id", "classification", "qualification",
    "result", "scope", "board_id", "architecture", "inputs", "build_executed",
    "boot_executed", "edge_runtime_conformance", "device_backend_conformance",
    "base_report", "guest_markers", "artifacts", "limitations",
}
EDGE_MARKERS = [
    "ozmaos-dev-initramfs: starting ozmad (development image)",
    "ozmad: supervisor role=forked-child",
    "ozmad: reconcile generation=1 desired_workloads=0 workload_backend=unconfigured",
    "ozmad-broker: owner-UID read-only health socket ready",
]
EDGE_ARTIFACT_PATHS = {
    "edge_profile": "metadata/core-edge-dev.json",
    "edge_capabilities": "metadata/core-edge-dev-capabilities.json",
    "edge_provenance": "metadata/core-edge-dev-provenance.json",
    "family_matrix": "metadata/build-families-matrix.json",
    "base_report": "base/core-appliance-image-report.json",
    **{f"base_{name}": f"base/{path}" for name, path in BASE_ARTIFACT_PATHS.items()},
}
CAPABILITY_FIELDS = {"id", "status", "enforcement", "evidence", "limitations"}
CAPABILITY_STATUSES = {"supported", "supported_with_limits", "unsupported", "unknown"}
CAPABILITY_ENFORCEMENT = {"hard", "best_effort", "observed_only", "simulated", "unsupported"}
CAPABILITY_EVIDENCE = {
    "model-tested", "guest-tested", "native-host-tested",
    "kernel-path-security-qualified", "physical-board-qualified",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def record(output: Path, relative: str) -> dict[str, Any]:
    path = output / relative
    return {"path": relative, "sha256": sha256(path), "size_bytes": path.stat().st_size}


def validate_capabilities(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict) or set(manifest) != {
        "manifest_version", "profile_id", "classification", "qualification", "capabilities"
    }:
        raise ValueError("Core Edge capability manifest has invalid fields")
    if (
        manifest["manifest_version"] != 1
        or manifest["classification"] != "development-only"
        or manifest["qualification"] != "none"
        or not isinstance(manifest["profile_id"], str)
        or not manifest["profile_id"]
    ):
        raise ValueError("Core Edge capability manifest identity or limits differ")
    seen: set[str] = set()
    capabilities = manifest["capabilities"]
    if not isinstance(capabilities, list) or not capabilities:
        raise ValueError("Core Edge capability manifest must contain capabilities")
    for item in capabilities:
        if not isinstance(item, dict) or set(item) != CAPABILITY_FIELDS:
            raise ValueError("Core Edge capability entry has invalid fields")
        identifier = item["id"]
        if not isinstance(identifier, str) or not identifier or identifier in seen:
            raise ValueError("Core Edge capability identifiers must be non-empty and unique")
        seen.add(identifier)
        if item["status"] not in CAPABILITY_STATUSES or item["enforcement"] not in CAPABILITY_ENFORCEMENT or item["evidence"] not in CAPABILITY_EVIDENCE:
            raise ValueError(f"Core Edge capability {identifier} has invalid status or evidence")
        limitations = item["limitations"]
        if not isinstance(limitations, list) or not limitations or not all(isinstance(value, str) and value.strip() for value in limitations):
            raise ValueError(f"Core Edge capability {identifier} needs explicit limitations")
        if (item["status"] == "unsupported") != (item["enforcement"] == "unsupported"):
            raise ValueError(f"Core Edge capability {identifier} has misleading unsupported enforcement")
    return manifest


def stage_declarations(output: Path) -> None:
    metadata = output / "metadata"
    metadata.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(PROFILE, metadata / PROFILE.name)
    shutil.copyfile(CAPABILITIES, metadata / CAPABILITIES.name)
    shutil.copyfile(PROVENANCE, metadata / PROVENANCE.name)
    shutil.copyfile(ROOT / "docs/build-families/matrix.json", metadata / "build-families-matrix.json")


def validate_report(report: Any, output: Path) -> None:
    if not isinstance(report, dict) or set(report) != REPORT_FIELDS:
        raise ValueError("Core Edge report fields differ from the closed schema")
    if report["report_version"] != 1 or report["family_id"] != FAMILY_ID or report["profile_id"] != PROFILE_ID:
        raise ValueError("unexpected Core Edge report identity")
    if report["classification"] != "development-only" or report["qualification"] != "none" or report["result"] != "passed":
        raise ValueError("Core Edge base-image report must remain development-only and unqualified")
    if report["scope"] != "core-appliance-base-only" or report["board_id"] is not None or report["architecture"] != "x86_64":
        raise ValueError("unexpected Core Edge scope, board, or architecture")
    if report["build_executed"] is not True or report["boot_executed"] is not True:
        raise ValueError("Core Edge base-image build and boot must both be recorded")
    if report["edge_runtime_conformance"] is not False or report["device_backend_conformance"] is not False:
        raise ValueError("the base-image probe cannot claim edge runtime or device conformance")
    if report["guest_markers"] != EDGE_MARKERS:
        raise ValueError("Core Edge base readiness markers differ from the pinned contract")
    base_record = report["base_report"]
    artifacts = report["artifacts"]
    if not isinstance(artifacts, dict):
        raise ValueError("Core Edge artifacts must be an object")
    if base_record != report["artifacts"].get("base_report"):
        raise ValueError("base report reference differs from the artifact closure")
    if set(artifacts) != set(EDGE_ARTIFACT_PATHS):
        raise ValueError("Core Edge artifact set differs from the closed schema")
    for name, relative in EDGE_ARTIFACT_PATHS.items():
        item = artifacts[name]
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "size_bytes"}:
            raise ValueError(f"{name} artifact fields differ from the closed schema")
        if item["path"] != relative:
            raise ValueError(f"{name} artifact path differs from the closed schema")
        path = output / relative
        if not path.is_file() or path.stat().st_size != item["size_bytes"] or sha256(path) != item["sha256"]:
            raise ValueError(f"{name} artifact is missing or has a hash/size mismatch")
    base_path = output / EDGE_ARTIFACT_PATHS["base_report"]
    base_report = json.loads(base_path.read_text(encoding="utf-8"))
    validate_base_report(base_report, output / "base")
    if base_report["family_id"] != "family-core-appliance" or base_report["result"] != "passed":
        raise ValueError("Core Edge base evidence must be a passing Core appliance development image report")
    if report["inputs"] != {"kernel": "arbitrary-provisional", "core": "static-musl", "helper": "BusyBox"}:
        raise ValueError("Core Edge inputs must be identified as arbitrary provisional development inputs")
    profile = json.loads((output / EDGE_ARTIFACT_PATHS["edge_profile"]).read_text(encoding="utf-8"))
    if (
        profile.get("family_id") != FAMILY_ID
        or profile.get("profile_id") != PROFILE_ID
        or profile.get("classification") != "development-only"
        or profile.get("qualification") != "none"
        or profile.get("board_id") is not None
    ):
        raise ValueError("Core Edge profile identity or qualification differs")
    profile_inputs = profile.get("inputs", {})
    if not isinstance(profile_inputs, dict) or set(profile_inputs) != {"kernel", "image", "oci_runtime", "selected_device_backends"}:
        raise ValueError("Core Edge profile omits a transitive input gate")
    if any(
        not isinstance(record, dict)
        or set(record) != {"status", "sha256"}
        or record.get("status") != "unknown"
        or record.get("sha256") is not None
        for record in profile_inputs.values()
    ):
        raise ValueError("static Core Edge profile must not claim unspecified transitive inputs")
    provenance = json.loads((output / EDGE_ARTIFACT_PATHS["edge_provenance"]).read_text(encoding="utf-8"))
    if (
        provenance.get("family_id") != FAMILY_ID
        or provenance.get("profile_id") != PROFILE_ID
        or provenance.get("classification") != "development-only"
        or provenance.get("qualification") != "none"
        or provenance.get("build_executed") is not False
        or provenance.get("boot_executed") is not False
    ):
        raise ValueError("Core Edge declaration provenance has an invalid identity or claim")
    expected_declarations = {
        "core/ozmad/profiles/core-edge-dev.json": sha256(output / EDGE_ARTIFACT_PATHS["edge_profile"]),
        "core/ozmad/profiles/core-edge-dev-capabilities.json": sha256(output / EDGE_ARTIFACT_PATHS["edge_capabilities"]),
        "docs/build-families/matrix.json": sha256(output / EDGE_ARTIFACT_PATHS["family_matrix"]),
    }
    if provenance.get("declaration_digests") != expected_declarations:
        raise ValueError("Core Edge provenance does not bind the staged profile and capability declarations")
    matrix = json.loads((output / EDGE_ARTIFACT_PATHS["family_matrix"]).read_text(encoding="utf-8"))
    rows = [item for item in matrix.get("families", []) if item.get("id") == FAMILY_ID]
    if len(rows) != 1:
        raise ValueError("staged family matrix must contain exactly one Core Edge declaration")
    row = rows[0]
    if PROFILE_ID not in row.get("profile", ""):
        raise ValueError("staged family matrix does not name the Core Edge development profile")
    if not {"runtime-conformance", "capability-manifest", "profile-hardware-conformance"}.issubset(row.get("required_evidence", [])):
        raise ValueError("staged family matrix dropped a required runtime or hardware evidence gate")
    joined_inputs = " ".join(row.get("inputs", [])).lower()
    if "oci" not in joined_inputs or "device" not in joined_inputs:
        raise ValueError("staged family matrix dropped the OCI or selected-device input gates")
    manifest = json.loads((output / EDGE_ARTIFACT_PATHS["edge_capabilities"]).read_text(encoding="utf-8"))
    validate_capabilities(manifest)
    if manifest.get("profile_id") != PROFILE_ID or manifest.get("classification") != "development-only" or manifest.get("qualification") != "none":
        raise ValueError("Core Edge capability manifest identity or limits differ")
    capabilities = {item.get("id"): item for item in manifest.get("capabilities", [])}
    if capabilities.get("oci-workload-runtime", {}).get("status") != "unsupported":
        raise ValueError("Core Edge report cannot promote an unconfigured OCI runtime")
    if capabilities.get("accelerator-backends", {}).get("status") != "unknown":
        raise ValueError("Core Edge report cannot promote unknown accelerator support")
    if capabilities.get("edge-storage-backends", {}).get("status") != "unknown":
        raise ValueError("Core Edge report cannot promote unknown edge storage support")
    limitations = report["limitations"]
    if not isinstance(limitations, list) or not limitations or not all(isinstance(item, str) and item for item in limitations):
        raise ValueError("Core Edge limitations must be explicit")


def render_report(output: Path) -> dict[str, Any]:
    base_path = output / "base/core-appliance-image-report.json"
    base_report = json.loads(base_path.read_text(encoding="utf-8"))
    validate_base_report(base_report, output / "base")
    log_path = output / "base/guest/qemu.log"
    log = log_path.read_text(encoding="utf-8", errors="replace")
    missing = [marker for marker in EDGE_MARKERS if marker not in log]
    if missing:
        raise ValueError(f"Core Edge base guest lacks required readiness markers: {missing}")
    stage_declarations(output)
    artifact_records = {name: record(output, path) for name, path in EDGE_ARTIFACT_PATHS.items()}
    report: dict[str, Any] = {
        "report_version": 1,
        "family_id": FAMILY_ID,
        "profile_id": PROFILE_ID,
        "classification": "development-only",
        "qualification": "none",
        "result": "passed",
        "scope": "core-appliance-base-only",
        "board_id": None,
        "architecture": "x86_64",
        "inputs": {"kernel": "arbitrary-provisional", "core": "static-musl", "helper": "BusyBox"},
        "build_executed": True,
        "boot_executed": True,
        "edge_runtime_conformance": False,
        "device_backend_conformance": False,
        "base_report": artifact_records["base_report"],
        "guest_markers": EDGE_MARKERS,
        "artifacts": artifact_records,
        "limitations": [
            "This run builds and boots only the Core appliance base image using arbitrary provisional kernel and helper inputs",
            "No OCI runtime, accelerator, or edge storage backend is configured or exercised",
            "No board, firmware, signed update, recovery, production trust, or hardware qualification is claimed",
        ],
    }
    validate_report(report, output)
    target = output / "core-edge-image-report.json"
    target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    validate_report(json.loads(target.read_text(encoding="utf-8")), output)
    return report
