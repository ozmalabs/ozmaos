#!/usr/bin/env python3
"""Render declaration-only provenance for the Core Edge dev profile."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "core/ozmad/profiles/core-edge-dev.json"
CAPABILITIES = ROOT / "core/ozmad/profiles/core-edge-dev-capabilities.json"
MATRIX = ROOT / "docs/build-families/matrix.json"
FAMILY_ID = "family-core-edge"
PROFILE_ID = "core-edge-dev-x86_64"


class ProvenanceError(ValueError):
    pass


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def render() -> dict[str, Any]:
    profile = json.loads(PROFILE.read_text(encoding="utf-8"))
    capabilities = json.loads(CAPABILITIES.read_text(encoding="utf-8"))
    matrix = json.loads(MATRIX.read_text(encoding="utf-8"))
    rows = [item for item in matrix.get("families", []) if item.get("id") == FAMILY_ID]
    if len(rows) != 1:
        raise ProvenanceError("build-family matrix must contain exactly one Core Edge declaration")
    row = rows[0]
    if "core-edge-dev-x86_64" not in row.get("profile", ""):
        raise ProvenanceError("Core Edge matrix row does not name the development scaffold")
    if not {"runtime-conformance", "capability-manifest", "profile-hardware-conformance"}.issubset(row.get("required_evidence", [])):
        raise ProvenanceError("Core Edge matrix row must preserve its runtime and hardware qualification gates")
    joined_inputs = " ".join(row.get("inputs", [])).lower()
    if "oci" not in joined_inputs or "device" not in joined_inputs:
        raise ProvenanceError("Core Edge matrix row must keep OCI and selected-device inputs explicit")
    if profile.get("family_id") != FAMILY_ID or profile.get("profile_id") != PROFILE_ID:
        raise ProvenanceError("Core Edge profile identity differs from the pinned development family")
    if profile.get("classification") != "development-only" or profile.get("qualification") != "none":
        raise ProvenanceError("Core Edge profile must remain development-only and unqualified")
    if capabilities.get("profile_id") != PROFILE_ID:
        raise ProvenanceError("Core Edge capability manifest profile_id differs")
    if capabilities.get("classification") != "development-only" or capabilities.get("qualification") != "none":
        raise ProvenanceError("Core Edge capability manifest must remain development-only and unqualified")
    inputs = profile.get("inputs")
    expected_inputs = {"kernel", "image", "oci_runtime", "selected_device_backends"}
    if not isinstance(inputs, dict) or set(inputs) != expected_inputs:
        raise ProvenanceError("Core Edge profile must name all four transitive inputs")
    for name, record in inputs.items():
        if not isinstance(record, dict) or set(record) != {"status", "sha256"}:
            raise ProvenanceError(f"inputs.{name} has invalid fields")
        if record["status"] not in {"unknown", "provided"}:
            raise ProvenanceError(f"inputs.{name}.status is invalid")
        if record["status"] == "unknown" and record["sha256"] is not None:
            raise ProvenanceError(f"inputs.{name}: unknown input cannot have a digest")
        if record["status"] == "provided":
            value = record["sha256"]
            if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise ProvenanceError(f"inputs.{name}: provided input needs a lowercase SHA-256")
    declared = {item.get("id"): item for item in capabilities.get("capabilities", [])}
    if declared.get("oci-workload-runtime", {}).get("status") != "unsupported":
        raise ProvenanceError("Core Edge OCI runtime must stay explicitly unsupported")
    if declared.get("accelerator-backends", {}).get("status") != "unknown":
        raise ProvenanceError("Core Edge accelerator support must stay unknown")
    if declared.get("edge-storage-backends", {}).get("status") != "unknown":
        raise ProvenanceError("Core Edge storage support must stay unknown")
    return {
        "report_version": 1,
        "family_id": FAMILY_ID,
        "profile_id": PROFILE_ID,
        "classification": "development-only",
        "qualification": "none",
        "build_executed": False,
        "boot_executed": False,
        "board_id": None,
        "architecture": "x86_64",
        "inputs": inputs,
        "declaration_digests": {
            PROFILE.relative_to(ROOT).as_posix(): digest(PROFILE),
            CAPABILITIES.relative_to(ROOT).as_posix(): digest(CAPABILITIES),
            MATRIX.relative_to(ROOT).as_posix(): digest(MATRIX),
        },
        "limitations": [
            "Declaration provenance only; runtime evidence is recorded by the separate QEMU scaffold report",
            "OCI runtime, accelerator and edge storage providers are absent or unselected",
            "No board, firmware, signed update, recovery or hardware capability is qualified",
        ],
    }


def encoded(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument("--output", type=Path)
    destination.add_argument("--check", type=Path)
    args = parser.parse_args()
    try:
        value = encoded(render())
        if args.check:
            if args.check.read_bytes() != value:
                raise ProvenanceError(f"{args.check} differs from deterministic Core Edge provenance")
            print(f"{args.check}: matches Core Edge development provenance")
        elif args.output:
            args.output.write_bytes(value)
            print(f"wrote {args.output}")
        else:
            sys.stdout.buffer.write(value)
    except (OSError, UnicodeError, json.JSONDecodeError, ProvenanceError) as error:
        print(f"{parser.prog}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
