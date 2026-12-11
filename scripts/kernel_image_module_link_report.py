#!/usr/bin/env python3
"""Bind the module tested by the loader probe to the module packaged in UKIs."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from kernel_module_probe_report import ARTIFACT_PATHS as PROBE_ARTIFACTS
from kernel_module_probe_report import validate_report as validate_probe_report
from kernel_payload_manifest import validate_manifest as validate_image_manifest

SCHEMA = "ozmaos.kernel-image-module-link.v1"
CLASSIFICATION = "development-only"
QUALIFICATION = "none"
LIMITATIONS = [
    "Secure Boot UKI guests verify payload presence; the unsigned module is not loaded inside those guests",
    "The matching module is loaded and unloaded only in the separate direct-QEMU loader probe without module signer-policy qualification",
    "This joins one provisional kernel and module build tuple only; general ABI, QUIC/UAPI, production trust, and hardware qualification remain open",
]
RELATIONSHIP = (
    "The exact kernel and matching.ko hashes in the Secure Boot UKI payload manifest "
    "match the kernel and matching module consumed by the direct-QEMU loader probe"
)
FIELDS = {
    "schema", "classification", "qualification", "result", "relationship",
    "kernel_release", "kernel_sha256", "matching_module_sha256",
    "mismatched_module_sha256", "matching_vermagic", "mismatched_vermagic",
    "matching_module_layout_crc", "mismatched_module_layout_crc",
    "module_build_provenance_sha256", "module_build_provenance",
    "image_manifest_sha256", "module_probe_report_sha256", "limitations",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def render(image_dir: Path, probe_dir: Path) -> dict[str, Any]:
    image_path = image_dir / "kernel-enabled-image-manifest.json"
    probe_path = probe_dir / "kernel-module-probe-report.json"
    image = read_json(image_path)
    validate_image_manifest(image, image_dir)
    probe = read_json(probe_path)
    validate_probe_report(probe, probe_dir, verify_files=True)

    image_artifacts = image["artifacts"]
    probe_artifacts = probe["artifacts"]
    kernel_digest = image_artifacts["kernel"]["sha256"]
    matching_module_digest = image_artifacts["module"]["sha256"]
    if kernel_digest != probe_artifacts["kernel"]["sha256"]:
        raise ValueError("UKI payload and module loader probe used different kernels")
    if matching_module_digest != probe_artifacts["matching_module"]["sha256"]:
        raise ValueError("UKI payload module differs from the module loaded by the probe")

    provenance_path = probe_dir / PROBE_ARTIFACTS["module_build_provenance"]
    provenance = read_json(provenance_path)
    if (
        provenance.get("kernel_release") != probe["kernel_release"]
        or provenance.get("matching_module_sha256") != matching_module_digest
        or provenance.get("mismatched_module_sha256") != probe_artifacts["mismatched_module"]["sha256"]
        or provenance.get("matching_vermagic") != probe["matching_vermagic"]
        or provenance.get("mismatched_vermagic") != probe["mismatched_vermagic"]
    ):
        raise ValueError("module build provenance does not bind the linked probe artifacts")

    report = {
        "schema": SCHEMA,
        "classification": CLASSIFICATION,
        "qualification": QUALIFICATION,
        "result": "passed",
        "relationship": RELATIONSHIP,
        "kernel_release": probe["kernel_release"],
        "kernel_sha256": kernel_digest,
        "matching_module_sha256": matching_module_digest,
        "mismatched_module_sha256": probe_artifacts["mismatched_module"]["sha256"],
        "matching_vermagic": probe["matching_vermagic"],
        "mismatched_vermagic": probe["mismatched_vermagic"],
        "matching_module_layout_crc": provenance["matching_module_layout_crc"],
        "mismatched_module_layout_crc": provenance["mismatched_module_layout_crc"],
        "module_build_provenance_sha256": sha256(provenance_path),
        "module_build_provenance": provenance,
        "image_manifest_sha256": sha256(image_path),
        "module_probe_report_sha256": sha256(probe_path),
        "limitations": LIMITATIONS,
    }
    validate(report, image_dir, probe_dir)
    return report


def validate(report: Any, image_dir: Path, probe_dir: Path) -> None:
    if not isinstance(report, dict) or set(report) != FIELDS:
        raise ValueError("kernel image/module link report fields differ from the closed schema")
    if (
        report["schema"] != SCHEMA
        or report["classification"] != CLASSIFICATION
        or report["qualification"] != QUALIFICATION
        or report["result"] != "passed"
        or report["relationship"] != RELATIONSHIP
        or report["limitations"] != LIMITATIONS
    ):
        raise ValueError("kernel image/module link report identity or limits differ")
    image_path = image_dir / "kernel-enabled-image-manifest.json"
    probe_path = probe_dir / "kernel-module-probe-report.json"
    image = read_json(image_path)
    probe = read_json(probe_path)
    validate_image_manifest(image, image_dir)
    validate_probe_report(probe, probe_dir, verify_files=True)
    image_artifacts = image["artifacts"]
    probe_artifacts = probe["artifacts"]
    provenance_path = probe_dir / PROBE_ARTIFACTS["module_build_provenance"]
    provenance = read_json(provenance_path)
    expected = {
        "kernel_release": probe["kernel_release"],
        "kernel_sha256": image_artifacts["kernel"]["sha256"],
        "matching_module_sha256": image_artifacts["module"]["sha256"],
        "mismatched_module_sha256": probe_artifacts["mismatched_module"]["sha256"],
        "matching_vermagic": probe["matching_vermagic"],
        "mismatched_vermagic": probe["mismatched_vermagic"],
        "matching_module_layout_crc": provenance["matching_module_layout_crc"],
        "mismatched_module_layout_crc": provenance["mismatched_module_layout_crc"],
        "module_build_provenance_sha256": sha256(provenance_path),
        "module_build_provenance": provenance,
        "image_manifest_sha256": sha256(image_path),
        "module_probe_report_sha256": sha256(probe_path),
    }
    for field, value in expected.items():
        if report[field] != value:
            raise ValueError(f"linked {field} differs from the closed source reports")
    if report["kernel_sha256"] != probe_artifacts["kernel"]["sha256"]:
        raise ValueError("linked kernel differs between image and module probe")
    if report["matching_module_sha256"] != probe_artifacts["matching_module"]["sha256"]:
        raise ValueError("linked module differs between image and module probe")
    if report["module_build_provenance"].get("matching_module_sha256") != report["matching_module_sha256"]:
        raise ValueError("module build provenance does not name the packaged module digest")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image_dir", type=Path)
    parser.add_argument("probe_dir", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        report = render(args.image_dir, args.probe_dir)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        validate(read_json(args.output), args.image_dir, args.probe_dir)
    except (OSError, UnicodeError, json.JSONDecodeError, KeyError, ValueError) as error:
        parser.error(str(error))
    print(f"{args.output}: kernel and matching module digests are linked; qualification=none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
