#!/usr/bin/env python3
"""Bind a loaded provisional QUIC module to its signed UKI payload bytes."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

from kernel_payload_manifest import validate_manifest as validate_image_manifest
from qemu_kernel_quic_candidate_report import (
    REPORT_NAME as CANDIDATE_REPORT_NAME,
    validate_report as validate_candidate_report,
)

SCHEMA = "ozmaos.kernel-quic-uki-link.v1"
REPORT_NAME = "kernel-quic-uki-link-report.json"
CLASSIFICATION = "development-only"
QUALIFICATION = "none"
LIMITATIONS = [
    "The candidate runtime report exercises an unsigned provisional module in a separate direct-QEMU guest with a same-guest PSK peer",
    "The Secure Boot UKI guests verify the exact kernel and module payload bytes but do not load the module",
    "The bundled candidate is experimental and does not establish production provenance, signer policy, peer trust, or transport qualification",
    "The UKI helper is BusyBox; this link does not package or qualify the candidate libquic userspace helper",
]
FIELDS = {
    "schema", "classification", "qualification", "result", "candidate_commit",
    "candidate_source_url", "kernel_release", "kernel_sha256", "quic_module_sha256",
    "image_helper_sha256", "candidate_report_sha256", "image_manifest_sha256",
    "candidate_peer_mode", "candidate_guest_markers", "secure_boot_slots",
    "wrong_signer_rejected", "tampered_image_rejected", "module_loaded_in_uki_guests",
    "limitations",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _candidate_dir(image_dir: Path) -> Path:
    return image_dir / "candidate-evidence"


def render(image_dir: Path, candidate_dir: Path) -> dict[str, Any]:
    image_path = image_dir / "kernel-enabled-image-manifest.json"
    candidate_path = candidate_dir / CANDIDATE_REPORT_NAME
    image = read_json(image_path)
    validate_image_manifest(image, image_dir)
    candidate = read_json(candidate_path)
    validate_candidate_report(candidate, candidate_dir, verify_files=True)

    image_artifacts = image["artifacts"]
    candidate_artifacts = candidate["artifacts"]
    candidate_kernel = candidate_artifacts["inputs/provisional-vmlinuz"]["sha256"]
    candidate_module = candidate_artifacts["inputs/quic.ko"]["sha256"]
    candidate_helper = candidate_artifacts["inputs/busybox"]["sha256"]
    if image_artifacts["kernel"]["sha256"] != candidate_kernel:
        raise ValueError("signed UKIs use a different kernel from the loaded QUIC candidate")
    if image_artifacts["module"]["sha256"] != candidate_module:
        raise ValueError("signed UKIs package a different module from the loaded QUIC candidate")
    if image_artifacts["helper"]["sha256"] != candidate_helper:
        raise ValueError("signed UKIs use a different helper from the candidate evidence bundle")

    report = {
        "schema": SCHEMA,
        "classification": CLASSIFICATION,
        "qualification": QUALIFICATION,
        "result": "passed",
        "candidate_commit": candidate["candidate_commit"],
        "candidate_source_url": candidate["candidate_source_url"],
        "kernel_release": candidate["kernel_release"],
        "kernel_sha256": candidate_kernel,
        "quic_module_sha256": candidate_module,
        "image_helper_sha256": candidate_helper,
        "candidate_report_sha256": sha256(candidate_path),
        "image_manifest_sha256": sha256(image_path),
        "candidate_peer_mode": candidate["peer_mode"],
        "candidate_guest_markers": candidate["guest_markers"],
        "secure_boot_slots": image["guest_boot"]["slots"],
        "wrong_signer_rejected": image["guest_boot"]["wrong_signer_rejected"],
        "tampered_image_rejected": image["guest_boot"]["tampered_image_rejected"],
        "module_loaded_in_uki_guests": False,
        "limitations": LIMITATIONS,
    }
    validate(report, image_dir)
    return report


def validate(report: Any, image_dir: Path) -> dict[str, Any]:
    if not isinstance(report, dict) or set(report) != FIELDS:
        raise ValueError("kernel QUIC UKI link report fields differ from the closed schema")
    if (
        report["schema"] != SCHEMA
        or report["classification"] != CLASSIFICATION
        or report["qualification"] != QUALIFICATION
        or report["result"] != "passed"
        or report["limitations"] != LIMITATIONS
        or report["module_loaded_in_uki_guests"] is not False
    ):
        raise ValueError("kernel QUIC UKI link identity, qualification, or limits differ")

    image_path = image_dir / "kernel-enabled-image-manifest.json"
    candidate_dir = _candidate_dir(image_dir)
    candidate_path = candidate_dir / CANDIDATE_REPORT_NAME
    image = read_json(image_path)
    validate_image_manifest(image, image_dir)
    candidate = read_json(candidate_path)
    validate_candidate_report(candidate, candidate_dir, verify_files=True)
    artifacts = image["artifacts"]
    candidate_artifacts = candidate["artifacts"]
    expected = {
        "candidate_commit": candidate["candidate_commit"],
        "candidate_source_url": candidate["candidate_source_url"],
        "kernel_release": candidate["kernel_release"],
        "kernel_sha256": candidate_artifacts["inputs/provisional-vmlinuz"]["sha256"],
        "quic_module_sha256": candidate_artifacts["inputs/quic.ko"]["sha256"],
        "image_helper_sha256": candidate_artifacts["inputs/busybox"]["sha256"],
        "candidate_report_sha256": sha256(candidate_path),
        "image_manifest_sha256": sha256(image_path),
        "candidate_peer_mode": candidate["peer_mode"],
        "candidate_guest_markers": candidate["guest_markers"],
        "secure_boot_slots": image["guest_boot"]["slots"],
        "wrong_signer_rejected": image["guest_boot"]["wrong_signer_rejected"],
        "tampered_image_rejected": image["guest_boot"]["tampered_image_rejected"],
    }
    for field, value in expected.items():
        if report[field] != value:
            raise ValueError(f"linked {field} differs from the validated source reports")
    if artifacts["kernel"]["sha256"] != report["kernel_sha256"]:
        raise ValueError("Secure Boot image kernel differs from the runtime candidate kernel")
    if artifacts["module"]["sha256"] != report["quic_module_sha256"]:
        raise ValueError("Secure Boot image module differs from the runtime-loaded QUIC module")
    if artifacts["helper"]["sha256"] != report["image_helper_sha256"]:
        raise ValueError("Secure Boot image helper differs from the retained candidate helper")
    return report


def create_bundle(candidate_dir: Path, image_dir: Path) -> Path:
    candidate_dir = candidate_dir.resolve(strict=True)
    image_dir = image_dir.resolve(strict=True)
    source_report_path = candidate_dir / CANDIDATE_REPORT_NAME
    source_report = read_json(source_report_path)
    validate_candidate_report(source_report, candidate_dir, verify_files=True)

    bundled_candidate = _candidate_dir(image_dir)
    if bundled_candidate.exists():
        raise ValueError(f"candidate evidence bundle already exists: {bundled_candidate}")
    bundled_candidate.mkdir()
    relative_paths = set(source_report["artifacts"]) | {CANDIDATE_REPORT_NAME}
    for relative in sorted(relative_paths):
        relative_path = Path(relative)
        if relative_path.is_absolute() or ".." in relative_path.parts:
            raise ValueError("candidate report contains an unsafe artifact path")
        source = candidate_dir / relative_path
        target = bundled_candidate / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target, follow_symlinks=False)

    report = render(image_dir, bundled_candidate)
    output_path = image_dir / REPORT_NAME
    output_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    validate(read_json(output_path), image_dir)
    return output_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image_dir", type=Path)
    parser.add_argument("--candidate-dir", type=Path)
    parser.add_argument("--validate", action="store_true")
    args = parser.parse_args()
    try:
        if args.validate:
            report_path = args.image_dir / REPORT_NAME
            validate(read_json(report_path), args.image_dir)
        else:
            if args.candidate_dir is None:
                parser.error("--candidate-dir is required when creating a link report")
            report_path = create_bundle(args.candidate_dir, args.image_dir)
    except (OSError, UnicodeError, json.JSONDecodeError, KeyError, ValueError) as error:
        parser.error(str(error))
    print(f"{report_path}: exact runtime QUIC kernel/module payload linked; qualification=none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
