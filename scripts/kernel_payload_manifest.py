"""Create and validate a development-only kernel payload evidence manifest."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any


SCHEMA = "ozmaos.kernel-payload-manifest.v1"
CLASSIFICATION = "provisional-development-only"
OUTPUT_ARTIFACTS = {
    "uki_A": "A.efi",
    "uki_B": "B.efi",
    "uki_recovery": "recovery.efi",
    "qemu_log_A": "A.qemu.log",
    "qemu_log_B": "B.qemu.log",
    "qemu_log_recovery": "recovery.qemu.log",
    "wrong_signer_uki": "wrong-signer.efi",
    "wrong_signer_log": "wrong-signer.qemu.log",
    "tampered_uki": "tampered.efi",
    "tampered_log": "tampered.qemu.log",
}
INPUT_ARTIFACTS = {"kernel", "module", "helper", "runner"}
REQUIRED_ARTIFACTS = INPUT_ARTIFACTS | set(OUTPUT_ARTIFACTS)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def render_manifest(
    output_dir: Path,
    kernel: Path,
    module: Path,
    helper: Path,
    slots: list[str],
    runner: Path,
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    input_dir = output_dir / "inputs"
    input_dir.mkdir(exist_ok=True)
    artifacts: dict[str, dict[str, str]] = {}
    for name, source in (("kernel", kernel), ("module", module), ("helper", helper), ("runner", runner)):
        source = source.resolve(strict=True)
        target = input_dir / name
        shutil.copyfile(source, target)
        artifacts[name] = {"path": f"inputs/{name}", "sha256": _sha256(target)}
    for name, filename in OUTPUT_ARTIFACTS.items():
        target = output_dir / filename
        if not target.is_file():
            raise ValueError(f"required QEMU evidence artifact is missing: {filename}")
        artifacts[name] = {"path": filename, "sha256": _sha256(target)}

    manifest: dict[str, Any] = {
        "schema": SCHEMA,
        "classification": CLASSIFICATION,
        "artifacts": artifacts,
        "guest_boot": {
            "secure_boot": True,
            "slots": slots,
            "payload_presence_checked": True,
            "wrong_signer_rejected": True,
            "tampered_image_rejected": True,
        },
        "qualification": {
            "module_loaded": False,
            "module_abi_qualified": False,
            "kernel_transport_qualified": False,
            "production_signer_qualified": False,
        },
    }
    validate_manifest(manifest, output_dir)
    manifest_path = output_dir / "kernel-enabled-image-manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    reopened = json.loads(manifest_path.read_text(encoding="utf-8"))
    validate_manifest(reopened, output_dir)
    return manifest


def validate_manifest(manifest: dict[str, Any], base_dir: Path) -> None:
    if not isinstance(manifest, dict):
        raise ValueError("kernel payload manifest must be an object")
    expected_top_level = {"schema", "classification", "artifacts", "guest_boot", "qualification"}
    if set(manifest) != expected_top_level:
        raise ValueError("manifest top-level fields do not match the closed schema")
    if manifest.get("schema") != SCHEMA:
        raise ValueError("unsupported kernel payload manifest schema")
    if manifest.get("classification") != CLASSIFICATION:
        raise ValueError("kernel payload manifest must remain provisional")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict) or set(artifacts) != REQUIRED_ARTIFACTS:
        raise ValueError("manifest artifact fields do not match the closed evidence schema")
    for name, artifact in artifacts.items():
        if not isinstance(artifact, dict):
            raise ValueError(f"{name} artifact must be an object")
        if set(artifact) != {"path", "sha256"}:
            raise ValueError(f"{name} artifact fields do not match the closed schema")
        artifact_path = artifact.get("path")
        artifact_digest = artifact.get("sha256")
        if not isinstance(artifact_path, str):
            raise ValueError(f"{name} artifact path must be a string")
        if not isinstance(artifact_digest, str) or len(artifact_digest) != 64 or any(
            character not in "0123456789abcdef" for character in artifact_digest
        ):
            raise ValueError(f"{name} artifact SHA-256 must be 64 lowercase hexadecimal characters")
        relative = Path(artifact_path)
        if relative.is_absolute() or ".." in relative.parts or not relative.parts:
            raise ValueError(f"{name} artifact path must stay inside the evidence directory")
        expected_path = f"inputs/{name}" if name in INPUT_ARTIFACTS else OUTPUT_ARTIFACTS[name]
        if artifact_path != expected_path:
            raise ValueError(f"{name} artifact path does not match the evidence schema")
        path = base_dir / relative
        if not path.is_file() or _sha256(path) != artifact_digest:
            raise ValueError(f"{name} artifact is missing or has a SHA-256 mismatch")
    guest = manifest.get("guest_boot")
    if not isinstance(guest, dict) or set(guest) != {
        "secure_boot",
        "slots",
        "payload_presence_checked",
        "wrong_signer_rejected",
        "tampered_image_rejected",
    }:
        raise ValueError("guest_boot fields do not match the closed schema")
    if guest.get("secure_boot") is not True:
        raise ValueError("manifest does not record the Secure Boot guest run")
    if guest.get("slots") != ["A", "B", "recovery"] or guest.get("payload_presence_checked") is not True:
        raise ValueError("manifest does not record all slot and payload presence checks")
    if guest.get("wrong_signer_rejected") is not True or guest.get("tampered_image_rejected") is not True:
        raise ValueError("manifest does not record both negative boot checks")
    for slot in ("A", "B", "recovery"):
        log = (base_dir / OUTPUT_ARTIFACTS[f"qemu_log_{slot}"]).read_text(errors="replace")
        if (
            "secureboot-state=1" not in log
            or "kernel-payload=present" not in log
            or f"ozmaos-secureboot-selected-slot={slot}" not in log
        ):
            raise ValueError(f"{slot} guest log does not contain the expected successful boot markers")
    for label in ("wrong_signer", "tampered"):
        log = (base_dir / OUTPUT_ARTIFACTS[f"{label}_log"]).read_text(errors="replace")
        if "Access Denied" not in log or "ozmaos-secureboot-selected-slot=" in log:
            raise ValueError(f"{label} guest log does not prove firmware rejection before init")
    qualification = manifest.get("qualification")
    required_false = (
        "module_loaded",
        "module_abi_qualified",
        "kernel_transport_qualified",
        "production_signer_qualified",
    )
    if not isinstance(qualification, dict) or set(qualification) != set(required_false):
        raise ValueError("qualification fields do not match the closed schema")
    if any(qualification.get(key) is not False for key in required_false):
        raise ValueError("manifest must not overstate module, transport, or signer qualification")
