"""Create and validate a closed provisional kernel-input evidence bundle.

This records which bytes were available to a development probe and which
production provenance/trust inputs remain unresolved. It never qualifies a
kernel transport or the 0B gate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path
from typing import Any


SCHEMA = "ozmaos.kernel-input-bundle.v1"
CLASSIFICATION = "provisional-development-only"
INPUTS = {
    "kernel": "inputs/kernel",
    "module": "inputs/module.ko",
    "helper": "inputs/helper",
    "module_source": "inputs/module-source.c",
    "module_build_provenance": "inputs/module-build-provenance.json",
    "probe_report": "inputs/module-probe-report.json",
    "bundle_generator": "inputs/kernel_input_bundle.py",
}
PROVENANCE_FIELDS = (
    "kernel_source_url",
    "kernel_source_commit",
    "kernel_build_config",
    "kernel_toolchain",
    "module_source_commit",
    "module_uapi_revision",
    "helper_source_commit",
    "module_signer_policy",
    "trust_profile",
    "update_owner",
    "update_cadence",
)
QUALIFICATION_FIELDS = (
    "kernel_source_pinned",
    "module_uapi_matched",
    "kernel_transport_qualified",
    "trust_profile_qualified",
    "production_signer_qualified",
    "ref_0b_passed",
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_input(source: Path, target: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    if not source.is_file():
        raise ValueError(f"input is not a file: {source}")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    return {"path": target.relative_to(target.parents[1]).as_posix(),
            "bytes": target.stat().st_size, "sha256": sha256(target)}


def create_bundle(
    output: Path,
    kernel: Path,
    module: Path,
    helper: Path,
    module_source: Path,
    module_build_provenance: Path,
    probe_report: Path,
    generator: Path,
) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError(f"output directory must be empty: {output}")
    sources = (kernel, module, helper, module_source, module_build_provenance, probe_report, generator)
    artifacts = {
        name: _copy_input(source, output / INPUTS[name])
        for name, source in zip(INPUTS, sources, strict=True)
    }
    probe = json.loads((output / INPUTS["probe_report"]).read_text(encoding="utf-8"))
    if probe.get("qualification") != "none" or probe.get("classification") != "development-only":
        raise ValueError("source module probe report must remain development-only")
    kernel_report = probe.get("artifacts", {}).get("kernel", {})
    module_report = probe.get("artifacts", {}).get("matching_module", {})
    if kernel_report.get("sha256") != artifacts["kernel"]["sha256"]:
        raise ValueError("kernel bytes differ from the retained provisional probe report")
    if module_report.get("sha256") != artifacts["module"]["sha256"]:
        raise ValueError("module bytes differ from the retained provisional probe report")

    manifest = {
        "schema": SCHEMA,
        "classification": CLASSIFICATION,
        "assessment": "incomplete-production-provenance",
        "artifacts": artifacts,
        "observed_provisional_input": {
            "kernel_release": probe["kernel_release"],
            "module_vermagic": probe["matching_vermagic"],
            "module_probe_result": probe["result"],
            "module_probe_qualification": probe["qualification"],
        },
        "production_provenance": {
            field: {"status": "unresolved", "value": None}
            for field in PROVENANCE_FIELDS
        },
        "qualification": {field: False for field in QUALIFICATION_FIELDS},
    }
    validate_bundle(manifest, output)
    path = output / "kernel-input-bundle.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    validate_bundle(json.loads(path.read_text(encoding="utf-8")), output)
    return manifest


def validate_bundle(manifest: Any, base_dir: Path) -> None:
    top = {
        "schema", "classification", "assessment", "artifacts",
        "observed_provisional_input", "production_provenance", "qualification",
    }
    if not isinstance(manifest, dict) or set(manifest) != top:
        raise ValueError("kernel input bundle fields differ from the closed schema")
    if manifest["schema"] != SCHEMA or manifest["classification"] != CLASSIFICATION:
        raise ValueError("unexpected kernel input bundle identity")
    if manifest["assessment"] != "incomplete-production-provenance":
        raise ValueError("bundle must remain explicitly incomplete")

    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, dict) or set(artifacts) != set(INPUTS):
        raise ValueError("artifact fields differ from the closed input set")
    for name, expected_path in INPUTS.items():
        item = artifacts[name]
        if not isinstance(item, dict) or set(item) != {"path", "bytes", "sha256"}:
            raise ValueError(f"{name} artifact fields differ from the closed schema")
        if item["path"] != expected_path:
            raise ValueError(f"{name} artifact path differs from the closed input set")
        digest = item["sha256"]
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"{name} artifact digest is malformed")
        path = base_dir / expected_path
        if not path.is_file() or not isinstance(item["bytes"], int) or item["bytes"] <= 0:
            raise ValueError(f"{name} artifact is missing or has an invalid size")
        if path.stat().st_size != item["bytes"] or sha256(path) != digest:
            raise ValueError(f"{name} artifact has a size/hash mismatch")

    observed = manifest["observed_provisional_input"]
    observed_fields = {"kernel_release", "module_vermagic", "module_probe_result", "module_probe_qualification"}
    if not isinstance(observed, dict) or set(observed) != observed_fields:
        raise ValueError("observed provisional input fields differ from the closed schema")
    probe = json.loads((base_dir / INPUTS["probe_report"]).read_text(encoding="utf-8"))
    if probe.get("qualification") != "none" or probe.get("classification") != "development-only":
        raise ValueError("probe report must remain development-only")
    if observed != {
        "kernel_release": probe.get("kernel_release"),
        "module_vermagic": probe.get("matching_vermagic"),
        "module_probe_result": probe.get("result"),
        "module_probe_qualification": probe.get("qualification"),
    }:
        raise ValueError("observed fields differ from the retained probe report")
    if probe.get("artifacts", {}).get("kernel", {}).get("sha256") != artifacts["kernel"]["sha256"]:
        raise ValueError("kernel artifact differs from the retained probe report")
    if probe.get("artifacts", {}).get("matching_module", {}).get("sha256") != artifacts["module"]["sha256"]:
        raise ValueError("module artifact differs from the retained probe report")
    if probe.get("artifacts", {}).get("busybox", {}).get("sha256") != artifacts["helper"]["sha256"]:
        raise ValueError("helper artifact differs from the retained probe report")

    build = json.loads((base_dir / INPUTS["module_build_provenance"]).read_text(encoding="utf-8"))
    if (
        build.get("qualification") != "none"
        or build.get("kernel_release") != observed["kernel_release"]
        or build.get("matching_vermagic") != observed["module_vermagic"]
        or build.get("matching_module_sha256") != artifacts["module"]["sha256"]
        or build.get("module_source_sha256") != artifacts["module_source"]["sha256"]
    ):
        raise ValueError("module build provenance does not match the retained provisional inputs")

    provenance = manifest["production_provenance"]
    if not isinstance(provenance, dict) or set(provenance) != set(PROVENANCE_FIELDS):
        raise ValueError("production provenance fields differ from the closed schema")
    for field in PROVENANCE_FIELDS:
        value = provenance[field]
        if not isinstance(value, dict) or set(value) != {"status", "value"}:
            raise ValueError(f"{field} provenance fields differ from the closed schema")
        if value != {"status": "unresolved", "value": None}:
            raise ValueError(f"{field} must remain explicitly unresolved for this bundle")

    qualification = manifest["qualification"]
    if not isinstance(qualification, dict) or set(qualification) != set(QUALIFICATION_FIELDS):
        raise ValueError("qualification fields differ from the closed schema")
    if any(qualification[field] is not False for field in QUALIFICATION_FIELDS):
        raise ValueError("provisional bundle must not assert qualification")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="copy provisional inputs and write a closed manifest")
    create.add_argument("--output", type=Path, required=True)
    create.add_argument("--kernel", type=Path, required=True)
    create.add_argument("--module", type=Path, required=True)
    create.add_argument("--helper", type=Path, required=True)
    create.add_argument("--module-source", type=Path, required=True)
    create.add_argument("--module-build-provenance", type=Path, required=True)
    create.add_argument("--probe-report", type=Path, required=True)
    create.add_argument("--generator", type=Path, default=Path(__file__))
    validate = sub.add_parser("validate", help="validate a retained bundle")
    validate.add_argument("manifest", type=Path)
    args = parser.parse_args()
    if args.command == "create":
        manifest = create_bundle(args.output, args.kernel, args.module, args.helper,
                                 args.module_source, args.module_build_provenance,
                                 args.probe_report, args.generator)
        print(f"created provisional kernel input bundle: {args.output / 'kernel-input-bundle.json'}")
        print(f"unresolved production provenance fields: {len(manifest['production_provenance'])}")
    else:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        validate_bundle(manifest, args.manifest.parent)
        print("valid provisional kernel input bundle (qualification=false)")


if __name__ == "__main__":
    main()
