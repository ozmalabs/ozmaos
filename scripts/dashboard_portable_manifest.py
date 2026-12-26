#!/usr/bin/env python3
"""Validate and translate the Core Dashboard's public portable-app manifest.

The pinned SDK defines the manifest schema, but does not define the package
digest input. This module implements the separately versioned local source
identity proposal in apps/core-dashboard-cli/deployment-v1.json. It is
development metadata, not a signature or an authority grant.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import subprocess
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
SDK_REVISION = "86be6a6230b714756cad06b2cd337ea3f339c535"
MAX_LOG_RECORD_BYTES = 8192
MAX_LOG_RECORDS_PER_MINUTE = 100
MAX_LOG_TOTAL_BYTES_PER_MINUTE = 1_048_576
REQUIRED_CAPABILITY_OPERATION = {
    "org.ozma.app.settings.private": "settings_get",
    "org.ozma.fs.read": "ozma_fs_get",
    "org.ozma.status.read": "status_read",
}
DASHBOARD_QEMU_ALLOWED_OPERATIONS = [
    "health",
    "status_read",
    "settings_get",
    "ozma_fs_get",
]
MANIFEST_PATH = ROOT / "apps/core-dashboard-cli/app-manifest.json"
DEPLOYMENT_PATH = ROOT / "apps/core-dashboard-cli/deployment-v1.json"
DOMAIN = b"ozma-core-dashboard-source-v1\0"


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise ValueError(f"non-finite JSON number is not permitted: {value}")


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("number exceeds the validator's finite floating-point range")
    return value


def load_json(path: Path) -> Any:
    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_nonfinite,
        parse_float=_finite_float,
    )


def canonical_json(value: Any) -> bytes:
    """Canonical subset used by this envelope: UTF-8, sorted keys, compact JSON."""
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def runtime_manifest_bytes(runtime: dict[str, Any]) -> bytes:
    """Stable, indented UTF-8 bytes shared with the native Dashboard smoke."""
    return (json.dumps(runtime, ensure_ascii=True, indent=2) + "\n").encode("utf-8")


def load_sdk_validator(sdk_root: Path):
    sdk_root = sdk_root.resolve()
    commit = subprocess.run(
        ["git", "-C", str(sdk_root), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if commit != SDK_REVISION:
        raise ValueError(f"SDK checkout must be pinned at {SDK_REVISION}, found {commit}")
    validator_path = sdk_root / "tools/validate-portable-app.py"
    spec = importlib.util.spec_from_file_location("ozma_sdk_validate_portable_app", validator_path)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot load pinned SDK validator: {validator_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_document(document: Any, validator: Any) -> list[str]:
    return validator.validate(document)


def package_digest(manifest: dict[str, Any], deployment: dict[str, Any], root: Path = ROOT) -> str:
    scheme = deployment.get("package_digest_scheme")
    if scheme != "ozma-core-dashboard-source-v1":
        raise ValueError("unsupported local package digest scheme")
    source_files = deployment.get("source_files")
    if not isinstance(source_files, list) or not source_files or any(
        not isinstance(path, str) or not path or Path(path).is_absolute() or ".." in Path(path).parts
        for path in source_files
    ):
        raise ValueError("deployment source_files must be a non-empty list of safe relative paths")
    projection = dict(manifest)
    projection.pop("package_digest", None)
    hasher = hashlib.sha256()
    hasher.update(DOMAIN)
    hasher.update(canonical_json(projection))
    hasher.update(b"\0")
    for relative in sorted(source_files):
        path = root / relative
        if not path.is_file():
            raise ValueError(f"declared source input is missing: {relative}")
        hasher.update(relative.encode("utf-8"))
        hasher.update(b"\0")
        # Git may materialize text sources with CRLF on Windows. The local
        # source digest describes UTF-8 source text, so canonicalize line
        # endings before hashing to keep the manifest portable across hosts.
        source = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        hasher.update(source)
        hasher.update(b"\0")
    return "sha256:" + hasher.hexdigest()


def sdk_abi_input_digest(deployment: dict[str, Any], root: Path = ROOT) -> str:
    files = deployment.get("sdk_abi_input_files")
    if not isinstance(files, list) or not files:
        raise ValueError("deployment envelope must enumerate SDK ABI build inputs")
    hasher = hashlib.sha256()
    hasher.update(b"ozma-core-dashboard-sdk-abi-inputs-v1\0")
    for relative in sorted(files):
        if not isinstance(relative, str) or not relative or Path(relative).is_absolute() or ".." in Path(relative).parts:
            raise ValueError("SDK ABI input paths must be safe relative paths")
        path = root / relative
        if not path.is_file():
            raise ValueError(f"declared SDK ABI input is missing: {relative}")
        hasher.update(relative.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(path.read_bytes())
        hasher.update(b"\0")
    return "sha256:" + hasher.hexdigest()


def runtime_manifest(manifest: dict[str, Any], deployment: dict[str, Any]) -> dict[str, Any]:
    if deployment.get("schema") != "org.ozma.core-dashboard.deployment/1":
        raise ValueError("unsupported Dashboard deployment envelope schema")
    if deployment.get("app_id") != manifest.get("app_id"):
        raise ValueError("deployment envelope app_id does not match portable manifest")
    runtime = deployment.get("ozmaos_runtime")
    if not isinstance(runtime, dict):
        raise ValueError("deployment envelope is missing ozmaos_runtime")
    mappings = runtime.get("capability_mappings")
    if not isinstance(mappings, dict):
        raise ValueError("capability_mappings must be an object")
    requested = {
        entry["id"]: entry["requirement"] for entry in manifest.get("capabilities", [])
    }
    if requested.get("org.ozma.app.settings.private") != "required":
        raise ValueError("Dashboard must declare private settings as a required portable capability")
    required = set(runtime.get("additional_required_capabilities", []))
    optional = set(runtime.get("additional_optional_capabilities", []))
    for public_id, requirement in requested.items():
        host_id = mappings.get(public_id)
        if not isinstance(host_id, str):
            raise ValueError(f"no explicit OzmaOS capability mapping for {public_id}")
        (required if requirement == "required" else optional).add(host_id)
    if required & optional:
        raise ValueError("deployment maps one capability as both required and optional")
    logging = manifest.get("logging")
    host_log_record_bytes = runtime.get("max_log_record_bytes")
    host_log_records_per_minute = runtime.get("max_log_records_per_minute")
    host_log_bytes_per_minute = runtime.get("max_log_bytes")
    log_fields = (
        "max_record_bytes",
        "max_records_per_minute",
        "max_total_bytes_per_minute",
    )
    if not isinstance(logging, dict) or any(
        type(logging.get(field)) is not int or logging[field] < 1 for field in log_fields
    ):
        raise ValueError("public manifest logging limits are missing or invalid")
    if any(
        type(value) is not int or value < 1
        for value in (
            host_log_record_bytes,
            host_log_records_per_minute,
            host_log_bytes_per_minute,
        )
    ):
        raise ValueError("logging limits or OzmaOS max_log_bytes are missing")
    if (
        host_log_record_bytes > MAX_LOG_RECORD_BYTES
        or host_log_records_per_minute > MAX_LOG_RECORDS_PER_MINUTE
        or host_log_bytes_per_minute > MAX_LOG_TOTAL_BYTES_PER_MINUTE
    ):
        raise ValueError("OzmaOS deployment log limits exceed host ceilings")
    log_limits = {
        "max_record_bytes": min(logging["max_record_bytes"], host_log_record_bytes),
        "max_records_per_minute": min(
            logging["max_records_per_minute"], host_log_records_per_minute
        ),
        "max_total_bytes_per_minute": min(
            logging["max_total_bytes_per_minute"], host_log_bytes_per_minute
        ),
    }
    settings = manifest.get("settings")
    if isinstance(settings, dict) and "max_total_bytes" in settings:
        raise ValueError("Dashboard runtime cannot enforce a total settings quota")
    return {
        "manifest_version": 1,
        "app_id": manifest["app_id"],
        "required_capabilities": sorted(required),
        "optional_capabilities": sorted(optional - required),
        "settings": {
            "namespace": settings["namespace"],
            "max_value_bytes": settings["max_value_bytes"],
        },
        "max_log_bytes": log_limits["max_total_bytes_per_minute"],
        "log_limits": log_limits,
    }


def dashboard_session_manifest(
    manifest: dict[str, Any], deployment: dict[str, Any]
) -> dict[str, Any]:
    """Build a Dashboard session envelope without deployment-only optional grants.

    Required additions and effective settings/log limits come from the normal
    runtime conversion. Optional session grants are limited to capabilities
    declared optional by the public app manifest; deployment-only optional
    capabilities remain available to other deployment profiles.
    """
    result = runtime_manifest(manifest, deployment)
    mappings = deployment["ozmaos_runtime"]["capability_mappings"]
    result["optional_capabilities"] = sorted(
        {
            mappings[capability["id"]]
            for capability in manifest["capabilities"]
            if capability["requirement"] == "optional"
        }
    )
    return result


def validate_required_capability_operations(
    runtime: dict[str, Any], allowed_operations: list[str] | None = None
) -> None:
    """Ensure every required Dashboard capability has a local broker grant."""
    if not isinstance(runtime.get("required_capabilities"), list):
        raise ValueError("runtime manifest required_capabilities must be a list")
    allowed = set(DASHBOARD_QEMU_ALLOWED_OPERATIONS if allowed_operations is None else allowed_operations)
    missing = [
        capability
        for capability in runtime["required_capabilities"]
        if capability not in REQUIRED_CAPABILITY_OPERATION
        or REQUIRED_CAPABILITY_OPERATION[capability] not in allowed
    ]
    if missing:
        raise ValueError(
            "QEMU Dashboard fixture lacks operations for required capabilities: "
            + ", ".join(sorted(missing))
        )


def compatibility_report(
    manifest: dict[str, Any], deployment: dict[str, Any], runtime: dict[str, Any]
) -> dict[str, Any]:
    return {
        "report_version": 1,
        "status": "validated-development-mapping",
        "sdk_revision": SDK_REVISION,
        "schema": manifest["schema"],
        "sdk_contract": manifest["sdk_contract"],
        "package_digest": manifest["package_digest"],
        "package_digest_scheme": deployment["package_digest_scheme"],
        "package_digest_source_files": sorted(deployment["source_files"]),
        "manifest_sha256": "sha256:" + hashlib.sha256(canonical_json(manifest)).hexdigest(),
        "deployment_envelope_sha256": "sha256:" + hashlib.sha256(canonical_json(deployment)).hexdigest(),
        "sdk_abi_input_sha256": sdk_abi_input_digest(deployment),
        "sdk_abi_input_files": sorted(deployment["sdk_abi_input_files"]),
        "portable_capabilities": manifest["capabilities"],
        "normalized_ozmaos_capabilities": {
            "required": runtime["required_capabilities"],
            "optional": runtime["optional_capabilities"],
        },
        "settings_limits": manifest["settings"],
        "portable_logging_limits": manifest["logging"],
        "ozmaos_runtime_limits": {
            "max_log_record_bytes": runtime["log_limits"]["max_record_bytes"],
            "max_log_records_per_minute": runtime["log_limits"]["max_records_per_minute"],
            "max_log_bytes": runtime["max_log_bytes"],
        },
        "target_artifact_hash_policy": deployment["target_artifact_hash_policy"],
        "target_artifact_hashes": [],
        "target_contracts": [],
        "native_windows_qualification": False,
        "production_authority_claim": False,
        "open_semantics": [
            "the SDK profile does not define package_digest hash inputs",
            "the source digest is an OzmaOS development proposal, not an SDK package-index contract",
            "target executable hashes are build outputs and are not represented by the shared source digest",
            "the Windows log backend remains volatile development scaffolding and is not configured in the SCM service",
        ],
    }


def validate_and_render(sdk_root: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    validator = load_sdk_validator(sdk_root)
    manifest = load_json(MANIFEST_PATH)
    deployment = load_json(DEPLOYMENT_PATH)
    errors = validate_document(manifest, validator)
    if errors:
        raise ValueError("SDK manifest validation failed: " + "; ".join(errors))
    expected_digest = package_digest(manifest, deployment)
    if manifest.get("package_digest") != expected_digest:
        raise ValueError(
            f"package_digest mismatch: expected {expected_digest}, found {manifest.get('package_digest')}"
        )
    runtime = runtime_manifest(manifest, deployment)
    report = compatibility_report(manifest, deployment, runtime)
    return manifest, runtime, report


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk-root", type=Path, required=True)
    parser.add_argument("--runtime-output", type=Path, required=True)
    parser.add_argument("--report-output", type=Path, required=True)
    parser.add_argument(
        "--target-artifact",
        action="append",
        default=[],
        metavar="PLATFORM=PATH",
        help="include exact executable-byte SHA-256 for one target (repeatable)",
    )
    parser.add_argument(
        "--omit-optional-capability",
        action="append",
        default=[],
        metavar="PUBLIC_ID",
        help="remove one optional public capability and its host mapping from the rendered runtime manifest",
    )
    args = parser.parse_args()
    try:
        manifest, runtime, report = validate_and_render(args.sdk_root)
        deployment = load_json(DEPLOYMENT_PATH)
        for public_id in args.omit_optional_capability:
            entry = next((item for item in manifest["capabilities"] if item["id"] == public_id), None)
            if entry is None or entry["requirement"] != "optional":
                raise ValueError(f"cannot omit a capability that is not declared optional: {public_id}")
            host_id = deployment["ozmaos_runtime"]["capability_mappings"].get(public_id)
            if not isinstance(host_id, str):
                raise ValueError(f"no explicit OzmaOS capability mapping for {public_id}")
            runtime["optional_capabilities"] = [
                value for value in runtime["optional_capabilities"] if value != host_id
            ]
        if args.omit_optional_capability:
            report = compatibility_report(manifest, deployment, runtime)
        artifact_hashes = []
        for value in args.target_artifact:
            platform, separator, file_name = value.partition("=")
            if not separator or not platform or not file_name:
                raise ValueError("--target-artifact must be PLATFORM=PATH")
            if platform not in load_json(DEPLOYMENT_PATH)["target_artifact_hash_policy"]["targets"]:
                raise ValueError(f"undeclared target platform: {platform}")
            artifact_path = Path(file_name)
            artifact_hashes.append(
                {
                    "platform_id": platform,
                    "sha256": "sha256:" + hashlib.sha256(artifact_path.read_bytes()).hexdigest(),
                }
            )
        if len({row["platform_id"] for row in artifact_hashes}) != len(artifact_hashes):
            raise ValueError("target executable digest was supplied more than once")
        report["target_artifact_hashes"] = sorted(artifact_hashes, key=lambda row: row["platform_id"])
        normalized = {
            "negotiated_capabilities": report["normalized_ozmaos_capabilities"],
            "effective_settings_limits": report["settings_limits"],
            "effective_logging_limits": report["ozmaos_runtime_limits"],
        }
        report["target_contracts"] = [
            {**row, **normalized} for row in report["target_artifact_hashes"]
        ]
        args.runtime_output.parent.mkdir(parents=True, exist_ok=True)
        # Keep the bytes used by host-side manifest digests stable across
        # Windows and Unix newline conventions and JSON object ordering.
        args.runtime_output.write_bytes(runtime_manifest_bytes(runtime))
        args.report_output.parent.mkdir(parents=True, exist_ok=True)
        args.report_output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"SDK manifest validated: {manifest['app_id']} ({manifest['package_digest']})")
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"dashboard manifest validation failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
