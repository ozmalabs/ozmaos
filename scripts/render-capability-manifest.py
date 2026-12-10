#!/usr/bin/env python3
"""Validate and deterministically render a structured capability manifest.

The input is the declarative development report. This tool preserves its
record ordering and qualification labels; it never infers support from adjacent
evidence or promotes a development profile to a qualified one.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any


STATUSES = {"supported", "supported_with_limits", "unsupported", "unknown"}
ENFORCEMENT = {"hard", "best_effort", "observed_only", "simulated", "unsupported"}
EVIDENCE = {
    "none",
    "model-tested",
    "guest-tested",
    "native-host-tested",
    "kernel-path-security-qualified",
    "physical-board-qualified",
}
ROOT_FIELDS = {
    "manifest_version",
    "profile_id",
    "classification",
    "qualification",
    "capabilities",
}
CAPABILITY_FIELDS = {"id", "status", "enforcement", "evidence", "limitations"}


class ManifestError(ValueError):
    pass


def validate(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict) or set(manifest) != ROOT_FIELDS:
        raise ManifestError("manifest must contain exactly the documented root fields")
    if manifest["manifest_version"] != 1:
        raise ManifestError("unsupported manifest_version")
    if not isinstance(manifest["profile_id"], str) or not manifest["profile_id"]:
        raise ManifestError("profile_id must be a non-empty string")
    if manifest["classification"] != "development-only":
        raise ManifestError("this renderer only accepts development-only manifests")
    if manifest["qualification"] != "none":
        raise ManifestError("development manifests must use qualification=none")
    capabilities = manifest["capabilities"]
    if not isinstance(capabilities, list) or not capabilities:
        raise ManifestError("capabilities must be a non-empty array")
    seen: set[str] = set()
    for index, capability in enumerate(capabilities):
        where = f"capabilities[{index}]"
        if not isinstance(capability, dict) or set(capability) != CAPABILITY_FIELDS:
            raise ManifestError(f"{where} must contain exactly the documented fields")
        identifier = capability["id"]
        if not isinstance(identifier, str) or not identifier or identifier in seen:
            raise ManifestError(f"{where}.id must be non-empty and unique")
        seen.add(identifier)
        if not isinstance(capability["status"], str) or capability["status"] not in STATUSES:
            raise ManifestError(f"{where}.status is invalid")
        if (
            not isinstance(capability["enforcement"], str)
            or capability["enforcement"] not in ENFORCEMENT
        ):
            raise ManifestError(f"{where}.enforcement is invalid")
        if not isinstance(capability["evidence"], str) or capability["evidence"] not in EVIDENCE:
            raise ManifestError(f"{where}.evidence is invalid")
        limitations = capability["limitations"]
        if (
            not isinstance(limitations, list)
            or not limitations
            or not all(isinstance(item, str) and item.strip() for item in limitations)
        ):
            raise ManifestError(f"{where}.limitations must contain non-empty strings")
        if (capability["status"] == "unsupported") != (
            capability["enforcement"] == "unsupported"
        ):
            raise ManifestError(f"{where} has a misleading unsupported status/enforcement pair")
    return manifest


def render(manifest: dict[str, Any]) -> bytes:
    validate(manifest)
    return (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=pathlib.Path, help="structured manifest JSON")
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument("--output", type=pathlib.Path, help="write the rendered report")
    destination.add_argument(
        "--check",
        type=pathlib.Path,
        help="fail unless this file exactly matches the rendered report",
    )
    args = parser.parse_args()
    try:
        manifest = json.loads(args.input.read_text(encoding="utf-8"))
        output = render(manifest)
        if args.check:
            if args.check.read_bytes() != output:
                raise ManifestError(f"{args.check} differs from rendered output")
            print(f"{args.check}: matches deterministic development manifest")
        elif args.output:
            args.output.write_bytes(output)
            print(f"wrote {args.output}")
        else:
            sys.stdout.buffer.write(output)
    except (OSError, UnicodeError, json.JSONDecodeError, ManifestError) as error:
        print(f"{parser.prog}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
