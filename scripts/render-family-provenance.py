#!/usr/bin/env python3
"""Render deterministic development provenance for an appliance family profile.

The report hashes only the local declarations used by this scaffold. It does
not imply that a kernel/image artifact exists, that a build ran, or that an
appliance capability was qualified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROFILE_FIELDS = {
    "profile_version", "family_id", "profile_id", "classification",
    "qualification", "architecture", "board_id", "inputs",
    "capability_manifest", "notes",
}


class ProfileError(ValueError):
    pass


def load_profile(path: pathlib.Path) -> tuple[dict[str, Any], pathlib.Path, dict[str, Any]]:
    profile_path = path.resolve()
    if not profile_path.is_relative_to(ROOT):
        raise ProfileError("profile must be inside the repository")
    try:
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ProfileError(f"cannot read profile: {error}") from error
    if not isinstance(profile, dict) or set(profile) != PROFILE_FIELDS:
        raise ProfileError("profile has missing or unknown fields")
    if profile["profile_version"] != 1:
        raise ProfileError("unsupported profile_version")
    if profile["family_id"] != "family-core-appliance":
        raise ProfileError("this renderer accepts family-core-appliance only")
    if profile["classification"] != "development-only" or profile["qualification"] != "none":
        raise ProfileError("development profile must make no qualification claim")
    if not isinstance(profile["architecture"], str) or not profile["architecture"]:
        raise ProfileError("architecture must be non-empty")
    if profile["board_id"] is not None and (not isinstance(profile["board_id"], str) or not profile["board_id"]):
        raise ProfileError("board_id must be null or non-empty")
    if not isinstance(profile["notes"], str) or not profile["notes"].strip():
        raise ProfileError("notes must explain limitations")
    inputs = profile["inputs"]
    if not isinstance(inputs, dict) or set(inputs) != {"kernel", "image"}:
        raise ProfileError("inputs must declare kernel and image")
    for name, record in inputs.items():
        if not isinstance(record, dict) or set(record) != {"status", "sha256"}:
            raise ProfileError(f"inputs.{name} has invalid fields")
        if record["status"] not in {"unknown", "provided"}:
            raise ProfileError(f"inputs.{name}.status is invalid")
        digest = record["sha256"]
        if record["status"] == "unknown" and digest is not None:
            raise ProfileError(f"inputs.{name}: unknown input cannot have a digest")
        if record["status"] == "provided" and (not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)):
            raise ProfileError(f"inputs.{name}: provided input needs lowercase SHA-256")
    manifest_rel = pathlib.Path(profile["capability_manifest"])
    manifest_path = (ROOT / manifest_rel).resolve()
    if not manifest_path.is_relative_to(ROOT) or not manifest_path.is_file():
        raise ProfileError("capability_manifest must name an existing repository file")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ProfileError(f"cannot read capability manifest: {error}") from error
    if manifest.get("profile_id") != profile["profile_id"]:
        raise ProfileError("capability manifest profile_id does not match")
    if manifest.get("classification") != "development-only" or manifest.get("qualification") != "none":
        raise ProfileError("capability manifest must remain development-only and unqualified")
    return profile, manifest_path, manifest


def digest_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def report(profile_path: pathlib.Path) -> dict[str, Any]:
    profile, manifest_path, _ = load_profile(profile_path)
    profile_path = profile_path.resolve()
    return {
        "report_version": 1,
        "family_id": profile["family_id"],
        "profile_id": profile["profile_id"],
        "classification": "development-only",
        "qualification": "none",
        "build_executed": False,
        "boot_executed": False,
        "board_id": profile["board_id"],
        "architecture": profile["architecture"],
        "inputs": profile["inputs"],
        "declaration_digests": {
            profile_path.relative_to(ROOT).as_posix(): digest_file(profile_path),
            manifest_path.relative_to(ROOT).as_posix(): digest_file(manifest_path),
        },
        "limitations": [
            "Declaration provenance only; no appliance artifact was built or booted",
            "Kernel and image inputs are unspecified transitive gates",
            "No board, firmware, secure boot, update, recovery, or hardware claim is qualified",
        ],
    }


def encoded(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=pathlib.Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--output", type=pathlib.Path)
    mode.add_argument("--check", type=pathlib.Path)
    args = parser.parse_args()
    try:
        rendered = encoded(report(args.profile))
        if args.check:
            if args.check.read_bytes() != rendered:
                raise ProfileError(f"{args.check} differs from deterministic report")
            print(f"{args.check}: matches development-only provenance report")
        elif args.output:
            args.output.write_bytes(rendered)
            print(f"wrote {args.output}")
        else:
            sys.stdout.buffer.write(rendered)
    except (OSError, UnicodeError, ProfileError, json.JSONDecodeError) as error:
        print(f"{parser.prog}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
