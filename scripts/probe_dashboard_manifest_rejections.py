#!/usr/bin/env python3
"""Use the pinned public SDK validator to prove incompatible Dashboard manifests fail closed."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import dashboard_portable_manifest as portable


def probe_document(manifest: dict[str, Any], validator: Any) -> dict[str, Any]:
    source_digest = "sha256:" + hashlib.sha256(portable.canonical_json(manifest)).hexdigest()
    cases = []
    for field, value in (("schema", "org.ozma.portable-app/99"), ("sdk_contract", "99")):
        mutated = dict(manifest)
        mutated[field] = value
        errors = portable.validate_document(mutated, validator)
        if not errors:
            raise ValueError(f"pinned SDK validator accepted incompatible {field}")
        cases.append({
            "field": field,
            "value": value,
            "rejected": True,
            "errors": errors,
            "mutated_manifest_sha256": "sha256:" + hashlib.sha256(
                portable.canonical_json(mutated)
            ).hexdigest(),
        })
    return {"source_manifest_sha256": source_digest, "cases": cases}


def probe(sdk_root: Path, manifest_path: Path = portable.MANIFEST_PATH) -> dict[str, Any]:
    validator = portable.load_sdk_validator(sdk_root)
    manifest = portable.load_json(manifest_path)
    return probe_document(manifest, validator)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk-root", type=Path, required=True)
    parser.add_argument("--report-output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = probe(args.sdk_root)
        args.report_output.parent.mkdir(parents=True, exist_ok=True)
        args.report_output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("pinned SDK rejected incompatible Dashboard schema and sdk_contract")
        return 0
    except (OSError, ValueError, SystemExit) as error:
        print(f"incompatible manifest rejection probe failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    raise SystemExit(main())
