#!/usr/bin/env python3
"""Refresh or check pinned normative-source digests.

The threat-contract catalogue and the mesh Phase 0 map pin the SHA-256 of their
normative source documents. Editing those documents without refreshing the pin
is a common CI failure, so this helper keeps the operation explicit and small.

Usage:
  scripts/refresh-pinned-digests.py --check   # exit 1 if any pin is stale
  scripts/refresh-pinned-digests.py --write   # update the pins in place
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
THREAT = ROOT / "docs/contracts/threat-contracts.json"
MESH = ROOT / "docs/mesh-phase0-contract-map.json"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fail(message: str) -> None:
    print(f"refresh-pinned-digests: {message}", file=sys.stderr)
    raise SystemExit(2)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="fail if a digest is stale")
    mode.add_argument("--write", action="store_true", help="update stale digests")
    args = parser.parse_args()

    updates: list[tuple[Path, str, str, str]] = []

    try:
        threat = json.loads(THREAT.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot load {THREAT}: {error}")
    for contract in threat.get("contracts", []):
        source = ROOT / contract["normative_source"]
        if not source.is_file():
            fail(f"{contract['id']} references missing source {contract['normative_source']}")
        actual = sha256(source)
        pinned = contract["normative_source_sha256"]
        if actual != pinned:
            updates.append((THREAT, pinned, actual, contract["id"]))

    try:
        mesh = json.loads(MESH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot load {MESH}: {error}")
    mesh_source = ROOT / mesh["normative_source"]
    if not mesh_source.is_file():
        fail(f"mesh map references missing source {mesh['normative_source']}")
    mesh_actual = sha256(mesh_source)
    if mesh_actual != mesh["normative_source_sha256"]:
        updates.append((MESH, mesh["normative_source_sha256"], mesh_actual, "mesh-phase0"))

    if not updates:
        print("pinned digests are current")
        return 0

    for path, old, new, label in updates:
        print(f"{path.relative_to(ROOT)}: {label}: {old} -> {new}")

    if args.check:
        print("run `scripts/refresh-pinned-digests.py --write` and review the diff", file=sys.stderr)
        return 1

    by_file: dict[Path, list[tuple[str, str]]] = {}
    for path, old, new, _label in updates:
        by_file.setdefault(path, []).append((old, new))

    for path, pairs in by_file.items():
        text = path.read_text(encoding="utf-8")
        for old, new in pairs:
            needle = f'"normative_source_sha256": "{old}"'
            replacement = f'"normative_source_sha256": "{new}"'
            if needle not in text:
                fail(f"cannot find pinned digest {old} in {path.relative_to(ROOT)}")
            text = text.replace(needle, replacement)
        path.write_text(text, encoding="utf-8")
    print("updated pinned digests; review the diff and rerun the validators")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
