#!/usr/bin/env python3
"""Verify vendored generation-management inputs from SDK 5a99252."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_DIR = ROOT / "docs/contracts/generation-management-draft-1"
PINNED = {
    "contract.json": "dfae91dc1793293065735f420d7f956f2b9761aede913654339a12e1a71ce9e9",
    "managed-handoff.json": "97877f239be3955cea672255006dc9bd051a4ba5b83690630fe36fddc8019b23",
    "service-contract-v1.schema.json": "6df8d9b651b19f67256eaf6ce382a51e2401f2086b2a0b59baa817637a714ce6",
}

for name, expected in PINNED.items():
    actual = hashlib.sha256((CONTRACT_DIR / name).read_bytes()).hexdigest()
    if actual != expected:
        raise SystemExit(f"{name}: SHA-256 mismatch: {actual}")

contract = json.loads((CONTRACT_DIR / "contract.json").read_text())
vector = json.loads((CONTRACT_DIR / "managed-handoff.json").read_text())
if contract.get("schema") != "org.ozma.service-contract/1":
    raise SystemExit("unexpected service-contract schema")
if set(contract.get("operations", {})) != {"reconcile", "inspect", "cancel", "release"}:
    raise SystemExit("generation-management operation set changed")
if vector.get("finalGeneration") != 6 or vector.get("recordedMutations") != 2:
    raise SystemExit("unexpected managed-handoff golden result")
print("generation-management contract and handoff vector match SDK 5a99252")
