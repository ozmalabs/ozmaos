#!/usr/bin/env python3
"""Validate the development mesh Phase 0 protocol reuse and authority map.

This checks references, pinned plan text, named test selectors, and explicit
gaps. It does not prove compatibility with an external Ozma protocol.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs/mesh-phase0-contract-map.json"


def fail(message: str) -> None:
    raise SystemExit(f"{MAP.relative_to(ROOT)}: {message}")


try:
    data = json.loads(MAP.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as error:
    fail(f"cannot load map: {error}")

if set(data) != {"map_version", "classification", "normative_source", "normative_source_sha256", "contracts"}:
    fail("unexpected top-level fields")
if data["map_version"] != 1 or data["classification"] != "development-draft":
    fail("unsupported map version or classification")
normative = ROOT / data["normative_source"]
if not normative.is_file():
    fail(f"missing normative source: {data['normative_source']}")
digest = hashlib.sha256(normative.read_bytes()).hexdigest()
if data["normative_source_sha256"] != digest:
    fail("normative source changed; review the map and update its pinned digest")

allowed_reuse = {"partial-local-reference", "partial-signed-snapshot-reference", "local-contract-only", "local-model-only"}
required_fields = {"id", "reuse", "issuer", "enforcement_point", "implementation_source", "test_selector", "gap"}
if not isinstance(data["contracts"], list) or not data["contracts"]:
    fail("contracts must be a nonempty list")
seen = set()
for item in data["contracts"]:
    if not isinstance(item, dict) or set(item) != required_fields:
        fail("contract record has missing or unknown fields")
    if not isinstance(item["id"], str) or not item["id"] or item["id"] in seen:
        fail("empty or duplicate contract id")
    seen.add(item["id"])
    if item["reuse"] not in allowed_reuse:
        fail(f"{item['id']} has an unknown reuse classification")
    if not all(isinstance(item[key], str) and item[key].strip() for key in required_fields):
        fail(f"{item['id']} requires nonempty fields, including issuer, enforcement point, and gap")
    source = ROOT / item["implementation_source"]
    if not source.is_file():
        fail(f"{item['id']} references missing implementation source")
    if item["test_selector"] not in source.read_text(encoding="utf-8"):
        fail(f"{item['id']} test selector is absent from implementation source")

print(f"{MAP.relative_to(ROOT)}: {len(seen)} draft mesh contracts have pinned source, implementation, issuer, enforcement, test, and gap references")
