#!/usr/bin/env python3
"""Check that the threat-contract catalogue stays linked to implementation evidence.

This validates references and test selectors only. It does not execute tests or
claim that a documented contract is implemented or qualified.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "docs/contracts/threat-contracts.json"

def fail(message: str) -> None:
    raise SystemExit(f"{CATALOG.relative_to(ROOT)}: {message}")

try:
    data = json.loads(CATALOG.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as error:
    fail(f"cannot load catalogue: {error}")

if set(data) != {"contract_set_version", "classification", "contracts"}:
    fail("unexpected top-level fields")
if data["contract_set_version"] != 1 or data["classification"] != "development-draft":
    fail("unsupported version or classification")
if not isinstance(data["contracts"], list) or not data["contracts"]:
    fail("contracts must be a nonempty list")
allowed_status = {"partial", "specified-only"}
required = {
    "id", "revision", "normative_source", "normative_source_sha256", "implementation_source", "test_source",
    "test_selector", "status", "limitations",
}
seen = set()
for item in data["contracts"]:
    if not isinstance(item, dict) or set(item) != required:
        fail("contract record has missing or unknown fields")
    if not isinstance(item["id"], str) or not item["id"] or item["id"] in seen:
        fail("empty or duplicate contract id")
    seen.add(item["id"])
    if item["revision"] != "draft-1" or item["status"] not in allowed_status:
        fail(f"invalid revision or status for {item['id']}")
    if not isinstance(item["limitations"], list) or not item["limitations"] or not all(isinstance(value, str) and value for value in item["limitations"]):
        fail(f"{item['id']} requires explicit limitations")
    for key in ("normative_source", "implementation_source", "test_source"):
        path = ROOT / item[key]
        if not path.is_file():
            fail(f"{item['id']} references missing {key}: {item[key]}")
    normative_path = ROOT / item["normative_source"]
    actual_hash = hashlib.sha256(normative_path.read_bytes()).hexdigest()
    if item["normative_source_sha256"] != actual_hash:
        fail(f"{item['id']} normative source changed; review the contract and update its pinned digest")
    if item["test_selector"]:
        source = (ROOT / item["test_source"]).read_text(encoding="utf-8")
        if item["test_selector"] not in source:
            fail(f"{item['id']} test selector is absent from {item['test_source']}")
    elif item["status"] != "specified-only":
        fail(f"{item['id']} has no test selector but is not specified-only")

print(f"{CATALOG.relative_to(ROOT)}: {len(seen)} draft contracts source digests and references match; links do not qualify behavior")
