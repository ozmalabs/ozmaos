#!/usr/bin/env python3
"""Validate the shared local-storage provider vector's shape and digests."""

from __future__ import annotations

import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTOR = ROOT / "docs/test-vectors/storage-provider-v1.json"
CAPACITY_VECTOR = ROOT / "docs/test-vectors/ozmafs-receipt-capacity-v1.json"


def validate_receipt_capacity(value: dict[str, object]) -> None:
    expected = {
        "vector_version", "receipt_capacity", "scope", "seed_commit",
        "fixture_receipts", "exact_replay", "unseen_put", "full_state",
        "denial_state_unchanged", "reclaim_fixture_request_id", "reclaimed_state",
        "post_reclaim_state",
    }
    if set(value) != expected or value.get("vector_version") != 1:
        raise ValueError("receipt capacity vector has unexpected fields or version")
    if value.get("receipt_capacity") != 4096:
        raise ValueError("receipt capacity must match the provider contract")
    scope = value.get("scope")
    if not isinstance(scope, dict) or set(scope) != {"owner", "item"} or any(
        not isinstance(scope.get(key), str) or not scope[key] for key in ("owner", "item")
    ):
        raise ValueError("invalid receipt capacity owner/item scope")
    seed = value.get("seed_commit")
    replay = value.get("exact_replay")
    fill = value.get("fixture_receipts")
    unseen = value.get("unseen_put")
    full = value.get("full_state")
    reclaimed = value.get("reclaimed_state")
    post_reclaim = value.get("post_reclaim_state")
    if not all(isinstance(part, dict) for part in (seed, replay, fill, unseen, full, reclaimed, post_reclaim)):
        raise ValueError("receipt capacity vector sections must be objects")
    assert isinstance(seed, dict) and isinstance(replay, dict)
    assert isinstance(fill, dict) and isinstance(unseen, dict)
    assert isinstance(full, dict) and isinstance(reclaimed, dict)
    assert isinstance(post_reclaim, dict)
    if set(seed) != {"request_id", "expected_revision", "payload_hex"}:
        raise ValueError("invalid seed commit fields")
    if set(replay) != {"request_id", "expected_revision", "payload_hex", "outcome", "revision"}:
        raise ValueError("invalid exact replay fields")
    if replay != {
        **seed, "outcome": "committed", "revision": 1
    }:
        raise ValueError("exact replay must match the seed commit")
    if set(fill) != {"request_id_prefix", "count", "kind"} or fill != {
        "request_id_prefix": fill.get("request_id_prefix"),
        "count": 4095,
        "kind": "terminal_conflict",
    }:
        raise ValueError("fixture receipts must fill the remaining capacity")
    if set(unseen) != {
        "request_id", "item", "expected_revision", "payload_hex", "full_outcome",
        "receipt_present", "post_reclaim_outcome", "post_reclaim_revision",
    }:
        raise ValueError("invalid unseen put fields")
    if unseen.get("full_outcome") != "resource_exhausted" or unseen.get("receipt_present") is not False:
        raise ValueError("full receipt capacity must deny without writing a receipt")
    if unseen.get("post_reclaim_outcome") != "committed" or unseen.get("post_reclaim_revision") != 2:
        raise ValueError("same unseen request must commit after capacity reclaim")
    state_fields = {"receipt_count", "item_count", "revision_count", "stored_payload_bytes"}
    if set(full) != state_fields or full.get("receipt_count") != 4096:
        raise ValueError("invalid full state snapshot")
    if set(reclaimed) != state_fields or reclaimed != {
        "receipt_count": 4095,
        "item_count": full.get("item_count"),
        "revision_count": full.get("revision_count"),
        "stored_payload_bytes": full.get("stored_payload_bytes"),
    }:
        raise ValueError("reclaim must free exactly one fixture receipt without changing data")
    if set(post_reclaim) != state_fields or post_reclaim != {
        "receipt_count": 4096,
        "item_count": 2,
        "revision_count": 2,
        "stored_payload_bytes": 7,
    }:
        raise ValueError("post-reclaim success must commit one item, revision, receipt, and payload")
    if value.get("denial_state_unchanged") is not True:
        raise ValueError("denial must preserve complete provider state")
    if not isinstance(value.get("reclaim_fixture_request_id"), str) or not value["reclaim_fixture_request_id"].startswith(fill["request_id_prefix"]):
        raise ValueError("reclaim must target one fixture receipt")


capacity_value = json.loads(CAPACITY_VECTOR.read_text(encoding="utf-8"))
try:
    validate_receipt_capacity(capacity_value)
except ValueError as error:
    raise SystemExit(f"{CAPACITY_VECTOR.relative_to(ROOT)}: {error}") from error
value = json.loads(VECTOR.read_text(encoding="utf-8"))
if set(value) != {"vector_version", "process_reopen_before_replay", "scope", "initial", "put", "replay", "stale_put"}:
    raise SystemExit(f"{VECTOR.relative_to(ROOT)}: unexpected fields")
if value["vector_version"] != 1:
    raise SystemExit("unsupported storage vector version")
if value["process_reopen_before_replay"] is not True:
    raise SystemExit("vector must reopen the provider before retry/conflict checks")
if set(value["scope"]) != {"owner", "item"} or any(
    not isinstance(value["scope"][key], str) or not value["scope"][key]
    for key in ("owner", "item")
):
    raise SystemExit("invalid owner/item scope")
if value["initial"] != {"head_revision": 0, "get_status": "not_found"}:
    raise SystemExit("initial state must describe an absent item")

for operation in ("put", "replay", "stale_put"):
    item = value[operation]
    required = {"request_id", "expected_revision", "payload_hex", "sha256", "outcome"}
    if operation == "put":
        required |= {"revision"}
    elif operation == "replay":
        required |= {"revision"}
    else:
        required |= {"current_revision"}
    if set(item) != required:
        raise SystemExit(f"invalid {operation} fields")
    if not isinstance(item["request_id"], str) or not item["request_id"]:
        raise SystemExit(f"invalid {operation} request ID")
    try:
        payload = bytes.fromhex(item["payload_hex"])
    except (TypeError, ValueError) as error:
        raise SystemExit(f"invalid {operation} payload hex: {error}") from error
    if hashlib.sha256(payload).hexdigest() != item["sha256"]:
        raise SystemExit(f"{operation} payload digest mismatch")

put, replay, stale = value["put"], value["replay"], value["stale_put"]
if put["outcome"] != "committed" or put["revision"] <= 0 or put["expected_revision"] != 0:
    raise SystemExit("invalid initial commit outcome")
if any(replay[key] != put[key] for key in ("request_id", "expected_revision", "payload_hex", "sha256", "revision")):
    raise SystemExit("replay must repeat the exact committed request and result")
if replay["outcome"] != "committed":
    raise SystemExit("exact replay must remain committed")
if stale["outcome"] != "conflict" or stale["current_revision"] != put["revision"]:
    raise SystemExit("stale write must conflict against the committed head")
if stale["request_id"] == put["request_id"] or stale["payload_hex"] == put["payload_hex"]:
    raise SystemExit("stale write must use a distinct request and body")
print(f"{VECTOR.relative_to(ROOT)}: initial, CAS, replay, conflict, and digests valid")
print(f"{CAPACITY_VECTOR.relative_to(ROOT)}: exact replay, denial, reopen, reclaim, and retry valid")
