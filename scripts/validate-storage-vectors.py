#!/usr/bin/env python3
"""Validate the shared local-storage provider vector's shape and digests."""

from __future__ import annotations

import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTOR = ROOT / "docs/test-vectors/storage-provider-v1.json"
CAPACITY_VECTOR = ROOT / "docs/test-vectors/ozmafs-receipt-capacity-v1.json"
BYTE_CAPACITY_VECTOR = ROOT / "docs/test-vectors/ozmafs-byte-capacity-v1.json"


def validate_byte_capacity(value: dict[str, object]) -> None:
    if set(value) != {"vector_version", "logical_byte_limit", "logical_charge", "scope", "commits", "full_state", "conflict_put", "after_conflict", "overflow_put", "after_denial", "exact_replay_after_reopen"} or value.get("vector_version") != 1:
        raise ValueError("byte capacity vector has unexpected fields or version")
    if value.get("logical_byte_limit") != 12 or value.get("logical_charge") != "committed_revision_payload_bytes_plus_payload_bytes_of_all_retained_receipts":
        raise ValueError("byte capacity accounting contract mismatch")
    scope = value.get("scope")
    if not isinstance(scope, dict) or set(scope) != {"owner", "item"} or not all(isinstance(scope.get(k), str) and scope[k] for k in ("owner", "item")):
        raise ValueError("invalid byte capacity scope")
    commits = value.get("commits")
    if not isinstance(commits, list) or len(commits) != 2:
        raise ValueError("byte capacity vector requires two commits to exact capacity")
    revision_bytes = 0
    for expected_revision, commit in enumerate(commits):
        if not isinstance(commit, dict) or set(commit) != {"request_id", "expected_revision", "payload_hex", "revision"}:
            raise ValueError("invalid byte capacity commit")
        payload = bytes.fromhex(commit["payload_hex"])
        if commit["expected_revision"] != expected_revision or commit["revision"] != expected_revision + 1:
            raise ValueError("byte capacity commits must form a continuous revision chain")
        revision_bytes += len(payload)
    full = value.get("full_state")
    if full != {"revision_count": 2, "revision_payload_bytes": revision_bytes, "receipt_count": 2, "receipt_payload_bytes": revision_bytes, "logical_charged_bytes": 12} or revision_bytes * 2 != 12:
        raise ValueError("seed commits must reach the exact logical byte limit")
    conflict = value.get("conflict_put")
    after_conflict = value.get("after_conflict")
    if not isinstance(conflict, dict) or set(conflict) != {"request_id", "expected_revision", "payload_hex", "outcome", "current_revision", "receipt_present"}:
        raise ValueError("invalid conflict Put")
    conflict_bytes = len(bytes.fromhex(conflict["payload_hex"]))
    if conflict.get("outcome") != "conflict" or conflict.get("current_revision") != 2 or conflict.get("receipt_present") is not True:
        raise ValueError("stale CAS must retain a conflict receipt")
    if not isinstance(after_conflict, dict) or after_conflict != {"revision_count": 2, "revision_payload_bytes": revision_bytes, "receipt_count": 3, "receipt_payload_bytes": revision_bytes + conflict_bytes, "logical_charged_bytes": 14}:
        raise ValueError("conflict receipt must charge its payload without changing revisions")
    overflow = value.get("overflow_put")
    after = value.get("after_denial")
    if not isinstance(overflow, dict) or set(overflow) != {"request_id", "item", "expected_revision", "payload_hex", "outcome", "receipt_present"}:
        raise ValueError("invalid overflow Put")
    if overflow.get("outcome") != "quota_exceeded" or overflow.get("receipt_present") is not True:
        raise ValueError("logical quota denial must retain a terminal receipt")
    if not isinstance(after, dict) or after != {"revision_count": 2, "revision_payload_bytes": revision_bytes, "receipt_count": 4, "receipt_payload_bytes": revision_bytes + conflict_bytes + len(bytes.fromhex(overflow["payload_hex"])), "logical_charged_bytes": 15, "denial_state_preserves_revision_state": True}:
        raise ValueError("quota denial must preserve revision state and add one payload receipt after the conflict receipt")
    if value.get("exact_replay_after_reopen") is not True:
        raise ValueError("quota receipt must replay exactly after reopen")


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
byte_capacity_value = json.loads(BYTE_CAPACITY_VECTOR.read_text(encoding="utf-8"))
try:
    validate_byte_capacity(byte_capacity_value)
except (ValueError, TypeError) as error:
    raise SystemExit(f"{BYTE_CAPACITY_VECTOR.relative_to(ROOT)}: {error}") from error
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
print(f"{BYTE_CAPACITY_VECTOR.relative_to(ROOT)}: exact logical capacity, terminal receipt, and reopen replay valid")
