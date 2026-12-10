#!/usr/bin/env python3
"""Validate the shared local-storage provider vector's shape and digests."""

from __future__ import annotations

import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTOR = ROOT / "docs/test-vectors/storage-provider-v1.json"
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
