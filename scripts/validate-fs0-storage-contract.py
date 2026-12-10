#!/usr/bin/env python3
"""Validate the pinned FS0 storage record/capability contract vector."""

from __future__ import annotations

import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATH = ROOT / "docs/test-vectors/fs0-storage-contract-v1.json"
data = json.loads(PATH.read_text(encoding="utf-8"))
if set(data) != {"vector_version", "sdk", "contract"} or data["vector_version"] != 1:
    raise SystemExit("invalid FS0 vector envelope")
sdk = data["sdk"]
if sdk != {
    "repository": "https://github.com/ozmalabs/ozma-sdk",
    "revision": "292e4c2",
    "profile": "prose/profiles/ozmafs.md",
}:
    raise SystemExit("FS0 vector must remain pinned to the reviewed SDK profile revision")
c = data["contract"]
if set(c) != {"record", "provider_capabilities", "requested_capabilities", "effective_capabilities", "limits", "guarantees"}:
    raise SystemExit("unexpected FS0 contract fields")
record = c["record"]
if set(record) != {"owner_id", "item_id", "revision", "sha256", "media_type", "payload_bytes"}:
    raise SystemExit("unexpected shared record fields")
if record["owner_id"] != "tenant-a" or record["item_id"] != "note-7" or record["revision"] != 3:
    raise SystemExit("record identity/revision vector changed")
payload = b"abc"
if record["payload_bytes"] != len(payload) or record["sha256"] != hashlib.sha256(payload).hexdigest():
    raise SystemExit("record byte length or content digest mismatch")
for field in ("provider_capabilities", "requested_capabilities", "effective_capabilities"):
    values = c[field]
    if not isinstance(values, list) or any(not isinstance(v, str) or not v for v in values):
        raise SystemExit(f"invalid {field}")
    if values != sorted(set(values)):
        raise SystemExit(f"{field} must be sorted and unique")
provider = set(c["provider_capabilities"])
requested = set(c["requested_capabilities"])
if c["effective_capabilities"] != sorted(provider & requested):
    raise SystemExit("effective capabilities must be the provider/request intersection")
if c["effective_capabilities"] != ["read"] or "search" in c["effective_capabilities"]:
    raise SystemExit("search must not imply payload-read capability")
if c["limits"] != {"max_payload_bytes": 1048576, "max_page_items": 128}:
    raise SystemExit("FS0 limits changed without a new vector version")
if c["guarantees"] != {
    "revision_is_provider_scoped": True,
    "digest_covers_payload_bytes": True,
    "search_grants_payload_read": False,
    "unsupported_guarantee_is_denied": True,
}:
    raise SystemExit("FS0 guarantee semantics changed without a new vector version")
print(f"{PATH.relative_to(ROOT)}: pinned record and capability semantics valid")
