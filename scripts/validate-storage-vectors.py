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
FILE_ENTRY_CHANGE_CAPACITY_VECTOR = ROOT / "docs/test-vectors/file-entry-change-capacity-v1.json"
FILE_ENTRY_CAPACITY_VECTOR = ROOT / "docs/test-vectors/file-entry-capacity-v1.json"
REQUEST_ID_CONFLICT_VECTOR = ROOT / "docs/test-vectors/storage-request-id-conflict-v1.json"
FILE_ENTRY_MUTATION_VECTOR = ROOT / "docs/test-vectors/file-entry-mutation-v1.json"


def validate_file_entry_mutation(value: dict[str, object]) -> None:
    if set(value) != {"vector_id", "vector_version", "scope", "seeds", "operations", "expected"}:
        raise ValueError("file-entry mutation vector has unexpected fields")
    if value.get("vector_id") != "ozmaos-file-entry-mutation-v1" or value.get("vector_version") != 1:
        raise ValueError("unsupported file-entry mutation vector identity or version")
    scope = value.get("scope")
    if not isinstance(scope, dict) or set(scope) != {"owner", "other_owner"}:
        raise ValueError("invalid file-entry mutation scope")
    owner, other_owner = scope.get("owner"), scope.get("other_owner")
    if not all(isinstance(item, str) and item for item in (owner, other_owner)) or owner == other_owner:
        raise ValueError("file-entry mutation owners must be distinct non-empty strings")

    def valid_path(path: object) -> bool:
        if not isinstance(path, str) or len(path.encode("utf-8")) > 4096 or path == "/" or not path.startswith("/"):
            return False
        if any(ord(char) < 32 or ord(char) == 127 or char == "\\" for char in path):
            return False
        return all(component and component not in {".", ".."} and len(component.encode("utf-8")) <= 255
                   for component in path[1:].split("/"))

    seeds = value.get("seeds")
    if not isinstance(seeds, list) or len(seeds) != 2:
        raise ValueError("file-entry mutation vector must have exactly two seeds")
    item_owners: dict[str, str] = {}
    item_revisions: dict[str, int] = {}
    entries: dict[str, dict[str, str]] = {owner: {}, other_owner: {}}
    changes: dict[str, list[dict[str, object]]] = {owner: [], other_owner: []}
    for seed in seeds:
        if not isinstance(seed, dict) or set(seed) != {"owner", "item", "revision", "payload_hex", "entry_path"}:
            raise ValueError("invalid file-entry mutation seed fields")
        seed_owner, item, payload, path = (
            seed.get("owner"), seed.get("item"), seed.get("payload_hex"), seed.get("entry_path")
        )
        if seed_owner not in {owner, other_owner} or not isinstance(item, str) or not item:
            raise ValueError("invalid file-entry mutation seed owner or item")
        if (
            item in item_owners
            or seed.get("revision") != len(item_revisions) + 1
            or not isinstance(seed.get("revision"), int)
            or isinstance(seed.get("revision"), bool)
            or not isinstance(payload, str)
            or not payload
            or len(payload) % 2
        ):
            raise ValueError("duplicate seed item or invalid payload hex")
        try:
            bytes.fromhex(payload)
        except ValueError as error:
            raise ValueError("invalid file-entry mutation seed payload") from error
        if not valid_path(path) or path in entries[seed_owner]:
            raise ValueError("seed entry path must be canonical and unique for its owner")
        item_owners[item] = seed_owner
        item_revisions[item] = seed["revision"]
        entries[seed_owner][path] = item
        changes[seed_owner].append({"kind": "created", "old_path": None, "path": path, "item": item})

    operations = value.get("operations")
    if not isinstance(operations, list) or len(operations) != 9:
        raise ValueError("file-entry mutation vector must include the nine replay/conflict cases")
    receipts: dict[tuple[str, str], tuple[str, tuple[object, ...]]] = {}
    outcomes: list[tuple[str, str, str, str]] = []
    for operation in operations:
        if not isinstance(operation, dict):
            raise ValueError("file-entry mutation operation must be an object")
        kind = operation.get("kind")
        expected_fields = (
            {"kind", "owner", "request_id", "path", "item", "replace", "outcome", "reopen_before"}
            if kind == "create" else
            {"kind", "owner", "request_id", "from", "to", "replace", "outcome", "reopen_before"}
            if kind == "move" else set()
        )
        if not expected_fields or set(operation) != expected_fields:
            raise ValueError("file-entry mutation operation has unknown kind or fields")
        op_owner, request_id = operation.get("owner"), operation.get("request_id")
        if op_owner not in {owner, other_owner} or not isinstance(request_id, str) or len(request_id) != 64:
            raise ValueError("invalid file-entry mutation operation owner or request ID")
        if not all(char in "0123456789abcdef" for char in request_id):
            raise ValueError("file-entry mutation request ID must be a lowercase SHA-256 identity")
        if not isinstance(operation.get("replace"), bool) or not isinstance(operation.get("reopen_before"), bool):
            raise ValueError("replace and reopen_before must be booleans")
        result = operation.get("outcome")
        if result not in {"created", "moved", "no_op", "replay", "conflict"}:
            raise ValueError("unsupported file-entry mutation outcome")
        if kind == "create":
            path, item = operation.get("path"), operation.get("item")
            if not valid_path(path) or not isinstance(item, str) or item_owners.get(item) != op_owner:
                raise ValueError("create must use a canonical path and an item owned by the caller")
            body = (kind, path, item, operation["replace"])
        else:
            source, destination = operation.get("from"), operation.get("to")
            if not valid_path(source) or not valid_path(destination):
                raise ValueError("move paths must be canonical")
            body = (kind, source, destination, operation["replace"])

        key = (op_owner, request_id)
        prior = receipts.get(key)
        if prior is not None:
            expected_outcome = "replay" if prior == (kind, body) else "conflict"
            if result != expected_outcome:
                raise ValueError("reused owner/request ID must replay exact body or conflict")
            if result == "replay" and operation["reopen_before"] is not True:
                raise ValueError("exact replay must be tested after provider reopen")
            if result == "conflict":
                outcomes.append((kind, op_owner, request_id, result))
                continue
            outcomes.append((kind, op_owner, request_id, result))
            continue
        if result in {"replay", "conflict"} or operation["reopen_before"]:
            raise ValueError("first execution cannot be replay/conflict or require reopen")
        if kind == "create":
            path, item = operation["path"], operation["item"]
            if path in entries[op_owner]:
                raise ValueError("successful create path must not already exist")
            if result != "created":
                raise ValueError("first successful create must be marked created")
            entries[op_owner][path] = item
            changes[op_owner].append({"kind": "created", "old_path": None, "path": path, "item": item})
        else:
            source, destination = operation["from"], operation["to"]
            if source not in entries[op_owner]:
                raise ValueError("successful move source must exist in owner scope")
            item = entries[op_owner][source]
            if source == destination:
                if result != "no_op":
                    raise ValueError("same-path move must be a no-op")
            else:
                if destination in entries[op_owner] or result != "moved":
                    raise ValueError("vector move must target an unused path and be marked moved")
                del entries[op_owner][source]
                entries[op_owner][destination] = item
                changes[op_owner].append({"kind": "moved", "old_path": source, "path": destination, "item": item})
        receipts[key] = (kind, body)
        outcomes.append((kind, op_owner, request_id, result))

    expected_sequence = [
        ("create", owner, "1" + "0" * 63, "created"),
        ("create", owner, "1" + "0" * 63, "replay"),
        ("create", owner, "1" + "0" * 63, "conflict"),
        ("create", other_owner, "1" + "0" * 63, "created"),
        ("move", owner, "2" + "0" * 63, "moved"),
        ("move", owner, "2" + "0" * 63, "replay"),
        ("move", owner, "2" + "0" * 63, "conflict"),
        ("move", owner, "3" + "0" * 63, "no_op"),
        ("move", owner, "3" + "0" * 63, "replay"),
    ]
    if outcomes != expected_sequence:
        raise ValueError("file-entry mutation vector does not exercise the required owner/replay sequence")
    expected = value.get("expected")
    if not isinstance(expected, dict) or set(expected) != {"alice_entries", "bob_entries", "alice_changes", "bob_changes"}:
        raise ValueError("invalid file-entry mutation expected projection")
    projected_entries = {}
    for scope_owner, name in ((owner, "alice_entries"), (other_owner, "bob_entries")):
        projected_entries[name] = [
            {"path": path, "item": item, "item_revision": item_revisions[item]}
            for path, item in sorted(entries[scope_owner].items())
        ]
    projected_changes = {"alice_changes": changes[owner], "bob_changes": changes[other_owner]}
    if expected != projected_entries | projected_changes:
        raise ValueError(
            "file-entry mutation expected state must match operations; "
            f"expected={expected!r}; computed={projected_entries | projected_changes!r}"
        )


def validate_file_entry_change_capacity(value: dict[str, object]) -> None:
    expected = {
        "vector_version", "per_owner_change_capacity", "global_change_capacity", "items",
        "accepted_entries", "owner_capacity_denial", "global_fill_entry", "global_capacity_denial", "final_state",
        "denial_state_unchanged_through_reopen",
    }
    if set(value) != expected or value.get("vector_version") != 1:
        raise ValueError("file-entry change capacity vector has unexpected fields or version")
    owner_limit = value.get("per_owner_change_capacity")
    global_limit = value.get("global_change_capacity")
    if not isinstance(owner_limit, int) or isinstance(owner_limit, bool) or owner_limit < 1:
        raise ValueError("per-owner change capacity must be positive")
    if not isinstance(global_limit, int) or isinstance(global_limit, bool) or global_limit < 1:
        raise ValueError("global change capacity must be positive")
    items = value.get("items")
    accepted = value.get("accepted_entries")
    if not isinstance(items, list) or not isinstance(accepted, list) or not items or not accepted:
        raise ValueError("items and accepted entries must be non-empty arrays")
    item_owners: dict[str, str] = {}
    for item in items:
        if not isinstance(item, dict) or set(item) != {"owner", "item", "payload_hex"}:
            raise ValueError("invalid file-entry capacity item")
        owner, key, payload = item.get("owner"), item.get("item"), item.get("payload_hex")
        if not all(isinstance(field, str) and field for field in (owner, key, payload)):
            raise ValueError("item owner, ID, and payload must be non-empty strings")
        if key in item_owners:
            raise ValueError("item IDs must be globally unique")
        try:
            bytes.fromhex(payload)
        except ValueError as error:
            raise ValueError("invalid item payload hex") from error
        item_owners[key] = owner
    owner_counts: dict[str, int] = {}
    paths_by_owner: dict[str, list[str]] = {}
    for entry in accepted:
        if not isinstance(entry, dict) or set(entry) != {"owner", "path", "item"}:
            raise ValueError("invalid accepted file-entry change")
        owner, path, key = entry.get("owner"), entry.get("path"), entry.get("item")
        if not all(isinstance(field, str) and field for field in (owner, path, key)):
            raise ValueError("accepted entry owner, path, and item must be non-empty strings")
        if item_owners.get(key) != owner:
            raise ValueError("accepted entry must reference an item owned by the same owner")
        if path in paths_by_owner.setdefault(owner, []):
            raise ValueError("accepted entry paths must be unique per owner")
        paths_by_owner[owner].append(path)
        owner_counts[owner] = owner_counts.get(owner, 0) + 1
    if len(accepted) > global_limit or any(count > owner_limit for count in owner_counts.values()):
        raise ValueError("accepted changes exceed a declared capacity")
    for key in ("owner_capacity_denial", "global_capacity_denial"):
        denial = value.get(key)
        if not isinstance(denial, dict) or set(denial) != {"owner", "path", "item", "outcome"}:
            raise ValueError(f"invalid {key} fields")
        owner, path, item = denial.get("owner"), denial.get("path"), denial.get("item")
        if not all(isinstance(field, str) and field for field in (owner, path, item)):
            raise ValueError(f"invalid {key} identifiers")
        if item_owners.get(item) != owner or denial.get("outcome") != "quota_exceeded":
            raise ValueError(f"{key} must be a quota denial for an owned item")
        if path in paths_by_owner.get(owner, []):
            raise ValueError(f"{key} path must not already exist")
    owner_denial = value["owner_capacity_denial"]
    global_fill = value["global_fill_entry"]
    global_denial = value["global_capacity_denial"]
    if owner_counts.get(owner_denial["owner"], 0) != owner_limit or len(accepted) >= global_limit:
        raise ValueError("owner denial must hit only the per-owner feed capacity")
    if not isinstance(global_fill, dict) or set(global_fill) != {"owner", "path", "item"}:
        raise ValueError("invalid global capacity fill entry")
    fill_owner, fill_path, fill_item = global_fill.get("owner"), global_fill.get("path"), global_fill.get("item")
    if not all(isinstance(field, str) and field for field in (fill_owner, fill_path, fill_item)):
        raise ValueError("invalid global capacity fill identifiers")
    if item_owners.get(fill_item) != fill_owner or fill_path in paths_by_owner.get(fill_owner, []):
        raise ValueError("global fill must add a unique path for its owner's existing item")
    if (
        global_denial["owner"] == fill_owner
        and global_denial["path"] == fill_path
    ):
        raise ValueError("global denial path must differ from the accepted global fill path")
    if owner_counts.get(fill_owner, 0) >= owner_limit or len(accepted) >= global_limit:
        raise ValueError("global fill must fit with owner and global headroom")
    final_owner_counts = dict(owner_counts)
    final_owner_counts[fill_owner] = final_owner_counts.get(fill_owner, 0) + 1
    final_paths = {owner: list(paths) for owner, paths in paths_by_owner.items()}
    final_paths.setdefault(fill_owner, []).append(fill_path)
    if len(accepted) + 1 != global_limit or final_owner_counts.get(global_denial["owner"], 0) >= owner_limit:
        raise ValueError("global denial must hit the total feed capacity with owner headroom")
    if owner_denial["owner"] == global_denial["owner"]:
        raise ValueError("owner and global capacity cases must use different owners")
    final = value.get("final_state")
    if not isinstance(final, dict) or set(final) != {
        "entry_count", "change_count", "owner_a_paths", "owner_b_paths",
        "owner_a_sequences", "owner_b_sequences",
    }:
        raise ValueError("invalid final file-entry feed state")
    owners = sorted(owner_counts)
    if len(owners) != 2:
        raise ValueError("vector must cover exactly two owners")
    expected_final = {
        "entry_count": len(accepted) + 1, "change_count": len(accepted) + 1,
        "owner_a_paths": final_paths[owners[0]], "owner_b_paths": final_paths[owners[1]],
        "owner_a_sequences": list(range(1, final_owner_counts[owners[0]] + 1)),
        "owner_b_sequences": list(range(1, final_owner_counts[owners[1]] + 1)),
    }
    if final != expected_final or value.get("denial_state_unchanged_through_reopen") is not True:
        raise ValueError("final feed state or denial reopen invariant mismatch")


def validate_file_entry_capacity(value: dict[str, object]) -> None:
    expected = {
        "vector_version", "per_owner_entry_capacity", "global_entry_capacity",
        "per_owner_change_capacity", "global_change_capacity", "items",
        "accepted_entries", "owner_capacity_denial", "global_fill_entry",
        "global_capacity_denial", "final_state", "denial_state_unchanged_through_reopen",
    }
    if set(value) != expected or value.get("vector_version") != 1:
        raise ValueError("file-entry capacity vector has unexpected fields or version")
    owner_limit = value.get("per_owner_entry_capacity")
    global_limit = value.get("global_entry_capacity")
    owner_change_limit = value.get("per_owner_change_capacity")
    global_change_limit = value.get("global_change_capacity")
    limits = (owner_limit, global_limit, owner_change_limit, global_change_limit)
    if any(not isinstance(limit, int) or isinstance(limit, bool) or limit < 1 for limit in limits):
        raise ValueError("entry and change capacities must be positive integers")
    if global_limit <= owner_limit:
        raise ValueError("global entry capacity must leave room beyond one owner's capacity")

    items = value.get("items")
    accepted = value.get("accepted_entries")
    if not isinstance(items, list) or not isinstance(accepted, list) or not items or not accepted:
        raise ValueError("items and accepted entries must be non-empty arrays")
    item_state: dict[str, dict[str, str]] = {}
    for item in items:
        if not isinstance(item, dict) or set(item) != {"owner", "item", "payload_hex"}:
            raise ValueError("invalid file-entry capacity item")
        owner, key, payload = item.get("owner"), item.get("item"), item.get("payload_hex")
        if not all(isinstance(field, str) and field for field in (owner, key, payload)):
            raise ValueError("item owner, ID, and payload must be non-empty strings")
        if key in item_state:
            raise ValueError("file-entry capacity item IDs must be unique")
        try:
            bytes.fromhex(payload)
        except ValueError as error:
            raise ValueError("invalid file-entry capacity payload hex") from error
        item_state[key] = {"owner": owner, "payload_hex": payload}

    owner_counts: dict[str, int] = {}
    paths: dict[str, list[str]] = {}
    for entry in accepted:
        if not isinstance(entry, dict) or set(entry) != {"owner", "path", "item"}:
            raise ValueError("invalid accepted file entry")
        owner, path, key = entry.get("owner"), entry.get("path"), entry.get("item")
        if not all(isinstance(field, str) and field for field in (owner, path, key)):
            raise ValueError("accepted entry owner, path, and item must be non-empty strings")
        if item_state.get(key, {}).get("owner") != owner:
            raise ValueError("accepted entry must reference an item owned by the same owner")
        if not path.startswith("/") or path in paths.setdefault(owner, []):
            raise ValueError("accepted entry paths must be unique canonical logical paths")
        paths[owner].append(path)
        owner_counts[owner] = owner_counts.get(owner, 0) + 1
    if len(accepted) >= global_limit or any(count > owner_limit for count in owner_counts.values()):
        raise ValueError("accepted entries must leave global capacity and stay within owner capacity")
    if len(owner_counts) != 2 or len(item_state) != 2:
        raise ValueError("vector must cover exactly two owners and their items")

    owner_denial = value.get("owner_capacity_denial")
    global_fill = value.get("global_fill_entry")
    global_denial = value.get("global_capacity_denial")
    if not isinstance(owner_denial, dict) or set(owner_denial) != {"owner", "path", "item", "outcome"}:
        raise ValueError("invalid owner capacity denial")
    if owner_denial.get("outcome") != "quota_exceeded":
        raise ValueError("owner entry-capacity denial must be quota_exceeded")
    owner, path, key = owner_denial["owner"], owner_denial["path"], owner_denial["item"]
    if not all(isinstance(field, str) and field for field in (owner, path, key)):
        raise ValueError("owner denial identifiers must be non-empty strings")
    if (
        item_state.get(key, {}).get("owner") != owner
        or not path.startswith("/")
        or path in paths.get(owner, [])
    ):
        raise ValueError("owner denial must add a unique path for an owner's existing item")
    if owner_counts.get(owner) != owner_limit:
        raise ValueError("owner denial must reach exactly the per-owner entry limit")
    if len(accepted) >= global_limit:
        raise ValueError("owner denial must be tested while global entry capacity remains")

    if not isinstance(global_fill, dict) or set(global_fill) != {"owner", "path", "item"}:
        raise ValueError("invalid global capacity fill entry")
    fill_owner, fill_path, fill_item = global_fill["owner"], global_fill["path"], global_fill["item"]
    if not all(isinstance(field, str) and field for field in (fill_owner, fill_path, fill_item)):
        raise ValueError("global fill identifiers must be non-empty strings")
    if (
        item_state.get(fill_item, {}).get("owner") != fill_owner
        or not fill_path.startswith("/")
        or fill_path in paths.get(fill_owner, [])
    ):
        raise ValueError("global fill must add a unique path for its owner's existing item")
    if owner_counts.get(fill_owner, 0) >= owner_limit:
        raise ValueError("global fill must have owner entry-capacity headroom")
    final_owner_counts = dict(owner_counts)
    final_owner_counts[fill_owner] = final_owner_counts.get(fill_owner, 0) + 1
    final_paths = {owner: list(owner_paths) for owner, owner_paths in paths.items()}
    final_paths.setdefault(fill_owner, []).append(fill_path)
    if len(accepted) + 1 != global_limit:
        raise ValueError("global fill must reach the exact global entry capacity")

    if not isinstance(global_denial, dict) or set(global_denial) != {"owner", "path", "item", "outcome"}:
        raise ValueError("invalid global capacity denial")
    global_owner, global_path, global_item = (
        global_denial["owner"], global_denial["path"], global_denial["item"]
    )
    if not all(isinstance(field, str) and field for field in (global_owner, global_path, global_item)):
        raise ValueError("global denial identifiers must be non-empty strings")
    if global_denial.get("outcome") != "quota_exceeded":
        raise ValueError("global entry-capacity denial must be quota_exceeded")
    if item_state.get(global_item, {}).get("owner") != global_owner or not global_path.startswith("/"):
        raise ValueError("global denial must reference an item belonging to its owner")
    if global_path in final_paths.get(global_owner, []):
        raise ValueError("global denial path must be absent after the accepted fill")
    if final_owner_counts.get(global_owner, 0) >= owner_limit:
        raise ValueError("global denial must leave per-owner entry capacity available")
    if owner == global_owner:
        raise ValueError("owner and global denial cases must use different owners")

    changes_by_owner = dict(final_owner_counts)
    if sum(changes_by_owner.values()) >= global_change_limit or any(
        count >= owner_change_limit for count in changes_by_owner.values()
    ):
        raise ValueError("file-entry changes must remain below their separate change-feed limits")
    owners = sorted(owner_counts)
    item_payloads = [
        {
            "owner": item_owner,
            "item": item_key,
            "revision": 1,
            "payload_hex": item_data["payload_hex"],
        }
        for item_key, item_data in sorted(item_state.items(), key=lambda pair: pair[1]["owner"])
        for item_owner in [item_data["owner"]]
    ]
    final = value.get("final_state")
    expected_final = {
        "revision_count": len(item_state),
        "head_count": len(item_state),
        "receipt_count": len(item_state),
        "entry_count": global_limit,
        "change_count": global_limit,
        "owner_a_paths": final_paths[owners[0]],
        "owner_b_paths": final_paths[owners[1]],
        "owner_a_sequences": list(range(1, final_owner_counts[owners[0]] + 1)),
        "owner_b_sequences": list(range(1, final_owner_counts[owners[1]] + 1)),
        "item_payloads": item_payloads,
    }
    if final != expected_final or value.get("denial_state_unchanged_through_reopen") is not True:
        raise ValueError("final file-entry capacity state or reopen invariant mismatch")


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
change_capacity_value = json.loads(FILE_ENTRY_CHANGE_CAPACITY_VECTOR.read_text(encoding="utf-8"))
try:
    validate_file_entry_change_capacity(change_capacity_value)
except (ValueError, TypeError) as error:
    raise SystemExit(f"{FILE_ENTRY_CHANGE_CAPACITY_VECTOR.relative_to(ROOT)}: {error}") from error
entry_capacity_value = json.loads(FILE_ENTRY_CAPACITY_VECTOR.read_text(encoding="utf-8"))
try:
    validate_file_entry_capacity(entry_capacity_value)
except (ValueError, TypeError) as error:
    raise SystemExit(f"{FILE_ENTRY_CAPACITY_VECTOR.relative_to(ROOT)}: {error}") from error
file_entry_mutation_value = json.loads(FILE_ENTRY_MUTATION_VECTOR.read_text(encoding="utf-8"))
try:
    validate_file_entry_mutation(file_entry_mutation_value)
except (ValueError, TypeError) as error:
    raise SystemExit(f"{FILE_ENTRY_MUTATION_VECTOR.relative_to(ROOT)}: {error}") from error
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
print(f"{FILE_ENTRY_CHANGE_CAPACITY_VECTOR.relative_to(ROOT)}: per-owner/global feed capacity and non-mutating denials valid")
print(f"{FILE_ENTRY_CAPACITY_VECTOR.relative_to(ROOT)}: per-owner/global entry capacity and non-mutating denials valid")
print(f"{FILE_ENTRY_MUTATION_VECTOR.relative_to(ROOT)}: owner-scoped create/move receipts, exact replay, conflicts and no-op state valid")

request_conflict = json.loads(REQUEST_ID_CONFLICT_VECTOR.read_text(encoding="utf-8"))
if set(request_conflict) != {
    "vector_version", "process_reopen_before_conflict", "scope", "commit", "changed_replay", "expected_state"
} or request_conflict["vector_version"] != 1:
    raise SystemExit(f"{REQUEST_ID_CONFLICT_VECTOR.relative_to(ROOT)}: unexpected fields or version")
if request_conflict["process_reopen_before_conflict"] is not True:
    raise SystemExit("request-ID conflict vector must reopen before the changed retry")
if set(request_conflict["scope"]) != {"owner", "item"} or any(
    not isinstance(request_conflict["scope"][field], str) or not request_conflict["scope"][field]
    for field in ("owner", "item")
):
    raise SystemExit("request-ID conflict vector has invalid scope")
for field, required in (("commit", {"request_id", "expected_revision", "payload_hex", "sha256", "revision"}),
                        ("changed_replay", {"request_id", "expected_revision", "payload_hex", "sha256", "outcome"})):
    operation = request_conflict[field]
    if set(operation) != required:
        raise SystemExit(f"request-ID conflict vector {field} has unexpected fields")
    if hashlib.sha256(bytes.fromhex(operation["payload_hex"])).hexdigest() != operation["sha256"]:
        raise SystemExit(f"request-ID conflict vector {field} digest mismatch")
commit = request_conflict["commit"]
changed = request_conflict["changed_replay"]
expected = request_conflict["expected_state"]
if (
    not commit["request_id"]
    or commit["expected_revision"] != 0
    or commit["revision"] <= 0
    or changed["request_id"] != commit["request_id"]
    or changed["expected_revision"] != commit["expected_revision"]
    or changed["payload_hex"] == commit["payload_hex"]
    or changed["outcome"] != "request_id_conflict"
    or expected != {
        "revision": commit["revision"],
        "payload_hex": commit["payload_hex"],
        "sha256": commit["sha256"],
        "original_receipt": "committed",
    }
):
    raise SystemExit("request-ID changed-body conflict vector is semantically inconsistent")
print(f"{REQUEST_ID_CONFLICT_VECTOR.relative_to(ROOT)}: changed body conflicts after reopen without replacing the commit")
