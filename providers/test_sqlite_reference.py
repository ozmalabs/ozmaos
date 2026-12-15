import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from sqlite_reference import (
    Conflict,
    EntryNotFound,
    EntryPathExists,
    RequestIdConflict,
    SqliteItemStore,
    StoreError,
)


class SqliteReferenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "items.sqlite"

    def tearDown(self):
        self.tmp.cleanup()

    def test_compare_and_swap_immutable_history_and_digest(self):
        with SqliteItemStore(self.path) as store:
            first = store.put("owner", "note", "r1", 0, b"one")
            second = store.put("owner", "note", "r2", first.revision, b"two")
            self.assertGreater(second.revision, first.revision)
            self.assertEqual(store.get("owner", "note"), (second.revision, b"two", second.digest))
            self.assertEqual(store.get("owner", "note", first.revision)[1], b"one")
            with self.assertRaises(Conflict) as conflict:
                store.put("owner", "note", "stale", first.revision, b"three")
            self.assertEqual(conflict.exception.current_revision, second.revision)

    def test_idempotency_survives_reopen_and_rejects_changed_body(self):
        with SqliteItemStore(self.path) as store:
            committed = store.put("owner", "note", "request", 0, b"payload")
        with SqliteItemStore(self.path) as reopened:
            replay = reopened.put("owner", "note", "request", 0, b"payload")
            self.assertTrue(replay.replayed)
            self.assertEqual(replay.revision, committed.revision)
            with self.assertRaises(RequestIdConflict):
                reopened.put("owner", "note", "request", 0, b"changed")

    def test_payload_and_identifier_bounds(self):
        with SqliteItemStore(self.path) as store:
            with self.assertRaises(StoreError):
                store.put("owner", "bad name", "request", 0, b"x")
            with self.assertRaises(StoreError):
                store.put("owner", "large", "request", 0, b"x" * (1024 * 1024 + 1))

    def test_shared_storage_vector_matches_sqlite_provider_observables(self):
        vector_path = Path(__file__).resolve().parents[1] / "docs/test-vectors/storage-provider-v1.json"
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        self.assertEqual(vector["vector_version"], 1)
        owner = vector["scope"]["owner"]
        item = vector["scope"]["item"]
        initial = vector["initial"]
        self.assertIs(vector["process_reopen_before_replay"], True)
        put = vector["put"]
        replay = vector["replay"]
        stale = vector["stale_put"]

        with SqliteItemStore(self.path) as store:
            self.assertEqual(store.head(owner, item), initial["head_revision"])
            with self.assertRaises(StoreError):
                store.get(owner, item)

            payload = bytes.fromhex(put["payload_hex"])
            first = store.put(
                owner, item, put["request_id"], put["expected_revision"], payload
            )
            self.assertEqual(put["outcome"], "committed")
            self.assertEqual(first.revision, put["revision"])
            self.assertEqual(first.digest, put["sha256"])
            self.assertEqual(hashlib.sha256(payload).hexdigest(), put["sha256"])
            self.assertEqual(store.head(owner, item), put["revision"])
            self.assertEqual(store.get(owner, item), (put["revision"], payload, put["sha256"]))

        # Replay and stale-CAS behavior must survive closing and reopening the
        # independent provider process boundary.
        with SqliteItemStore(self.path) as store:
            self.assertEqual(store.head(owner, item), put["revision"])
            self.assertEqual(store.get(owner, item), (put["revision"], payload, put["sha256"]))

            replayed = store.put(
                owner,
                item,
                replay["request_id"],
                replay["expected_revision"],
                bytes.fromhex(replay["payload_hex"]),
            )
            self.assertEqual(replay["outcome"], "committed")
            self.assertTrue(replayed.replayed)
            self.assertEqual(replayed.revision, replay["revision"])
            self.assertEqual(replayed.digest, replay["sha256"])
            self.assertEqual(replayed.revision, first.revision)

            stale_payload = bytes.fromhex(stale["payload_hex"])
            self.assertEqual(hashlib.sha256(stale_payload).hexdigest(), stale["sha256"])
            with self.assertRaises(Conflict) as conflict:
                store.put(
                    owner,
                    item,
                    stale["request_id"],
                    stale["expected_revision"],
                    stale_payload,
                )
            self.assertEqual(stale["outcome"], "conflict")
            self.assertEqual(conflict.exception.current_revision, stale["current_revision"])
            self.assertEqual(store.head(owner, item), stale["current_revision"])
            self.assertEqual(store.get(owner, item), (put["revision"], payload, put["sha256"]))

    def test_shared_request_id_conflict_vector_survives_reopen(self):
        vector_path = (
            Path(__file__).resolve().parents[1]
            / "docs/test-vectors/storage-request-id-conflict-v1.json"
        )
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        self.assertEqual(vector["vector_version"], 1)
        self.assertIs(vector["process_reopen_before_conflict"], True)
        owner = vector["scope"]["owner"]
        item = vector["scope"]["item"]
        committed = vector["commit"]
        changed = vector["changed_replay"]
        expected = vector["expected_state"]
        with SqliteItemStore(self.path) as store:
            first = store.put(
                owner,
                item,
                committed["request_id"],
                committed["expected_revision"],
                bytes.fromhex(committed["payload_hex"]),
            )
            self.assertEqual(first.revision, committed["revision"])
            self.assertEqual(first.digest, committed["sha256"])

        with SqliteItemStore(self.path) as reopened:
            with self.assertRaises(RequestIdConflict):
                reopened.put(
                    owner,
                    item,
                    changed["request_id"],
                    changed["expected_revision"],
                    bytes.fromhex(changed["payload_hex"]),
                )
            self.assertEqual(reopened.head(owner, item), expected["revision"])
            self.assertEqual(
                reopened.get(owner, item),
                (expected["revision"], bytes.fromhex(expected["payload_hex"]), expected["sha256"]),
            )
            original = reopened.put(
                owner,
                item,
                committed["request_id"],
                committed["expected_revision"],
                bytes.fromhex(committed["payload_hex"]),
            )
            self.assertTrue(original.replayed)
            self.assertEqual(original.revision, expected["revision"])

    def test_shared_file_entry_move_vector_matches_after_reopen(self):
        vector_path = (
            Path(__file__).resolve().parents[1]
            / "docs/test-vectors/file-entry-move-v1.json"
        )
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        self.assertEqual(vector["vector_version"], 1)
        with SqliteItemStore(self.path) as store:
            for seed in vector["seeds"]:
                owner, item = seed["owner"], seed["item"]
                store.put(
                    owner,
                    item,
                    f"move-seed-{owner}-{item}",
                    0,
                    bytes.fromhex(seed["payload_hex"]),
                )
                store.create_file_entry(owner, seed["path"], item)

            for operation in vector["operations"]:
                self.assertEqual(operation["kind"], "move")
                args = (
                    operation["owner"],
                    operation["from"],
                    operation["to"],
                    operation["replace"],
                )
                if operation["result"] == "conflict":
                    with self.assertRaises(EntryPathExists):
                        store.move_file_entry(*args)
                elif operation["result"] == "not_found":
                    with self.assertRaises(EntryNotFound):
                        store.move_file_entry(*args)
                else:
                    self.assertEqual(store.move_file_entry(*args).path, operation["to"])

        with SqliteItemStore(self.path) as reopened:
            for owner, key in (
                (vector["scope"]["owner"], "alice_entries"),
                (vector["scope"]["other_owner"], "bob_entries"),
            ):
                self.assertEqual(
                    [
                        {"path": entry.path, "item": entry.item}
                        for entry in reopened.file_entry_snapshot(owner)
                    ],
                    vector["expected"][key],
                )
            self.assertEqual(
                [
                    {
                        "kind": change.kind,
                        "old_path": change.old_path,
                        "path": change.path,
                        "item": change.item,
                        "replaced": change.replaced_entry_id is not None,
                    }
                    for change in reopened.file_entry_feed(vector["scope"]["owner"])
                ],
                vector["expected"]["alice_changes"],
            )


if __name__ == "__main__":
    unittest.main()
