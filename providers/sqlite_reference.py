"""Bounded SQLite item-store portability reference.

This module is an independent provider experiment, not the ozmad runtime
provider. SQLite owns item metadata and payload bytes in one transaction. The
adapter demonstrates CAS, immutable revisions, digest verification and
idempotent receipts across reopen; it does not claim power-loss qualification,
multi-host fencing, broker authorization, leases, or SDK integration.
"""

from __future__ import annotations

import hashlib
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

MAX_ITEM_BYTES = 1024 * 1024
MAX_STORE_BYTES = 64 * 1024 * 1024
MAX_ITEMS = 2048
MAX_REVISIONS = 8192
MAX_RECEIPTS = 4096
MAX_ID_BYTES = 128


class StoreError(Exception):
    """A bounded provider operation failed."""


class Conflict(StoreError):
    def __init__(self, current_revision: int):
        super().__init__(f"CAS conflict; current revision is {current_revision}")
        self.current_revision = current_revision


class RequestIdConflict(StoreError):
    pass


@dataclass(frozen=True)
class PutReceipt:
    request_id: str
    revision: int
    digest: str
    replayed: bool = False


def _identifier(value: str) -> str:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > MAX_ID_BYTES:
        raise StoreError("identifier must contain 1..128 UTF-8 bytes")
    if any(ord(c) < 0x21 or ord(c) > 0x7E for c in value):
        raise StoreError("identifier must use printable ASCII without spaces")
    return value


class SqliteItemStore:
    """One-process SQLite reference with an explicit logical size budget."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=2.0, isolation_level=None)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS revisions (
              revision INTEGER PRIMARY KEY AUTOINCREMENT,
              owner TEXT NOT NULL,
              item TEXT NOT NULL,
              digest TEXT NOT NULL,
              payload BLOB NOT NULL,
              created_ns INTEGER NOT NULL,
              UNIQUE(owner,item,revision)
            );
            CREATE TABLE IF NOT EXISTS heads (
              owner TEXT NOT NULL,
              item TEXT NOT NULL,
              revision INTEGER NOT NULL REFERENCES revisions(revision),
              PRIMARY KEY(owner,item)
            );
            CREATE TABLE IF NOT EXISTS receipts (
              owner TEXT NOT NULL,
              request_id TEXT NOT NULL,
              item TEXT NOT NULL,
              expected_revision INTEGER NOT NULL,
              digest TEXT NOT NULL,
              payload_bytes INTEGER NOT NULL,
              result_revision INTEGER NOT NULL,
              PRIMARY KEY(owner,request_id)
            );
            """
        )

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "SqliteItemStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def head(self, owner: str, item: str) -> int:
        owner, item = _identifier(owner), _identifier(item)
        row = self.db.execute(
            "SELECT revision FROM heads WHERE owner=? AND item=?", (owner, item)
        ).fetchone()
        return int(row[0]) if row else 0

    def get(self, owner: str, item: str, revision: int | None = None) -> tuple[int, bytes, str]:
        owner, item = _identifier(owner), _identifier(item)
        if revision is None:
            revision = self.head(owner, item)
        if revision <= 0:
            raise StoreError("item revision not found")
        row = self.db.execute(
            "SELECT payload,digest FROM revisions WHERE owner=? AND item=? AND revision=?",
            (owner, item, revision),
        ).fetchone()
        if row is None:
            raise StoreError("item revision not found")
        payload, digest = bytes(row[0]), str(row[1])
        if hashlib.sha256(payload).hexdigest() != digest:
            raise StoreError("stored payload digest mismatch")
        return revision, payload, digest

    def put(
        self, owner: str, item: str, request_id: str,
        expected_revision: int, payload: bytes,
    ) -> PutReceipt:
        owner, item, request_id = map(_identifier, (owner, item, request_id))
        payload = bytes(payload)
        if len(payload) > MAX_ITEM_BYTES:
            raise StoreError("item exceeds 1 MiB")
        if expected_revision < 0:
            raise StoreError("expected revision must be nonnegative")
        digest = hashlib.sha256(payload).hexdigest()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            old = self.db.execute(
                "SELECT item,expected_revision,digest,payload_bytes,result_revision "
                "FROM receipts WHERE owner=? AND request_id=?", (owner, request_id)
            ).fetchone()
            if old:
                if tuple(old[:4]) != (item, expected_revision, digest, len(payload)):
                    raise RequestIdConflict("request ID was already used for another operation")
                self.db.execute("COMMIT")
                return PutReceipt(request_id, int(old[4]), digest, True)

            row = self.db.execute(
                "SELECT h.revision FROM heads h WHERE h.owner=? AND h.item=?", (owner, item)
            ).fetchone()
            current = int(row[0]) if row else 0
            if current != expected_revision:
                raise Conflict(current)
            item_count = int(self.db.execute("SELECT count(*) FROM heads").fetchone()[0])
            revision_count = int(self.db.execute("SELECT count(*) FROM revisions").fetchone()[0])
            receipt_count = int(self.db.execute("SELECT count(*) FROM receipts").fetchone()[0])
            stored_bytes = int(self.db.execute("SELECT coalesce(sum(length(payload)),0) FROM revisions").fetchone()[0])
            if (row is None and item_count >= MAX_ITEMS) or revision_count >= MAX_REVISIONS or receipt_count >= MAX_RECEIPTS:
                raise StoreError("provider capacity exhausted")
            if stored_bytes + len(payload) > MAX_STORE_BYTES:
                raise StoreError("provider byte quota exceeded")

            revision = int(self.db.execute(
                "INSERT INTO revisions(owner,item,digest,payload,created_ns) VALUES(?,?,?,?,?)",
                (owner, item, digest, payload, time.time_ns()),
            ).lastrowid)
            self.db.execute(
                "INSERT INTO heads(owner,item,revision) VALUES(?,?,?) "
                "ON CONFLICT(owner,item) DO UPDATE SET revision=excluded.revision",
                (owner, item, revision),
            )
            self.db.execute(
                "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload_bytes,result_revision) "
                "VALUES(?,?,?,?,?,?,?)",
                (owner, request_id, item, expected_revision, digest, len(payload), revision),
            )
            self.db.execute("COMMIT")
            return PutReceipt(request_id, revision, digest)
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise
