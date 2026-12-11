# FS8 SQLite item-store portability reference

`providers/sqlite_reference.py` is a small independent Python reference for
the item-store contracts. It uses the Python standard library SQLite binding
and keeps immutable payload revisions, item heads, and idempotency receipts in
SQLite transactions. It demonstrates the same basic owner/item/revision shape
as the local Rust provider and can be used as an independent implementation
for contract experiments.

Run its focused checks with:

```sh
python3 -m unittest discover -s providers -p 'test_sqlite_reference.py' -v
```

The adapter enforces 1 MiB items, a 64 MiB cumulative payload quota, 2,048
items, 8,192 revisions, 4,096 receipts, and 128-byte printable ASCII IDs. It
uses `BEGIN IMMEDIATE` to serialize writers and an atomic transaction for a
revision, head update, and receipt. It can be reopened and replays committed
requests. CAS failures and rejected capacity operations are returned directly
and are not recorded as terminal receipts in this initial reference.

The shared `storage-provider-v1.json` vector is consumed by both the Rust
local provider and this SQLite implementation. The vector now requires a real
close/reopen between the first commit and exact retry/stale-write checks; both
consumers then compare the reopened head and payload digest. This is
cross-implementation observable parity for this one bounded scenario. The
local Rust provider retains the stale conflict receipt while the Python SQLite
reference returns the conflict without storing a receipt, as allowed by this
vector. Closing and
reopening a handle validates behavior in these tests; it is not a process-crash
or power-loss qualification result.

The Python module is a portability scaffold, not an `ozmad` runtime backend. It has no
broker/session authorization, lease API, content-addressed external blob
store, graph/edge API, SDK provider, cross-provider translation report, or
second-provider conformance suite. SQLite's WAL and `synchronous=FULL` settings
are configuration choices; these tests do not establish process-crash,
power-loss, filesystem, or hardware durability guarantees. Multi-process
SQLite transaction serialization is exercised only by the database engine's
primitive and is not a distributed fencing claim.

The Rust runtime now has an optional `sqlite-provider` feature in
`core/ozmad/src/sqlite_item_store.rs`. It exposes bounded get/put, stable
owner-scoped snapshots, committed feeds, and metadata-only prefix index pages;
focused checks compare those operations with `LocalItemStore`, including exact
retry, stale-CAS, paging, owner sequence isolation, and reopen behavior. The
same `storage-provider-v1.json` vector now also runs directly against
`SqliteItemStore`: commit, close/reopen, exact receipt replay, stale-CAS
conflict receipt, and unchanged head/payload are checked by the shared storage
conformance runner. This provides a three-way observable check across the
Python SQLite experiment, Rust local provider, and Rust SQLite runtime provider;
it does not make their unsupported operations or error surfaces interchangeable.
The
prefix index filters authoritative item heads in SQL and returns only revision,
digest, and byte-length metadata. A trusted `RuntimeOzmaFs` composition can
select it for `OzmaFsGet`, `OzmaFsPut`, `OzmaFsSnapshot`,
`OzmaFsCommittedFeed`, and `OzmaFsIndexQuery`; the feature-off build retains the
local provider.
Selection is never request-controlled, and owner scope continues to come from
authenticated session policy. Snapshot cursors bind the owner, owner-local
commit sequence, and last item; the immutable revision log lets later pages
read the original snapshot after new commits. Feed sequence numbers count only
the selected owner's commits, so activity by another owner does not expose
global revision gaps. Index cursors bind owner, prefix, and the current
owner-local watermark; a later owner commit makes a broker continuation stale
and requires a new query. With a separately composed `SqliteOpenLeaseManager`,
the broker also exposes open, pinned/following read, observation, renewal, and
release routes. The manager binds opaque tokens to the authenticated app
instance, owner, and one opened database incarnation. Observation receipts are
in-memory exact-retry records; session revocation removes that app instance's
leases before its authority is dropped. Reopening the manager or database
invalidates prior tokens. Without the manager attachment, SQLite lease routes
fail closed. SQLite still lacks residency, collaboration, and graph/edge APIs,
so those routes fail closed when SQLite is selected. This is an integration scaffold, not
complete FS8 provider interchange. Neither implementation establishes
graph/Parquet portability or a durability qualification result.

The Rust adapter accepts only a database under an existing directory owned by
the effective user with mode `0700`. It creates a new database as `0600`, or
rejects an existing database unless it is a singly linked, owned regular file
with mode `0600`. It rejects symlinked database and direct parent paths, opens
SQLite with `SQLITE_OPEN_NOFOLLOW`, and checks existing `-wal`/`-shm` files for
private ownership and regular-file type. The private directory contains SQLite
sidecars even if their mode handling differs. Callers must provision this
directory before opening the provider.

`SqliteItemStore` is one connection handle. The provider now retains a private
nonblocking flock sidecar for its lifetime. A subprocess test opens the same
database while the first handle is active and verifies fail-closed contention,
then verifies a new process can open after the first handle closes. This tests
cooperating local provider processes only; it does not authorize noncooperating
writers or establish distributed fencing. A separate subprocess test commits a
put receipt and terminates with `_exit` before
returning the reply; the parent reopens the database, verifies the complete
head and original receipt, and exact-retries without a second mutation. This
covers process termination after a completed SQLite commit on the tested local
filesystem. It does not interrupt SQLite during its commit or simulate partial
syscalls, storage failure, power loss, or hardware durability. WAL and
`synchronous=FULL` remain configuration settings, not qualification.
