# V2.1 local provider — synthetic data only

### Offline key rotation

`Native::rotate_keys(new_passphrase)` creates a new vault key and fresh data
keys for **every** retained version, including history and tombstones, in one
SQLite write transaction. It preserves logical revisions and returns a row
count. It uses the existing envelope format. Each iteration reads one record
and advances by primary key; journal space and elapsed time grow with history.
The integration test damages a later record, checks rollback of earlier changes,
then verifies all four encrypted versions change on success, the old factor and
other handles are refused, and a deleted item stays retired after reopening.

Stop clients and maintenance, verify a complete trusted source and coordinate
all backups and replicas separately. An uncertain commit locks the handle;
require independent reconciliation before proceeding. This does not rotate
upstream account credentials, erase old media, detect missing trailing rows,
provide a monotonic epoch or retire copies made before rotation.

### Opening and rewrapping

Use a trusted private directory on a local filesystem with SQLite locking and
durable sync. `Native::create` exclusively reserves a new file (0600 on Unix);
interrupted initialization may leave an unusable file. `open` requires the
original `mesh/tenant/vault` and unlock factor. `lock` drops this handle's vault
key. Reopen to unlock. `rewrap(new_passphrase)` requires an unlocked handle and
atomically replaces the salt and wrapper if both are unchanged. `open` rechecks
both after derivation. Other handles return `Locked` on a stale header for
revision, get, put, delete and rewrap. Reads check within the same SQLite
snapshot as the value; a read already in progress may finish against the old
snapshot. Writes check under the writer lock. Ordinary writes keep other
handles valid and stale expected revisions return `Conflict`.

This is cooperative refusal. Rewrap does not erase another handle's memory,
rotate the underlying vault key, invalidate copied snapshots or detect replay
of a matching header. Explicitly lock or drop stale handles.

On Unix, use a physical path without `..` or symlink components. The immediate
parent directory and database must belong to the effective UID and grant no
group or other permissions (use 0700 and 0600 respectively). Existing database,
`-journal`, `-wal` and `-shm` files must be regular, single-link files with
those owner restrictions. Creation refuses leftover sidecars. Secure snapshot
permissions before opening. Operations recheck permissions and database device
and inode. These path-based checks cannot prevent concurrent substitution;
trust the ancestor directories, local filesystem, ACL policy and same-UID
processes. Non-Unix platforms lack these additional checks.

Argon2id v19 (64 MiB, three passes, one lane, random 16-byte salt) derives a
256-bit key to wrap a random vault key. The vault key wraps a fresh random
256-bit data key per revision. RustCrypto AES-256-GCM uses OS-random 96-bit
nonces and 128-bit tags. Associated data binds format, fixed epoch 1, namespace
and purpose; version envelopes also bind kind, reference and revision. Validated
identifiers exclude the field delimiter. SQLite sees references, revisions,
sizes, access patterns and encrypted blobs. Keep identifiers opaque.

Writes use `BEGIN IMMEDIATE`, authenticate the latest version, check the expected
revision and append under the same transaction with `synchronous=FULL`. Recheck
state after `OutcomeUnknown`. Only current values are served. An authenticated
empty value permanently retires the reference through this API. Prior versions
remain encrypted and recoverable with keys. Row removal or snapshot rollback
can expose earlier state; there is no external trusted checkpoint.

## Synthetic evidence

Linux verification commands (from `mesh-vault`):

```sh
export CARGO_TARGET_DIR=/tmp/opencode/ozv-native
cargo test --test native --test broker --test local
cargo clippy --lib --test native -- -D warnings
rustfmt --edition 2021 --check src/native.rs tests/native.rs
```

Linux results: 6 native, 4 broker and 1 local test passed, with zero failures
or ignored tests. Clippy and rustfmt both exited successfully.

The six native tests cover restart, scope, lock and tombstones; two writers
competing for revision 2 (one success, one conflict); tampering and snapshot
restore; stale operations after rewrap and salt-only modification; Unix mode,
link and database replacement rejection; and crash recovery. The path test
uses the current UID; it does not exercise a different account.

The Unix `crash_and_reopen` test launches the test executable as a child. It
commits creation, a value, rewrap and revision 2 through Native. A separate
SQLite connection overwrites the latest payload and wrapper in an uncommitted
transaction and flushes dirty pages. The child sends itself SIGKILL. The parent
checks the termination signal and a rollback journal larger than 512 bytes,
reopens with the new factor, checks the committed revision 2 bytes, writes
revision 3 and verifies the old factor fails. This exercises process death with
a pending SQLite transaction. It does not simulate power loss, storage faults,
or interruption inside a Native commit. Marker scans cover the database, live
WAL and snapshot. They cannot establish absence from memory or all storage.

**Before real use:** independently review the envelope format, dependencies,
KDF cost, nonce budgets and key custody. Implement key epoch rotation, recovery
and authenticated backup policy, rollback protection, purge, session revocation
and broker authorization. Drill power loss, failed sync, lost factors and restore
on target platforms. Review filesystem permissions and path races. Zeroizing
owned buffers cannot guarantee cleanup of library internals, swap or dumps;
memory locking and dump exclusion remain required. No production approval.
