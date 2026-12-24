# V2 local provider — synthetic data only

Use a trusted private directory on a local filesystem with SQLite locking and
durable sync. `Native::create` exclusively reserves a new file (0600 on Unix);
interrupted initialization may leave an unusable file. `open` requires the
original `mesh/tenant/vault` and unlock factor. `lock` drops this handle's vault
key. Reopen to unlock. `rewrap(new_passphrase)` requires an unlocked handle and
atomically replaces the wrapper if unchanged. It leaves other unlocked handles,
old snapshots and the underlying vault key intact.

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

Run `cargo test --test native` for synthetic restart, rewrap, writer race,
tampering and SQLite snapshot restore checks. Marker scans cover the database,
live WAL and snapshot. They cannot establish absence from memory or all storage.

**Before real use:** independently review the envelope format, dependencies,
KDF cost, nonce budgets and key custody. Implement key epoch rotation, recovery
and authenticated backup policy, rollback protection, purge, session revocation
and broker authorization. Drill power loss, failed sync, lost factors and restore
on target platforms. Review filesystem permissions and path races. Zeroizing
owned buffers cannot guarantee cleanup of library internals, swap or dumps;
memory locking and dump exclusion remain required. No production approval.
