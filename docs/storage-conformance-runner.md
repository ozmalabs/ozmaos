# Local storage conformance runner

Run `python3 scripts/run-storage-conformance.py` to execute local provider
conformance and recovery checks around the shared storage and private-settings
vectors, plus sequenced-log append behavior:

1. Validate the vector structure, initial state, CAS commit, exact replay,
   stale-write conflict, and payload digests.
2. Run the SQLite reference provider's exact shared-vector test.
3. Run the Rust `LocalItemStore` exact shared-vector test.
4. Verify the Rust SQLite lifetime writer lock rejects a second process and
   permits a fresh open after the first provider closes.
5. Verify Rust process reopen, pinned reads, and receipts.
6. Exercise the Rust interrupted-publication cut matrix and exact-retry
   behavior.
7. On Linux when `/dev/shm` and `/tmp` are different devices, exercise the
   local FS4 checkpoint target: same-device denial, monotonic snapshots,
   offline restore, stale/conflicting watermark rejection,
   interrupted-publication retry, tamper refusal before restore, and symlink
   destination/parent denial.
8. Run four FS5 HTTP-origin selectors against loopback fake origins for
   digest-addressed reads, 404/redirect/digest-mismatch behavior, declared and
   streamed body limits, deadline timeout, and invalid URI/address denial.
9. Run three FS3 metadata-index selectors for owner isolation and stale
   watermark reporting, query/source-bound cursors, and bounded multi-page
   rebuild.
10. Run six FS6 residency selectors for broker renewal authorization, renewal
   scope/TTL/expiry, cached-digest preflight, counter-exhaustion preflight,
   cross-caller reservations under eviction pressure, and scoped cache removal.
11. Run the Core file-backed private-settings provider vector through the
    shared `CoreSettingsHandler`, including reopen, exact replay, changed-body
    conflict, stale CAS, app/namespace isolation, and changed-instance denial.
12. Compare owner-scoped file-entry feed pages, cursor continuation after
    reopen, foreign-owner denial, and stale-cursor denial after a graph change
    across Core `LocalItemStore` and `SqliteItemStore` using
    `file-entry-feed-v1.json`.
13. Consume `sequenced-log-provider-v1.json` in the Core memory store. On
    Windows, the runner also executes the Windows memory and SQLite consumers;
    elsewhere those native provider selectors run in the Windows host test
    suite and are recorded as skipped by this runner.
14. Consume `ozmafs-byte-capacity-v1.json` in Core LocalItemStore, Core SQLite,
    the broker route, and Windows SQLite. The vector fills a test-only logical
    limit exactly, verifies a stale-CAS conflict adds only its receipt charge,
    then verifies a quota denial preserves revision state while retaining its
    payload-charged terminal receipt and replays it after provider reopen.
    A focused SQLite migration selector preserves outcome and receipt-byte
    accounting for rows created before explicit terminal outcome storage.
15. Consume `file-entry-change-capacity-v1.json` in Core LocalItemStore, Core
    SQLite, and Windows SQLite. The sequence first denies at the per-owner
    change cap with global headroom, then fills the global cap for another
    owner and denies with owner headroom. Each denial compares complete
    revision, head, entry, and change rows before and after, including after
    provider reopen.
16. Consume `file-entry-capacity-v1.json` in Core LocalItemStore, Core SQLite,
    and Windows SQLite. It fills the 3/5 owner/global row limits independently
    of 8/8 change-feed limits and checks unchanged full state at each denial
    and after reopen.
17. On Windows, exercise SQLite file-entry move/replacement and interruption:
    verify same-path no-op, replace=false conflict, owner isolation, stale
    cursor invalidation, feed/snapshot consistency, rollback after a pre-commit
    process exit, then successful replacement retry. Both selectors are
    runnable under Wine on non-Windows hosts.
18. The shared `file-entry-move-v1.json` vector is replayed against Core
    `LocalItemStore`, Core `SqliteItemStore`, the Python SQLite portability
    reference, and the Windows SQLite provider. It compares observable entries
    and change-feed events across conflict, missing-source, same-path,
    replacement, owner-isolation, and reopen cases. The Windows selector is
    in the native Windows branch of this runner and the full host test suite.

The runner rejects a successful test command if its output shows that the
selector matched zero tests. Pass `--report PATH` to write a JSON report with
commands, tool versions, fixture/source hashes, test counts, and limitations.
The checkpoint selectors are recorded as skipped when the separate `/dev/shm`
mount is unavailable or is on the same device as `/tmp`.

These checks establish local development conformance only. The SQLite provider
is a portability reference; the Rust tests and injected publication cuts do
not qualify physical power-loss durability. Provider discovery, production
topology, device loss, distributed fencing, broker authorization, and
cross-provider semantic equivalence remain outside this runner. The checkpoint
target remains a separate mount on the same host, not an independent physical
failure domain; its private journal is unauthenticated. Remote origin
authorization and HTTPS certificate-chain validation are separate claims: the
adapter uses platform trust/hostname validation but has no application-origin
pin or credentials. The loopback suite does not test public CA operation,
production DNS, proxies, certificate rotation, or object-store integration.
Retries, cancellation, remote receipts, Git/LFS/submodule recovery, and
production backup-watermark policy remain outside scope. Rust's terminal
conflict receipt and SQLite's lack of one are intentional response differences;
the shared vector compares the common observable head and bytes.
The FS3 index checks use a local in-memory projection over `LocalItemStore`;
they do not establish broker authorization, independent leakage resistance,
persistent index behavior, or cross-provider equivalence.

The OzmaFS logical quota charges committed revision payload bytes plus the
payload lengths recorded by retained Put receipts. A successful Put therefore
charges its payload twice; a conflict or quota receipt charges it once; exact
replay is free. The Windows provider also applies a separate 64 MiB physical
database/page guard with reserve. Legacy Core LocalItemStore receipts without
the new payload-length field retain compatibility as zero-charge records, so
their historical payload usage is undercounted until those receipts are
removed. The shared small-limit vector tests logical accounting independently
of the physical Windows database guard. Windows execution through Wine is
development-only; native Windows execution remains required for native host
evidence.

The shared `file-entry-snapshot-v1.json` vector is also consumed by focused
tests for Core `LocalItemStore`, Core `SqliteItemStore`, and the Windows host's
`SqliteFileEntryReadProvider`. Those selectors are not run by this storage
runner. Invoke the Windows provider selector under Wine with:

```sh
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine cargo test -p ozmaos-windows-host --target x86_64-pc-windows-gnu --lib file_entry_snapshot_matches_shared_vector_after_reopen -- --nocapture
```

Wine results are simulated development evidence, not native Windows or SCM
evidence.

The Windows SQLite settings provider consumes
`private-settings-provider-v1.json` in a focused Windows-host unit test through
its authorized settings dispatch seam. The Core file-backed selector uses the
shared `CoreSettingsHandler`. Native signed-SCM coverage exercises the same
receipt replay/conflict behavior in `windows_service_scm_lifecycle`; the SCM
runner and report validator are separate from this local provider runner.
Neither provider tests nor SCM process-restart evidence qualify physical
power-loss durability or close the WAL/SHM sidecar path race.

The Windows `SqliteFileEntryReadProvider` also consumes
`storage-provider-v1.json` in
`windows_item_store_matches_shared_storage_vector_across_reopen`. The focused
selector checks commit, digest and bytes, exact replay after provider reopen,
stale-CAS conflict, and unchanged head contents after a second reopen. Its
terminal conflict receipt is provider-specific; the shared vector compares the
common state outcome. Run under Wine with:

```sh
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine cargo test -p ozmaos-windows-host --target x86_64-pc-windows-gnu --lib windows_item_store_matches_shared_storage_vector_across_reopen -- --nocapture
```

This is local development evidence, not native Windows SCM or power-loss
evidence. Hosted run `49172732801` passed the native Windows host-boundary
suite containing this selector on Windows Server 2025 Datacenter build
26100; its SCM report also passed validation with SHA-256
`4f40fd58426fec6bd14e746612e76d8d34b63e6ee334ab02559b1044b27ed166` and
qualification `none`. The full provider matrix and WAL/SHM path race remain
open.

The shared `file-entry-feed-v1.json` vector is consumed by Core
`LocalItemStore`/`SqliteItemStore` through this runner and by the Windows
`SqliteFileEntryReadProvider` test
`file_entry_feed_matches_shared_vector_after_reopen`. The native Windows
host-boundary suite runs that provider test as part of its full test binary.
For a local Wine run, use:

```sh
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine cargo test -p ozmaos-windows-host --target x86_64-pc-windows-gnu --lib file_entry_feed_matches_shared_vector_after_reopen -- --nocapture
```

The vector compares owner-local sequences and observable change fields while
excluding provider-local entry IDs. It does not exercise the signed SCM route,
write interruption, WAL/SHM path replacement, power loss, or the full provider
matrix; qualification remains `none`.

The `file-entry-change-capacity-v1.json` vector uses 3 per-owner and 5 global
changes to prove each capacity independently. Core LocalItemStore and SQLite
selectors run on this host; the Windows GNU selector also runs under Wine,
which is development-only. Hosted Windows run 49323206737 records the native
change-feed capacity selector passing in a host suite with 212 passed and 5
ignored tests and 4 passed SCM lifecycle cases. This adds native development
evidence for the change-feed selector; qualification remains `none`. These
selectors do not exercise the signed SCM route, interrupted writes, physical
durability, full provider equivalence, or qualification.

Hosted Windows run 49323206737 records the native change-feed capacity
selector passing in a host suite with 212 passed and 5 ignored tests and 4
passed SCM lifecycle cases. This adds native development evidence for the
change-feed selector; qualification remains `none`.

The `file-entry-capacity-v1.json` vector also sets the row caps to 3 entries
per owner and 5 globally, with both change-feed caps set to 8. It independently
proves owner-row denial while global row capacity remains and global-row
denial while the affected owner has room. Core LocalItemStore, Core SQLite,
and Windows SQLite compare complete provider state at each denial and after
reopen. Windows native execution remains pending; Wine is development-only.

The `sequenced-log-provider-v1.json` vector compares append/head, commit,
latest exact replay, stale/future/mismatched conflicts, and unchanged records
after denial across Core memory and Windows memory/SQLite. Durable providers
must replay the latest receipt after reopen; the Windows memory backend instead
proves its declared empty state after recreation. The Windows native host test
suite executes both Windows selectors. These provider tests do not change
legacy append operation 20, introduce receipt expiry, or qualify physical
power-loss durability.
