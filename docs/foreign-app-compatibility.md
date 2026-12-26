# Snap, Flatpak and AppImage on OzmaOS

## Available: offline inventory

Use the SDK's `spec/prose/ozmapack-compat.md` capture commands first.
Supply the expected generation from that capture independently of the pack.
Install PyYAML for Snap. With the updated SDK adjacent:

```sh
PYTHONPATH=../ozma-sdk/python python3 scripts/review-compat-pack.py snap snap.pack GENERATION
PYTHONPATH=../ozma-sdk/python python3 scripts/review-compat-pack.py flatpak flatpak.pack GENERATION
PYTHONPATH=../ozma-sdk/python python3 -m unittest scripts/test_review_compat_pack.py
```

The tool recomputes inventory and flags selected declarations for review.
Every report has `launch=false` and empty grants. Missing flags never imply
safety. There is no archive extraction, installation, author authentication,
dependency resolver or application launcher here.

## Host-pinned AppImage inventory

Provide a trusted digest and target architecture independently of the input.
Use the same isolated worker as the SDK with `unsquashfs` on PATH.

```sh
export PYTHONPATH=../ozma-sdk/python
python3 scripts/import-appimage.py Viewer.AppImage viewer.pack --sha256 "$APPROVED_DIGEST" --architecture x86_64
python3 scripts/review-compat-pack.py appimage viewer.pack "$GENERATION"
```

Use the generation printed by the first command. The original Type 2 image
is preserved. The review reports embedded runtime, missing sandbox contract,
unverified publisher and any unresolved `AppRun` link. `launch=false` and
empty grants apply to every image. Disable automatic desktop registration
and embedded updaters. Type 1 is unsupported.

## Persistent development installations

Use a private, locally owned catalog directory under a trusted parent on a
local Linux filesystem. Run as a non-root user. Build the Rust example below
before launch. Supply generation and digest pins from trusted host policy.

```sh
export PYTHONPATH=../ozma-sdk/python
python3 scripts/appimage_catalog.py "$CATALOG" install viewer.pack "$GEN1" "$SHA1"
python3 scripts/appimage_catalog.py "$CATALOG" list
python3 scripts/appimage_catalog.py "$CATALOG" update "$ID" 1 newer.pack "$GEN2" "$SHA2"
python3 scripts/appimage_catalog.py "$CATALOG" run "$ID" 2 "$OZMA_KERNEL" "$OZMA_BUSYBOX" --approve-dev-guest
python3 scripts/appimage_catalog.py "$CATALOG" rollback "$ID" 2 "$GEN1" "$SHA1"
```

Use the random installation `id` returned by install. The selector checks
the expected revision and revalidates the pack before switching. Rollback
requires explicit approval of the prior pair and advances the revision to 3.
`appimage-install:<id>` stays stable while the registered VM digest changes.
This is local identity only. Approval, revocation and source continuity are
operator responsibilities. Catalog copies are standalone and retained on
disk until explicitly collected. Rebuild the Rust example below before
using this catalog, including for document recovery tests.

### Uninstall, retain data and reinstall

Keep an approved source pack outside the catalog before uninstalling. By
default, uninstall removes the executable selection and retains the installation
ID, settings, document history, encryption keys, quotas, backup policy and
retained backups. A retained installation cannot run. Package collection may
reclaim its current and rollback copies once no active installation needs them.

```sh
python3 scripts/appimage_catalog.py "$CATALOG" uninstall "$ID" "$INSTALL_REVISION"
python3 scripts/appimage_catalog.py "$CATALOG" retained
python3 scripts/appimage_catalog.py "$CATALOG" reinstall "$ID" "$RETAINED_REVISION" "$PACK" "$GENERATION" "$DIGEST"
```

Use the revision, generation and digest from `retained`. Reinstall verifies
the supplied pack against the last approved pair, reattaches the original data
and starts with no executable rollback slot. Both transitions advance the
installation revision. Document revisions are independent. To switch to another
generation, reinstall the last approved pack first and then use `update`.

### Permanently remove installation data

Choose **one** destructive command according to the installation state:

```sh
# Active installation:
python3 scripts/appimage_catalog.py "$CATALOG" uninstall "$ID" "$INSTALL_REVISION" --delete-data
# Previously retained installation:
python3 scripts/appimage_catalog.py "$CATALOG" purge "$ID" "$RETAINED_REVISION"
```

These commands remove private catalog rows, including pins, backups and wrapped
document keys. They commit the deletion and a cleanup queue before removing
tracked store directories. After interruption run
`python3 scripts/appimage_catalog.py "$CATALOG" collect-removed`. A changed
directory identity or symlink stops cleanup for inspection. Cleanup never scans
for arbitrary untracked directories. Use package collection separately.
The shared catalog key, offline copies, temporary files and filesystem snapshots
are outside this operation. This is logical deletion without secure erasure.

### Reclaim obsolete package copies

```sh
python3 scripts/appimage_catalog.py "$CATALOG" collect-packages
python3 scripts/appimage_catalog.py "$CATALOG" collect-packages --apply
```

The first command previews eligible generations and sums their file lengths
in `eligible_bytes`. `--apply` recomputes the
list under the catalog write lock and refuses while any guest is held. All
installations' current and previous generations are protected. Only copies
recorded when this version of the catalog created them are eligible. Older
copies and unmanaged files are left alone. Changed identity, extra hard links
or a digest mismatch cause a skip. Deletion is permanent and may be partial
after interruption; rerun the preview before retrying. This assumes a trusted
local account. Document history, settings and backup retention are unaffected.

### Live home mount (opt-in)

Use a guest kernel with built-in FUSE and a BusyBox with `stty` and `usleep`.
From the OzmaOS checkout, with the Rust x86-64 musl target installed:

```sh
cargo build --locked --release -p ozmad --example appimage-guest
cargo build --locked --release --manifest-path sdk/appimage-fuse/Cargo.toml --target x86_64-unknown-linux-musl
python3 scripts/appimage_catalog.py "$CATALOG" run "$ID" "$INSTALL_REVISION" \
  "$OZMA_KERNEL" "$OZMA_BUSYBOX" --approve-dev-guest --live-mount
```

The guest mounts a private FUSE filesystem at `$HOME` before starting AppRun.
Mount failure stops the launch. The only writable files are `ozma-state`
(4 KiB) and the `Documents` tree (64 KiB by default). Up to 32 files and directories
combined may reside under `Documents`. Each relative path can contain eight
components and at most 120 ASCII bytes including separators and the trailing
slash stored for directories. Each component follows the filename rules below.
Use `/tmp` for scratch space. A snapshot containing directories requires
`--live-mount`. Rebuild both Rust binaries before using nested paths.

`mkdir` and `rmdir` preserve empty directories and reject removal of nonempty
ones. Files and directories can move between parents inside `Documents`.
Renaming a directory updates its whole subtree in one revision. Restoring or
compacting a snapshot preserves that structure. Symlinks remain unsupported.

Create, write, truncate, rename within Documents and unlink use ordinary file
operations. Rebuild the guest helper and update the launcher together: the
live channel now carries numbered operations. Create, rename and delete send
names only. Writes send the resulting length, offset and one changed byte
range; extensions are zero-filled. The host starts from the same staged view
as the guest, rejects unexpected sequence numbers and validates the resulting
quotas. It reconstructs the snapshot, records a pending request, publishes changed documents to
OzmaFS and commits the selection and settings together before replying. The
guest serves reads from the acknowledged view. A failed application retains
acknowledged changes. Truncating and then writing can publish an intermediate
empty file; for replacement, write a temporary document and rename it. A lost
reply leaves the outcome uncertain and disables further mutations. Check
history after stop recovery. Restoring documents leaves settings alone.

When an open file is unlinked or replaced by rename, existing descriptors
continue to read and modify the old inode. New opens see the current path.
The old inode reports zero links. Its bytes and entry count against the guest
quota until FUSE releases the last open handle. Subsequent writes to that
inode stay in guest memory and disappear on final release or guest shutdown.
Earlier committed versions remain subject to the history retention policy.

The live mount stores owner permissions and modification times in the same
revision as the document tree. Creation and content changes record guest time;
`chmod` and explicit modification times also persist. Directory times reflect
creation or explicit changes; child operations do not update the parent time.
Times use nonnegative Unix nanoseconds up to the signed 64-bit limit.
Only owner bits survive, ownership stays at UID/GID 65534, and the mount
remains `noexec`. Access and status-change times are not persisted. Legacy
entries default to mode 0600 (0700 for directories) and the Unix epoch.
Rebuild both binaries and update the launcher together. Snapshots with
metadata require `--live-mount`, including flat collections. Older bridges
cannot decode these revisions.

This development mount has one guest and no external refresh.
Large or frequent writes can exhaust the watchdog or retained
history. The host also stores compact changes when they save space, as described below.
The default snapshot mode described below remains available without
FUSE.

### Sharing between installations

An operator can grant a recipient access to one regular file under the
owner's `Documents` tree. Use the installation IDs and revisions from `list`:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" grant "$OWNER" "$OWNER_REV" "$RECIPIENT" "$RECIPIENT_REV" notes/readme --expires "$UNIX_SECONDS"
python3 scripts/appimage_catalog.py "$CATALOG" shares "$RECIPIENT" "$RECIPIENT_REV"
python3 scripts/appimage_catalog.py "$CATALOG" shares "$OWNER" "$OWNER_REV" --outgoing
python3 scripts/appimage_catalog.py "$CATALOG" revoke "$OWNER" "$OWNER_REV" "$GRANT_ID"
```

Omit `--expires` for no time limit. Expiry uses the host wall clock. At each
`--live-mount` launch the broker copies the owner's currently selected bytes
to `/Shared/<grant_id>` in the guest. By default files are root-owned, mode 0444, under
a mode 0555 directory. No owner directory is mounted. The default snapshot
runner does not deliver shares. A missing file is omitted. The grant follows
the path, including later replacements and restored versions; revoke it before
reusing the name for sensitive data. The grant table stores a path hash,
which can reveal predictable names, and plaintext relationship metadata.

The host checks the grants again before reserving a guest. Changes during
staging invalidate the launch. Revocation and expiration affect future launches;
they cannot recall bytes already staged for a reserved guest or copies saved
by the recipient. Updating, rolling back or uninstalling either installation
removes its grants, including when retaining data for reinstall.

Each recipient may have eight grants totaling 256 KiB. `usage` reports
`incoming_grants`, `shared_bytes` and `shared_limit_bytes` separately from
private storage. If later changes exceed the budget, the live launch fails;
use `shares` and `revoke` to reduce it. Copies made inside the recipient's
private Documents tree count against its own quota.

### Explicit shared writes

Rebuild the release `appimage-guest` bridge to enable the third serial port.
The operator must opt in for each path. To change an existing read-only grant,
revoke it first and issue a new grant:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" grant "$OWNER" "$OWNER_REV" "$RECIPIENT" "$RECIPIENT_REV" notes/readme --writable
```

The recipient gets a mode 0600 working copy. In a live guest, edit the file
in place and publish it explicitly, one request at a time:

```sh
printf 'edited' > "/Shared/$GRANT_ID"
/bin/ozma-share-save "$GRANT_ID" || exit 43
```

The helper submits all bytes of that file. A successful return confirms an
owner-side commit. Guest exit discards unpublished edits. The directory stays
read-only, so rename, unlink and adding files are unavailable. Grant only
ordinary files suitable for full replacement, never live database files or
their sidecars. The grant authorizes replacement independently of the owner's
guest mode bits. The broker preserves permissions and unrelated files.

Each save checks the running recipient token, grant, expiration, file version
and capacity. Each grant has its own `file_version`. Changes to the path's
contents or stored metadata advance it, including deletion and restoration.
Returning to earlier bytes does not revive an old version. Edits to unrelated
files leave it unchanged. Revocation blocks new writes and refreshes. An
authorized request already recorded durably can finish during recovery.
If acknowledgement is missing, inspect owner history before
retrying in a fresh launch. Multiple recipient guests may edit the same file
when the catalog budget permits. The first committed edit advances its version;
a stale writer must refresh and reconcile. While the owner's guest is running,
external changes are refused to avoid overwriting its private working tree.
Refresh still reads committed data. Automatic merge is unsupported.

### Refresh a working copy and inspect sharing activity

A rejected save leaves the working copy available. Preserve any unsaved work
before refreshing: this command **overwrites the local working copy** with
the latest authorized contents. It requires a writable grant and BusyBox
`xxd`, `mktemp` and `stat` in the guest. Run helpers serially.

```sh
/bin/ozma-share-refresh "$GRANT_ID" || exit 44
```

After the guest confirms receipt, the broker accepts the refreshed version
as the base for subsequent saves. Review and reapply desired edits before
saving. A further owner change can cause another conflict.

On the host, inspect recent activity involving either installation:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" share-log "$ID" "$INSTALL_REVISION"
```

The catalog retains up to 512 events across installations, newest first.
Events cover grants, revocations, observed expiration, lifecycle invalidation,
authorized refresh requests and committed shared changes. They include IDs,
time and file version, without paths or payloads. A refresh request does not
prove delivery. This local activity log omits denials and is not tamper-proof.
Deleting an installation's data removes its events for both parties.

### Document quotas and usage

Rebuild both Rust binaries and update the launcher together. The live mount
accepts a per-installation document quota of 16–256 KiB in whole KiB. Use
the `epoch` from `usage` to set a new limit, for example 128 KiB:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" usage "$ID" "$INSTALL_REVISION"
python3 scripts/appimage_catalog.py "$CATALOG" set-quota "$ID" "$INSTALL_REVISION" "$EPOCH" 128
```

The quota follows the installation across executable changes. A running guest,
stale epoch or limit below the selected tree's size prevents a change. Older
revisions remain available in history. Raise the limit before restoring a tree
or a backup that would exceed it. The default snapshot runner keeps its own
16 KiB limit. Settings and the 32-entry ceiling are independent of this policy.

`used_bytes` and `available_bytes` refer to the selected document contents.
Guest `statfs` reports 512-byte blocks and accounts for open unlinked files
until final release. `store_blob_bytes` sums file lengths in the active OzmaFS
blob directory, including checkpoints, deltas and encryption overhead.
`backup_storage_bytes` sums retained backup payloads in SQLite. Neither sum
includes filesystem allocation overhead or SQLite metadata. This quota does
not reserve host space or cap historical storage. Large writes can still hit
the guest watchdog or exhaust the store before the next compaction.

### SQLite rollback journal experiment

The live mount uses Linux's local POSIX byte-range locks within one guest.
File flush, file sync and directory sync report an I/O error after channel
failure. Linked changes already wait for the broker's commit acknowledgement;
these operations do not add a host power-loss guarantee.

In QEMU, SQLite 3.50.2 with 512-byte pages, `journal_mode=DELETE` and
`synchronous=FULL` rejected a second process's `BEGIN IMMEDIATE` with
`SQLITE_BUSY`. After a cache flush and abrupt application exit, the stored
database contained the uncommitted value and its journal held the old row.
Opening it in a new guest recovered the committed row, removed the journal
and allowed a new transaction. Both guest and host ran `integrity_check`.

To reproduce, build both Rust binaries above. Set `APPIMAGE_TEST_RUNTIME`,
`OZMA_KERNEL`, `OZMA_BUSYBOX` and the SDK Python path as for the guest tests.
Supply a trusted SQLite amalgamation with `sqlite3.h` beside `sqlite3.c`, a
static C toolchain, and Python with `sqlite3.Connection.deserialize`:

```sh
SQLITE_AMALGAMATION=/path/to/sqlite3.c PYTHONPATH="scripts:$PYTHONPATH" \
  python3 -m unittest -v test_qemu_appimage_dev.Guest.test_sqlite_rollback_journal
```

The test skips without the amalgamation. The database and journal share the
configured document quota. History records individual file changes, including intermediate
transaction states. Arbitrary history revisions are not database backups.
Multi-guest locking, host crashes and power loss remain unqualified.

### Exclusive WAL and application-created SQLite backups

The live mount also supports a tested single-connection profile with SQLite
3.50.2, 512-byte pages, `synchronous=FULL` and `locking_mode=EXCLUSIVE` set
**before** `journal_mode=WAL` on every open. This avoids a shared-memory
WAL index. Concurrent WAL clients and normal shared-memory WAL are untested.
The fixture disables auto-checkpointing to exercise restart with a live WAL;
applications must budget for WAL growth within the configured document quota.

For a cooperative guest, include `sdk/appimage-sqlite-backup.h` and call
`ozma_sqlite_backup(db)` from `$HOME/Documents` between transactions. It
copies the main database with the SQLite backup API, switches the destination
to DELETE journaling, checks integrity, closes it and renames `backup-stage`
to `backup.db`. Reserve both names and their SQLite sidecars exclusively for
the helper. Allow space for the source, WAL, previous copy, staging file and
journals. A leftover stage blocks retries. Inspect it and its sidecars with
all connections closed before manually clearing them. After an uncertain
rename, check the published copy before retrying.

### Discover and restore SQLite backups

By default, the catalog keeps the latest eight new helper publications as
copies per installation independently of document retention. These catalog
copies in `catalog.sqlite` can outlive deletion of the original file and its
document history. Existing history is not scanned. The application may call
the helper directly or the operator may enable a backup after successful exit.

```sh
python3 scripts/appimage_catalog.py "$CATALOG" backups "$ID" "$INSTALL_REVISION"
python3 scripts/appimage_catalog.py "$CATALOG" restore-backup "$ID" "$INSTALL_REVISION" "$VERSION" "$POINT"
```

Use `version` and an entry's `point` from `backups`. The point identifies
the original publication revision even after compaction. The catalog detects
the stage-to-final rename, checks SQLite header fields and records a digest.
The cooperative helper performs the integrity check. The host treats guest
contents as opaque bytes; a matching filename and header cannot authenticate
the publisher or prove database consistency.

`restore-backup` verifies the digest and replaces **only `backup.db`** in
the selected document tree, preserving existing metadata. It rejects a held
installation, stale version, staging or sidecar conflicts and quota overflow.
It journals the request before the OzmaFS write; the next catalog open retries
an interrupted publication. An unresolved storage error can block catalog
access until repaired. Use a separate copy of `backup.db` for application
recovery. The live database and its WAL remain untouched. Never use
`backup-stage` for recovery.

### Optional catalog payload encryption

This protects **settings, retained backup payloads and pending save/restore
payloads in SQLite**. The rest of the catalog, including identifiers, digests,
sizes and policy, remains readable. OzmaFS documents and their history,
including `backup.db` and the original database, remain plaintext unless
document encryption is enabled separately below. Temporary
guest images, serial logs and stop receipts can also contain plaintext. Use
encrypted volumes for the catalog and temporary storage if required. This
feature assumes a trusted local account and does not prevent catalog rollback.

Install Python `cryptography` (tested with 50.0.2). Back up the catalog and
OzmaFS stores, stop guests, and use only the updated catalog writer. Set the
key directory for every invocation, outside the catalog:

```sh
export OZMA_CATALOG_KEYS="$HOME/.local/share/ozma-catalog-keys"
mkdir -p -m 700 "$OZMA_CATALOG_KEYS"
python3 scripts/appimage_catalog.py "$CATALOG" encrypt-catalog
python3 scripts/appimage_catalog.py "$CATALOG" key-status
# Later, with the catalog idle:
python3 scripts/appimage_catalog.py "$CATALOG" rotate-key
```

Encryption is off by default. Enabling it migrates existing settings and
retained backups. AES-256-GCM binds payloads to their record context. Rotation
writes and syncs a new private key before switching the encrypted rows and
key identifier in one transaction. Missing or incorrect keys block access.
Back up the key directory separately after enabling or rotating. Retain old
keys for older backups; failed migrations can leave unused key files.
Losing a required key can make recovery impossible. Migration does not
securely erase previous plaintext copies or filesystem snapshots.

### Encrypt OzmaFS documents per installation

Rebuild the release `appimage-guest` bridge, back up the entire catalog and
keys, enable catalog encryption above and stop all catalog guests. Allow
space for a second copy of the retained history. For each installation run:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" encrypt-documents "$ID" "$INSTALL_REVISION"
python3 scripts/appimage_catalog.py "$CATALOG" key-status
```

`encrypted_documents` lists protected installation IDs. New installations
require their own opt-in. Migration rebuilds every retained revision, verifies
the reconstructed bytes, commits the selected store and then removes its
plaintext predecessor. Rerun the same command after interruption. A marked
unpublished store may block access until retry. Old catalog writers must not
access migrated stores. Deletion does not guarantee secure erasure.

Each installation has a random key wrapped by the catalog key. HKDF-SHA256
derives a store key scoped to the compaction base. The bridge encodes deltas
before AES-256-GCM encryption and authenticates the owner and local revision.
`rotate-key` rewraps the installation keys without rewriting document blobs.
Keep previous catalog keys for offline copies. Rotation cannot revoke old
copies of an installation key. This protects stored document payloads only:
store metadata, sizes, temporary staging, transport and stop receipts can
still expose information. There is no hardware rollback protection.

### Replace one installation's document key

Back up the catalog, keys and document stores together. Stop all catalog
guests and allow space for a replacement store. Read the installation's
`epochs` entry from `key-status` and supply it as `EPOCH`:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" key-status
python3 scripts/appimage_catalog.py "$CATALOG" rotate-documents "$ID" "$INSTALL_REVISION" "$EPOCH"
```

This generates a fresh document key, rewrites and verifies every retained
revision, then commits the new location and wrapped key together. It preserves
the selected revision, public history numbers and other installations' keys.
If interrupted, check `key-status` before retrying. An unchanged epoch allows
a retry; an advanced epoch means the switch committed. The next launch retries
retired-store cleanup. Rotation does not revoke offline copies or securely
erase deleted data. Keep older writers away from rotated catalogs.

### RAM-backed guest staging

Set `OZMA_GUEST_TMPFS=1` for a launch to place its private temporary directory
under `/dev/shm`, including the copied QEMU executable, kernel, initramfs and
serial logs. This requires an executable tmpfs with sufficient free space and
fails before guest reservation if the mount check fails. The default is the
normal temporary directory. Do not weaken a host's `noexec` policy for this
experiment. tmpfs can swap to disk; use appropriate swap protection. Abnormal
termination may leave temporary files. Catalog receipts and package staging
outside the guest runner are unaffected.

### Backup policy and pinned recovery points

For automatic backups, build the static x86-64 guest utility from a trusted
SQLite amalgamation, then choose one existing database directly under
`$HOME/Documents`. For example, keep the latest four copies of `test.db`:

```sh
SQLITE_AMALGAMATION=/path/to/sqlite3.c sh scripts/build-appimage-backup.sh
python3 scripts/appimage_catalog.py "$CATALOG" backups "$ID" "$INSTALL_REVISION"
python3 scripts/appimage_catalog.py "$CATALOG" backup-policy "$ID" "$INSTALL_REVISION" "$EPOCH" 4 --source test.db
```

Use the latest `epoch` from `backups` or the preceding policy command. Each
change advances it. The policy follows the installation across updates and
rollback. Omit `--source` to disable automatic publication. Pin a point before
reducing retention if you want to preserve it:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" pin-backup "$ID" "$INSTALL_REVISION" "$EPOCH" "$POINT"
# Refresh EPOCH before the next command.
python3 scripts/appimage_catalog.py "$CATALOG" unpin-backup "$ID" "$INSTALL_REVISION" "$EPOCH" "$POINT"
```

Retention keeps the newest 1–32 publications plus up to eight pinned points
outside that window. Reducing the limit or unpinning can immediately delete
copies. Changes require an idle installation. A pin protects only the catalog
copy; it does not preserve the corresponding document revision.

With a source configured, use `--live-mount`. After each successful AppRun
exit, the guest runs the helper as UID 65534 with a separate eight-second
watchdog. The application must close all writers and reserve the helper paths.
An application error skips the backup. A missing database, quota exhaustion
or helper error can fail the launch after the application succeeded. Previously
acknowledged writes remain committed. Check `backups` after any uncertain
outcome. This trigger does not run on a timer or while the application is idle.

Run `test_qemu_appimage_dev.Guest.test_sqlite_exclusive_wal` with the same
environment as the rollback test. It checks WAL recovery after abrupt process
exit, replacement of a backup, and restoration of the earlier published copy.

### Per-installation settings (default mode)

Catalog launches provide `$HOME/ozma-state`, initially an empty regular file.
AppRun can replace its contents with up to 4,096 bytes. Truncate the file to
clear the value. Only this file and `Documents` persist. Direct fixture
launches outside the catalog have neither persistence mechanism.

The launcher copies the selected installation's current value into its private
initramfs and rechecks the settings version before reserving the slot. The
guest reads the result as UID 65534 after successful application exit. The
Rust manager accepts a single bounded hex frame and writes it into the stop
receipt. Recovery commits the settings and releases the hold in the same
SQLite transaction. Failed application exits, timeouts and invalid frames
preserve prior settings. Old stop receipts without settings remain valid.

Each installation ID has separate state, including two installs of the same
pack. Updates and rollback retain the **latest** settings. Only approve
compatible generations from a trusted source: either generation can read the
settings, and no migration or state rollback is provided. By default data is plaintext
in the private catalog, temporary initramfs, serial log and receipt. Do not
store secrets. No host directory is mounted into the guest.

### Private OzmaFS documents

Default catalog guests can create, replace and delete up to eight regular files in
`$HOME/Documents`, with a combined limit of 16 KiB. Names must match
`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. No subdirectories, symlinks or special
files are accepted. Contents are binary; modes and timestamps are not saved.
Automatic save at exit requires success and a valid settings file and document
set. An invalid snapshot preserves the last committed values. An empty directory
selects an empty snapshot. Only use cooperative development applications that
stop writing before exit; the guest filesystem is not frozen during capture.

The Rust bridge uses a separate `LocalItemStore` under `documents-<id>` for
each installation. A changed set becomes one versioned OzmaFS item. SQLite
selects its exact revision with the settings update and slot release. If the
process exits after OzmaFS commits, `recover` replays the same request token
and content. Launch reads only the catalog-selected revision and rechecks it
before reservation. Legacy receipts without a document section retain the
current selection. Treat the new catalog and manager as a matched pair.

Executable rollback retains the selected documents. Deletion removes a file
from the current view, but retained history remains. The store also has
finite history and receipt limits; exhausting them can block recovery. Preserve
the catalog and store together for investigation. No host filesystem mapping,
or cross-installation sharing is provided in the default snapshot runner.

### Save documents while the application runs

Rebuild the release bridge below before using this catalog. The disposable
x86-64 catalog guest provides `/bin/ozma-save`. For example, in `AppRun`:

```sh
printf 'draft' > "$HOME/Documents/note.txt"
/bin/ozma-save || exit 43
```

The helper captures the entire directory under the same limits as exit save.
Pause writers during capture. Call it serially. The watchdog and store capacity
limit the number of saves; there is no fixed per-run count.
A zero return confirms that the catalog selected the snapshot. Later failure
or watchdog termination preserves this save. A successful exit can publish
further edits. The separate settings file is still saved only on successful
exit. For ordinary write-through operations use `--live-mount` above.

The host listens on a private per-run Unix socket connected to a second guest
serial port. The guest supplies file names and bytes only. The host checks
the installation, revision and hold token, persists a pending request, then
writes OzmaFS and commits the selection before acknowledging. Malformed input
closes the channel. A missing acknowledgement is an uncertain outcome: check
history after stop. On confirmed stop, recovery replays any pending save
before applying final edits. A missing stop receipt still retains the slot.
The channel and storage trust the host account. Direct fixture invocations
without the catalog do not receive this channel.

### Storage format and upgrades

Rebuild `appimage-guest` before using the updated store. The bridge reads
existing full snapshots. Once it writes a delta, older bridges cannot read
that revision. Back up the whole catalog and its stores before upgrading.

Each installation's `documents` item stores a full encoded snapshot at
local store revisions 1, 17, 33 and every 16 revisions thereafter. Between checkpoints
the bridge stores a delta only when smaller than a full snapshot. It retains
the common prefix and suffix of the immediately preceding published revision
and stores the replacement bytes and a 48-byte header containing the format,
lengths and SHA-256 of the reconstructed snapshot. The previous published
revision stays the base even after selecting an older snapshot for restore.

Reads verify the OzmaFS blobs and reconstruct at most 15 changes. History
reports the reconstructed digest and encoded size. Keep the whole store:
deleting a base can make dependent revisions unreadable. Retention is off by default.

### Optional automatic document retention

Back up the entire catalog first. Use the `version` from `history`. This
example **permanently removes older document revisions** and keeps the newest 32:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" retain "$ID" "$INSTALL_REVISION" "$VERSION" 32
```

Choose 1–64 revisions or 0 to disable future pruning. The policy applies
immediately and before subsequent launches. A running guest or pending save
blocks compaction. If the selected revision falls outside the window, the
operation reports `deferred` and keeps all history until the selection changes.
Writes during a run can exceed the window and still exhaust provider capacity.

The catalog rebuilds the retained range in a new store, verifies every
snapshot and commits the new location before deleting retired stores and
their receipts. Allow temporary space for both copies. An interrupted build
can leave staging data until a retry with the same cutoff. Interrupted cleanup
is retried at launch. Only use the updated catalog writer after compaction.
Public revision numbers stay stable; `history` reports `keep` and
`pruned_through`. Restart pagination if an old cursor has expired. Disabling
retention cannot recover removed revisions. This is not secure erasure.

### Inspect and restore documents

Rebuild the release bridge before upgrading an existing catalog. Back up the
catalog and OzmaFS stores together first. Older catalogs initialize the latest
revision and selection version from the existing document revision. Do not run
an older catalog writer after restoring a previous snapshot.

```sh
python3 scripts/appimage_catalog.py "$CATALOG" history "$ID" "$INSTALL_REVISION"
python3 scripts/appimage_catalog.py "$CATALOG" restore "$ID" "$INSTALL_REVISION" "$VERSION" "$TARGET"
```

Use the installation revision from `list`. `history` returns up to 64 committed
snapshots in ascending order; pass `--after N` with the returned `next_cursor`
until it is null. Each entry gives a document revision, the SHA-256 of the
encoded snapshot and its encoded size. `current` is the selected snapshot,
`latest` the newest catalog-published snapshot, and `version` the concurrency
guard for restore. Use that `version` and a listed document revision as
`TARGET`. Revision zero means no snapshot and cannot be restored.

Restore verifies the whole installation-scoped snapshot and switches the next
launch to it. It leaves the executable and settings unchanged. A running guest,
stale installation revision or stale document version prevents a switch. A
changed document set on the next successful run appends after `latest`, keeping
intervening history available. Restore does not reclaim storage.

### Concurrent guest admission

The default is one guest per catalog. Set a limit of 1–4 while idle using
the current `epoch` returned by `budget`:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" budget
python3 scripts/appimage_catalog.py "$CATALOG" set-budget "$EPOCH" 2
```

Each slot contributes 512 MiB of guest RAM and 1,000 CPU milliseconds per
second to the aggregate budget. `budget` lists slot holders, available slots,
reserved totals and configured maxima. These are cooperative catalog limits;
they exclude host overhead, staging work, other catalogs and direct launches.
They do not enforce machine-wide resources. Only one guest may run per
installation. Existing catalogs migrate the original slot and any active
hold. Do not mix old and new catalog writers. Automatic document compaction
is deferred while other guests are held.

### Installation resource profiles and host memory checks

Rebuild the release bridge before using custom profiles. Each installation
defaults to 512 MiB and one vCPU. Select 512, 768 or 1024 MiB and one or two
vCPUs. Use the separate `epoch` values from `resources` and `budget`:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" resources "$ID" "$INSTALL_REVISION"
python3 scripts/appimage_catalog.py "$CATALOG" set-resources "$ID" "$INSTALL_REVISION" "$PROFILE_EPOCH" 768 2
python3 scripts/appimage_catalog.py "$CATALOG" set-budget "$BUDGET_EPOCH" 3 --headroom-mib 512
```

The profile follows updates and retained reinstall. Change it while the
installation is idle. A free slot alone does not guarantee admission. The
catalog also checks total memory and CPU claims, at 1,000 CPU milliseconds
per vCPU. A 768 MiB, two-vCPU guest and a default guest need three budget
slots even though they use only two concurrent guest positions.

`--headroom-mib` optionally requires Linux `MemAvailable` to cover the new
guest, all held RAM claims and the requested margin. An unavailable reading
denies admission when enabled. Zero disables this check (default); omitting
the option preserves the previous setting. This conservative check can count
resident guest RAM twice. It samples host memory after staging and does not
measure cgroup limits, prevent races across catalogs or enforce CPU time.

### Share a budget across catalogs

Use a private directory on durable local storage owned by the launcher account.
Configure the pool once, then export the same absolute path for every participating
launcher and recovery command. The CLI still takes a catalog argument; `pool`
and `set-pool` operate on the directory selected by the environment.

```sh
export OZMA_ADMISSION_ROOT="$HOME/.ozma-admission"
mkdir -m 700 "$OZMA_ADMISSION_ROOT"
python3 scripts/appimage_catalog.py "$CATALOG" set-pool 0 2048 4
python3 scripts/appimage_catalog.py "$CATALOG" pool
```

The example allows 2,048 MiB and four vCPUs across participants. Changes
require the pool epoch and zero claims. Finish any unpooled guests before
joining. **The first successful pooled reservation permanently binds this
catalog to that pool identity.** Keep the pool database; there is no detach
command. Missing or different pools block subsequent reservations and stop
recovery. Preserve both databases together and avoid copying active catalogs.
SQLite updates the claim and local hold in one attached transaction using
DELETE journals and FULL synchronization. Missing receipts retain both
unless the verified force-stop recovery procedure below applies.
Only participating catalogs coordinate. Direct launches and other users are
outside this cooperative limit. No cgroup settings are changed.

### Linux pressure and cgroup memory admission

`budget` reports system PSI `some` averages over ten seconds in basis points
(100 means 1%), plus the smallest visible cgroup v2 memory margin across
the launcher and its ancestors. `unlimited` means no visible finite ceiling;
`unknown` indicates missing or unsupported readings. To replace the entire
policy while idle, use the current catalog budget epoch:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" set-pressure "$BUDGET_EPOCH" --cpu 2500 --memory 500 --io 1000 --cgroup-margin 128
```

Omitted checks are disabled. A configured PSI check rejects readings above
the threshold or unavailable samples. The cgroup check requires finite
remaining MiB to cover all local held RAM, new RAM and the margin; it rejects
unknown readings and accepts unlimited hierarchies. Zero margin still checks
capacity. These launch-time samples can double-count resident guests, miss
hidden ancestors and change after admission. They do not throttle running VMs.

### Enforce guest limits with a delegated cgroup v2 directory

For a catalog launch, supply an existing, locally owned, delegated directory
under `/sys/fs/cgroup`. Enable `cpu`, `memory` and `pids` in its
`cgroup.subtree_control` first. Keep the parent alive through stop recovery.
The launcher must have permission to move its child into the new leaf. Use
a dedicated delegation with the launcher in a sibling leaf. The catalog does
not change the parent's controllers or move other processes.

```sh
python3 scripts/appimage_catalog.py "$CATALOG" run "$ID" "$INSTALL_REVISION" \
  "$OZMA_KERNEL" "$OZMA_BUSYBOX" --approve-dev-guest --cgroup-root "$DELEGATED_ROOT"
python3 scripts/appimage_catalog.py "$CATALOG" telemetry "$ID" "$INSTALL_REVISION"
```

The launcher creates a fresh leaf at reservation time and verifies each
control by reading it back. A child enters that leaf before executing the
Rust bridge; QEMU inherits membership. The development defaults are:

| Control | Value |
| --- | --- |
| `cpu.max` | 100,000 microseconds per vCPU per 100,000 microseconds |
| `cpu.weight` | Background 25, normal 100 (default), interactive 400 |
| `memory.swap.max` | Inherit by default, or 0, 128 or 256 MiB |
| `memory.high` | Guest RAM plus 128 MiB |
| `memory.max` | Guest RAM plus 256 MiB |
| `pids.max` | 128 tasks including threads |

The memory allowances cover some emulator overhead. Catalog and pool claims
still count guest RAM only. Launcher staging and Python brokers are
outside these limits. This per-launch option is off by default. Unavailable
controllers or setup failures abort the requested constrained launch.

### Configure CPU priority and swap

```sh
python3 scripts/appimage_catalog.py "$CATALOG" isolation "$ID" "$INSTALL_REVISION"
python3 scripts/appimage_catalog.py "$CATALOG" set-isolation "$ID" "$INSTALL_REVISION" "$ISOLATION_EPOCH" interactive 0
python3 scripts/appimage_catalog.py "$CATALOG" telemetry-history "$ID" "$INSTALL_REVISION"
```

Use the epoch from `isolation` and an idle installation. Choose `background`,
`normal` or `interactive` and `inherit`, `0`, `128` or `256`. Weights affect
relative CPU shares under contention among siblings; the bandwidth ceiling
still applies. Zero disables swap for the leaf. `inherit` leaves the leaf's
default swap control untouched. Any setting other than `normal inherit`
requires `--cgroup-root` on subsequent catalog launches. Reset both fields
with `normal inherit` to allow unconstrained launches again. The policy follows
retained reinstall and is rechecked at admission.

`telemetry` reports `active` on demand and `last` for the most recently
recovered constrained run. Counters include memory usage and peak, OOM kills,
CPU usage and throttling time, task count and device I/O bytes. Missing
counters are null. Additional fields count CPU throttling periods, memory
high/max events, OOM events, task-limit hits and current swap bytes.
`diagnostics` reports whether the group is empty and whether a receipt file
is present. Presence alone does not validate a receipt. `telemetry-history`
keeps the last 32 recovered constrained samples per installation, newest first,
including the installation revision, recovery time and observed controls.
These are plaintext metadata removed on data deletion. Older catalogs retain
their previous `last` sample but history starts with the next recovery.
Normal release requires an exact stop receipt and `populated 0`.
Cleanup checks the saved leaf identity and retries after a removal failure.
An OOM kill or failed manager start without a stop receipt leaves the hold
for investigation. An empty leaf alone cannot prove a confirmed stop.

### List executions and request cooperative shutdown

Rebuild the release `appimage-guest` bridge and update the catalog and guest
runner together. Each launch has a public `execution_id` distinct from its
private receipt token. List held reservations, including startup and pending
recovery, and request shutdown for one supervised run:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" executions
python3 scripts/appimage_catalog.py "$CATALOG" executions --details
python3 scripts/appimage_catalog.py "$CATALOG" request-stop "$ID" "$INSTALL_REVISION" "$EXECUTION_ID"
```

`executions` includes the slot, installation, revision, cgroup status, live
counters when available and `stop_requested`. Only new launches with
`--cgroup-root` are supervised. Legacy holds remain visible. A stale ID
cannot affect a replacement in the same slot. Repeating the request keeps
the original timestamp. Success means the catalog queued a request. Delivery
requires the live launcher and an application that explicitly waits for it.

Use `executions --details` to distinguish a held slot from a visible window
or a completed save. For example, `revision: 7`, `phase: stopping`,
`overdue: true` and `reservation: held` mean installation revision 7 still
occupies its slot. The deadline does not release it. `viewer_visibility` is
`unknown` because only the desktop tracks its workspaces. Hiding a viewer
does not stop a guest. The default report stays unchanged.

`private_documents.guest_path` is `$HOME/Documents` inside the guest, scoped
to the installation. It is not a host export path. `selected_revision` is the
catalog's document revision (zero if none), independent of the installation
revision. `pending_save: true` means a live save for this execution is still
recorded for completion or replay. `false` only means no such record exists;
it cannot confirm guest writes, an exit snapshot or an exported file. Verify
the intended document separately. The report omits receipt tokens and contents.

Inside a cooperating guest, call the helper once. For example:

```sh
/bin/ozma-wait-stop || exit 46
printf 'stopped' > "$HOME/ozma-state"
exit 0
```

The helper signals readiness over ttyS3 and blocks until the broker sends
the request. Early requests remain queued. The AppRun watchdog remains active
(eight seconds, or 24 by default for Wayland). The helper does not signal arbitrary processes or
force termination. Cooperative recovery needs a valid receipt and an empty group.
`telemetry-history` links recovered constrained runs to their execution IDs
and `stop_requested_at` Unix timestamps. A timestamp does not prove that the
application received the request or that the request caused the exit.

### Report and wait for application readiness

In a guest launched with `--cgroup-root`, call `/bin/ozma-ready` after
initialization. It waits up to three seconds for the host to acknowledge
the catalog update. Call it before `/bin/ozma-wait-stop`; both helpers use
ttyS3 and must run serially. Existing applications can still wait for stop
without reporting readiness.

```sh
# In AppRun, after setup:
/bin/ozma-ready || exit 46
/bin/ozma-wait-stop || exit 47
```

On the host, select the execution ID from `executions`:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" wait-ready "$ID" "$INSTALL_REVISION" "$EXECUTION_ID" --timeout 5
```

The command succeeds only for `ready`. It uses a monotonic timeout of 0–60
seconds (default 10, zero for a single check). A timeout leaves the guest
alone. An expired or replaced execution ID is rejected. Run the command
again with the new ID after a restart.

`executions` reports `starting` until the application signals readiness,
`ready` after that signal, and `stopping` once a stop is requested, even
if readiness arrives later. Unsupervised or legacy holds without a readiness
channel report `running` until shutdown is requested. A held reservation can
still await recovery. Readiness is a one-time application claim; it does not
guarantee ongoing health or responsiveness. The existing watchdog still applies.

`started_at` is the reservation time and `ready_at` is the first accepted
signal, both in Unix seconds. Repeated reports preserve the first timestamp.
Recovered constrained runs retain both fields in `telemetry-history`.
Unavailable timestamps, including pre-migration history, are null.

### Escalate an overdue stop

```sh
python3 scripts/appimage_catalog.py "$CATALOG" request-stop "$ID" "$INSTALL_REVISION" "$EXECUTION_ID" --grace-seconds 3
python3 scripts/appimage_catalog.py "$CATALOG" executions
```

Choose 1–60 seconds (default 3). The first request sets a Unix wall-clock
`deadline`; retries preserve it. Clock adjustments can change when `overdue`
becomes true. The guest watchdog is independent. No automatic escalation
occurs. After the deadline, check the execution ID and explicitly authorize
loss of unsaved changes if the guest still needs to be stopped:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" force-stop "$ID" "$INSTALL_REVISION" "$EXECUTION_ID" --confirm-data-loss
python3 scripts/appimage_catalog.py "$CATALOG" recover
```

Use the original pool environment for pooled guests. Force-stop requires a
supervised execution and Linux `cgroup.kill`. The catalog verifies the exact
populated leaf and pins its kill file before recording authorization. The
kernel terminates the bridge and QEMU together. The launcher may report a
subprocess failure. Unpublished changes and exit backups can be lost.

Recovery keeps the reservation until the same group reports `populated 0`.
If no receipt exists, only a recorded force intent permits this exception.
Recovery completes pending saves and releases local and pooled claims. Retry
`recover` if still held. History marks `forced` for a recorded kernel write,
`force-intent` when authorization survived without a confirmed write, and
`receipt` for ordinary receipt recovery. These describe the evidence available
at recovery; they cannot prove the exact cause of process exit. Older samples
have a null termination field. Unrequested receiptless OOMs remain held.

### Restart a failed application

`run` always launches once. For a foreground supervisor with a bounded retry
budget, read the installation's restart epoch, configure it while idle and
launch with a delegated cgroup:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" restart-policy "$ID" "$INSTALL_REVISION"
python3 scripts/appimage_catalog.py "$CATALOG" set-restart "$ID" "$INSTALL_REVISION" "$EPOCH" 3 2
python3 scripts/appimage_catalog.py "$CATALOG" supervise "$ID" "$INSTALL_REVISION" \
  "$OZMA_KERNEL" "$OZMA_BUSYBOX" --approve-dev-guest --cgroup-root "$DELEGATED_ROOT"
```

`attempts` in the policy counts additional launches (0–3, default 0).
`backoff_seconds` sets the first delay (1–30, default 1). The example delays
retries by 2, 4 and 8 seconds. The final result counts all launches, including
the first. Each retry requires fresh admission and a new execution ID. The
supervisor checks the previous execution and policy epoch before admission;
an intervening launch or policy update cancels the retry. No slot is held
during backoff. To cancel during backoff, change the policy while idle.

Only guest exit codes 1–123 with confirmed receipt recovery qualify. A stop
request, recorded OOM kill, forced termination, missing receipt, malformed
guest output or manager failure prevents retries. `telemetry-history` records
exit codes for supervised runs when the supervisor processes the receipt.
Exhausting an enabled retry budget sets `suspended` persistently. Use
`set-restart` again with the current epoch to clear suspension. Single `run`
launches remain available. Policy and suspension follow retained installation
data; deleting data removes them. A supervisor process that exits during
backoff does not resume automatically.

### Heartbeats and cooperative health recovery

Read the independent health epoch with `health-policy ID REVISION`. Configure
the expected heartbeat interval and timeout in seconds while idle:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" set-health "$ID" "$INSTALL_REVISION" "$HEALTH_EPOCH" 1 3 --restart
python3 scripts/appimage_catalog.py "$CATALOG" lifecycle-log "$ID" "$INSTALL_REVISION"
```

Use 1 ≤ interval < timeout ≤ 60, or `0 0` without `--restart` to disable.
Monitoring requires a delegated cgroup. Call `/bin/ozma-ready` first, then
`/bin/ozma-heartbeat` periodically from the application loop. Both wait for
acknowledgements. Calls must be serialized. `/bin/ozma-wait-stop` takes over
ttyS3 until shutdown; stop sending heartbeats before calling it. `executions`
reports `starting` until ready, `healthy` following readiness or a heartbeat,
`degraded` after one interval, `unresponsive` at timeout and `stopping` after
a request. Times use the host wall clock. An app that never announces readiness
remains `starting`. These cooperative signals cannot detect every failure.

With `--restart`, a positive restart budget and `supervise`, missing a
heartbeat after readiness queues a cooperative stop. The app must reach its
stop helper and exit normally for a health retry. No automated kill occurs.
An operator stop overrides a health retry. The ordinary watchdog and restart
limits still apply. The latest 128 lifecycle events per installation include
reservations, readiness, resumed heartbeats, stop requests, releases and
retry decisions. They are plaintext operational metadata. `telemetry-history`
includes the last heartbeat and whether health requested shutdown.

### Development user service and reboot reconciliation

Build `cargo build --locked --release -p ozmad --bin ozmad --example appimage-guest`.
The non-root `ozmad --appimage-service` entry point stays resident, starts
the catalog worker using `/usr/bin/python3`, forwards termination and retries
worker failures up to three times (1, 2 and 4 seconds). Systemd's service
restart policy is separate. This does not change PID 1. Use
an existing delegation or install the example `scripts/ozma-appimage.service`
as a user unit. For the unit, create `~/.config/ozma/appimage.env` with
absolute paths for `OZMAD`, `CATALOG_SCRIPT`, `CATALOG`, `KERNEL`, `BUSYBOX`
and `PYTHONPATH` (SDK Python directory). Supply any existing catalog key and
pool settings too. The unit's `auto` mode requires an exclusive delegated
systemd service. It creates a launcher child and enables cpu, memory and pids.

```sh
systemctl --user enable --now ozma-appimage.service
python3 scripts/appimage_catalog.py "$CATALOG" enable-service "$ID" "$INSTALL_REVISION" --approve-dev-guest
python3 scripts/appimage_catalog.py "$CATALOG" managed
python3 scripts/appimage_catalog.py "$CATALOG" disable-service "$ID" "$INSTALL_REVISION"
```

Only approve trusted fixtures. Enabling queues a run now and once per future
user-service boot; add `--live-mount` if required. The service dispatches up
to four concurrent jobs within the configured catalog slot, CPU and RAM
limits. Pending jobs count toward dispatch capacity during staging and backoff.
Actual admission still checks the shared pool and host pressure. Jobs that
cannot fit the local budget remain queued. A later admission failure records
an error for operator review. The service locks out a second service for the
catalog. Disabling cancels future runs, not the active guest. Updates, rollback
and uninstall remove approval. Re-enable to requeue a completed or interrupted
job on the same boot. On startup only service-owned holds with a matching
machine ID and a different Linux boot ID qualify for reboot reconciliation.
Pending checkpoints and existing receipts are processed; old kernel groups
are never targeted. This assumes a trusted, non-cloned host and local storage.
Same-boot receiptless failures retain their holds. The unit starts with the
user manager; unattended pre-login startup is not configured here.

### Local display and operator console

Use Tk on the host. Start the viewer in one terminal and add `--display-dir`
to a catalog `run` or `supervise` command in another. Use a fresh, private
directory for each session. Remove it after closing the viewer; the final
frame remains there as plaintext.

```sh
mkdir -m 700 "$DISPLAY_DIR"
python3 scripts/appimage_display.py "$DISPLAY_DIR"
python3 scripts/appimage_catalog.py "$CATALOG" run "$ID" "$INSTALL_REVISION" "$KERNEL" "$BUSYBOX" --approve-dev-guest --display-dir "$DISPLAY_DIR"
```

Rebuild the release `appimage-guest` bridge. The trusted kernel must support
the PCI serial driver and at least five UARTs for the default transport.
Alternatively set `OZMA_DISPLAY_TRANSPORT=virtio` with built-in virtio PCI
and console drivers to use a dedicated virtserialport on `/dev/vport0p1`.
Both use `display.sock` and `/dev/ozdisplay`, leaving ttyS2 available for
writable documents and ttyS3 for health. Missing virtio support fails startup.
Use the following inside a guest with packed, row-major RGB files:

```sh
/bin/ozma-frame /tmp/small.rgb                  # 320×200 by default
OZMA_FRAME_GZIP=1 /bin/ozma-frame /tmp/full.rgb 640 400
/bin/ozma-frame /tmp/tile.rgb 10 20 32 16       # x, y, width, height
/bin/ozma-input
```

Full frames select 320×200, 640×400 or 800×600. Rectangles require a prior
frame and exactly three bytes per pixel. Gzip is optional for either form.
The broker bounds decompression and rejects invalid rectangles before changing
the published image. Updates reduce serial traffic; the host still writes a
complete PPM. Input returns one queued `key down|up KEYSYM`, `mouse X Y MASK`
or `none` line. The resizable viewer samples every 100 ms, skips unchanged
frames and uses integer zoom from 1× to 4×. Input is best effort. The UART
can be slow for large raw frames. Raw helpers and the Wayland compositor
are alternative producers. Do not drive the same display from both.

### Wayland development guest

On an x86-64 glibc development host, install a C compiler, libwayland-dev,
wayland-protocols, wayland-scanner, zlib development headers, libxkbcommon,
fontconfig and a sans font. Build from the trusted checkout. `XDG_SHELL_XML`
may override the installed stable xdg-shell XML path.

```sh
python3 scripts/build-wayland-guest.py
OZMA_DISPLAY_TRANSPORT=virtio python3 scripts/appimage_catalog.py "$CATALOG" run \
  "$ID" "$INSTALL_REVISION" "$KERNEL" "$BUSYBOX" --approve-dev-guest \
  --display-dir "$DISPLAY_DIR" --wayland
```

This stages the locally built compositor, its libraries, the Wayland client
library, a US keymap and one font in the disposable initramfs. The builder
only runs `ldd` on trusted system libraries and the local compositor. Review
licensing before redistributing a runtime. The guest compositor and application
run as the same unprivileged guest account. The client's normal Wayland socket
stays inside the VM. The compositor supports up to 16 surfaces including
cursor surfaces, stacked toplevels, click-to-raise and simple anchored popups.
It samples XRGB8888 or premultiplied ARGB8888 shared memory at integer buffer
scales 1–4, clipping to the output. Select `OZMA_OUTPUT=320x200`, `640x400`
(default) or `800x600` at launch. The output is fixed during a run. Client
move requests and right/bottom edge resize requests use pointer button serials.
Transient parents influence stacking. A popup may grab on a focused parent's
current pointer press; an outside press dismisses it. Popup gravity, keyboard
grabs, IMEs, GPU buffers, guest X11 and drag-and-drop remain unsupported.
The graphical watchdog defaults to 24 seconds. On a catalog `run` or `supervise`
with `--wayland`, `--session-seconds 900` permits a 15-minute session. Valid
CLI overrides are 25–3660 seconds per attempt. The graphical manager caps
ordinary sessions at 3600 seconds. The Rust admission lease and QEMU
deadline include another 60 seconds for boot and shutdown. Expiry can discard
unpublished documents. Use checkpoints and cooperative stop where available.
A 40 ms timer coalesces damage; one background
writer compresses and sends a frame at a time. Input shares the acknowledgement
stream, so a slow receiver also delays input.

Choose `OZMA_WAYLAND_PROFILE=minimal` (default), `gtk3`, `gtk4`, `qt5`, `qt6`,
`both` (GTK 3 + Qt 5), or `all` at build time. The profiles assume Ubuntu
x86-64 paths, GLib schemas, shared MIME data and/or Qt Widgets with the Wayland platform
and xdg-shell plugins. They stage trusted system dependencies only. Choose a
single XKB layout with e.g. `OZMA_XKB_LAYOUT=de` at build time. Set
`OZMA_EVDEV_KEYS=1` on the Tk viewer for an X11 evdev keycode map (offset 8).
The guest sends XKB modifier state and advertises client-side repeat.

For QEMU tests set `OZMA_WAYLAND_CLIENT` to `weston-simple-shm`,
`OZMA_GTK_CLIENT` to `gtk-builder-tool` and `OZMA_QT_CLIENT` to the Qt 5
Widgets analogclock example after building `both`. `OZMA_MEASURE_DISPLAY=1`
prints host frame publication rate during the Weston fixture. The toolkit
fixtures validate rendered pixels and terminate the applications after 15 seconds.
With `all`, set `OZMA_GTK4_CLIENT` to `gtk4-builder-tool` and `OZMA_QT6_CLIENT`
to the Qt 6 Widgets analogclock binary. `OZMA_XFCE_ROOT` points to an **absolute,
trusted** extracted distribution tree containing Mousepad, Thunar, their libraries
and schemas. The fixture builder uses `ldd` on those trusted binaries; never
point it at user-supplied images. It also requires host GTKSourceView 4,
`glib-compile-schemas`, and the remaining system dependencies. These smoke
tests check rendering. The separate `test_mousepad_edit_reopen` and
`test_thunar_rename` fixtures send key events and request a window close.
They inspect the published document after each VM exits: Mousepad saves twice
across two boots, and Thunar renames the file while preserving its bytes.
Set `OZMA_EXTENDED_TEST=1` for the Weston endurance fixture. Set
`OZMA_ENDURANCE_SECONDS` to 28–3600 seconds. The test requires that span
between first and last frame and fails on gaps of ten seconds or longer.
It adds ten seconds of guest warmup and requests a watchdog 60 seconds longer
than the target measurement.

### Optional OpenGL presentation

```sh
cc -O2 -Wall -Werror sdk/gl-viewer.c -o target/gl-viewer -lGL -lX11 -lEGL
target/gl-viewer "$DISPLAY_DIR"                  # GLX viewer on X11
target/gl-viewer "$DISPLAY_DIR" --egl-check      # offscreen upload and readback
python3 scripts/virtio_gpu_probe.py /dev/dri/renderD128
```

Select an accessible render node appropriate to the host for the last command.
The viewer accepts the same private directory and exact PPM formats as Tk;
it stretches the texture to the window and uses X11 evdev keycodes. It prints
the actual renderer (which can be software). `--check` checks GLX readback;
`--egl-check` selects an available EGL device without requiring X11. Both
compare a rendered pixel with the supplied frame. `OZMA_EGL_CHECK=1` enables
the EGL integration tests. The separate QMP probe initializes a paused, empty
VM and checks the PCI device. Application VMs still receive no host render
node or accelerated command channel. Guest buffer allocation, fencing and
renderer isolation require separate qualification before that can change.

For a **trusted benchmark VM only**, supply a matching kernel and module tree
extracted from trusted Ubuntu packages, with module dependency indexes, and a
static BusyBox. `MODULE_ROOT` contains `lib/modules/RELEASE`. The probe uses
`modprobe --show-depends` to locate compressed guest modules, copies the host
Mesa libraries and compiles `sdk/virgl-readback.c`. Nothing loads a host module.

```sh
python3 scripts/virtio_gpu_probe.py /dev/dri/renderD129 --trusted-guest \
  "$IMAGE/boot/vmlinuz-6.8.0-155-generic" "$MODULE_ROOT" "$BUSYBOX"
```

The probe requires a virgl renderer and checks 100 alternating red/green
clears and single-pixel readbacks from a 256×256 offscreen framebuffer. The
reported duration excludes boot and does not measure desktop frame rate.

### Explicit clipboard transfer

The catalog's `run` command accepts `--paste-file INPUT` and `--copy-to NEW_FILE`
independently. The guest can read the supplied text once with `/bin/ozma-paste`
and publish once with `/bin/ozma-copy` on stdin. Each transfer allows 4096 UTF-8
bytes, including tabs and newlines. The output must be new and is created with
mode 0600. Choose a private destination and treat received text as untrusted.
No port is attached by default. Add `--wayland-clipboard` to `--wayland` and
at least one file grant to expose UTF-8 text via the guest `wl_data_device`
selection. A focused client can consume the paste or submit a selection with
a current input serial. Offers expire on focus changes. The one-shot port is
shared with the cooperative helpers: grants apply to the whole VM. There is no
ambient access to the desktop clipboard. The guest helpers and compositor run
under the same UID and cannot isolate mutually untrusted clients.

### Audio clips and documents

`run --microphone INPUT.wav --speaker NEW.wav` grants independent input and
output clips. Use canonical mono 16 kHz signed PCM16 WAV, up to 60 seconds.
The guest reads raw samples from `/bin/ozma-record` and pipes raw samples to
`/bin/ozma-play` on virtio port 3. No device is attached without a grant.
For actual ALSA devices, `--record-microphone-seconds N` explicitly pre-records
1–60 seconds from the default microphone via `arecord`; `--play-on-speakers`
plays the result with `aplay` after the run. These alternatives use temporary
clips under `/dev/shm`. Input is captured before launch and may be recorded
even if launch later fails. Use low output volume for untrusted content.
`run --stream-input` enables `/bin/ozma-stream-record`
and `run --stream-output` enables `/bin/ozma-stream-play`. These flags permit
the entire VM to access the corresponding default PipeWire device via `pw-cat`.
Combine both for duplex operation. Output uses virtio port 4 and input port 5,
with separate ready handshakes, bounded PCM frames and acknowledgements.
Pass `--revoke-path /private/session/revoked` and create that file during a
session to stop both processes. Use a fresh path under a private directory.
The broker starts the process on the handshake and limits it to 60 seconds.
The guest has no PipeWire socket. `test_private_pipewire` uses a private
daemon with a dummy driver. Set `OZMA_PRIVATE_AUDIO_QEMU=1` for a synthetic
tone through an AppImage's two virtio ports and real `pw-cat` clients.
The desktop's physical audio path remains unqualified.

The Tk manager's **Import document** picker copies one locally owned regular
file into a new top-level private document in an idle installation. The
operation checks the selected revision, document version, quota, 32-entry
limit and 256 KiB size limit. The restore journal protects publication across
interruptions. **Export document** saves a selected snapshot file as a new
0600 host file. Exported bytes are plaintext. Use a private destination.
For session-bus callers, run `python3 scripts/appimage_portal_bus.py "$CATALOG"`
with dbus-python, PyGObject and GTK 3. `org.ozma.AppImage.DocumentExchange`
at `/org/ozma/AppImage/DocumentExchange` accepts `ImportDocument` and
`ExportDocument` with installation ID, uint64 revision and document name.
The same-UID caller supplies no host path. Each operation prompts the user
and opens a picker. This is a private API; no guest receives a bus connection.
The same object implements a subset of `org.freedesktop.portal.FileChooser`.
`OpenFile` imports one selected file. `SaveFile` creates a new, empty private
document after consent; exporting it later requires a separate action. Both
use `installation_id`, `installation_revision` and `document_name` options.
The requester receives a `Request` path, can call `Close`, and receives a
directed `Response` with a guest URI under `file:///tmp/home/Documents/`.
These operations target idle installations. The host service is not a
transparent guest session bus or a replacement for the system portal.

### Native development desktop and guest services

Build the X11 shell with `cc sdk/desktop-shell.c -o target/desktop-shell -lX11 -ljson-c`
and the viewer with `cc sdk/gl-viewer.c -o target/gl-viewer -lGL -lX11 -lEGL`.
Run `PATH="$PWD/target:$PATH" target/desktop-shell scripts/appimage_catalog.py CATALOG KERNEL BUSYBOX`
after building the usual guest runtime and Rust bridge. Select an installation
and press Y to approve a 900-second session. The shell lists up to 256 IDs and
revisions at startup. Its two workspaces control viewer visibility; hidden
guests still consume their reservations. This is a development launcher.

`run --portal-document NAME --wayland` adds a private D-Bus daemon and
`sdk/guest-portal.c` to an installed guest. Supply the usual run arguments,
including the display directory. This option requires host GIO headers and
dbus-daemon for staging. It selects one existing filename for chooser responses;
the app still has its normal access to its private document tree.
It owns the standard `org.freedesktop.portal.Desktop` name only on the guest's
private session bus; do not launch it in the host login session. Build on a
GIO development environment with `cc -std=c11 sdk/guest-portal.c -o
guest-portal $(pkg-config --cflags --libs gio-2.0 glib-2.0)`. Start it inside
the guest with `DBUS_SESSION_BUS_ADDRESS` set to the guest-private bus address.
The Filesystem capability boundary is the configured guest
`/tmp/home/Documents` directory (or `OZMA_GUEST_DOCUMENTS` for an isolated
test fixture). `OZMA_PORTAL_DOCUMENT` pins the basename. An optional
`document_name` must match it exactly; paths,
directories, symlinks and ambient files are rejected. `OpenFile` returns an
existing regular-file URI there. `SaveFile` currently provides the same
preapproved existing-file capability (it does not create or overwrite files).
Both use standard portal Request objects; `Request.Close` cancels a pending
response. Run `python3 scripts/test_guest_portal.py` to compile the service and
exercise it under `dbus-run-session`.
The Settings `Read` and `ReadAll` subset reports `org.freedesktop.appearance`
`color-scheme` as 0 (no preference). Multi-selection, directories and other
save targets are denied. The guest never connects to the host session bus.

`--trusted-virgl /dev/dri/renderD129 MODULE_ROOT` requires a trusted AppImage,
matching `vmlinuz-RELEASE`, virtio display, 1024 MiB profile, Wayland and an
extended session. The node is host-specific. QEMU hosts virgl in process;
do not enable this for untrusted applications. The fixture uses GBM with
readback to a Wayland shared-memory buffer. Default composition remains software.

Add `--isolated-virgl` to require `/usr/lib/qemu/vhost-user-gpu`. The launcher
starts a separate renderer with a private socket, clears the host environment,
and reaps it on exit. QEMU uses a shared memfd and `vhost-user-gpu-pci`.
With a delegated cgroup the renderer joins the same guest leaf before QEMU
starts. If the isolated path is unavailable the launch fails. The renderer
runs as the launcher user, can access guest RAM and uses the host GPU driver;
this is still restricted to trusted fixtures. Direct GL scanout is untested.
Set `OZMA_ISOLATED_VIRGL=1`, `OZMA_VIRGL_NODE`, `OZMA_VIRGL_MODULES` and
the matching `OZMA_KERNEL` for `Guest.test_virgl_wayland`.

`scripts/appimage_data_migration.py ROOT ID REVISION DOCUMENT_VERSION PLAN [--reverse]`
accepts JSON such as `{"from":0,"to":1,"moves":[{"op":"move","from":"a","to":"b"}]}`.
Use the same plan and latest document version to reverse. Revoke shares and
disable automatic database backups first. The catalog journals the snapshot
and schema step together. This operation does not execute SQL on guest data.
The SQLite-provider bridge offers `catalog-migrate ROOT` for additive catalog
columns and `catalog-idle ROOT ID REVISION TOKEN` for exact hold checks.
Python still applies receipts and handles destructive removal.

Build `python3 scripts/build-sqlite-migrate.py --amalgamation PATH/TO/sqlite3.c`
from trusted SQLite sources. Then run:

```sh
python3 scripts/appimage_catalog.py ROOT migrate-sqlite ID REVISION DOCUMENT_VERSION \
  notes.db notes caption title 3 up KERNEL BUSYBOX --approve-dev-guest
```

This changes `notes.caption` to `notes.title` and `user_version` from 3 to 4.
For the inverse use `down` with the **same** names and base version and the
latest document version. Only the migration helper runs in this maintenance
VM. The host treats the database as bytes. The current profile requires an
idle installation, no shares or automatic backups, no journal/WAL/SHM sidecars,
and at most eight flat private files totaling 16 KiB without extended metadata.
It publishes a normal stop receipt only after successful commit and integrity
check. No arbitrary SQL or schema scripts are accepted.

`appimage_update_gate.py reconcile-readback --catalog ROOT --plans DIR --plan-id ID`
reads up to 64 KiB of JSON with `appraised`, `old`, `observed`, `protected`
(two boot snapshots and corresponding floors). Only feed independently
authenticated platform readbacks. The adapter checks consistency, not origin.
A selector change with a pending floor advance leaves the fence in place.

For authenticated recovery, pin an independent Ed25519 verification key using
`preflight --authority-key HEX` **before** freezing. Such a plan refuses manual
confirmation and unsigned input. Pass `--boot-provider PLANS SOCKET` to `serve`
to reconcile the frozen plan before dispatch, or run `reconcile-provider`
with the same catalog, plans and plan ID and `--endpoint SOCKET`. The local
Unix `SOCK_SEQPACKET` request is `ozma-core-readback-v1` followed by NUL,
the 32-byte plan ID and 32 random bytes. The reply is a 64-byte signature
over request plus JSON, followed by the JSON. The provider must independently
bind the plan ID to its consumed trial and prior protected floor. Rust
`finish_trial` performs ordered transitions after trusted appraisal and
`signed_catalog_readback` signs terminal readbacks only. Hardware authority
implementations and protected signing-key provisioning remain platform work.

`python3 scripts/ozmapack_hardware_preflight.py --audio OZMA_A OZMA_B OZMA_RECOVERY`
also reports ALSA PCM endpoints without opening them. `test_private_pipewire`
uses real `pw-cat` processes and a dummy driver in a private graph to check
440 Hz audio; this does not qualify speakers or a microphone.

The release `appimage-guest` binary now decides restart delays and exit outcomes.
To enable native SQLite dispatch claims, build `cargo build --locked --release
-p ozmad --features sqlite-provider --bin ozmad --example appimage-guest` and
set `OZMA_NATIVE_SCHEDULER=1` in the user service environment. The Rust helper
uses an immediate transaction to account for running and pending profiles,
check installation revisions and record one boot-scoped launch. A missing
feature fails the request. Python remains the default scheduler and still
owns migration, recovery, final admission, worker dispatch and guest policy.
`OZMA_NATIVE_INSTALL=1` separately enables revision-1 creation in Rust. Python
verifies and publishes the pack and validates display metadata first. Rust
rechecks the managed file identity and SHA-256 under the catalog write lock
and inserts metadata and installation together. A failed claim may leave an
unreferenced managed pack eligible for collection. Native mode also covers
updates, predecessor rollback, retained uninstall and exact reattachment.
Selection changes and grant invalidation share a transaction. Explicit data
purge and recovery orchestration still run through Python.

**Run graphically** requires trusted `OZMA_KERNEL` and `OZMA_BUSYBOX` paths.
Review the session duration and file grants before confirming. **Switch to app**
reattaches a viewer to the existing local launch. Alt+F4 requests that the
front guest window close. Supervised Wayland launches report readiness on
the first published frame and send one close request when stopped. A close
request can open a save dialog; it does not force termination.
**Icon grid** launches from the selected catalog entry. **Running apps**
lists live graphical sessions managed by this console. Only geometry and
view selection persist under `$XDG_CONFIG_HOME/ozmaos/` (default `~/.config`).

To use a published runtime instead of `target/wayland-runtime`, set all of
`OZMA_RUNTIME_PACK`, `OZMA_RUNTIME_HEAD`, `OZMA_RUNTIME_KEY` (raw public key
file), `OZMA_RUNTIME_VERSION` and `OZMA_RUNTIME_PROFILE`. Use independent
operator pins. Partial configuration fails closed. The SDK verifies the
x86-64 bundle before guest creation. `OZMA_SIGNED_RUNTIME_TEST=1` exercises
the combined runtime with an ephemeral signing key.
For delegated offline refresh, replace `OZMA_RUNTIME_PACK` with absolute paths
in `OZMA_RUNTIME_UPDATER` (SDK `ozmapack-update` executable), `OZMA_RUNTIME_REPO`,
`OZMA_RUNTIME_ROOT` (bootstrap root file) and `OZMA_RUNTIME_STATE` (private
repository state). The selected version must match the approval exactly;
an available newer version requires fresh pins. A failed refresh never falls
back to an unverified local build.

`python3 scripts/appimage_manager.py "$CATALOG"` opens a separate local
console to inspect jobs, health and memory, queue or disable snapshot-mode
service launches, request stops and grant or revoke document permissions.
**Install** imports a trusted x86-64 AppImage using a separately obtained
SHA-256 digest. Confirm the path and generation before installation. Installing
does not launch the package or grant document permissions. **Policies** reads
the selected revision's resource, isolation, restart and heartbeat settings.
Apply one policy at a time; reopen to obtain current epochs. The console uses
the same catalog CLI, local account and environment. It confers no additional
privileges. The digest checks bytes, not publisher identity.

For optional catalog labels place a JSON object in `FILE.AppImage.json`
beside the image and approve it separately. Fields are `name`, `version`,
`publisher` and an optional `icon` (base64 PNG data URI, up to 128×128).
The manager marks these values unverified. They are plaintext display data
scoped to the installation and generation and purged with installation data.

### Slot recovery

SQLite serializes selection and reserves a free guest slot after staging.
Launch rechecks selection and the budget epoch before admission. The holder cannot
be updated during execution. After observed stop and reservation release, the
Rust bridge syncs a private receipt for the installation, revision and random
run token before returning diagnostics. The catalog removes the matching hold
transactionally and deletes the receipt after commit. A receipt confirms
termination even when AppRun failed; it makes no claim about application health.

If the launcher loses the reply, the next launch checks for that receipt.
To reconcile without launching, including before an update, run:

```sh
python3 scripts/appimage_catalog.py "$CATALOG" recover
```

Recovery checks each observed token in its own transaction. `held` means at
least one receipt was missing, even if peers were released. Otherwise `released`
means at least one receipt was consumed and `idle` means none required action.
Invalid receipts raise an error after peers are checked. Partial or mismatched
receipts cannot free the slot. Preserve the catalog for operator investigation
if the manager stopped before publishing evidence. No elapsed-time or PID
heuristic is used. This trusts the local catalog owner and a private local
filesystem; the receipt is not signed. The cooperative limit does not
cover direct fixture invocations or independent catalogs. Exercise the catalog
with `APPIMAGE_TEST_RUNTIME` set and `python3 -m unittest scripts/test_appimage_catalog.py`.

## Disposable x86-64 AppImage guest experiment

Only use trusted development fixtures. This standalone script exercises the
upstream Type 2 runtime inside QEMU, independently of inventory review.
Python stages the pinned image and builds the initramfs. It makes private,
read-only copies of the trusted kernel and QEMU executable for the VM artifact
registry. Use a local executable temporary filesystem, with space for those
copies and the image and archive. The Rust example registers the bundle digest
and for direct invocations derives a development owner `appimage-dev:<bundle digest>` from the trusted
registry. This identifies the run's inputs; it does not authenticate a publisher
or provide a stable identity across updates.

`AdmittedWorkloadCoordinator` links a CPU and memory reservation to an
owner-scoped `Running` mutation in a fresh `LocalWorkloadStore`. The per-run
default budget is 512 MiB of configured guest RAM and 1,000 CPU milliseconds for
one vCPU. Oversized claims are denied before VM startup. Both dimensions use
`ObserveOnly` in the Rust coordinator. Shared pools and optional kernel
limits are applied separately by the Python catalog launcher.
`reconcile_workload` checks hard requirements before `QemuVmWorkloadBackend`
rechecks the registered inputs and starts the sandboxed guest. The backend
advertises hard artifact verification only. Requiring hard network isolation,
for example, denies admission even though this fixture has no NIC.

`QemuGuestManager` owns the QEMU child, checks QMP startup and reaps it on
poweroff or failure. Once reaped, the runner commits an owner-scoped stop
receipt and reconciles `Stopped`. Only the matching observed revision permits
reservation release. An uncertain stop cannot authorize release. The runner returns
diagnostics separately from workload state. A second attempt with the same
state is rejected. This is scoped to a single disposable run; a fresh run
creates fresh journals and does not deduplicate earlier invocations. The Core Supervisor
does not admit or automatically start these workloads. Supply an independently approved digest,
generation, development Linux kernel and static BusyBox, as a non-root user:

```sh
export PYTHONPATH=../ozma-sdk/python
cargo build --locked --release -p ozmad --example appimage-guest
python3 scripts/qemu-appimage-dev.py viewer.pack "$GENERATION" "$APPROVED_DIGEST" \
  "$OZMA_KERNEL" "$OZMA_BUSYBOX" --approve-dev-guest
```

The SDK stages at most 64 MiB. The ephemeral initramfs contains no host
directories or data disks. QEMU runs TCG with 512 MiB RAM by default, seccomp sandbox
options, no NIC and no display. Guest init runs `--appimage-extract-and-run`
as UID 65534 with no new privileges, private temporary storage and no application
stdio. By default the guest watchdog allows eight seconds (24 for Wayland); the workload runner allows 60
seconds. The manager checks the serial file against a 256 KiB limit and
rejects excess output. Guest status and settings are untrusted. A zero exit cannot authorize a
grant, update or subsequent launch. The standalone CLI path omits the catalog's
optional graphical runtime and persistent document integration.

For the regression, also set `APPIMAGE_TEST_RUNTIME` to a trusted upstream
x86-64 Type 2 runtime. Unlike inventory tests, this test executes that runtime
in a VM. Run `python3 -m unittest scripts/test_qemu_appimage_dev.py`.

## Host-approved offline Flatpak inventory

For a local Flatpak archive repository, provide a trusted host approval file
with three required string fields: `ref` (full application ref), `commit`
(pinned OSTree SHA-256) and `keyring_sha256` (digest of the enrolled public
key file). Optional `runtime_commit` pins the signed direct runtime declared
by the application. Protect the approval independently from the repository. The host
is responsible for its currency and revocation. Never accept approval from
the removable media supplying the application.

```sh
PYTHONPATH=../ozma-sdk/python python3 scripts/import-flatpak.py REPO NEW.pack approval.json enrolled.gpg
```

Use the SDK's offline worker restrictions and `ostree` dependency. The report
binds the checked repository ref and commit to the resulting pack generation
for operator review. It grants no launch rights. A later generic inventory
review cannot reconstruct source verification from the pack alone. With the
additional pin the pack includes `compat:flatpak-runtime`, a nested OzmaPack.
Optional `extension_commits` maps declared direct extension refs to approved
commit hashes. The importer checks the signed owner and embeds each extension
as a nested pack. Automatic recursive dependency resolution remains unresolved.

## Offline Snap signature verification

```sh
PYTHONPATH=../ozma-sdk/python python3 -m ozma_sdk.ozmapack_snap \
  sample.snap sample.snap.sig enrolled.gpg NEW.pack --fingerprint "$PIN"
```

Supply a detached OpenPGP signature and independently pinned signing key.
The SDK checks the exact bytes using `gpgv` and inspects `meta/snap.yaml`
using `unsquashfs`. This is inert operator-approved import only. It does
not verify Snap Store assertions or authorize installation or execution.

For Store-signed images use the SDK's separate `import_store_snap` API and
`tools/snap-assertions` helper. Pin the expected name and Snap ID independently.
The offline assertion stream cannot establish freshness or current revocation.

## Explicit foreign command experiment

```sh
cc -static -O2 -Wall -Werror sdk/foreign-guard.c -o target/foreign-guard
python3 scripts/qemu-foreign-dev.py flatpak combined.pack "$APPROVED_HEAD" bin/fixture "$KERNEL" "$BUSYBOX" --approve-dev-guest
python3 scripts/qemu-foreign-dev.py snap hello.pack "$APPROVED_SNAP_HEAD" bin/echo "$KERNEL" "$BUSYBOX" --approve-dev-guest
```

Build the release guest bridge first. Use only trusted development fixtures
and exact heads independently retained from approved SDK imports. An arbitrary
pack can claim any metadata. The launcher checks the head and declared command;
it does not reauthenticate upstream signatures. Import grants no launch rights.
The SDK projects Flatpak files into `/app` and the pinned direct runtime into
`/usr`. The Snap path stages the intact image and trusted `/usr/bin/unsquashfs`
with its loader and libraries. Extraction and execution run as UID 65534 inside
the VM, with no new privileges. The static guard requires x86-64 seccomp, checks
that socket creation is denied and limits process and descriptor counts.
No network interface, host filesystem, catalog persistence or transfer grants
are provided. This supports tiny CLI fixtures, including Store hello-world 29
and a signed Flatpak app invoking its own runtime script. It does not recreate
snapd, AppArmor, Flatpak namespaces, D-Bus or portals.

For Flatpak `--wayland-display PRIVATE_DIR`, also build the dedicated guard:
`cc -static -O2 -Wall -Werror -DOZMA_WAYLAND sdk/foreign-guard.c -o target/foreign-guard-wayland`.
It permits guest-local Unix sockets for Wayland. Signed application and runtime
scripts started Weston using the development profile's libraries. Explicit
`--flatpak-extension NAME` projects a pinned direct application extension
into a new `extensions/` subdirectory. Nested dependencies require explicit
commit pins at import and explicit names when staging their contents.
The Mousepad fixture signs separate application, runtime and extension
commits. It puts GTKSourceView and schemas in the runtime and libmousepad in
the extension. Other libraries still come from the development profile.

For eligible Store chains, `--snap-base PACK HEAD NAME SNAP_ID ASSERTIONS`
requires a separately pinned base with offline assertions. The guest extracts
it into `/tmp/base` and exposes `SNAP_BASE` and library paths. This does not
mount a system root. For the core20 snapcraft-runner subset, the guest extracts
the x86-64 2.31 loader and libc and runs the approved binary via that loader.
Set `OZMA_HELLO_SNAP` and `OZMA_CORE20_SNAP` to the downloaded `.snap` paths
with sibling `.assert` files. The tested pair is GNU hello 42 and core20 3015.
For `tree` revision 68 and core22 revision 3177 use `OZMA_TREE_SNAP` and
`OZMA_CORE22_SNAP`. The guest runs both launcher scripts with the verified
base's Bash, loader, libc and libtinfo. No host user files are mounted.
No interface connections are granted. Alternate commands with environment
expansion are excluded. The test accepts only the pinned Store identities.
To reproduce, set `OZMA_FOREIGN_TESTS=1` plus the SDK's Store fixture/helper
environment variables and run `test_foreign_guest` with the normal VM fixtures.

### Combined development regression

Build `all`, the static foreign guard and the SQLite-enabled Rust bridge.
Build the SQLite migration helper as described above. Set `OZMA_SHELL_QEMU_TEST=1`
to launch Weston through a real catalog selection and confirmation under Xvfb.
That case also requires XTest, `xwininfo` and ImageMagick `import` to inspect
the private virtual display. It verifies rendered pixels and a saved receipt.
Review the trusted inputs listed in `scripts/test-desktop-integration.py`.
Use absolute paths in a private shell environment file, including `PYTHONPATH`
for the SDK, `PATH` for OSTree and `SQLITE_AMALGAMATION` for the SQLite tests.
Optionally build `target/gl-viewer` and set `OZMA_EGL_CHECK=1`. From OzmaOS:

```sh
systemd-run --user --wait --pipe --same-dir --unit="ozma-desktop-test-$$" \
  -p Delegate=yes -p OOMPolicy=continue bash -c \
  'source "$1" && exec python3 scripts/test-desktop-integration.py --approve-trusted-fixtures' \
  _ "$FIXTURE_ENV_FILE"
```

This launches trusted development images, tests delegated resource exhaustion
inside the disposable unit, starts Xvfb and exercises the file-backed audio
path. The device command tests use mocks. Do not run it in a shared service.

## Provider design and research

Keep [ozmad](ozmad.md) as the only host supervisor. Start execution research
with Flatpak applications, followed by strict application snaps. After
upstream identity and dependency verification, test the upstream runtime
inside a managed Linux guest. Run snapd and its required service manager
there. Give guests separate identities, no shared home or administrative
sockets and only explicitly brokered access. Guest identity alone cannot
authorize an application. Native support requires separate qualification:

* [Flatpak](https://docs.flatpak.org/en/latest/under-the-hood.html): preserve
  `/app`, `/usr`, extensions and per-installation data. Enforce [permissions](https://docs.flatpak.org/en/latest/sandbox-permissions.html),
  filter bus traffic and broker portals for files, capture and devices.
* [Snap](https://documentation.ubuntu.com/core/explanation/security-and-sandboxing/):
  preserve revision/common data, base mounts, layouts and command chains.
  Require enforceable filesystem, device, syscall and interface restrictions.
  Exclude classic, devmode, privileged interfaces, daemons and hooks from
  the initial native subset. Deny unknown mandatory semantics.
* Test actual access as motivated by [Dunlap et al., SACMAT 2022](https://doi.org/10.1145/3532105.3535016).
  Compare upstream behavior with controlled GUI and CLI fixtures. Verify
  denied home, bus, device and cross-app access, consent revocation, cleanup,
  publisher collisions and dependency substitution before enabling launch.
* Borrow [Nix profile generation switching](https://nix.dev/manual/nix/stable/package-management/profiles)
  for per-installation selection. Pin all runtime dependencies, checkpoint
  compatible state and test interruption and revocation on rollback. Keep
  application selection independent of [Core A/B](ozmapack-ab.md).
