# Development signed generation slot staging

The normative draft boundary is recorded in
[`contracts/signed-slot-staging.md`](contracts/signed-slot-staging.md).

[`core/ozmad/src/slot_stager.rs`](../core/ozmad/src/slot_stager.rs) adds a
local artifact publication step before update metadata is changed. It accepts a
generation intent, caller-pinned key, source artifact, and already provisioned
private slot directory. It copies into a `0600` temporary file, enforces the
2 GiB artifact limit, verifies the digest and Ed25519 signature over the copied
bytes, changes the verified file to read-only, and publishes it atomically
without replacing an existing generation. The result includes the same signed
intent rebound to the published local artifact path for `UpdateTransaction`.
Temporary names use exclusive creation and skip bounded collisions, so a
stale file left by an interrupted process cannot block the next stage after a
PID/sequence reuse; the existing stale file is never truncated or reused.

The focused Rust tests cover a valid publish and signature recheck, refusing a
digest mismatch, refusing a signature mismatch, refusing symlink input and
group/world-accessible slot directories, and refusing replacement of an
existing generation. A focused recovery test seeds a stale temporary filename
and verifies staging chooses a fresh private file without changing the stale
bytes. A transaction integration test carries the published
intent into the durable update journal across injected pre-rename and
post-rename journal cuts. Before rename, reopen sees no trial and the same
staged intent can be retried. After rename with a failed directory sync, reopen
revalidates the exact read-only staged bytes and exposes the already committed
trial. The uncertain transaction handle rejects further mutations until dropped
and reopened, where callers can inspect the persisted revision before deciding
how to resolve it. The 3A recovery runner includes this selector.

This is a development host-side artifact staging primitive. It does not mount
or write an EFI System Partition, update boot entries, authorize signer keys,
enforce rollback policy, appraise boot health, or qualify power-loss behavior.
The caller-pinned key is an input, and arbitrary provisional artifacts remain
development fixtures. Qualification remains `none`.
