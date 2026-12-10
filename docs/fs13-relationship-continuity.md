# FS13 relationship continuity model

`core/ozmad/src/relationship_continuity.rs` defines a bounded transaction for
switching one relationship from a source provider to a destination provider.
The transaction preserves the source revision, session observation pin, and
cursor throughout retries. The destination has its own provider-scoped
revision, which may differ; the model requires a matching lowercase SHA-256,
and the local adapter verifies exact bytes on readback. Cutover additionally
requires explicit source stale-writer-fence evidence and effect-drain
acknowledgement.

`RelationshipContinuityJournal` persists the transaction and source-bound
effect-drain acknowledgement in a bounded, checksummed snapshot. It uses a
single-writer `flock`, owner-only state and lock files, rejects symlinks and
hard links, and publishes through synced temporary file, atomic rename, and
parent-directory sync. A parent-sync failure after rename returns
`CommitOutcomeUnknown`, so callers must reopen and inspect. Cutover remains
terminal after reopen.

Fourteen focused journal tests cover reopen, exact revision+digest, absent or
mismatched acknowledgements, sequential provider hops, commit uncertainty,
corrupt state, links, and concurrent open. With the optional SQLite feature, two
adapter tests cover local-provider copy and replay. The
multi-hop case cuts over from A to B, reopens, then starts B to C and proves
that the new hop must carry its own observation pin, source fence, and drain
acknowledgement; evidence from A cannot authorize B's cutover. Fence and drain
acknowledgements are still caller-supplied model inputs. The journal does not
contact a provider, perform real fencing or effect draining, support
cross-provider rollback, or qualify live relationship continuity.

An injected parent-directory sync error after rename returns
`CommitOutcomeUnknown` for a cutover. The test confirms in-memory state matches
the published candidate and that reopening observes the terminal cutover and
its drain receipt; a repeat cutover is rejected. The injected syscall-boundary
case does not model actual power loss or establish that any filesystem honors
the sync request.

With `sqlite-provider`, `copy_verified_item` reads the pinned source revision
through the local provider interface, checks its revision and SHA-256, persists
the destination's current CAS base before writing with the transaction ID as
the idempotency key, then reads back the assigned destination revision and
verifies exact bytes and digest before recording it. The source and destination
revision IDs may differ. The focused restart test starts with source revision 1
and an existing SQLite destination head at revision 1; copying the same item
creates destination revision 2. It drops and reopens both stores and the
journal after the SQLite commit but before destination recording. Retry reuses
the persisted base revision 1 and returns the original receipt for revision 2.
The provider labels and identities are trusted composition inputs; the method
does not establish backend identity, stale-writer fencing, effect drain, or
cutover authority. Cutover remains denied without fresh source acknowledgements.

Before the first provider read or write, the adapter also persists the exact
owner/item binding alongside the transaction. Exact retries must use the same
binding; retargeting an otherwise byte-identical transaction to another owner
or item is rejected before provider effects. A legacy transaction that already
has a destination base or destination identity but lacks this binding fails
closed because its original target cannot be reconstructed safely. Eighteen
focused FS13 tests cover owner/item retarget denial, ambiguous legacy-progress
denial, exact retry, and legacy snapshot compatibility. This is local model
evidence only.

The `relationship-continuity-v1-legacy.json` fixture is a pre-change version 1
journal with the original transaction shape and checksum, before the optional
destination CAS base field existed. The compatibility test opens and verifies
that snapshot, retains its source pin, then resumes against a local revision 3
and a nonempty SQLite item at revision 1. It persists base revision 1, writes
destination revision 2, and reopens to confirm the base and both content
identities remain durable. This checks journal schema compatibility and local
process-restart recovery; it is not an external contract migration or power-loss
claim.

The deterministic [`relationship-continuity-v1.json`](test-vectors/relationship-continuity-v1.json)
vector records a post-cutover transaction. Unit tests exercise missing and
mismatched prerequisites, pin preservation, restart serialization, and the
terminal post-cutover state.
