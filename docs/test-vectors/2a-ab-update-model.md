# Task 2A: provisional A/B update and recovery model

**Status:** test-only state model. This is model-tested progress, not 2A or 3A
qualification. Synthetic signed artifact bytes and deterministic throwaway test
keys exercise the existing descriptor verifier. No production trust root,
bootloader, disk layout, image pipeline, or real power-loss behavior is implied.

The model is in
[`core/ozmad/src/model/ab_update_model.rs`](../../core/ozmad/src/model/ab_update_model.rs).
It is intended to be included only under `#[cfg(test)]`; do not wire it into the
runtime boot or update path.

## State and oracle

The fixture starts with signed generation A active and a separately signed
recovery generation. It keeps working slot/journal state separate from durable
slot/journal snapshots. `crash_and_restart` discards all unflushed working
changes. The model applies signer allow-list, approval, and revocation checks,
then calls the existing `GenerationIntent::verify_with_pinned_key` against the
artifact bytes on disk.

Boot selection order is:

1. Reject malformed or stale journal state and try signed, currently permitted
   recovery.
2. Select a trial generation only when its artifact digest/signature and current
   approval pass.
3. Otherwise select the active generation only when it remains permitted.
4. Select signed recovery if it is permitted; otherwise fail closed.

Authority outage cannot add an approval. Only cached approval remains usable;
an online-only approval is unavailable while the authority is offline. Revoked
generations are never selected, including as fallback.

## Covered model cases

- Interruption after writing B but before slot flush leaves A selected.
- Interruption after slot flush but before trial-journal flush leaves A selected.
- A durable trial record selects B only after B verifies and is approved.
- Commit and rollback take effect only after their journal flush; interruption
  before flush retains the prior durable transaction state.
- Wrong signer, altered artifact, stale journal, and malformed journal cannot
  select an unverified slot.
- Authority outage does not widen approval; revoked fallback leads to signed
  recovery, and revoked recovery fails closed.

These fixtures exercise synthetic journal/slot boundaries only. They do not
prove atomicity or flush semantics of any filesystem/device, trusted-key
authorization in firmware, boot-chain measurement, real signed A/B image boot,
or the settings/handoff obligations in 3A. Report this slice as
`model-tested` only.
