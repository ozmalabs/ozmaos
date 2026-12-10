# Task 3A: trial write and rollback model vectors

**Status:** exercised by the local synthetic model at
`core/ozmad/src/model/trial_rollback_model.rs`; tests pass through
`cargo test -p ozmad trial_rollback_model`. This covers model behavior only.
It does not implement or qualify a settings provider, generation receipt
service, A/B image selector, boot verifier, or QEMU power-loss recovery.

## Frozen fixture

- Active authorized generation A; candidate B is a compatible trial and A
  remains authorized for fallback.
- Initial setting is revision `r1=0x05`.
- Write request is `write-1`, bound to authenticated app instance
  `app-instance-1`, with value `0x06`.
- The model supplies authorization and continuity as explicit booleans. They
  represent independent provider decisions and are not inferred from a setting
  value or request ID.

The model caps retained write receipts at 4,096 and setting values at 1 MiB,
matching the local private-settings provider's limits. Request and app-instance
IDs use that provider's 256-byte identifier bound and character set. Exact
replay remains available when the receipt table is full; new writes fail before
changing the revision or value. Revision and mutation counters fail closed at
integer exhaustion. This keeps the test model's retained state bounded and
does not qualify an actual settings provider or power-loss behavior.

## Deterministic vectors

| ID | Steps | Required result |
|---|---|---|
| V1 delivered reply | Commit `write-1` during compatible trial B and deliver the reply; roll back to still-authorized A. | A is active; setting remains revision 2/value `0x06`; exactly one mutation occurred. |
| V2 lost reply with continuity | Commit the same write but lose the reply; roll back to A; explicitly authorize continuity for `app-instance-1`; look up and retry the original request. | Lookup/retry return the original revision 2 receipt; no second mutation occurs. |
| V3 different instance | After V2-style rollback, use `app-instance-2` with the same request ID. | Deny receipt access and retry; no second mutation. |
| V4 continuity unavailable | Lose the reply, roll back, and leave continuity unauthorized. | Keep `outcome_uncertain`; prohibit retry as a new mutation. The latest value alone does not resolve the receipt. |
| V5 incompatible trial | Begin an incompatible trial and request the write. | Defer until promotion; do not acknowledge commitment or mutate the setting. |
| V6 authority loss after revocation | B is trial-eligible only from online approval; authority then becomes unavailable and A is revoked. | Do not boot B from stale online approval. Select independently permitted signed recovery, or fail closed if recovery is also revoked. |
| V7 rejected trial outcome reopen | Record a signed test rejection for trial B bound to its journal revision, artifact digest, and boot-attempt ID; close and reopen the update journal. | A remains active, B is no longer pending, and the exact rejection metadata survives reopen. Development candidate ordering contains only A and recovery. |
| V8 fallback authorization matrix | With authority unavailable: reject B while A remains permitted; then expire A; separately revoke A and B; finally revoke recovery too. | Select A only while its current cached permission remains valid. If A and B are rejected/expired, select only independently permitted signed recovery. If recovery is also revoked, fail closed without selecting A or B. The model's `expired` set is an abstract policy input, not a clock or expiry verifier. |

This model covers the compatible rollback case from task 3A only. A guest run
must still inject interruption at actual persistence boundaries, use the real
settings provider's declared crash model, and prove the update selector boots
only a currently authorized generation. It must recover receipts only under
the provider's authorized same-instance continuity policy.

The `UpdateTransaction` development journal also covers V7 with a test-signed
rejection bound to the candidate digest and boot-attempt ID. Reopening confirms
the active A descriptor, absence of a pending B trial, and retained rejection
metadata. The signing key is a local test authority; this does not establish
trusted health appraisal, durable boot selection, or power-loss recovery.

The update journal now takes an owner/mode-checked nonblocking single-writer
lock for both initialization and reopen. A second opener or initializer is
rejected until the current transaction is dropped; reopening after release
succeeds. This protects against concurrent journal writers in the local
process model, not against malicious root, network filesystems, or power loss.

The adjacent A/B update model includes V6 and V8 authority/selection cases.
They exercise an abstract trust-policy matrix over signer validity,
cached/online approval, revocation, expiry input, and recovery. They remain a
synthetic policy and journal model: they do not exercise a production
authority, clock-based expiry verification, durable boot selector, or power-loss
behavior.

## Provisional QEMU report and validator

The boot-count runner now records a machine-readable report for the seed A,
interrupted B trial, A fallback with revision/receipt readback, and manual
recovery UKI with a reopened synthetic rejection receipt. It records hashes for
the source revision, tools, provisional kernel, OVMF/test certificate, Core and
helpers, exact-sized ESP partition and final ESP image, state disk, signed
UKIs/initrds, firmware variables, and per-phase guest logs. The ESP is
formatted as a partition-sized image matching the GPT partition length, then
embedded in the disk before QEMU boots.

The retained run is
`/tmp/ozmaos-3a-bootcount-report-2026-12-10/bootcount-trial-report.json`,
SHA-256 `86a084239940b65338248aec375633565eab6846b7eb551789982bd47b1e89fe`.
`scripts/validate-qemu-bootcount-report.py REPORT --verify-files` checks the
exact report schema, phase order/outcomes, development-only limits, and size
and digest of every referenced file. Four host tests cover valid reports,
reordered/missing phases, improper qualification claims, and artifact
mutation. This adds report integrity checks; it does not qualify physical
power loss, production signing, or health appraisal.
