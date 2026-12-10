# Task 1C: exclusive-volume model vectors

**Status:** the specification is exercised by a local synthetic Rust model
under `core/ozmad/src/model/exclusive_volume_model.rs`, compiled only in the
test harness. The model passes the vectors as part of `cargo test -p ozmad`;
it is not a storage backend or fencing qualification. It is deliberately not
wired into runtime paths and cannot be used to claim shared-storage support.

These vectors map to task **1C — Model one exclusive volume** in
[`reference-build-tasks.md`](../reference-build-tasks.md#bounded-tasks), specifically
its 1C row, and the capacity and lease rules in
[`storage-and-data-plan.md`](../storage-and-data-plan.md). These vectors were
reconciled against SDK main at `4207a77`. The SDK's
generation-management contract adds request-scoped receipts around handoff; it
does not replace this backend oracle. A `prepared`, `cutover`, or `released`
receipt is not by itself proof that an old fencing epoch is rejected or that its
effects have drained. An implementation of this model may claim only
`model-tested`.

The test harness now joins `GenerationManager::verify_transition_receipt` to the
transfer model. Only the exact `Cutover` disposition can satisfy the receipt
side of that join; independent epoch proof, rejection of existing and newly
opened stale handles, and effect drain remain mandatory. Lost-reply recovery
reopens the provider and inspects/replays the same request. `Prepared`,
`Released`, and receipt-only `Cutover` states all leave ownership held. This is
test-only model composition and does not create a runtime storage adapter.

The library also exposes `core/ozmad/src/local_volume_fence.rs`, a bounded
single-host file-backed epoch gate for reference-adapter experiments. It
serializes token checks and token advancement with `flock`, publishes each
strictly increasing epoch using file sync, rename, and parent-directory sync,
and can run a local write callback while holding the same lock. Its focused
tests reopen the journal and confirm an old writer is denied and its callback
does not run after advancing epoch 7 to 8. A concurrent regression test holds
an admitted callback open while another handle advances the epoch; advancement
must wait for the callback to finish, after which the old token is denied.
This is an adapter primitive only: all effects must pass through the callback,
and it cannot revoke external handles, distributed writers, or effects outside
the process/API boundary.

Journal parsing also bounds the read itself to 33 bytes and rejects content
over 32 bytes, so a file-growth race after the metadata check cannot cause an
unbounded read. The oversized-journal test covers rejection only; it does not
expand the adapter's single-host fencing scope.

## Reference state and rules

Model one logical exclusive volume backed by a canonical backing ID. Multiple
presentation aliases (mount paths, device-mapper paths, etc.) resolve to that
same ID and therefore share one owner, epoch, and capacity budget. State is:

```text
canonical_backing_id
aliases: set<alias>
backend_epoch: durable monotonic integer
issuer_journal: { generation, epoch, owner, expiry }
issuer_snapshot: optional saved issuer_journal (may be stale)
old_handle: { open, accepted_epoch, pending_effects }
partitioned: bool
fence_ack: acknowledged | lost | none
drain: drained | pending
```

`safe_to_reassign` is true only if the backend durably rejects the old epoch on
both existing and newly opened handles, and all effects accepted under the old
epoch have drained. An SDK generation-management receipt (`prepared`, `cutover`,
or `released`) records an operation disposition; it does not establish this
predicate. Expiry alone, issuer intent, a lost acknowledgement, or an
unreachable backend is never evidence of fencing. Until proof is available the
resource remains `held/unknown`; no new owner may write. The backend's durable
epoch is separate from the issuer journal and cannot be rolled back by restoring
an issuer snapshot. For a transfer, capture the old writer epoch and durable
backend epoch before fencing. Install a fence epoch strictly greater than both;
B uses that same epoch only after fence proof and drain. Verify old and newly
opened handles presenting the old epoch cannot write, then verify a write by B
succeeds. A subsequent transfer allocates another epoch. If required backend
state cannot be consulted, fail closed.

## Deterministic bounded vectors

Each row starts from a fresh fixture unless its steps say otherwise. The model
does not use clocks or randomness: tests advance an explicit logical step and
expiry boundary.

| ID | Steps | Required assertions | Plan mapping |
|---|---|---|---|
| V1 aliases | Resolve `/mnt/a` and `/dev/mapper/v1` to `backing-A`; admit owner A through the first alias, then request a second exclusive grant through the other. | Both aliases identify one canonical backing and one budget. Owner B is rejected while A holds it; no duplicate reservation is created. | 1C canonical backing aliases; storage plan “two mount aliases … one budget”. |
| V2 expiry and drain | Grant A generation 1 / epoch 1; open a writer at epoch 1 and queue an effect; advance beyond expiry; request B; record any prepared receipt; fence backend to epoch 2; drain effects. | Expiry and a prepared receipt by themselves leave `safe_to_reassign=false`. Before fencing and drain, B is denied and state is held/unknown. After durable backend rejection of epoch 1 on existing and new handles **and** drain, `safe_to_reassign=true`; only then may B receive epoch 2. | 1C old open writer, expiry, transfer oracle; storage plan lease expiry/reassignment; SDK rule that prepared is not exclusive ownership. |
| V3 lost fence acknowledgement / receipt recovery | Repeat V2; fence request ID is `handoff-7`; backend durably installs epoch 2 and rejects epoch 1, but the fence acknowledgement is lost. The SDK `reconcile` receipt may also be delayed/lost. | Do not create a new mutation ID or infer success from timeout. Inspect/replay the original scoped request according to the generation-management contract. Missing receipt coverage is `uncertain`, so state remains held/unknown. A receipt only establishes the recorded operation disposition; transfer additionally requires independent backend proof of durable epoch 2, rejection on both handle classes, and completed drain. | SDK managed-handoff lost-reply/inspect vector plus 1C lost fence ack; no false reassignment. |
| V4 partition | With A's old handle open, partition issuer from backend at expiry; request transfer to B and attempt receipt inspection. | No backend proof is possible, so no new grant. Existing writer is not assumed revoked; state remains held/unknown even if issuer lease expired. A missing/unavailable receipt is not treated as `not-found` unless history coverage proves absence. | 1C partition; SDK incomplete-history uncertainty; no reassignment while held/unknown. |
| V5 stale issuer restore | Persist backend epoch 7 separately from issuer journal; save issuer snapshot at epoch 7; fence to durable backend epoch 8; restore old issuer snapshot and retry an old request ID, then request a new grant. | Restored issuer data cannot lower backend epoch or re-authorize epoch 7. An identical request ID returns only its recorded disposition; conflicting reuse fails. A new grant must use an epoch greater than 8 after backend proof/drain; if backend durable state is unavailable, reject the request as uncertain/held. | 1C issuer generation/epoch persistence and snapshot restore; SDK replay-before-generation and conflict rules. |
| V6 capacity, unreflected | `(free=60 GiB, outstanding=40 GiB, already_reflected=0 GiB, headroom=0 GiB)` | Unreflected outstanding is `max(0, 40-0)=40 GiB`; allocatable is `max(0, 60-40-0)=20 GiB`. | 1C capacity example; storage plan accounting lines 271–280. |
| V7 capacity, reflected | `(free=60 GiB, outstanding=40 GiB, already_reflected=40 GiB, headroom=0 GiB)` | Unreflected outstanding is `max(0, 40-40)=0 GiB`; allocatable is `max(0, 60-0-0)=60 GiB`. Do not subtract the reservation twice. | 1C capacity example; storage plan accounting lines 271–280. |

## Bounded test obligations

An external model harness exists at
[`ozmalabs/ozmaos` branch `task/deterministic-vector-harness`](https://github.com/ozmalabs/ozmaos/tree/task/deterministic-vector-harness)
(reviewed commit `2148180`). It currently passes **21 model-only tests** for 1C
and 1D. This checkout now has its own test-only model and vectors. The local
synthetic model tracks scoped request IDs, operation dispositions, and
independent backend proof as separate inputs; it does not implement the SDK
generation-management service receipt contract or qualify a backend. SDK
receipt conformance still requires the shared contract vectors and a qualified
provider.

The bounded transition enumerator tests every sequence of lengths 0 through 6
inclusive over ten event types (`expiry`, `handoff_request`, `fence`,
`ack_loss`, `partition`, `reconnect`, `restore`, `drain`, `backend_proof`,
`transfer_attempt`), checking each transition prefix. This is 1,111,111 event
sequences including the empty sequence. The order permits successful paths such
as expiry → handoff request → fence → drain → backend proof/reconcile → transfer
attempt, and also attempts transfer before the required evidence exists. Keep
this exact bound and event set explicit or revise both oracle and harness
together. For every enumerated state assert the safety invariant:

```text
new_owner_granted => backend_rejects_old_epoch_on_existing_and_new_handles
                    && old_epoch_effects_drained
                    && new_epoch == installed_fence_epoch
                    && installed_fence_epoch > max(old_writer_epoch, durable_backend_epoch_before_fence)
```

Enumeration is not a proof about arbitrary backends, crash persistence,
filesystem semantics, or concurrent distributed authorities. The model also
does not establish generation-service receipt durability, authenticated binding
scope, or native provider conformance; those need their own shared vectors and
host/backend evidence.

The local focused composition test now joins a reopened `LocalVolumeFence` to
the durable `GenerationManager` cutover path. It advances the local epoch,
reopens the fence, verifies that a callback using the old token runs no effect,
and supplies that epoch observation to the transfer model. A cutover receipt
and epoch proof still leave the reservation held while an old effect is
pending; only after the modeled drain does the new owner receive the epoch and
successfully use the callback guard. This is local single-host test evidence.
It covers only operations routed through the epoch callback and does not
revoke arbitrary handles, prove filesystem/device enforcement, survive physical
power loss, or establish distributed fencing or SDK receipt conformance.
