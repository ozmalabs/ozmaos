# Task 1C: exclusive-volume model vectors

**Status:** model specification and bounded test vectors; not an executable
backend or a fencing qualification. This repository remains architecture/docs
only, so these vectors deliberately do not introduce production code or a fake
that could be mistaken for real storage support.

These vectors map to task **1C — Model one exclusive volume** in
[`reference-build-tasks.md`](../reference-build-tasks.md#bounded-tasks), specifically
its 1C row, and the capacity and lease rules in
[`storage-and-data-plan.md`](../storage-and-data-plan.md).
An implementation of this model may claim only `model-tested`.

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
epoch have drained. Expiry alone, issuer intent, a lost acknowledgement, or an
unreachable backend is never evidence of fencing. Until proof is available the
resource remains `held/unknown`; no new owner may write. The backend's durable
epoch is separate from the issuer journal and cannot be rolled back by restoring
an issuer snapshot. Issuance must derive a strictly newer epoch from durable
backend state; if that state cannot be consulted, it must fail closed.

## Deterministic bounded vectors

Each row starts from a fresh fixture unless its steps say otherwise. The model
does not use clocks or randomness: tests advance an explicit logical step and
expiry boundary.

| ID | Steps | Required assertions | Plan mapping |
|---|---|---|---|
| V1 aliases | Resolve `/mnt/a` and `/dev/mapper/v1` to `backing-A`; admit owner A through the first alias, then request a second exclusive grant through the other. | Both aliases identify one canonical backing and one budget. Owner B is rejected while A holds it; no duplicate reservation is created. | 1C canonical backing aliases; storage plan “two mount aliases … one budget”. |
| V2 expiry and drain | Grant A generation 1 / epoch 1; open a writer at epoch 1 and queue an effect; advance beyond expiry; request B; fence backend to epoch 2; drain effects. | Expiry by itself leaves `safe_to_reassign=false`. Before fencing and drain, B is denied and state is held/unknown. After durable backend rejection of epoch 1 on existing and new handles **and** drain, `safe_to_reassign=true`; only then may B receive epoch 2 or later. | 1C old open writer, expiry, transfer oracle; storage plan lease expiry/reassignment. |
| V3 lost fence acknowledgement | Repeat V2; backend durably installs epoch 2 and rejects epoch 1, but the acknowledgement is lost. | Issuer cannot infer success from timeout and does not grant B based only on its journal. State is held/unknown. A subsequent authoritative backend query proving durable epoch 2 plus rejection on both handle classes and completed drain can permit transfer; absent that proof it cannot. | 1C lost fence ack; no false reassignment. |
| V4 partition | With A's old handle open, partition issuer from backend at expiry; request transfer to B. | No backend proof is possible, so no new grant. Existing writer is not assumed revoked; state remains held/unknown even if issuer lease expired. | 1C partition; 1C “otherwise … held/unknown”. |
| V5 stale issuer restore | Persist backend epoch 7 separately from issuer journal; save issuer snapshot at epoch 7; fence to durable backend epoch 8; restore old issuer snapshot and request a grant. | Restored issuer data cannot lower backend epoch or re-authorize epoch 7. A new grant must use an epoch greater than 8 after backend proof/drain; if backend durable state is unavailable, reject the request. | 1C issuer generation/epoch persistence and snapshot restore. |
| V6 capacity, unreflected | `(free=60 GiB, outstanding=40 GiB, already_reflected=0 GiB, headroom=0 GiB)` | Unreflected outstanding is `max(0, 40-0)=40 GiB`; allocatable is `max(0, 60-40-0)=20 GiB`. | 1C capacity example; storage plan accounting lines 271–280. |
| V7 capacity, reflected | `(free=60 GiB, outstanding=40 GiB, already_reflected=40 GiB, headroom=0 GiB)` | Unreflected outstanding is `max(0, 40-40)=0 GiB`; allocatable is `max(0, 60-0-0)=60 GiB`. Do not subtract the reservation twice. | 1C capacity example; storage plan accounting lines 271–280. |

## Bounded test obligations

A future executable model should implement the state and predicates above and
run exactly these seven deterministic vectors as unit tests, plus bounded
enumeration of the transition orderings among expiry, fence request, ack loss,
partition/reconnect, restore, and drain. For every enumerated state assert the
safety invariant:

```text
new_owner_granted => backend_rejects_old_epoch_on_existing_and_new_handles
                    && old_epoch_effects_drained
                    && new_epoch > durable_backend_epoch_before_transfer
```

Enumeration must be finite and documented (for example, all event sequences up
to length 6 over the listed events); it is not a proof about arbitrary backends,
crash persistence, filesystem semantics, or concurrent distributed authorities.
No filesystem, device, network, QUIC, or platform implementation is in scope.
