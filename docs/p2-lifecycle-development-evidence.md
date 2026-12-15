# P2 capability lifecycle development evidence

Status: **OzmaOS side partial; joined P2 gate remains open.**

## O1 handler integration update (2026-12-16)

The test/QEMU-only `CapabilityLifecycleHandler` in
[`capability_control_lifecycle.rs`](../core/ozmad/src/capability_control_lifecycle.rs)
now composes O1 start, observe, stop and cancel operations with the existing
`CapabilityWorkerControl`, launch registry, workload service, local lease
backend and authenticated worker channel. Its authorization context is only
constructible inside the crate from trusted policy inputs and binds operation,
dispatch, request ID, generation, signed membership credential, trusted lease
context and local time. The request body contributes only the dispatch
selector. Exact operation, request and dispatch binding is checked again by
the handler.

The NativeProcessBackend fixture now routes start and exact start retry,
post-readiness observation, and stop after revoke through this O1 handler.
The child still proves its identity separately over the authenticated worker
channel. Both `p2_shared_fixture_runs_through_recovery_revoke_stop_and_cleanup`
and `p2_shared_fixture_runs_with_native_process_and_authenticated_worker_channel`
pass, along with `cargo check -p ozmad --features qemu-smoke`.

This advances handler composition only. `prepare` remains unsupported at this
boundary because trusted manifest/admission and provider-grant resolution are
not composed. `reconcile` remains unsupported without a trusted host readmit
proof; `revoke` remains on the separate signed-revocation path. The fixture
does not establish production peer-to-controller authentication, verified
provider grants, durable outer O1 request receipts, successful same-owner
readmission after an Ozmad restart, or hard process-tree containment. Keep the
joined P2 gate open and preserve those gaps in its result.

- Shared candidate fixture: `docs/test-vectors/capability-worker-lifecycle-v1.json`
- Fixture SHA-256: `e9af0784cba805531ccea53c3698aeec421bf5f740bcbc8d76edcc8903033b69`
- OzmaOS test: `cargo test -p ozmad p2_shared_fixture_runs_through_recovery_revoke_stop_and_cleanup -- --nocapture`
- Result: passed on the development in-process `CapabilityWorkerControl` composition with synthetic membership/provider authority and a fake backend.

A second selector now exercises the same lifecycle vector through
`NativeProcessBackend` and the authenticated worker channel:
`cargo test -p ozmad p2_shared_fixture_runs_with_native_process_and_authenticated_worker_channel -- --nocapture`.
It registers a read-only copy of the test executable as the workload artifact,
launches the fixture worker through the native process backend, and uses
`NativeProcessWorkerPeerPolicy` to authenticate the exact live direct child
PID. It commits and replays start/readiness, reopens admission/workload and
dispatch journals while retaining the Ozmad backend's live child, rejects
same-owner readmission as `RecoveryRequired`, revokes the worker session,
fences and drains the native child, and verifies stop/cleanup. A competing
resource lease is denied without increasing the unique start count or maximum
live owner count.

This native backend test explicitly enables the existing test-only uncontained
launch bypass. `NativeProcessBackend` reports process-tree containment as
unsupported in this configuration; the test proves exact direct-child binding
and best-effort process-group cleanup, not hard containment. The simulated
restart reopens provider/controller journals while the Ozmad process retains
its child handle; it does not restart Ozmad or recover/adopt a child after
Supervisor restart.

The test reads the fixture's qualified identities, dispatch lease, request IDs, grant sets, and lifecycle sequence. It prepares once, starts once, and delivers the one-use launch secret to a test child process. The child authenticates over the Unix worker socket; peer policy binds its kernel PID to the exact child and checks dispatch, generation, workload and SDK lease. The authenticated worker channel supplies readiness. The test discards the committed readiness reply, reopens both provider and dispatch journals, replays readiness exactly, and inspects the recovery marker. Because this provider has no safe same-owner readmission protocol, the test records that path as unsupported and reconciles by trusted revocation and fence/drain. It then calls stop idempotently and checks cleanup.

Verified in this development test:

- maximum concurrent fake owners: 1;
- unique committed start effects: 1 despite exact retry;
- fixture effective operation set equals the intersection of controller and provider test grants;
- SDK service-dispatch lease and Ozmad resource lease remain distinct;
- the resource reservation remains held until the exact newer drain acknowledgement;
- late readiness evidence is rejected after revocation; and
- stop after revocation is idempotent and does not fence twice.

The NativeProcessBackend variant independently reads the vector's controller
and provider operation sets and checks that their intersection equals the
fixture's expected effective set. This is vector consistency evidence only;
the synthetic grant sets are not resolved or enforced by a signed provider
grant at the native process effect boundary.

Unsupported or not established:

- no authenticated provider-grant signature or production broker endpoint is exercised (the worker socket is test-only);
- same-owner process readmission remains unsupported: after journal reopen, the persisted dispatch/workload tuple and process observation cannot restore the volatile authenticated worker session; the fixture now asserts that the exact dispatch/revision/generation start attempt returns `RecoveryRequired` without a second start or owner;
- controller adapter and production O1 workload backend are not composed, so this does not establish the joined P2 gate;
- Ozmad Supervisor restart/readmission is not covered by the NativeProcessBackend integration; and
- the fixture is a development candidate, not an SDK wire contract. A44 identity and provider-grant proposals remain pending joint review.

## Cgroup-backed QEMU attempt (2026-12-16)

The P2 probe is now wired into the existing QEMU cgroup-v2 smoke runner using
`NativeProcessBackend::open_with_cgroups`, the authenticated Unix worker
channel, and the shared fixture above. The candidate kernel was
`/tmp/ozmaos-3b-explicit-algorithm-policy-20261215/inputs/provisional-vmlinuz`
(SHA-256 `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`).
The existing cgroup-v2, native-backend, and trusted-launcher checks passed in
the guest. P2 reached `prepare=committed,spawned=0`, then did not reach worker
readiness. A diagnostic rerun used a separate directory owned by the allocated
workload UID. The `--p2-worker` main marker and worker-entrypoint marker were
both written; the worker then reported `Broken pipe (os error 32)` during its
channel exchange, and the backend observed `ProcessExited`. The earlier
root-owned, mode-0711 marker directory was not writable by the worker, so that
attempt's missing marker was inconclusive. The guest run failed and emitted
no closed boot report. Do not count this as P2 QEMU evidence or a joined
controller gate pass.

The failed attempts exposed and fixed an empty-revocation-journal setup bug,
a report-file read race, readiness sampling before process startup, and the
worker socket's parent-directory permissions. The current blocker is the
worker channel closing during the hello exchange before readiness is recorded.
The validator's five focused unit cases pass, and the
QEMU smoke target compiles with `qemu-smoke`; neither substitutes for a guest
pass.

O1 remains a cross-tree blocker: the controller `ozma-capability` workload
trait has no Ozmad-backed implementation in the reviewed P1 tree. This guest
probe exercises the OzmaOS native backend directly and does not call the
controller's local adapter or an O1 backend. Preserve separate P2 gates for
controller adapter composition, production provider-grant authentication,
same-owner Ozmad restart adoption, and hard containment outside this
development cgroup guest.
