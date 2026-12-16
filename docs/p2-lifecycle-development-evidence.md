# P2 capability lifecycle development evidence

Status: **OzmaOS side partial; joined P2 gate remains open.**

## O1 handler integration update (2026-12-16)

The test/QEMU-only `CapabilityLifecycleHandler` in
[`capability_control_lifecycle.rs`](../core/ozmad/src/capability_control_lifecycle.rs)
now composes O1 prepare, start, observe, reconcile, revoke, stop and cancel operations with the existing
`CapabilityWorkerControl`, launch registry, workload service, local lease
backend and authenticated worker channel. Its authorization context is only
constructible inside the crate from trusted policy inputs and binds operation,
dispatch, request ID, generation, signed membership credential, trusted lease
context and local time. The request body contributes only the dispatch
selector. Exact operation, request and dispatch binding is checked again by
the handler. For Prepare, the authorizer supplies a trusted
`CapabilityPrepareRequest`; its dispatch request ID must match both the O1
request ID and trusted admission context, and its intent dispatch ID must
match the O1 selector. Request JSON never carries admission authority.

The cgroup-backed QEMU fixture now routes Prepare, Start/retry, Observe,
Reconcile, Revoke, Stop and Cancel through this O1 handler and its synthetic
trusted resolver. Prepare commits revision and lease state with zero starts or
owners. The NativeProcessBackend fixture routes start and exact start retry,
post-readiness observation, and stop after revoke through this O1 handler.
The child still proves its identity separately over the authenticated worker
channel. Both `p2_shared_fixture_runs_through_recovery_revoke_stop_and_cleanup`
and `p2_shared_fixture_runs_with_native_process_and_authenticated_worker_channel`
pass, along with `cargo check -p ozmad --features qemu-smoke`.

The final O1 cgroup-v2 QEMU report is
`/tmp/ozmaos-p2-o1-prepare-20261216/boot-report.json`, SHA-256
`db84cb7dd5b4acfca75779bfebe77933012c1e45711ac4e919cdae32e544d60f`; guest-log
SHA-256 `e54fed0d9ea0735ada30ac1c1b3bd0c8fe7ed50e0e995911ebbabc3a0f1d16b6`.
It records Prepare in the O1 operation list, one live owner and one committed
start effect, interrupted readiness reply replay, exact outer receipt replay,
readmission fail-closed without replacement, revoke/fence/drain, late-readiness
denial, and cgroup cleanup. Report qualification is `none`.

This advances development handler composition only. The Prepare resolver is
fixture-only; production manifest/admission resolution and provider-grant
verification remain unsupported. `reconcile` is read-only: it reports
recovery required, readmission unsupported, and no replacement started.
`revoke` routes through the existing signed-revocation and fence/drain path
using trusted authorizer context. These paths do not provide production
peer-to-controller authentication or verified provider grants. Same-owner
readmission after an actual Ozmad restart and joined controller P2 remain open.

## Internal O1 receipt journal scaffold (2026-12-16)

The Unix cfg(test/qemu-smoke)-only
[`capability_control_receipts.rs`](../core/ozmad/src/capability_control_receipts.rs)
adds a low-level single-writer journal, not endpoint composition. A future
trusted authorizer supplies opaque scope bytes; the journal stores only their
domain-separated digest and keys receipts by that scope digest plus request ID.
It hashes the complete serialized request bytes. A fresh call returns an
execute token only after Pending is atomically written and synchronized. An
exact completed request replays the saved serialized response; a changed body
under the same scope and request ID conflicts. Reopening a Pending request
returns Unresolved and never invokes a handler or re-executes an effect.

`cargo test -p ozmad capability_control_receipts::tests -- --nocapture` passes
six focused cases cover terminal replay after reopen, changed-body conflict,
unresolved Pending after reopen, isolation between opaque scopes, single-writer
lock enforcement, and an explicit caller reconciliation that completes a
reopened Pending token before exact retry replay. This scaffold does not
authenticate those scopes, call a handler, perform reconciliation, wire a
listener, or establish production durability or recovery policy. Do not count
it as the O1 outer receipt gate or joined P2.

- Shared candidate fixture: `docs/test-vectors/capability-worker-lifecycle-v1.json`
- Latest fixture SHA-256: `545bde19801149c67da641cdcbe1d743b6b202d5fd2308f2228e8dc6e6c1dfbc`;
  earlier retained runs use `e9af0784cba805531ccea53c3698aeec421bf5f740bcbc8d76edcc8903033b69`.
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
the guest. Stage-specific breadcrumbs localized earlier failures to
single-writer dispatch journal ownership: the worker channel handler tried to
open the journal before the controller released it, then retained its handle
while waiting for revoke, and the stale-readiness check reopened it before
dropping the controller handle. The probe now signals controller-handle
release before readiness handling, drops the handler handle after committing
readiness, and releases the controller handle before reopening for the late
readiness denial check. These are probe lifecycle fixes; they do not weaken
peer authentication, launch-handle checks, or cgroup enforcement.

An earlier opt-in run of the native-backend lifecycle probe passed with command
`OZMA_QEMU_BOOT_SECONDS=90 scripts/qemu-cgroup-v2-smoke.sh --p2 /tmp/ozmaos-3b-explicit-algorithm-policy-20261215/inputs/provisional-vmlinuz /tmp/ozmaos-p2-cgroup-qemu-verified`.
Its closed development report is
`/tmp/ozmaos-p2-cgroup-qemu-verified/boot-report.json`, SHA-256
`3fc91ec54f093398b69c51fb46c9993d866ecb33facb4e8baa82ddbe20c377e6`; guest
log SHA-256 is
`3bfd5b51f0aeaf8626d8cf940a33c6c2a2f54c3f4c57c44407a2575fe4c1b3ae`.
The shared fixture digest is
`e9af0784cba805531ccea53c3698aeec421bf5f740bcbc8d76edcc8903033b69`. The
report records hard cgroup process-tree containment, one live owner and one
start effect, authenticated readiness with exact interrupted-reply replay,
no replacement after unsupported same-owner readmission, one fence, denied
late readiness, zero active sessions, and cgroup removal after cleanup.
Qualification remains `none`.

O1 remains a cross-tree blocker: the controller `ozma-capability` workload
trait has no Ozmad-backed implementation in the reviewed P1 tree. This guest
probe exercises the OzmaOS native backend directly and does not call the
controller's local adapter or an O1 backend. Preserve separate P2 gates for
controller adapter composition, production provider-grant authentication,
same-owner Ozmad restart adoption, and hard containment outside this
development cgroup guest. This QEMU result still does not run Kiro's local
adapter or a production O1 endpoint and does not prove Ozmad process restart
adoption.

### O1 framed transport increment (2026-12-16)

The QEMU-only P2 probe now routes Start, exact Start retry, post-readiness
Observe, Stop, and Cancel through `capability_control_protocol::serve_one_with_timeout`
over `UnixStream::pair`, using the existing `CapabilityLifecycleHandler`.
Its test authorizer binds the kernel PID/UID/GID to the expected fixture
process and maps that peer to fixed membership/trusted context for the fixture
dispatch. It accepts only the exact fixture request IDs and operations;
identity, grants, generation, and authority are never read from request JSON.
The independent authenticated worker socket path is unchanged. The closed
development report now records this exact transport and authorization scope,
and its validator rejects a missing marker or a downgraded transport claim.

Focused local validation passed: the fixture authorizer test, eight report
validator tests, the `qemu-smoke` build used by the guest runner, shell syntax,
`scripts/preflight.sh`, full `scripts/check.sh`, and `git diff --check`. The
first targeted guest attempt stopped in the
pre-existing cgroup smoke sequence before any P2 marker with
`cgroup-v2-smoke-error=natural workload exit was not observed`. Its log
`/tmp/ozmaos-p2-o1-transport-20261216/qemu.log` has SHA-256
`54aeda7500ec2bcd20d09f9bf7ba9f1c2cd3db049657b10cf4f40739a7233167`; no
closed report was produced.

A single retry passed using
`OZMA_QEMU_BOOT_SECONDS=90 scripts/qemu-cgroup-v2-smoke.sh --p2 /tmp/ozmaos-3b-explicit-algorithm-policy-20261215/inputs/provisional-vmlinuz /tmp/ozmaos-p2-o1-transport-20261216-r2`.
The closed report
`/tmp/ozmaos-p2-o1-transport-20261216-r2/boot-report.json` has SHA-256
`52b5cf8863893e8794dda7e4c4a95e331da3eb3f5067dbef580089865e29c7fc`; its
guest log SHA-256 is
`b5f97f03a411e15cd93f86c8f904dd4ec614c9a6804018137c33bdb9a3f03e64`. The
report validates the O1 framed transport marker and closed field together
with the cgroup lifecycle observations above. Qualification remains `none`.

The socketpair test and synthetic authorizer exercise transport framing and
handler composition only. They do not provide a production listener, trusted
controller identity, provider-grant verification, Kiro's controller adapter,
or joined P2 acceptance. Keep qualification `none` and these gates open.

### O1 receipt replay QEMU increment (2026-12-16)

The QEMU-only P2 path now wraps `CapabilityLifecycleHandler` with the
Unix-only `O1EndpointReceiptJournal` while retaining the canonical
`capability_control_protocol::serve_one_with_timeout` transport. The handler
wrapper is reached only after the server has validated and authorized the
request. It hashes the complete serialized typed request envelope under a
fixed synthetic scope, persists Pending before calling the lifecycle handler,
and persists the complete serialized `CapabilityControlResponse` before the
server sends it. This request digest covers the normalized typed envelope; it
does not retain the original JSON frame bytes.

The guest rejects an unauthorized request before creating a receipt, exposes
a preseeded Pending receipt as `Uncertain` without invoking Start, and returns
`Conflict` for a changed typed operation under the same scope and request ID.
It then executes Start once, drops the client reply, closes and reopens the
receipt journal, and retries the exact same Start request ID. The retry returns
the exact saved response bytes; the report separately records one outer O1
receipt replay, one inner workload start effect, and one maximum live owner.
This O1 response replay is separate from the worker readiness receipt replay
recorded by the lifecycle fixture.

One targeted run passed:
`OZMA_QEMU_BOOT_SECONDS=90 scripts/qemu-cgroup-v2-smoke.sh --p2 /tmp/ozmaos-3b-explicit-algorithm-policy-20261215/inputs/provisional-vmlinuz /tmp/ozmaos-p2-o1-receipts-20261216`.
The closed report
`/tmp/ozmaos-p2-o1-receipts-20261216/boot-report.json` has SHA-256
`665d5b8bc004d1cf7047b65dd4a1f686b604387241ff5a7458714ff848e57271`; its
guest log SHA-256 is
`4bfca2d8274c39ef1f42b3957aca849992c19b4422d433cada480aaac480053e`. The
provisional kernel SHA-256 remains
`83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`, the
shared fixture digest is
`e9af0784cba805531ccea53c3698aeec421bf5f740bcbc8d76edcc8903033b69`, and
qualification is `none`.

Six receipt-journal tests, both P2 shared-fixture lifecycle selectors, the
QEMU-feature build, and ten closed-report validator tests pass locally. The
scope bytes and peer allowlist are synthetic development inputs. This does not
install a production O1 endpoint, prove provider-grant authentication, run
Kiro's controller adapter, resolve Pending work automatically, or establish
same-owner adoption after an Ozmad restart; joined P2 remains open.

### O1 Reconcile and Revoke QEMU increment (2026-12-16)

The shared fixture now has a Reconcile request ID; latest fixture SHA-256 is
`545bde19801149c67da641cdcbe1d743b6b202d5fd2308f2228e8dc6e6c1dfbc`.
The QEMU probe routed Reconcile and Revoke through the versioned O1 framed
handler and receipt wrapper. Reconcile reported `recovery_required`,
`readmission=unsupported`, and `replacement_started=false`; the run retained
one start effect and one live owner. Revoke used the fixture's signed
revocation snapshot, fenced and drained the worker, denied late readiness, and
left Stop/Cancel idempotent with zero active sessions and no remaining cgroup.

Command:
`OZMA_QEMU_BOOT_SECONDS=90 scripts/qemu-cgroup-v2-smoke.sh --p2 /tmp/ozmaos-3b-explicit-algorithm-policy-20261215/inputs/provisional-vmlinuz /tmp/ozmaos-p2-o1-reconcile-revoke-20261216`.
The closed report SHA-256 is
`c87f6f61df0a399e2ee6918c13f5528570bf6ae83e151ac66802ea412dc055ef`; guest-log
SHA-256 is
`7f90cf7b32a61c3f16ae91986b84226d38b4b6d883b19f6eff3cc71ae6dae2aa`. The
report validator passes. It records hard cgroup process-tree containment for
this development guest, one live owner/start effect, authenticated worker
readiness and interrupted-reply replay, O1 outer receipt replay, and cleanup.
Qualification remains `none`.

Focused validation also passed: QEMU authorizer selector 1/1, both shared P2
Rust lifecycle selectors 1/1, report-validator suite 11/11, and
`cargo fmt --check -p ozmad`. An initial guest attempt stopped before lifecycle
execution because the fixture lacked `p2-reconcile-1`; adding the request ID
changed the fixture digest above, and the rerun passed.

This is still OzmaOS-only development evidence. The peer allowlist and
authority are synthetic; the receipt scope is synthetic; the QEMU guest kept
the provider process alive while reopening state, so it does not prove actual
Ozmad process restart/adoption. Production O1 admission resolution for Prepare,
listener/authorizer and receipt policy, verified A4 provider grants, and Kiro's
controller `WorkloadBackend` adapter remain open. Do not mark joined P2 complete.

### O1 backend capability report (2026-12-16)

Added the versioned O1 `capabilities` operation so the controller adapter can
query the selected provider's enforcement report before dispatch. The
`LocalLeaseBackend` capability report defaults to all unsupported; the native
lease adapter delegates to the actual `NativeProcessBackend` declaration. The
QEMU P2 path verifies `trusted_artifact_verification=hard` and
`process_tree_containment=hard` before Prepare, then records `capabilities` in
the O1 operation set. The query is dispatched through the same strict framed
handler and receipt wrapper as lifecycle calls; request selectors carry no
authority.

Validation: report-validator tests passed 13/13; the shared fake-backend P2
selector passed 1/1; `cargo check -p ozmad --features qemu-smoke` passed. The
first guest run executed the capability query but its report failed the strict
marker-order check; the corrected report contract and rerun passed:
`OZMA_QEMU_BOOT_SECONDS=90 scripts/qemu-cgroup-v2-smoke.sh --p2
/tmp/ozmaos-3b-explicit-algorithm-policy-20261215/inputs/provisional-vmlinuz
/tmp/ozmaos-p2-o1-capabilities-20261216-r3`. The closed report SHA-256 is
`6a21cfa1cd3dd45021890ec635829724fa01be5b764ac2e60c9c3d42787d3bbc`, guest
log SHA-256 is
`ea6001342b5e34d5fd23a9dc958b7fd0366c3c49ef0103fcfd6e9ac348a39161`, and the
fixture SHA-256 is
`545bde19801149c67da641cdcbe1d743b6b202d5fd2308f2228e8dc6e6c1dfbc`.
Qualification remains `none`.

This makes the provider capability report available to Kiro's adapter; it
does not run that adapter. The QEMU peer/grant authority and receipt scope
remain synthetic, and actual Supervisor restart adoption, production O1
composition, and joined P2 remain open.

### P2 QEMU rerun with journaled launch and readiness replay (2026-12-16)

The cgroup-v2 P2 guest was rerun against the local Ubuntu 6.8.0-155 kernel
package and QEMU 8.2.2 after the launch-intent changes. The first attempt
exposed a fixture bug: the post-reopen readiness retry used a placeholder OS
resource lease ID instead of the worker's authenticated readiness record. The
worker-channel receive path now returns the validated evidence, and the fixture
retries those exact bytes. The native-process authenticated-worker selector
passes, and the QEMU runner reports a valid development-only P2 result.

The guest observed one owner and one committed start effect, hard cgroup
containment, authenticated readiness, exact replay after reopening the
dispatch journal, revoke/fence, denial of late readiness, and cleanup. The
fixture digest remains
`545bde19801149c67da641cdcbe1d743b6b202d5fd2308f2228e8dc6e6c1dfbc`;
report SHA-256 is
`43bf0ad6cc0349d9fdb5c282f13cb97388713def829a9913252e0c6cc9c439f4` and guest-log SHA-256 is
`09f5b3a69a675b54c62d3ca7973ad8396a4445b353fe194927f6aa8840b68145`.
The retained report and log are
[`capability-p2-qemu-2026-12-16.json`](evidence/capability-p2-qemu-2026-12-16.json)
and [`capability-p2-qemu-2026-12-16.log`](evidence/capability-p2-qemu-2026-12-16.log).
Qualification remains `none`. Synthetic authority, missing production O1
composition, unsupported same-owner process adoption, and the absent Kiro
`WorkloadBackend` run mean the joined P2 gate remains open.

### A4.4 worker lease handoff (2026-12-16)

The worker launch channel is version 2. Its authenticated welcome now returns
the full verified SDK lease identity, including scope kind and qualified
`{mesh,id}` scope, alongside the distinct Ozma resource lease ID and fencing
epoch. Workers echo all of those fields in readiness, which Ozmad compares
against the trusted dispatch record before persisting. The dispatch journal
envelope is version 4 because its stored readiness shape changed; older
envelopes fail closed. A launch registry rejects a replacement generation
whose resource epoch does not exceed the previously issued generation's epoch.

Focused launch epoch/non-aliasing and readiness scope-binding tests pass, as
does the native process authenticated P2 fixture. This is a local in-process
development boundary; registry epoch history is volatile and does not claim
restart adoption. The worker still receives no controller authority, and the
production O1 listener remains uninstalled.

### Cross-process controller adapter slice (2026-12-16)

A separate `qemu-smoke` binary, `o1-p2-dev-endpoint`, serves schema-v3 O1
requests over a Unix socket. It composes the fixture authorizer, lifecycle
handler, and durable outer receipt journal. The opt-in controller integration
launched this process, waited for `OZMA_O1_DEV_READY <socket>`, then passed
Prepare loss/replay across controller backend reopen, Start/Observe, Reconcile,
signed Revoke while the owner was live, Cancel, Observe, Stop and final Observe
through the real cross-process socket.

The final endpoint audit recorded nine executed outer receipts, one replayed
receipt, one dropped Prepare reply, one launch-secret delivery, one committed
start effect, one fence, and zero live owners at cleanup. Controller package
tests, warnings-denied Clippy, formatting and diff checks passed. This is
local, opt-in development evidence. The controller candidate retains the
audit at
`/applications/data/projects/ozma-wt/controller-o1-backend/ozma-capability-workload/evidence/o1-p2-dev-endpoint-audit.json`,
SHA-256 `0a493919d37aeea03f9e11aeec97c75c032ea7463cb60e7b729002bfb4202726`.

The endpoint models a single logical owner and does not spawn a worker. Its
synthetic `b*64` artifact digest is bound in trusted fixture state but is not
loaded or verified; artifact verification is reported `observed_only`.
Containment and worker readiness are unsupported, same-owner endpoint restart
adoption is unsupported, and A4 provider-effect grants are outside this
fixture. The synthetic O1 token/provider and membership authority do not
establish production authorization. Joined P2 remains open.

### Native worker readiness acknowledgement retry (2026-12-16)

The native-process QEMU P2 fixture now sends readiness over its authenticated
worker session and waits for an acknowledgement. Ozmad first commits the
readiness receipt, then the fixture intentionally drops that acknowledgement.
The child retries the identical readiness frame on the same authenticated
session; the server returns the stored replay acknowledgement. The fixture
asserts the request ID and `replayed=true`, then reads the worker's process
status and verifies the O1 observation reports readiness while the cgrouped
child remains the single running owner. This is a real worker reply-loss retry,
separate from the O1 Start reply loss and from the later exact journal replay
assertion.

Focused selector passed:
`cargo test -p ozmad --features qemu-smoke p2_shared_fixture_runs_with_native_process_and_authenticated_worker_channel -- --nocapture`.
Full P2 QEMU command:
`OZMA_QEMU_BOOT_SECONDS=90 scripts/qemu-cgroup-v2-smoke.sh --p2 /tmp/ozmaos-3b-explicit-algorithm-policy-20261215/inputs/provisional-vmlinuz /tmp/ozmaos-p2-o1-worker-ack-20261216-r2`.
Validated development report `/tmp/ozmaos-p2-o1-worker-ack-20261216-r2/boot-report.json`,
SHA-256 `82e1fda0b11ccd6371ff094d7a020859bb450bf54dfe2562e8e93aaf47f0704a`;
guest log SHA-256
`a41ad5d7cb69ca50ad4fc6dc29aaf6d64123a43cc62cf26f0768eedf350730fe`.
Qualification remains `none`. Same-owner adoption after actual Ozmad restart,
production authorization and provider-effect grants, and joined P2 remain open.

### Forwarded O1 owner and native worker P2 rerun (2026-12-16)

The rebased candidate at `9947fdc` (`1ab1b32` base) was exercised through the
forwarded Unix socket, bounded queue and serialized owner loop. Its QEMU run
used the existing provisional kernel and accepted the native worker's
authenticated readiness frame, dropped and replayed the readiness
acknowledgement, observed exactly one owner and one committed Start effect,
then revoked/fenced and removed the cgroup. The controller integration test
also launched the actual `o1-p2-dev-endpoint` binary and drove Prepare,
Start/Observe, Reconcile, Revoke, Cancel, Stop and final Observe across the
socket. It recorded nine executed receipts, one exact replay, one dropped
Prepare reply, one Start effect, one fence, one launch delivery, and no live
owners after cleanup.

Rebased QEMU report:
[`boot-report.json`](evidence/capability-p2-forwarded-owner-2026-12-16-r6/boot-report.json),
SHA-256 `6f7d1e2109280cdd975c9b68adff844e652c5740b3ed590b8d31680c02744bc0`;
guest log SHA-256
`348412414048d9360a913dfa4eb5e33331e9d6328a986791c9edfd975a12a953`.
Controller endpoint audit SHA-256
`eef659dbbeebed91df897ca03b100618be610084128501bfd3d30eaa128fc3fc`.
The candidate accepts the current unpublished schema directly; no legacy
compatibility path is required. `cargo build` for the endpoint, the opt-in
controller integration (1/1), the focused Ozmad P2 selector, warnings-denied
Clippy, report validation, its 13 validator tests, formatting and diff checks
passed.

These are development-only results. The endpoint used by the controller
integration has a logical synthetic owner and does not spawn a process or
prove readiness. Native readiness is established only by the separate QEMU
fixture. Same-owner adoption after an actual Ozmad restart remains unsupported;
the fixture reconciles without replacement, then revokes and fences. Production
issuer/bootstrap, provider-effect grants, production O1 installation and
qualification remain open (`qualification=none`).

### Same-owner recovery identity foundation (2026-12-16)

The native workload journal is now greenfield format 2 and records the
launch-time boot ID, process start time, assigned workload UID/GID, cgroup
leaf, and optional trusted dispatch/generation/fencing binding. A lifetime
single-writer lock prevents two backend instances from controlling the same
journal. Cgroup recovery can open an existing private leaf without cleanup;
when all persisted identity checks match, it pins the exact process with a
pidfd and holds it while recovery remains unresolved. PID start time, cgroup
membership and executable digest are checked again after `pidfd_open` to
detect PID reuse or executable changes during candidate validation. Exact
artifact bytes and workload UID/GID are also checked. Failed or unavailable
identity proof leaves a populated or
unreadable cgroup untouched and the workload Lost; recovery never calls
`cleanup_stale`. New launches remove only leaves whose kernel populated state
is confirmed empty.

This is only the process identity and hold seam. It does not restore a
`CapabilityWorkerSession`, authenticate worker reconnect, or create a durable
adoption receipt. The development O1 Start path now passes trusted dispatch
ID, authorized generation and current Ozmad resource fencing epoch into the
native backend before launch. Production O1 owner composition is not installed.
A held process remains `recovery_required`; O1 effects remain denied. The
launch registry still has no distinct reconnect credential derived from
trusted persisted state, so no candidate becomes an active worker. The P2
adoption gate and actual Ozmad process restart fixture remain open. Focused
checks passed: native process 22/22, cgroup-v2 5/5 and warnings-denied Clippy.
The restart selectors use a live Linux child and pidfd against a synthetic
cgroup-v2 filesystem fixture; it does not claim kernel cgroup containment.
Journal format 1 has no compatibility path.

### Native pre-exec identity commit and shared-root lock (2026-12-16)

Before a contained worker can pass the pre-exec barrier, Ozmad now writes a
`Launching` record with its PID start time, boot ID, workload UID/GID, cgroup
leaf and trusted dispatch/generation/fencing binding. The child-side effect
fixture observes the journal before it runs. An injected persistence failure
closes the barrier, confirms cleanup, and leaves the child-side marker absent.
The recovery fixture also accepts a fully identified `Launching` record as a
held candidate after reopen.

The backend holds a second nonblocking lock for the delegated cgroup root,
keyed by its device/inode identity, alongside the journal lock. A focused test
uses separate journal owners and proves the same root is excluded while a
different root may be locked concurrently.

Native-process tests passed 26/26, cgroup-v2 tests 5/5, and warnings-denied
library Clippy passed. The child ordering test and lock test use synthetic
cgroup files. They do not establish kernel cgroup enforcement, physical crash
durability, actual Ozmad process-restart adoption, or joined P2; reconnect
authentication and the adoption receipt are still missing.

### Reconnect credential and adoption receipt foundation (2026-12-16)

Launch issuance now supplies an independent reconnect handle in the worker
environment; the one-shot launch handle remains separate. The native journal
records only the reconnect handle digest in its pre-exec identity. A
worker-channel verifier binds a reconnect attempt to the kernel socket peer,
host peer policy, expected credential digest and full `CapabilityLaunchBinding`.
The backend receipt API rechecks the pidfd-held recovery candidate, workload,
dispatch/generation/fence tuple, PID and credential digest before writing an
idempotent durable receipt. Journal validation checks the receipt's digest and
binding. The API intentionally leaves the workload held/Lost after receipt.

Focused selectors passed: reconnect token/peer/binding proof 1/1; durable
adoption receipt rejection and reopen replay 1/1; launch handle issuance 1/1;
all-target qemu-smoke Clippy and formatting passed. These selectors use a
local socket pair and a synthetic cgroup identity fixture. They do not exercise
a worker reconnect after supervisor restart. Worker retry, registry/session
restoration, adopted-process backend ownership and stop, and current resource
lease readmission remain unimplemented. This does not pass joined P2.

### Cross-process native O1 endpoint lifecycle (2026-12-16)

The synthetic `o1-p2-dev-endpoint --mode native` registers a private,
byte-identical copy of its executable (mode 0500) with the strict artifact
registry and launches it through `NativeProcessBackend`. Its explicit
qemu-smoke-only uncontained development apply path skips only the backend-kind
implicit containment requirement; it rejects explicit hard-containment
requirements and verifies that containment remains Unsupported. Normal
`NativeProcessBackend::apply` policy is unchanged. The endpoint shares one
`CapabilityWorkerControl` owner between Start and authenticated readiness.
Start releases its lock while waiting so readiness commits without reopening
the journal and misclassifying the live `process_observed` state as restart
recovery.

The native cross-process selector passed interrupted Prepare reply replay,
Start, authenticated readiness, Observe, Reconcile, Revoke, Stop and cleanup.
Its audit recorded one committed Start effect, one launch delivery,
`worker_ready=true`, maximum one live owner, one fence and zero owners after
cleanup. The logical-owner selector passed too. The alternate artifact in the
recovery tamper selector is a unique local script, avoiding host-dependent
duplicate digests from multi-call `/bin/cat` packaging.

This remains development-only: membership/controller/provider authority is
synthetic, production provider-effect grants are absent, process tree
containment is Unsupported, process stop is best-effort, and same-owner
adoption after an Ozmad restart remains fail-closed. Joined production P2
remains open; this is not host containment evidence.

### QEMU-feature reconnect owner and lost-acceptance retry (2026-12-17)

Commit `4870a08` (integrated into main as `514fdbc`) adds an explicit
`qemu-smoke` reconnect owner. It resolves a pidfd-held native recovery
candidate to the durable dispatch and current membership/resource lease,
authenticates the reconnect secret against the kernel peer PID, commits the
adoption receipt, readmits the current lease, and transfers the same process
into backend ownership. The worker handshake is version 6; this unpublished
format has no legacy compatibility target. Launch and reconnect credentials
remain separate.

The socket-pair integration test forces the first acceptance reply to fail
after adoption, then retries the exact reconnect. It passes with one adopted
process, one durable receipt digest, one returned worker session, and no
second launch. The test also covers expired membership, stale lease identity,
no-owner denial, and response-write failure cleanup. Focused reconnect tests
passed 4/4; receipt/reopen 1/1; adoption denial/positive path 1/1; launch
handshake 1/1; `cargo fmt --check` and warnings-denied Clippy passed. The
frame-read, owner-work, and response-write windows are separately bounded at
the caller timeout, 30 seconds, and 2 seconds. Synchronous filesystem
operations cannot be interrupted mid-call; over-budget results close the
provisional session and require an exact retry.

This is host-side QEMU-feature evidence using a socket pair and synthetic
cgroup/recovery fixture, not a booted QEMU guest or an installed Supervisor
restart path. The owner is not installed in production; trusted authority
issuance, production listener composition, Kiro's `WorkloadBackend` adapter,
provider grants/effect authorization, real cross-process Supervisor restart,
and joined P2 acceptance remain open. Do not count this as A4 dispatch-to-
workload or production O1 completion.

### Fresh-process Supervisor owner restart fixture (2026-12-17)

The qemu-smoke-only selector
`native_process::tests::supervisor_process_restart_adopts_retained_worker`
now exercises a real OS process boundary. The test seeds one live worker PID
and the matching native-process, dispatch, and resource-lease journals. A
separate Supervisor helper process opens the backend, identity-checks and
holds that exact candidate, then the harness kills it. A second fresh process
reopens the same journal files, verifies the persisted recovery-required
dispatch and resource-lease identity, and starts the reconnect owner. The
retained worker connects with its separate reconnect handle. Its first
acceptance reply is deliberately lost; an exact retry establishes a session
with the same PID and the same durable adoption receipt. The worker start log
contains exactly one process launch.

After rebasing onto current main, the focused test passed 1/1 in 19.14 seconds,
formatting and diff checks
passed, warnings-denied qemu-smoke Clippy passed, and the preceding in-process
lost-acceptance retry selector passed 1/1. The emitted result recorded
Supervisor helper PIDs `119181` and `119927`, retained worker PID `119155`,
`dispatch_reopened=true`, `resource_lease_reopened=true`, `launch_count=1`,
and receipt digest
`147e83e3a7fe624423a027e6d5e93e63ef5718dac4325cfbd9b445de2a16fdb6`.

This proves the development backend and reconnect owner can transfer the
same retained process across two fresh helper processes using the same durable
dispatch and lease records. The harness seeds the prior live-worker journal;
it does not boot `run_supervisor()`, exercise the full launch path in the first
process, or run in a QEMU guest. Its cgroup-v2 filesystem, membership and
controller authority are synthetic. Production owner installation, trusted
O1 issuer/policy, provider-effect grants, hard kernel containment, controller
adapter integration, A4.4 hot-swap transfer, and joined P2 acceptance remain
open; qualification remains `none`.
