# Bounded reference-build plan: dashboard to recovered Core

## Scope and execution rules

Prove one narrow slice: a dashboard app with a compact status protocol and one
private setting, running on a QEMU OzmaOS Linux Core and a named Windows host;
the Core status subscription is forced through kernel QUIC. Then interrupt a
Core update and prove authorized recovery and setting readback. This is a
reference slice, not a physical-board or product release.

This repository is architecture/docs only. Canonical SDK/schema and host SDK
work belongs in [`ozma-sdk`](https://github.com/ozmalabs/ozma-sdk); QUIC adapter,
TLS trust and live transport tests belong in the Ozma transport repository;
kernel/image work belongs in the selected kernel/image build repository. Keep
issues/PRs there and record their URLs, commit IDs and artifact digests in the
task report here. Do not fork or copy the SDK contract into `ozmaos`.

At task start, check prerequisites and record one of `ready`, `blocked` (with
owner/dependency), or `passed`. Stop at blockers; do not replace a missing
security check with a skip or fallback. Every result includes exact host/guest
versions, command, source revision, input fixture, artifact digest, expected and
actual outcome, and retained evidence. Distinguish `model-tested`,
`guest-tested`, `native-host-tested`, `kernel-path-security-qualified`, and
`physical-board-qualified`; one label never implies another.

**Current prerequisite status (2026-12-07): 0A contract exists; execution remains
blocked before host qualification.** The SDK registers draft
`org.ozma.portable-app/1` on `main` (reviewed SDK snapshot `05e1e2d`, superseded
by `bbb0598`). It
defines host-authenticated app context, required/optional capability grants,
private settings receipt/revision semantics, bounded logging and typed denials.
The schema and golden vectors are envelope/model evidence, not a qualified
provider. The app does not receive ambient filesystem, object-store, library
search or media-byte access. Private settings are host-bound app-scoped key/value
state, not storage-view entries. V1 has no settings-delete operation; JSON null
is a value, and replacement/removal is not secure-erasure evidence. See the
canonical SDK profile and [object-storage profile](https://github.com/ozmalabs/ozma-sdk/blob/main/spec/prose/profiles/object-storage.md)
for filesystem/object semantics. The old submodule gitlink may not contain this
contract; pin/update it only through a reviewed Ozma dependency change. 0A is
therefore no longer blocked on schema design, but 1A/1B/2C still require the
canonical SDK fixtures and real provider implementations/qualification. No
linux-next commit/config,
matching kernel QUIC module/helper, module signing pipeline, or QEMU Core image
pipeline has been selected. Create owning issues and record URLs/revisions
first. Recheck this list at each task start; do not report plan rows as executed
merely because fixtures were written.

The SDK's generation-management service contract was added after the snapshot
above (current reviewed SDK `bbb0598`, draft revision 1). Its `reconcile`, `inspect`,
`cancel` and `release` operations provide scoped generation receipts and
idempotency/recovery semantics. They do not qualify OzmaOS lease issuance,
backend fencing, effect drain, or cutover. Before a runtime or mesh handoff task
starts, pin the contract and fixtures, then define the OzmaOS binding scope,
durable receipt journal, external-effect reconciliation and backend proof needed
for each state. Keep `uncertain` held; do not treat prepared/released as exclusive
ownership or safe reassignment.

**0B inspection result:** the inspected Ozma transport adapter is explicitly a
stub: readiness is false and bind/connect return `NotImplemented`. The current
`dev/kernel-build/` path targets Linux 6.12.74 for USB gadget modules, not
linux-next QUIC. No QUIC module source, matching UAPI/TLS helper, QUIC kernel
config, or module-signing/image path was found. Existing userspace pinning is
not implemented by the kernel path, so no kernel trust-profile gate can pass.
Smallest next prerequisite is an owner-provided retrievable kernel commit that
contains the datapath/UAPI, plus the matching userspace helper and a reviewed
peer-trust design. Do not begin 2K/2B or claim kernel QUIC support until those
exist and are tied to an image generation.

## Frozen v1 fixtures

### Portable application fixture (SDK draft baseline; host qualification pending)

Use the canonical SDK schema and vectors for app identity/digest, host-authenticated
context, required/optional capability negotiation, private settings, bounded log
request and typed denial. The dashboard status subscription and compact wire
binding remain separate contract work: do not invent app capability IDs or infer
that the portable-app profile defines transport subscriptions. Exercise missing
required capability rejection before side effects, explicit missing-optional
reporting, `accepted` versus `committed(revision)`, and lookup after a lost reply
using the original request ID. Preserve SDK idempotency/revision-conflict and
declared crash-model semantics. Use the canonical dashboard manifest unchanged on Linux and Windows. The host
binds its required `settings.namespace` to the authenticated app identity at
activation; keyed requests cannot select a namespace. On each host, give two
authenticated apps the same namespace and key, write different values, and
verify that each reads back only its own value. V1 has no delete
operation (`value: null` stores JSON null). Do not equate settings with filesystem
objects, or report replacement/unlink as secure erasure. Exercise bounded-log
drop/quota and typed denial. Same source and manifest; native builds per host.

### Compact status wire fixture

`flags-v1`: `online=bit0`, `muted=bit1`, `charging=bit2`; bits 3–7 MUST be zero.
Exact payload for `(true,false,true)` is `0x05`. Bind canonical schema bytes,
field ordering, widths/endianness, unknown-field policy, required feature set,
profile ID/revision, digest algorithm/domain separator, delivery semantics and
channel/session context. Pin byte-for-byte binding and digest vectors in the
SDK. Never hash native struct layout or serializer-dependent output.

`indicator-snapshot-v1` means latest state wins. Stream binding is ordered. The
datagram envelope carries subscription generation and sequence. Fixture sends,
in order: `(gen 1, seq 7, 0x01)`, `(1,9,0x05)`, duplicate `(1,9,0x05)`, delayed
`(1,8,0x02)`, old generation `(0,99,0x03)`. Expected: accept first two; mark
duplicate idempotent; reject last two as stale; visible state remains `0x05`.
New generation begins with an explicit full snapshot. Event-stream profiles
report gaps and require resync. A side-effecting command is not a snapshot: it
requires a request ID and durable deduplication at the effect boundary or
returns `outcome_uncertain`; it is never blindly retried. Equal payload encodings
with incompatible delivery semantics do not bind.

### Kernel transport trust profile

Before implementing a live gate, publish a versioned profile specifying:

- which peer identity the pin identifies and how it binds to authenticated TLS;
- exact certificate/public-key pin type, rotation overlap and revocation rules;
- TLS profile, ALPN, server-name rules, stream/datagram policy;
- subscription authorization claim and exact dashboard status capability;
- revocation freshness maximum and behavior when the revocation source is stale;
- negative fixture identities, wrong pins, unauthorized subscription and
  expected typed errors.

Map each check to code that enforces it. If the kernel/libquic path cannot
enforce a required check, stop: do not weaken policy or pass the kernel gate.

## Bounded tasks

| ID | Owner / prerequisite | Deliverable and exact exit oracle |
|---|---|---|
| **0A — Consume canonical portable app contract** | `ozma-sdk` draft merged; pin canonical SDK snapshot | Bind this plan to the exact SDK commit/fixture digest. Do not fork the schema or invent settings namespace/delete semantics. Validate shared envelope vectors, then keep native-provider and host-security qualification as separate gates. Compact transport binding is not implied by `org.ozma.portable-app/1`. |
| **0C — Consume generation-management contract** | `ozma-sdk` draft at `bbb0598`; workload broker and storage/backend owners | Pin `generation-management-draft-1.json`, SDK infrastructure prose and handoff golden vector by commit/digest. Map `reconcile`/`inspect`/`cancel`/`release` onto authenticated caller+binding scope and a recoverable local receipt journal. Test identical retry, conflicting ID reuse, stale generation, lost reply/inspect, incomplete receipt history (`uncertain`), prepared-without-ownership, delayed release, and cancellation eligibility. SDK vector ends at a `released` receipt; prove separately that lease release, backend fencing, and I/O drain authorize no unsafe reassignment and that release does not mean deletion. SDK model tests alone cannot pass this gate. |
| **0B — Kernel/image feasibility & trust profile** | Ozma transport + kernel/image owners | Record exact retrievable linux-next source URL, commit and hashes; patches; toolchain/container; config; UAPI; module/helper revisions; module signer/trust policy; update owner/cadence; and trust profile above. Test peer must support both endpoint roles. Prove forced-kernel selection fails closed if unsupported. Any pin/TLS/ALPN/revocation requirement without an enforcing adapter blocks 2K/2B; no user-space result substitutes. Retain build provenance and profile vectors. |
| **1A — Codec/profile conformance** | Separately pinned SDK transport/profile contract; not 0A alone | Implement `flags-v1`, static canonical binding and specified packet schedule. Assert each packet accept/drop and final `0x05`; reject all other 248 octets, empty/trailing data, mismatched digest/schema/delivery, stale generation and no-common-profile. Property-test full-reference ↔ packed roundtrip and preserve minimized failing traces. Dynamic profile negotiation remains a later task. This codec/binding is not defined by `org.ozma.portable-app/1` or the generation-management contract. |
| **1B — Durable private setting** | Canonical SDK draft; Linux broker owner | Pass the instance recovery cases below. Implement the SDK receipt contract without changing it: host-bound namespace, monotonic revision, expected-revision conflict, stable request-ID idempotency and `settings.lookup` of the original write receipt. Inject process death before write, between temp write/flush/rename, after durable commit/before reply, then host restart. Expected old complete revision before commit, new complete revision after acknowledged commit; never partial. State exact backend and flush primitive. Qualify only the declared crash model; power-loss claims are separate. No portable delete operation; `null` is a JSON value, and secure erasure is not inferred. |
| **1C — Model one exclusive volume** | `ozmaos` fake backend; no storage vendor dependency; 0C receipt rules consumed | Fake state machine: canonical backing ID merges mount aliases; one issuer; epochs durable separately from issuer journal; old open writer exists. Exercise handoff receipts as well as expiry, lost fence ack, partition, issuer snapshot restore and transfer. New grant succeeds only after backend rejects old epoch on existing/new handles and drains effects; a prepared/released receipt alone never suffices. Otherwise state remains `held/unknown`, not reassignable. Assert capacity fixtures `(60 free,40 unreflected reserved,0 headroom)=20` and `(60,40,40 already reflected,0)=60 GiB. This proves model only, not real backend fencing. |
| **1D — Unlock protocol model** | Boot/security owner | Fake verifier/protector with named boot profiles: `protected-approved`, `development-mutable`, `unknown`. Verifier issues a one-use challenge; evidence/grant bind challenge, authenticated session, device, generation, measurements, volume and key epoch. Assert replay, wrong session/device/volume, stale policy, revoked generation, and production evidence on mutable boot are denied; no DEK appears in messages/logs. User vault remains locked. Model result is not hardware attestation qualification. |
| **2A — Bootable, recoverable QEMU Core** | Image owner, reproducible inputs, guest boot layout and test signer ready | Build and verify signed A/B generations and signed recovery. Boot each permitted generation, reject an unauthorized image, and record build and boot evidence. This gate and the 3A recovery matrix can run without kernel QUIC. |
| **2K — Kernel-enabled QEMU image** | 2A and 0B must pass | Build signed Core generation with exact kernel/module/helper tuple. Verify source/build hashes, booted generation, signature and signer enforcement. Negative install: unsigned, wrong-signer and ABI-mismatched module rejected. Socket-open check proves availability only, not transport/security qualification. If image pipeline or signing policy is not available, mark blocked. |
| **2B — Forced-kernel trust/session gate** | 0B, 1A, 2K; trust-profile test peers available | In guest, run dashboard status profile with kernel QUIC forced on Core and userspace peer, then swap roles. Correlate each test connection with runtime socket/backend evidence; fail if fallback or proxy handled it. Exercise stream and datagram fixture. Wrong pin, wrong identity, revoked peer, stale revocation, unauthorized subscription, wrong ALPN/profile and unavailable kernel each produce expected denial and **zero delivered status payloads**. Positive result records handshake/trust/backend evidence and actual helper/UAPI digests. No generic echo-only pass. Portable-app conformance (0A) supplies the app identity/capability context only; generation-management receipts (0C) do not qualify the transport path. |
| **2C — Windows 11 native provider** | Canonical SDK draft, 1B; pin Windows edition/build and settings backend before run | Build same app source/manifest. Run all portable-app fixture cases: authenticated context, required/optional capability negotiation, settings commit/reopen/lost-reply lookup, bounded log/drop report and typed denial. Run compact binding/packet schedule only against its separately pinned SDK transport contract, not as part of `portable-app/1`. Record exact settings backend/API and only the tested crash model. Process termination cannot support a power-loss claim. MacOS remains a distinct, unpassed host. |
| **3A — Trial update/recovery matrix** | 1B, 0C, 1D, 2A; A/B layout, signing keys, recovery medium and offline policy decided | Pass the trial-write rollback cases below. Name boot slots A/B, durable journal records and each persistence boundary. For every boundary inject power-loss simulation before/after write+flush; record booted slot, verifier decision, data integrity and recovery path. Cover authority outage, candidate B approved, A revoked, fallback A still permitted, and neither permitted. Exercise receipt inspection after lost update/handoff replies; uncertainty must not trigger a second owner or broaden the measurement allowlist. Expected: boot only a currently permitted generation; if none, signed recovery while preserving ciphertext. QEMU is crash simulation, not hardware power-cut proof. |
| **3B — End-to-end reference slice** | 0C, 1A–1D, 2A, 2K, 2B, 2C, 3A; real fencing backend only if shared storage is claimed | Seed setting `revision=r1,value=0x05`. Stage signed B; before image promotion, commit `r2/0x06` during trial and lose the reply. With fallback A permitted, require A booted, `r2/0x06` and its original receipt recoverable under the authenticated recovery binding, user vault still locked, and a fresh forced-kernel session passing 2B. Reconcile the generation mutation by its original scoped receipt. If receipt/effect state is uncertain, keep ownership held and do not launch a replacement. When kernel transport is unavailable, expect typed `backend_unavailable`, **zero status payload**, no userspace fallback. If only fake fencing ran, label result `model-tested`, omit shared-volume support claim, and block shared storage promotion. Retain all child artifacts and one pass/blocked matrix. |

### Instance recovery cases (1B and 2C)

First lose a committed reply with the instance still live: lookup by the
original request ID returns its original revision without another mutation.
Then restart the host and issue a fresh authenticated session. Exercise two
paths: (1) the host explicitly rebinds the original instance’s receipt scope
after verifying continuity under current authority; (2) no such binding is
available. In (1), recover the receipt. In (2), the client retains an uncertain
outcome and does not repeat the write. A different instance presenting the
same request ID receives no original receipt. Reading the latest setting does
not identify which request wrote it. Record which path the provider supports.

### Trial-write rollback cases (3A)

Run a compatible trial B that commits a new setting while A is still eligible
for fallback. Exercise both delivered and lost commit replies. Interrupt before
image promotion; boot authorized A and verify the new value, revision and
receipt via the authorized continuity path above, with no second mutation.
An incompatible trial must instead prove either that it defers writes without
acknowledging commitment until promotion, or that it durably disables fallback
to incompatible A before acknowledging a write and uses authorized compatible
recovery. Reject any run that reports commitment and restores pre-trial data.
Record the policy tested; only the compatible case qualifies the 3B scenario.

## Shared-storage promotion subgate

Before any build advertises shared exclusive volumes, choose one actual backend
and prove 1C against its persistent fence semantics, open-handle revocation,
restart/restore behavior and failure modes. Until then, support only local
single-node volumes or nonexclusive read-only sharing with an explicit contract.
Never infer backend fencing from the fake model.

## Promotion boundary and reports

The reference slice is guest-tested only. Before advertising a physical prefab,
repeat relevant boot/power-cut, hardware protector, fencing and transport gates
on a named board/backend. Each report lists independent statuses for
`model-tested`, `guest-tested`, `native-host-tested`,
`kernel-path-security-qualified`, and `physical-board-qualified`; include exact
unpassed/blocked rows. A second Windows/macOS host, dynamic negotiation,
secrets providers, other boards/distros and VM runtime are separate tasks.
