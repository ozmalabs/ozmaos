# Bounded reference-build plan: dashboard to recovered Core

## Scope and execution rules

Prove one narrow slice: a dashboard app with a compact status protocol and one
private setting, running on a QEMU OzmaOS Linux Core and a named Windows host;
the Core status subscription is forced through kernel QUIC. Then interrupt a
Core update and prove authorized recovery and setting readback. This is a
reference slice, not a physical-board or product release.

This repository is architecture/docs only. Canonical SDK/schema and host SDK
work belongs in [`ozma-sdk`](https://github.com/ozmalabs/ozma-sdk); mapping
bootstrap profiles live there, while QUIC adapter, TLS trust and live carrier
tests belong in the Ozma transport repository;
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
`org.ozma.portable-app/1` on `main` (latest reviewed SDK snapshot `4207a77`;
portable-app contract retained from earlier snapshots). It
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

The SDK now registers the draft boot-integrity profile and
`org.ozma.boot-integrity-claim/1` at merged commit `e56f33e`. Pin this SDK
revision and claim schema digest when implementing a consumer. The record
contains one `claim.status`, a revocation observation, generation roles,
appraisal references, and base-bound mode/activation/rollback transitions with
requester, approval, decision, policy revisions, receipts and duties. Flexible
mode names effective Control revisions; rollback includes a reason. The
structural checker `tools/boot_integrity.py` validates consistency and a pinned
relying-party rule. It does not verify cryptographic signatures, measurements,
or that a named verifier actually ran. A schema-valid claim or a self-report
remains untrusted absent the selected provider's independent appraisal.
`08-ota.md` remains an older update sketch and is not the attestation or
enforcement mechanism. ChromeOS (production) and CachyOS (development) are
informative comparisons only, not conformance claims.

The SDK's generation-management service contract was added after the snapshot
above (reviewed SDK `bbb0598`, draft revision 1). Its `reconcile`, `inspect`,
`cancel` and `release` operations provide scoped generation receipts and
idempotency/recovery semantics. The SDK mapping-bootstrap/transport-graph draft
was added in `4207a77`; it negotiates a mapping only over a fresh authenticated
ordered/reliable bidirectional channel. Neither addition qualifies OzmaOS lease
issuance, backend fencing, effect drain, data-plane delivery, peer trust
enforcement, or cutover. Before runtime, mesh-handoff, or transport work starts,
pin the applicable contract and fixtures, then define the OzmaOS binding scope,
durable receipt journal, carrier preconditions, external-effect reconciliation
and backend proof needed for each state. Keep `uncertain` held; do not treat
prepared/released as exclusive ownership, or successful mapping negotiation as
service authorization or delivery.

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

The SDK now has mapping bootstrap v1 (current reviewed SDK snapshot `4207a77`).
It is an optional negotiation over a fresh authenticated, ordered, reliable,
bidirectional octet channel—not a kernel-QUIC protocol or trust substitute.
Before reusing it for the dashboard, specify and pin the actual mapping
descriptor, attachment/service/caller binding, direction, framing, delivery and
failure semantics. A carrier may enter the bootstrap gate only after proving
those channel preconditions and current peer/service authorization. Successful
SELECT/CONFIRM/READY does not establish the requested service operation's
authorization or delivery; the operation and transport path still need their
own end-to-end evidence.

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
declared crash-model semantics. Use the canonical dashboard manifest unchanged
on Linux and Windows. The manifest declares `settings.namespace`; the host binds
it to authenticated app identity at activation, and keyed requests cannot select
a namespace. On each host, give two authenticated apps the same namespace and key,
write different values, and verify that each reads back only its own value. V1 has
no delete operation (`value: null` stores JSON null). Do not equate settings with
filesystem objects, or report replacement/unlink as secure erasure. Exercise
bounded-log drop/quota and typed denial. Same source and manifest; native builds
per host. A receipt lookup is scoped to the authenticated app instance. After
restart/update, recover it only if the host can re-establish that same instance
binding under current authority; otherwise preserve `outcome_uncertain` and do
not retry as a new write. The SDK does not define cross-instance receipt rebinding.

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

### Implementation execution record

- Source branch: `implementation/qemu-core-bootstrap`; Core target
  `x86_64-unknown-linux-musl` (static PIE). Native Windows/macOS SDK builds
  remain independent of Core libc.
- The generated test binary was invoked directly because the harness Cargo
  wrapper suppresses runner output: **20 passed, 0 failed** (NoCloud parser and
  reader, enrollment-state model, signed generation verifier, state persistence
  and wait/restart process model).
- `cargo clippy -p ozmad --target x86_64-unknown-linux-musl --all-targets -- -D warnings`
  and `cargo build -p ozmad --release --target x86_64-unknown-linux-musl`
  passed.
- QEMU used Ubuntu's Linux 6.18.1 mainline-test kernel package
  `linux-image-unsigned-6.18.1-061801-generic_6.18.1-061801.202512121839_amd64.deb`,
  verified against published SHA-256
  `5f7692037aee0b75468e5d68f0c63f872403284570871b007db52cac46093876`.
  Extracted kernel SHA-256:
  `1dae1dd9ae8a0ede1b31467e7667d69256bc63e007848c4e51a2cf848b1bac8a`.
- QEMU direct `ozmad`-as-PID-1 boot logged a forked Supervisor child and
  generation 1. With the test-only `qemu-smoke` feature, the initial child
  exited deliberately; PID 1 recorded the failure, forked a replacement, and
  the replacement logged generation 2. No kernel panic occurred. This is
  development QEMU evidence only, not 2A: there is no signed Core image, A/B
  updater, health-commit/recovery selector, enrolled mesh, or real workload
  backend.
- The reproducible QEMU smoke script builds and verifies a static musl ELF;
  the initramfs does not need glibc libraries.
- A bounded NoCloud reader uses `/var/lib/ozma/seed/nocloud`; missing seed
  leaves the node unprovisioned, malformed input fails closed, and the
  provisioning summary omits enrollment request IDs. Parsing does not join.
- `generation.rs` validates descriptor shape and artifact SHA-256, and verifies
  an Ed25519 signature over a domain-separated statement using a caller-pinned
  public key. This does not implement trusted-key policy/rotation, boot-chain
  verification, signer authorization, slot selection, or the 2R trial/rollback
  transaction.
- `sign-core-generation` is a development-only CLI to sign and verify test
  descriptors. A sign/verify round trip with an ephemeral test key passed;
  never use it with a production key. `core/ozmad/profiles/qemu-dev.json` has
  no trusted key and makes no transport qualification claim.
- `enrollment.rs` models identity-bound authorization, expiry, replay and
  metadata-only state. A seed can only result in `AwaitingAuthorization`, never
  an issued token or enrolled claim. Local key generation, durable identity
  storage, API exchange, and certificate/revocation validation remain
  unimplemented.
- No credentialed enrollment, kernel transport, physical-board, power-cut, or
  security-policy qualification ran.

| ID | Owner / prerequisite | Deliverable and exact exit oracle |
|---|---|---|
| **0A — Consume canonical portable app contract** | SDK draft merged; pin canonical SDK snapshot | Bind this plan to the exact SDK commit/fixture digest. Do not fork the schema or invent settings namespace/delete semantics. Validate shared envelope vectors, then keep native-provider and host-security qualification as separate gates. Compact transport binding is not implied by `org.ozma.portable-app/1`. |
| **0B — Kernel/image feasibility & trust profile** | Ozma transport + kernel/image owners | Record exact retrievable linux-next source URL, commit and hashes; patches; toolchain/container; config; UAPI; module/helper revisions; module signer/trust policy; update owner/cadence; and trust profile above. Test peer must support both endpoint roles. Prove forced-kernel selection fails closed if unsupported. Any pin/TLS/ALPN/revocation requirement without an enforcing adapter blocks 2K/2B; no user-space result substitutes. Retain build provenance and profile vectors. |
| **0C — Consume generation-management contract** | SDK `5a99252`; workload broker and storage/backend owners | Pin generation-management contract, infrastructure profile and handoff vector by exact SDK commit/digest. Map operations to authenticated caller/binding scope and recoverable receipts; test replay, conflicting ID reuse, stale generation, lost reply/inspect and uncertain history. Prepared/released receipts do not prove ownership, fencing, I/O drain, reassignment or deletion; prove backend effects separately. SDK model vectors do not qualify a provider. |
| **0D — Consume mapping bootstrap and transport graph** | SDK `5a99252`; transport owner | Pin mapping-bootstrap-v1 prose, transport-graph profile, byte-vector source and SDK commit. Select one immutable mapping descriptor. Prove the carrier is a fresh authenticated ordered/reliable bidirectional channel bound to attachment, service instance and caller. Test bounds, turns, timeout/EOF, mismatch and no payload before READY. This does not grant service authority or qualify data-plane delivery, peer-trust enforcement, or kernel QUIC. |
| **0E — Consume boot-integrity evidence contract** | SDK `5a99252`; boot/image owner and trust-provider owner | Pin SDK commit `5a99252`, schema and golden-vector digest. Implement an OzmaOS claim producer and independent evidence-provider binding: subject/boot incarnation, current active versus trial/fallback generations, signer/digest, revocation freshness, Control revisions and transition receipts. Structural checks do not cryptographically appraise evidence. Test that self-report, stale/revoked evidence, trial-vs-active confusion, untrusted verifier/policy, uncertain transitions and unknown mode do not satisfy protected-mode Control. |
| **1A — Codec/profile conformance** | 0D plus separately pinned SDK transport/profile contract | Pin the dashboard mapping descriptor octets and digest, profile revision, direction, framing, delivery semantics and dependencies. Implement `flags-v1` and the bootstrap OFFER/SELECT/CONFIRM/READY exchange on an authenticated fresh channel. Assert the SDK byte vectors, exact non-first selection, mismatch/duplicate/trailing/oversize/timeout rejection, and no payload dispatch before READY. Then exercise the packet schedule: accept/drop each packet and final `0x05`; reject other 248 octets, empty/trailing data, mismatched binding, stale generation and no-common-profile. Property-test full-reference ↔ packed roundtrip. The current bootstrap vector verifies selected CONFIRM index and record framing, but is not a full negotiation state-machine or service-authorization proof; add end-to-end negative/positive coverage. Negotiation alone does not authorize or prove service effects; dynamic remapping remains a later task. |
| **1B — Durable private setting** | Canonical SDK draft; Linux broker owner | Pass the instance recovery cases below. Implement the SDK receipt contract without changing it: host-bound namespace, monotonic revision, expected-revision conflict, stable request-ID idempotency and `settings.lookup` of the original write receipt. Inject process death before write, between temp write/flush/rename, after durable commit/before reply, then host restart. Expected old complete revision before commit, new complete revision after acknowledged commit; never partial. State exact backend and flush primitive. Qualify only the declared crash model; power-loss claims are separate. No portable delete operation; `null` is a JSON value, and secure erasure is not inferred. |
| **1C — Model one exclusive volume** | `ozmaos` fake backend; no storage vendor dependency; 0C receipt rules consumed | Fake state machine: canonical backing ID merges mount aliases; one issuer; epochs durable separately from issuer journal; old open writer exists. Exercise handoff receipts as well as expiry, lost fence ack, partition, issuer snapshot restore and transfer. New grant succeeds only after backend rejects old epoch on existing/new handles and drains effects; a prepared/released receipt alone never suffices. Otherwise state remains `held/unknown`, not reassignable. Assert capacity fixtures `(60 free,40 unreflected reserved,0 headroom)=20` and `(60,40,40 already reflected,0)=60 GiB. This proves model only, not real backend fencing. |
| **1D — Unlock protocol model** | Boot/security owner | Fake verifier/protector with named boot profiles: `protected-approved`, `development-mutable`, `unknown`. Verifier issues a one-use challenge; evidence/grant bind challenge, authenticated session, device, generation, measurements, volume and key epoch. Assert replay, wrong session/device/volume, stale policy, revoked generation, and production evidence on mutable boot are denied; no DEK appears in messages/logs. User vault remains locked. Model result is not hardware attestation qualification. |
| **1E — Mode transition and data-duty model** | 0E; Control/data-lifecycle owner | Use `transitions[]` fields `kind/from/to/base/status/requester/approval/decision/policies/receipts/duties`. Test mode change and image activation separately; reject no-op, stale-base and self-authorized transitions. Apply the checker’s exact consistency rules for transition status and data duties; do not treat a structurally consistent record as proof that Control enforced the transition or that duty evidence is authentic. Model a policy requiring local mode change, a policy allowing retention/re-sealing, and denial. No global wipe is hard-coded. Returning to protected requires fresh appraised generation evidence, not a mode flag. The checker validates record consistency only; it is not the transition enforcer or cryptographic evidence verifier. |
| **2A — Bootable, recoverable QEMU Core** | Image owner, reproducible inputs, guest boot layout and test signer ready | Build and verify signed A/B generations and signed recovery. Boot each permitted generation, reject an unauthorized image, and record build and boot evidence. This gate and the 3A recovery matrix can run without kernel QUIC. |
| **2K — Kernel-enabled QEMU image** | 2A and 0B must pass | Build signed Core generation with exact kernel/module/helper tuple. Verify source/build hashes, booted generation, signature and signer enforcement. Negative install: unsigned, wrong-signer and ABI-mismatched module rejected. Socket-open check proves availability only, not transport/security qualification. If image pipeline or signing policy is not available, mark blocked. |
| **2B — Forced-kernel trust/session gate** | 0B, 0D, 1A, 2K; trust-profile test peers available | In guest, run dashboard status profile with kernel QUIC forced on Core and userspace peer, then swap roles. First establish that the selected carrier supplies the fresh authenticated, ordered, reliable, bidirectional channel required by mapping bootstrap and binds attachment, service instance and caller scope. Correlate each test connection with runtime socket/backend evidence; fail if fallback or proxy handled it. Exercise stream/datagram delivery semantics separately from the bootstrap control exchange. Wrong pin, wrong identity, wrong service/caller binding, revoked peer, stale revocation, unauthorized subscription, wrong mapping digest/profile and unavailable kernel each produce expected denial and **zero delivered status payloads**. Record the selected descriptor digest, four bootstrap records, backend evidence and helper/UAPI digests. No generic echo-only pass. Portable-app conformance (0A) supplies app identity/capability context only; mapping negotiation does not grant service authority; generation-management receipts (0C) do not qualify transport. |
| **2C — Windows 11 native provider** | Canonical SDK draft, 1B; pin Windows edition/build and settings backend before run | Build same app source/manifest. Run all portable-app fixture cases: authenticated context, required/optional capability negotiation, settings commit/reopen/lost-reply lookup, bounded log/drop report and typed denial. Run compact binding/packet schedule only against its separately pinned SDK transport contract, not as part of `portable-app/1`. Record exact settings backend/API and only the tested crash model. Process termination cannot support a power-loss claim. MacOS remains a distinct, unpassed host. |
| **3A — Trial update/recovery matrix** | 1B, 0C, 1D, 2A; A/B layout, signing keys, recovery medium and offline policy decided | Pass the trial-write rollback cases below. Name boot slots A/B, durable journal records and each persistence boundary. For every boundary inject power-loss simulation before/after write+flush; record booted slot, verifier decision, data integrity and recovery path. Cover authority outage, candidate B approved, A revoked, fallback A still permitted, and neither permitted. Exercise receipt inspection after lost update/handoff replies; uncertainty must not trigger a second owner or broaden the measurement allowlist. Apply 0C's receipt rule only to generation-management mutations; settings receipt recovery follows the app-instance scope and continuity rules in 1B. Expected: boot only a currently permitted generation; if none, signed recovery while preserving ciphertext. QEMU is crash simulation, not hardware power-cut proof. |
| **3B — End-to-end reference slice** | 0C, 0D, 0E, 1A–1E, 2A, 2K, 2B, 2C, 3A; real fencing backend only if shared storage is claimed | Seed setting `revision=r1,value=0x05`. Stage signed B; before image promotion, commit `r2/0x06` during trial and lose the reply. With fallback A permitted, require A booted and `r2/0x06` readable. Recover the original receipt only under an authorized same-instance continuity binding; otherwise retain `outcome_uncertain` and do not retry. Publish an SDK boot-integrity claim whose active generation is A after rollback, and preserve the failed activation/rollback transition with its reason; do not invent generation roles beyond the schema. The structural checker is not the appraiser. Require mode and generation appraisal under current Control before relying on protected status, keep the user vault locked, and require a fresh forced-kernel session passing 2B. If any claim or effect is uncertain, do not launch a replacement owner. When kernel transport is unavailable, expect typed `backend_unavailable`, **zero status payload**, no userspace fallback. If only fake fencing ran, label result `model-tested`, omit shared-volume support claim, and block shared storage promotion. Retain all child artifacts and one pass/blocked matrix. |

### Instance recovery cases (1B and 2C)

First lose a committed reply with the same authenticated app instance still
bound: lookup by the original request ID returns its original revision without
another mutation. Then restart the host and issue a fresh authenticated session.
Recover the old receipt only if the host has an explicit, authorized continuity
binding for that same app instance under current authority. If the binding is
unavailable, retain `outcome_uncertain` and do not retry as a new write. A
different app instance presenting the same request ID must not receive the
original receipt. Reading the latest setting does not identify which request
wrote it. Record the provider's instance-continuity policy; this is OS/provider
behavior, not a promise made by portable-app v1.

### Trial-write rollback cases (3A)

Run a compatible trial B that commits a new setting while A is still eligible
for fallback. Exercise both delivered and lost commit replies. Interrupt before
image promotion; boot authorized A and verify the new value and revision. Recover
the original receipt only through the authorized same-instance continuity path
above; otherwise retain uncertainty and do not retry. An incompatible trial
must instead prove either that it defers writes without acknowledging
commitment until promotion, or that it durably disables fallback to
incompatible A before acknowledging a write and uses authorized compatible
recovery. Reject any run that reports commitment and restores pre-trial data.
Record the policy tested; only the compatible case qualifies the 3B scenario.

## Shared-storage promotion subgate

The [OzmaFS implementation gates](ozmafs.md#delivery-sequence-and-gates)
track the local item store and Git graph reference as a separate feature slice.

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
