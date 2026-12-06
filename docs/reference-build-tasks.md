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

**Current prerequisite status (2026-12-06): BLOCKED before 0A/0B.** This repo
has no implementation workspace or CI yet. Read-only SDK review confirms
`ozmalabs/ozma-sdk` lacks the portable-app identity/context, capability
negotiation, settings commit/recovery, bounded logging and typed denial
contract. A clean independent checkout is available at
`/applications/data/projects/ozma-sdk`, fast-forwarded to `c9d29a2` on
2026-12-06; the parent Ozma submodule remains at its recorded older gitlink.
The SDK identifies canonical schemas and requires owner review/PR; its existing
application-graph schema is for display/window state, not app packaging. No
contract change was made. 0A requires the schema owner to decide new schema vs
extension, review semantics, then approve an SDK PR. The Ozma monorepo checkout
has unrelated dirty work and is not to be modified by these tasks. No linux-next commit/config,
matching kernel QUIC module/helper, module signing pipeline, or QEMU Core image
pipeline has been selected. Create owning issues and record URLs/revisions
first. Recheck this list at each task start; do not report plan rows as executed
merely because fixtures were written.

**0B inspection result:** the inspected Ozma transport adapter is explicitly a
stub: readiness is false and bind/connect return `NotImplemented`. The current
`dev/kernel-build/` path targets Linux 6.12.74 for USB gadget modules, not
linux-next QUIC. No QUIC module source, matching UAPI/TLS helper, QUIC kernel
config, or module-signing/image path was found. Existing userspace pinning is
not implemented by the kernel path, so no kernel trust-profile gate can pass.
Smallest next prerequisite is an owner-provided retrievable kernel commit that
contains the datapath/UAPI, plus the matching userspace helper and a reviewed
peer-trust design. Do not begin 2A/2B or claim kernel QUIC support until those
exist and are tied to an image generation.

## Frozen v1 fixtures

### Portable application fixture

Canonical SDK fixture must contain app ID/digest, authenticated app context,
required/optional capability request, status subscription, one private setting,
bounded log request and typed denial. It must exercise capability negotiation
(missing required rejects before side effects; missing optional is explicit),
settings `accepted` vs `committed(revision)`, revision lookup after lost reply,
bounded-log drop/quota event, and typed access denial. Same source and manifest;
native builds per host.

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
| **0A — Freeze portable app contract** | `ozma-sdk`; no code until a schema owner reviews | Check in the portable fixture above, canonical serialization/binding vectors, error values, setting revision rules and durability vocabulary (`process_crash`, `host_restart`, `power_loss`). Two adapter harnesses parse the exact same manifest. Missing authenticated-context or required/optional capability semantics blocks. Retain fixture digest and SDK PR/commit. |
| **0B — Kernel/image feasibility & trust profile** | Ozma transport + kernel/image owners | Record exact retrievable linux-next source URL, commit and hashes; patches; toolchain/container; config; UAPI; module/helper revisions; module signer/trust policy; update owner/cadence; and trust profile above. Test peer must support both endpoint roles. Prove forced-kernel selection fails closed if unsupported. Any pin/TLS/ALPN/revocation requirement without an enforcing adapter blocks 2A/2B; no user-space result substitutes. Retain build provenance and profile vectors. |
| **1A — Codec/profile conformance** | 0A | Implement `flags-v1`, static canonical binding and specified packet schedule. Assert each packet accept/drop and final `0x05`; reject all other 248 octets, empty/trailing data, mismatched digest/schema/delivery, stale generation and no-common-profile. Property-test full-reference ↔ packed roundtrip and preserve minimized failing traces. Dynamic profile negotiation remains a later task. |
| **1B — Durable private setting** | 0A; Linux broker owner | Pin monotonic revision and idempotency/request lookup semantics. Inject process death before write, between temp write/flush/rename, after durable commit/before reply, then host restart. Expected old complete revision before commit, new complete revision after acknowledged commit; never partial. Lost reply resolved by request ID/revision. State exact filesystem/backend and flush guarantee. Power-loss claims are separate and require physical fault testing. |
| **1C — Model one exclusive volume** | `ozmaos` fake backend; no storage vendor dependency | Fake state machine: canonical backing ID merges mount aliases; one issuer; epochs durable separately from issuer journal; old open writer exists. Test expiration, lost fence ack, partition, issuer snapshot restore and transfer. New grant succeeds only after backend rejects old epoch on existing/new handles and drains effects. Otherwise state remains `held/unknown`, not reassignable. Assert capacity fixtures `(60 free,40 unreflected reserved,0 headroom)=20` and `(60,40,40 already reflected,0)=60 GiB. This proves model only, not real backend fencing. |
| **1D — Unlock protocol model** | Boot/security owner | Fake verifier/protector with named boot profiles: `protected-approved`, `development-mutable`, `unknown`. Verifier issues a one-use challenge; evidence/grant bind challenge, authenticated session, device, generation, measurements, volume and key epoch. Assert replay, wrong session/device/volume, stale policy, revoked generation, and production evidence on mutable boot are denied; no DEK appears in messages/logs. User vault remains locked. Model result is not hardware attestation qualification. |
| **2A — Reproducible QEMU image** | 0B must pass; image owner and signing test key ready | Build signed Core generation with exact kernel/module/helper tuple. Verify source/build hashes, booted generation, signature and signer enforcement. Negative install: unsigned, wrong-signer and ABI-mismatched module rejected. Socket-open check proves availability only, not transport/security qualification. If image pipeline or signing policy is not available, mark blocked. |
| **2B — Forced-kernel trust/session gate** | 0A, 0B, 1A, 2A; trust-profile test peers available | In guest, run dashboard status profile with kernel QUIC forced on Core and userspace peer, then swap roles. Correlate each test connection with runtime socket/backend evidence; fail if fallback or proxy handled it. Exercise stream and datagram fixture. Wrong pin, wrong identity, revoked peer, stale revocation, unauthorized subscription, wrong ALPN/profile and unavailable kernel each produce expected denial and **zero delivered status payloads**. Positive result records handshake/trust/backend evidence and actual helper/UAPI digests. No generic echo-only pass. |
| **2C — Windows 11 native provider** | 0A, 1A, 1B; pin Windows edition/build and storage backend before run | Build same app source/manifest. Run all portable fixture cases: authenticated context, required/optional capability negotiation, static binding, packet schedule, setting commit/reopen/lost reply, bounded log/drop report and typed denial. Record filesystem, API/flush primitive and only the tested crash model. Process termination cannot support a power-loss claim. MacOS remains a distinct, unpassed host. |
| **3A — Trial update/recovery matrix** | 1B, 1D, 2A; A/B layout, signing keys, recovery medium and offline policy decided | Name boot slots A/B, durable journal records and each persistence boundary. For every boundary inject power-loss simulation before/after write+flush; record booted slot, verifier decision, data integrity and recovery path. Cover authority outage, candidate B approved, A revoked, fallback A still permitted, and neither permitted. Expected: boot only a currently permitted generation; if none, signed recovery while preserving ciphertext; never broaden measurement allowlist. QEMU is crash simulation, not hardware power-cut proof. |
| **3B — End-to-end reference slice** | 1A–1D, 2A–2C, 3A; real fencing backend only if shared storage is claimed | Seed setting `revision=r1,value=0x05`. Stage signed B; interrupt after trial marker but before commit; with A still permitted, expect A booted, setting `r1/0x05` readable, user vault still locked, and a fresh forced-kernel session passing 2B. When kernel transport is unavailable, expect typed `backend_unavailable`, **zero status payload**, no userspace fallback. If only fake fencing ran, label result `model-tested`, omit shared-volume support claim, and block shared storage promotion. Retain all child artifacts and one pass/blocked matrix. |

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
