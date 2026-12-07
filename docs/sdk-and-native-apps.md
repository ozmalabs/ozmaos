# OzmaOS SDK and native application contract

## Requirement

OzmaOS capabilities that native applications are expected to use must be
available through a stable, versioned SDK. This includes mesh membership and
identity context, capability/resource discovery, workload intent, storage
characteristics, storage requests and scoped volume access. The SDK is an
application contract, not a wrapper around privileged OS internals.

The OS remains responsible for identity proof, authorization, placement,
admission, lease issuance/fencing, resource enforcement, device operations,
mounting, and cleanup. An app requests an outcome and receives only the
capabilities and data access authorized for it.

Process/workload submission, readiness, stop/restart, event streaming,
diagnostics, and child-component management are defined in
[`process-and-runtime-management.md`](process-and-runtime-management.md). The
SDK exposes the broker-neutral contract and does not leak the host service
manager or runtime API.

Boot integrity and operating-mode evidence are defined by the SDK's draft
[`boot-integrity` profile](https://github.com/ozmalabs/ozma-sdk/blob/main/spec/prose/profiles/boot-integrity.md)
and `org.ozma.boot-integrity-claim/1`. The record is an evidence envelope, not
proof by shape. The SDK's `tools/boot_integrity.py` validates internal
consistency and a pinned relying-party example; it does not cryptographically
verify attestations or implement OS mode-transition enforcement. OzmaOS must
provide and qualify its own boot evidence provider, Control enforcement, and
transition/data-lifecycle integration before peers can rely on those claims.

Generation-safe handoff is a distinct draft service contract in the SDK:
[`generation-management-draft-1.json`](https://github.com/ozmalabs/ozma-sdk/blob/main/spec/contracts/generation-management-draft-1.json),
with semantics described by the SDK's infrastructure profile. It standardizes
scoped mutation receipts, expected-generation checks, replay and inspection
after a lost reply, and typed uncertainty. It does not itself prove an exclusive
lease, backend fencing, I/O drain, or successful external effect. OzmaOS adapters
must bind each receipt to authenticated caller and binding scope, and combine it
with the backend's enforcement evidence before declaring cutover or safe
reassignment.

For transport mapping, the SDK now also defines an optional
[mapping bootstrap v1](https://github.com/ozmalabs/ozma-sdk/blob/main/spec/prose/protocol/mapping-bootstrap-v1.md)
and [transport graph profile](https://github.com/ozmalabs/ozma-sdk/blob/main/spec/prose/profiles/transport-graph.md).
Bootstrap negotiates one immutable mapping descriptor on a fresh authenticated,
ordered, reliable, bidirectional octet channel bound to the intended attachment,
service instance and caller scope. It is not discovery, authorization for the
selected service operation, a data-plane protocol, or evidence that a carrier
meets the declared mapping. Carrier-specific adapters must establish these
preconditions and independently qualify framing, delivery, peer trust, limits,
failure behavior and end-to-end effect semantics.

Vault and secret operations are also part of the core SDK contract, backed by
pluggable providers. An application names a logical secret/vault reference and
requests a narrowly scoped operation; it does not select a provider by passing
credentials or receive ambient access to a whole vault. See
[`vaults-and-secret-management.md`](vaults-and-secret-management.md).

## API layers

### Reference semantics and compact protocol profiles

Apps target the full typed contract. For each operation, a profile specifies
which values it represents and the exact encoding and decoding rules. A build
may generate an implementation that operates directly on packed values; the
full reference struct need never exist in RAM. Native struct layout is never
the wire format. Local storage layout, wire profile and QUIC backend are
independent choices.

Static selection is required: the build or provisioning step intersects the
app's required semantics with the endpoints' supported profiles and pins the
operation, schema revision and profile digest in both endpoint manifests. A
fixed channel can then omit per-message type/version tags. Check the binding
before use; mismatched manifests or an empty intersection fail explicitly.
Optional dynamic selection uses an authenticated session setup to exchange
supported profiles, confirm one common choice and bind it to the channel.
Reconnect after an upgrade requires fresh agreement. Never guess a codec from
payload length or silently weaken a required capability to make a profile fit.

Define canonical bytes before hashing a binding: canonical schema encoding,
field ordering, integer widths/endianness, normalization rules, unknown-field
policy, and digest algorithm/domain separator. Golden binding fixtures contain
the exact canonical bytes, digest, required-feature set, selected profile and
channel/session context. Both endpoints verify the same digest before payload
use; no native ABI struct bytes or implementation-specific serializer output.

Example: a dashboard indicator update has three required booleans: `online`,
`muted`, `charging`. In `flags-v1`, these occupy bits 0, 1 and 2 respectively;
bits 3–7 must be zero. `(true, false, true)` is exactly `0x05`: one payload
byte after channel setup, excluding transport framing and authentication. A
decoder rejects reserved bits and non-unit lengths. If a later reference
schema introduces `unknown` or an additional required field, use a mutually
supported richer profile or return `unrepresentable` before sending; never
map unknown to false. Profiles change encoding, not authorization or effects.

Conformance: compare full and packed implementations for all eight tuples;
reject the other 248 byte values, empty and trailing input. Exercise static
mismatch, dynamic no-match and a newer schema with a required field. Measure
payload bytes and peak working memory independently on a constrained target.
Also match delivery behavior: delayed/duplicate datagram snapshots cannot
overwrite a newer value; a subscription-generation change forces a complete
snapshot; event-feed gaps are visible and resynchronized.

Bind delivery semantics in the profile digest. Indicators are replaceable
snapshots: on one ordered stream per subscription a one-byte framed payload
suffices. On datagrams use a subscription generation and increasing sequence
in the envelope; discard prior-generation, duplicate and older snapshots. On
reconnect obtain a full snapshot. An event feed instead reports gaps and
resynchronizes. A retryable side-effecting command requires a request ID and
durable deduplication at the effect boundary; where completion is uncertain,
report that outcome rather than blindly retrying. Reject incompatible delivery
profiles even when payload encodings match.

The canonical public schemas, bindings and golden fixtures belong in the
[Ozma SDK](https://github.com/ozmalabs/ozma-sdk); OzmaOS implements its broker
and platform providers. Publish new contracts there once reviewed rather than
forking an OS-specific SDK. The SDK now registers the draft
`org.ozma.portable-app/1` profile: authenticated app context,
required/optional capability negotiation, private settings, bounded own-app
logging and typed failures. Its manifest declares `settings.namespace`, which the host binds to the
authenticated app identity; app manifests do not grant access to paths or
objects. The profile grants no ambient filesystem/object-store/search access.
A host lacking any mandatory semantic cannot claim this profile. Policy denial
or exhausted capacity is an operational error, never silent ephemeral storage.
Portability means unchanged app source and manifest with platform-native builds,
not identical machine code. Gate v1 on the same dashboard saving settings,
restarting and reading them on protected QEMU Core and a native non-Linux
broker. For this row name the host and backend explicitly (v1 target: Windows
11, native process and local authenticated broker IPC). Publish per-host
results; qualify macOS separately before claiming that host.

The portable fixture must exercise the whole profile baseline on each host:
authenticated application context, capability negotiation (including missing
required and absent optional capabilities), settings commit/reopen, bounded log
quota/drop reporting, and typed denial. “Two hosts consume the manifest” alone
is not a conformance result.

Use the SDK’s exact settings receipt semantics: `accepted` means queued;
`committed(revision)` acknowledges atomic durable replacement under the
provider’s declared and qualified failure model. A lost reply is resolved with
`settings.lookup` using the original request ID. Preserve idempotency and
revision-conflict rules and never claim stronger durability than qualified.
V1 has no settings-delete operation (`value: null` stores JSON null); replacing a
value is not secure erasure. Settings are app-private key/value state, not
filesystem entries or object-storage objects. Any future file/search/erase
operation must use separately specified SDK contracts and Control grants; object
unlinking or settings replacement must not be reported as erasure without the
applicable data-lifecycle evidence.

1. **Core contract/schema** — language-neutral, versioned messages and typed
   errors. Define evolution and unknown-field rules once.
2. **Native transport** — local authenticated IPC to the node agent/broker;
   never require apps to talk directly to kernel control interfaces or hold
   mesh signing keys.
3. **Language bindings** — the core Rust SDK and contract must build on
   OzmaOS, Windows, and macOS. Provide a stable C ABI for interoperability and
   generated/documented bindings for application languages (for example
   TypeScript, Kotlin, Swift, or C#) as supported product surfaces require.
4. **Optional convenience clients** — async Rust client, blocking wrapper,
   event stream and capability helpers. Convenience layers must preserve the
   core contract's errors and uncertainty rather than smoothing them away.

Portable application packaging should not require an OzmaOS image. Publish
native SDK packages/runtime shims for supported host OSes and a workload bundle
format that separates portable app logic/assets from optional platform
adapters. An OzmaOS build may run the same app as an isolated managed workload;
Windows/macOS hosts may run it as a native process with the same SDK semantics
and host-specific capability report.

The SDK must work for applications running as local processes, containers, VMs,
and remote mesh clients where the policy grants access. Its core APIs/libraries
must also run on supported Windows and macOS hosts so applications can be
portable without OzmaOS installed. Transport and authority details differ by
host; the app-level request/response semantics should remain stable.

## App-visible resource and storage model

Expose authorized summaries, not unrestricted host inventory. A query returns:

- typed resource identity and relationships, including storage device/pool/
  volume ancestry when policy permits disclosure;
- characteristics with units, source class, observation timestamp/freshness,
  confidence, measured-vs-advertised status, and an explicit unknown/unsupported
  representation;
- capacity split into logical/usable/allocatable/reserved/free with layer and
  accounting scope, plus quota and inode/metadata constraints where available;
- performance envelope including IOPS operation mix, throughput, latency
  percentiles, queue/contention caveats, and whether QoS is actually enforceable;
- access method and network reachability summary, authorized workload access,
  locality, partition/cache semantics and security mode without leaking secrets;
- persistence/durability class, failure domain, health/wear status, and
  freshness; unknown is not reported as healthy or durable;
- deduplication, compression, thin provisioning, snapshots, clone and reflink
  support with scope, accounting, and independence semantics; advertised support
  is distinct from tested behavior;
- lifecycle/health state and typed reason when a capability becomes degraded,
  unavailable, stale, or revoked.

The SDK may redact identifiers and topology. It must return enough stable
opaque identifiers to use an authorized capability without revealing serial
numbers, credentials, keys, or unrelated tenants' topology.

## Vault and secret APIs

Core SDK operations include discovering authorized vault references, retrieving
or streaming a named secret, requesting a short-lived credential lease,
subscribing to rotation/revocation events, and releasing/revoking a handle.
Access is bound to app/workload identity, user session if applicable, purpose,
audience, allowed operation, expiry, and policy. Return provider-neutral typed
metadata and errors without exposing backend credentials.

Apps consume logical references and typed values/handles. They must not receive
root provider API keys, AWS credentials, 1Password service-account tokens,
encryption master keys, or other secrets that enable enumeration outside their
grant. Prefer short-lived, audience-bound delegated credentials or brokered
operations over materializing long-lived credentials in app memory. Where
materialization is unavoidable, minimize lifetime and copies, avoid command
lines/environment variables/logs, and document language/runtime zeroization
limits.

Provider implementations are adapters and can target Ozma-native encrypted
vaults, AWS Secrets Manager/Parameter Store, 1Password, OS keychains, HSM/TPM
backends, or other approved services. Capability differences are declared per
provider: versioning, atomic rotation, lease/renewal, audit, availability,
offline cache, consistency, deletion guarantees and cryptographic key custody.
The SDK contract does not claim every provider supports every operation.

## Workload intent and volume access

Apps declare storage intent rather than selecting host paths:

- requested initial capacity, growth bound, file-count needs and I/O profile;
- persistence, durability, locality, sharing and consistency needs;
- encryption, data classification, retention, backup, snapshot and deletion
  expectations;
- optional/required storage features (reflink, clone, dedup, compression, QoS)
  and acceptable fallback behavior;
- workload identity, artifact digest, access mode and lifecycle callback or
  health requirements.

The broker returns an allocation result with a scoped opaque volume handle,
lease expiry/renewal status, granted-versus-requested characteristics, limits,
and a mount/access descriptor appropriate to the runtime. The descriptor is
bound to workload identity and access mode; it cannot be replayed by another
workload. The app can renew or release the allocation through the SDK if policy
permits. Expiry and revocation produce typed events/errors; they do not silently
delete persistent data.

Volume data access should use normal filesystem semantics inside a sandbox when
appropriate, or a typed object/device API where filesystem semantics do not
apply. SDK volume APIs must not promise POSIX semantics, atomic rename, fsync
durability, coherent multi-writer access, or reflink behavior unless the granted
backend contract explicitly provides them.

## Safety and failure semantics

- No SDK call formats, repairs, mounts, discards, or wipes storage directly.
  Provisioning/destruction are separate policy-controlled operator or broker
  operations with preview and audit.
- No hidden fallback from persistent to ephemeral storage, encrypted to
  plaintext, exclusive to shared, or strong durability to best effort. Fallback
  must be explicitly allowed in the request and disclosed in the grant.
- Resource/capability snapshots are observations, not reservations. Only a
  successful allocation grant/lease reserves capacity.
- SDK calls are idempotent where retried; request IDs and lease/fencing metadata
  prevent duplicate allocation and stale use.
- Offline behavior is explicit. Existing valid local grants can continue within
  their policy; new allocations fail or use separately delegated offline budget.
- Apps receive cancellation/degraded/revoked events but cannot prevent local
  enforcement or lease expiry.
- SDK identity/session APIs never return disk-encryption keys or invoke raw key
  release. Mesh-authenticated boot unlock is performed by a trusted Core/boot
  component with hardware/device-bound protection; application authorization
  for a volume is a separate scoped handle after boot.
- The API distinguishes unavailable, unsupported, unknown, stale, denied,
  exhausted, degraded, expired, and revoked conditions as stable typed errors.

## Versioning and compatibility

- Version schemas independently from SDK package releases and OS image versions.
- Additive unknown fields are ignored only where declared safe; unknown enum
  values must be preserved or fail closed according to the field's safety
  class.
- Capability negotiation is explicit: an app declares minimum/optional API
  versions and feature requirements; the OS returns supported versions and
  missing requirements before allocation.
- Breaking changes require a new major contract version and a documented
  migration window. Images advertise supported SDK contract versions.
- Keep old apps working through a compatibility broker where security permits;
  never preserve an unsafe authorization behavior for compatibility.
- SDK package portability is separate from capability availability: the same
  app may build/run on Windows/macOS/OzmaOS but receive typed `unsupported`,
  `denied`, or `unknown` results for host-specific storage, device, isolation,
  or lease-enforcement features.
- Provide schema fixtures and conformance suites shared by broker and all SDK
  bindings, including serialization, unknown fields, typed errors, cancellation,
  lease expiry, and revocation.

## Delivery sequence

1. Specify schemas for capabilities/observations, workload intent, storage
   request/grant, volume handle, lease event, and typed error.
2. Build an in-process fake broker and cross-platform Rust SDK; run common
   contract tests on Windows, macOS, and Linux without privileged operations.
3. Implement host adapters/brokers for Windows and macOS plus the OzmaOS broker;
   compare typed capability results and security limits.
4. Integrate OzmaOS discovery/admission and expose only policy-authorized
   summaries; add disposable-QEMU volume tests.
5. Add C ABI and application-language bindings with shared conformance tests.
6. Require every build family to declare SDK contract versions and run broker/
   SDK conformance during image qualification.

## Non-goals

- Exposing the internal resource graph database format as a stable app API.
- Giving apps direct access to the host block graph, mesh credentials, root
  operations, or arbitrary remote nodes.
- Making every storage backend behave like a local POSIX filesystem.
- Returning guessed values to satisfy an app's required capability query.
