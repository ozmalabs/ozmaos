# OzmaOS SDK and native application contract

## Portable contract alignment

Follow the [SDK delivery plan](https://github.com/ozmalabs/ozma-sdk/blob/86be6a6/docs/portable-app-roadmap.md)
and [Core integration plan](portable-core-delivery.md) for the proposed
manifest migration and provider test matrix. The current internal manifest
requires translation. Keep the existing SDK evidence pins until the migration
has passed a reviewed compatibility check.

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

The Core Rust crate now provides a local `PortableAppManifest` reference parser
and capability negotiator. Version 1 rejects unknown JSON fields, duplicate or
malformed capability names, unbound private-settings declarations, and
unsupported log/value limits. Required capability absence is a typed failure;
unavailable optional capabilities are returned explicitly, with host limits
applied to log and setting values. The result is negotiation only: it does not
authenticate an app, grant a capability, establish a settings namespace
binding, or establish a production manifest-to-broker authority path. A local
Linux fake-broker test manually joins signed manifest negotiation to a fixture
session and settings service, including optional-capability denial and lost
reply recovery. An optional durable replay journal persists consumed envelopes
and rechecks their signatures on reopen; it detects file edits but cannot
prevent rollback or deletion by the file owner without an external monotonic
anchor. The local tests are contract scaffolding and do not satisfy the
cross-host portable fixture above.

For local development, `ozmad` includes a bounded ML-DSA-65 v3 envelope signer:

```sh
cargo run -p ozmad --bin sign-portable-app -- keygen-ml-dsa /secure/ozma/app-signing.key
cargo run -p ozmad --bin sign-portable-app -- sign-ml-dsa app-manifest.json ./my-app /secure/ozma/app-signing.key app-envelope.json
```

`keygen-ml-dsa` creates a new owner-only 32-byte seed file without overwriting
an existing path and prints the ML-DSA-65 public key. `sign-ml-dsa` validates
the manifest, hashes the executable, and writes a reusable v3 envelope without
overwriting an existing output. The printed public key and envelope can be
placed in the root-owned runtime app catalog. Keep the seed outside the
catalog; this CLI is development tooling and provides no production key
custody, signer authorization, or rotation. The runtime creates a fresh
challenge and records it in its local replay journal for each explicit
autostart launch. The catalog accepts ML-DSA-65 v3 only; it has no legacy
algorithm fallback. The catalog schema and runtime lifecycle are documented in
[the development app host catalog](app-host-runtime.md).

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

The first C ABI transport seam now exists under `sdk/c-abi`: a versioned C
header with same-major minor-version negotiation, opaque client/response
handles, typed statuses and operation numbers,
and a Rust shim that delegates IPC to an embedding provider. Linux and macOS C smoke
uses a fake provider to check successful exchange, denial, malformed JSON,
unknown operations, recursively duplicated JSON keys, and provider-buffer release
on both success and validation errors. The shim uses the same duplicate-key
rejection rule as the local broker so C callers cannot silently reinterpret an
ambiguous request or response. The ABI cannot create an app
identity or capability grant. This is development scaffolding, not an
authenticated host provider or a complete application SDK. The shim now depends
only on portable Rust/JSON crates rather than the Linux daemon crate, and
`cargo check` succeeds for Windows GNU and macOS Apple Silicon targets. These
are compile checks only: fake broker execution runs in Linux and macOS CI, and
there is still no app-session authority implementation in either SDK adapter.
On 2026-12-10, local cross-target compilation passed for
`x86_64-pc-windows-gnu`, `x86_64-pc-windows-msvc`, and
`aarch64-apple-darwin` with `cargo check -p ozmaos-sdk-c-abi --target TARGET`.
The host was Linux x86_64. This verifies target compilation for the C ABI crate;
it does not execute Windows/macOS binaries or qualify native host providers.
The package now includes C and C++17 consumer examples and a build/ownership
contract in [sdk/c-abi/README.md](../sdk/c-abi/README.md). The C++ wrapper is a
move-only RAII layer over the same ABI and does not add authority. The fake
settings providers are compiled and run by the native Unix-provider smoke.
The C++17 client now also exposes typed residency `warm`, `read`, and `release`
methods over the existing C helpers. A fake-provider test checks the operation
IDs, exact wire payloads, returned buffer ownership, and release counts. This
convenience layer keeps the broker's response JSON opaque; typed response
decoding and authorization remain the caller/provider's responsibility.
CI runs native Windows/macOS SDK tests separately from the compile-only
cross-target job. `scripts/check-c-abi-cross-targets.sh` installs the Windows
GNU, Windows MSVC, and Apple Silicon target libraries and runs
`cargo check --all-targets` for each; CI calls this script on Ubuntu. These
checks do not execute those target binaries or establish native runtime
support. The ABI has Linux and macOS Unix-socket providers for the existing broker
frame protocol. It bounds frames to 64 KiB, applies an absolute I/O deadline
through nonblocking connect/read/write, and maps broker errors to typed status
values. The OS supplies process peer credentials; app/session identity and
authorization remain server policy. Request IDs are stable digests of
operation and canonical payload, so identical payloads deliberately replay a
receipt and clients must vary a mutation payload/CAS revision for a new write.
The Linux and macOS smoke starts a local protocol fixture
and runs a compiled C consumer through successful read, denied and conflict
responses, a lost reply, and an exact retry that reuses the content-derived
request ID. The fixture validates transport and retry framing only; it does not
simulate production peer/session authorization. The SDK also has a
Windows-gated Named Pipe provider using overlapped I/O and an absolute deadline
for pipe opening and frame reads/writes. It applies the same frame bound,
strict response checks, typed errors, and content-derived idempotency key as
the Linux transport. CI cross-compiles all targets and has native test jobs on
Windows and macOS. The Windows job runs both the fake-I/O protocol seam tests
and a live local Named Pipe server/client smoke through the exported C ABI; it
checks response decoding and typed broker-fault mapping. The hosted Windows run
is pending, and this test does not qualify server-side app authorization.
macOS runs the Unix-provider C fake-broker smoke; peer identity still does not
establish app authorization.
The shared protocol seam suite additionally checks exact retry request IDs
after a simulated lost reply, request envelopes without a transport-minted
caller or app identity, frame bounds, duplicate/unknown response rejection, and
all eight typed broker faults. It runs under the Windows and macOS native SDK
test jobs; Linux runs it as part of the workspace suite. The Linux Unix-socket
fixture runs a compiled C consumer through a lost reply and exact receipt replay. Private-settings
namespace scoping remains broker/session policy: Core service tests cover
session-bound scopes, while transport fixtures do not provide or qualify that
authority.
The Windows server must inspect the connecting process token and bind it to an
app session under its own policy.

The shared [`broker-faults-v1.json`](../sdk/c-abi/contracts/broker-faults-v1.json)
vector defines broker protocol version 1 and its eight stable fault-to-C-status mappings.
`scripts/validate-sdk-abi-contract.py`, run by `scripts/check.sh`, verifies that
the daemon, Unix and Windows protocol versions, public C status numbers, and
the Unix and Windows provider mappings match that vector. This prevents drift among the two transport adapters and the
consumer header; it does not establish that a remote broker implements the
same semantic meaning or that every SDK language has a binding.

The Linux C ABI client also has a signed-app QEMU slice for private settings.
It verifies scoped put/get, exact receipt replay, rejection of a caller-supplied
namespace, and settings denial for an app granted only status access. The
dedicated settings app opts into instance continuity in its catalog, and the
root-owned `settings-continuity-policy.json` enables the Core side of that
gate; the main, peer, and status apps keep continuity disabled. The retained
report records both policy inputs, the app catalog, and the signed manifest
envelope/capability binding. Reproduce with
`scripts/qemu-runtime-app-broker-e2e-smoke.sh KERNEL OZMAD BUSYBOX OUTPUT_DIR`.
The run at `/tmp/ozmaos-cabi-settings-qemu-run8/runtime-app-broker-e2e-report.json`
validated with report SHA-256
`ba1d7533ee7a135af6486759f96ce65cbae344085ceb1a3f880850277c4c5fed` and guest
log SHA-256 `d5b4557b1b842b9671ca8b8f29fc3440d5de2163137d00aefc59191d56f42c74`.
This is development-only local QEMU evidence with provisional kernel and Core
inputs; CI runs the same smoke and uploads its bundle, with hosted execution
evidence pending. It does not qualify a production settings authority or host
backend.

The current Windows Named Pipe and Linux/macOS Unix socket clients are transport
adapters only. The [native host adapter contract](native-host-adapter-contract.md)
defines the identity, authority, retry, capability-reporting, lifecycle, and
cross-host conformance boundaries for subsequent platform work. In particular,
successful IPC does not establish app-session authorization or provide native
storage, process, networking, or device backends. Keep each capability
unavailable until its named backend passes the corresponding host sequence.

C ABI 1.6 introduced operation 29, `ozma_fs_session_observe_payloads`, for explicit
collaboration proposal-byte reads. Existing operation 26 remains payload-free
with its v1.5 response shape. Operation 29 requires the separately negotiated
`org.ozma.fs.collaboration.payload.read` capability and local operation grant;
an older server omits that capability, so clients can detect that the operation
is unavailable before relying on it. Payloads remain volatile collaboration
events and do not publish a document revision.

The C ABI and C++17 wrapper now expose typed client helpers for the existing
collaboration operations 23–29: open, join, propose, payload-free observe,
participant revoke, close, and separately granted payload observe. They bind
the existing operation numbers and JSON fields without redefining the shared
schema. The response remains broker JSON in an owned buffer, including the
opaque session token returned by open; callers preserve its ID and incarnation
when constructing later requests. Host policy still supplies caller/owner scope
and enforces per-operation capabilities and grants. Proposed edits remain
volatile session events, not published item revisions. C and C++ fake-provider
tests cover exact request bytes and operation IDs; the C test also checks typed
denial and invalid page bounds. Helpers cap identifiers at 256 bytes, edits at
15 KiB to fit worst-case JSON expansion within the existing 64 KiB frame, and
pages at 128 events. This is development SDK evidence, not server
authorization or collaboration durability/transport qualification.

ABI 1.7 adds operation 30, `status_read`, for deployments that explicitly
compose the local status-profile handler. It requires `org.ozma.status.read`;
the default Supervisor does not attach a status provider. ABI 1.6 and 1.7 callers
remain compatible but cannot request operation 30. ABI 1.8 adds operation 31,
`mapping_bootstrap`, requiring `org.ozma.mapping.bootstrap`; it is available
only through an explicitly injected local handler and does not establish a
network carrier. C ABI 1.9 adds typed C and C++ convenience methods for the
existing log append, tail, and export operations (20–22). ABI 1.10 adds typed
residency renewal operation 32. ABI 1.11 maps public HTTP item open and
delegated search as operations 33 and 34 through the Unix/macOS and Windows
Named Pipe providers. Requests contain only an allowlisted origin ID and path
or query; the host derives owner/caller scope and enforces the route grant.
ABI 1.12 adds metadata-only file-entry lookup and owner-scoped change-feed
operations 35 and 36. Providers advertising ABI 1.11 cannot issue these newer
operations through the C shim; callers receive `unsupported_operation`.
ABI 1.15 adds typed C and C++17 support for current file-entry snapshot
operation 37. Its cursor includes owner, entry/content sequences, and last path;
the helper preserves those values and the broker checks owner scope. The embedding
provider must negotiate ABI 1.15. Entry IDs remain provider-local.
ABI 1.13 adds C and C++17 collaboration helper symbols over existing
operations 23–29. This consumer-library API addition leaves the provider wire
protocol and operation schemas unchanged; ABI 1.12 providers remain sufficient
for these existing operations, subject to operation 29's separate capability
and operation grant. ABI 1.12 through 1.15 consumers remain compatible with
the ABI 1.16 library; applications need the ABI 1.14, 1.15, or 1.16 header for
the corresponding entry or sequenced-log helpers.
ABI 1.14 adds C and C++17 helpers for the existing metadata-only file-entry
lookup and owner-scoped change-feed operations 35–36. They preserve the pinned
request schemas (`path` and `{cursor, limit}`) and return opaque broker JSON.
ABI 1.12 remains the minimum provider version for these operations; ABI 1.13
providers are compatible, and earlier providers continue to receive
`unsupported_operation`.
ABI 1.15 adds typed C and C++17 support for current file-entry snapshot
operation 37. Its cursor includes owner, entry/content sequences, and last path;
the helper preserves those values and the broker checks owner scope. The embedding
provider must negotiate ABI 1.15. Entry IDs remain provider-local.
ABI 1.16 adds sequenced log append and head lookup (operations 44 and 45).
Append carries `expected_previous_sequence`; an exact retry reuses the same
sequence and payload, while a stale or future sequence conflicts. Head lookup
requires the append grant and does not grant tail or export access. Legacy
append operation 20 remains available with its original retry behavior.
Providers must negotiate ABI 1.16 for the new helpers.
The helpers validate
stream IDs and bounds, build the broker wire payload, and return owned response
JSON; owner/caller scope remains broker-derived.

ABI 1.17 adds file-entry create and move (operations 46 and 47) to the C and
C++ clients. Requests carry `{item,path,replace}` or `{from,to,replace}`; the
transport derives a stable request ID from operation and payload so callers
can retry the same request after an ambiguous reply. The OzmaOS local and
Windows development providers persist owner-scoped receipts with the entry and
change-feed transaction and replay the original response. This is development
provider evidence, not production qualification. Providers must negotiate ABI
1.17 for the new helpers; older provider versions return
`unsupported_operation`.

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
   SDK conformance during image qualification. The current build-family matrix
   pins C ABI 1.14 (`development`) and OzmaFS profile 1 (`draft`, SDK revision
   `292e4c2`); this machine-checked planning declaration is not family
   conformance evidence.

## Non-goals

- Exposing the internal resource graph database format as a stable app API.
- Giving apps direct access to the host block graph, mesh credentials, root
  operations, or arbitrary remote nodes.
- Making every storage backend behave like a local POSIX filesystem.
- Returning guessed values to satisfy an app's required capability query.
