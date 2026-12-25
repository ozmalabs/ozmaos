# OzmaOS mesh platform — repository and delivery plan

## Purpose

OzmaOS is Ozma's reference implementation at the operating-system layer. It
defines and demonstrates robust OS-level contracts for mesh membership,
capability/resource discovery, leases, workload lifecycle, storage and native
application APIs. It is not required to be one universal distribution or image:
multiple builds may target different hardware, product classes, base operating
systems and runtime combinations while implementing the same applicable Core
contracts.

This is a platform plan, not a promise that every device can run every workload
or render every interface. A speaker, vacuum, PC, Raspberry Pi, TV, or embedded
board can participate in the same mesh, advertise its actual capabilities, and
receive work only when the required capability, policy, and local implementation
are present. “Any function in the mesh” means composable mesh roles, not
fabricated hardware support or unsafe remote privilege. Multiple OzmaOS builds
are expected; consistency comes from shared, versioned contracts and
conformance tests rather than a single image.

## Reference Core and build-family model

OzmaOS defines a robust logical Core contract, implemented by one or more
qualified build families. A build family is a coherent combination of boot
chain, base OS, kernel, drivers, update/recovery mechanism, Core services,
runtime adapters and device profile. Builds may share Rust crates and SDK
schemas without sharing an identical root filesystem or package manager.
Each publishes a versioned capability manifest and runs the shared applicable
conformance suites described in
[`build-families-and-conformance.md`](build-families-and-conformance.md).

Examples include an embedded appliance image, an edge-compute image, a full
desktop/PC image, a TV/media-centre image, and constrained integrations that
run an Ozma agent on a vendor OS. A desktop-class OzmaOS build should be a
credible replacement for a general desktop OS, while focused builds may
replace systems such as MagicMirror-style dashboards or LibreELEC-style media
centres. These are separate product profiles over shared Ozma contracts, not
assumptions that all devices run the same image. A build advertises exactly
which Core and SDK capabilities it implements; conformance is per capability
and version, not one blanket claim.

On capable machines, OzmaOS Core is the robust host foundation and workloads
are independently managed guests. The following invariants apply to builds
that claim the corresponding capability:

- **Immutable active Core:** the running system image, including kernel, base
  services, drivers and Core binaries, is not modified in place. Updates build
  and verify a new image/deployment, then switch through a supported boot
  mechanism. Mutable configuration is small, schema-versioned and explicitly
  outside the image; it cannot silently replace executable Core files.
- **Recoverable image update:** capable machines use two bootable image slots or
  equivalent bootloader-managed deployments. Stage and verify the inactive
  image, boot it as a trial, and mark it healthy only after defined Core and
  device checks. Failed health, interrupted writes or failed boot roll back to
  the last known-good image. The exact A/B mechanism is platform-specific and
  must be qualified per board. The boot/update transaction includes signed
  metadata, image verification, trial state, health evidence and explicit
  commit/rollback; merely writing an inactive slot is not sufficient.
- **Declarative, identifiable generations:** each Core generation is a signed,
  inspectable closure of kernel, base services, drivers/modules, policy/schema,
  SDK/broker versions and provenance. Build inputs and resulting artifacts are
  content-addressed where practical. Active, trial, fallback and recovery
  generations are protected roots and cannot be garbage-collected.
- **Workload separation:** arbitrary supported workloads are installed,
  updated, restarted and removed independently of Core. They cannot mutate the
  active Core image and receive only declared storage, device, network and
  process capabilities through a workload-specific namespace. Persistent
  workload data is separately managed; Core-image rollback does not silently
  roll back data, and schema migration/compatibility is explicit.
- **Core is independently useful:** with no optional workloads installed, Core
  can boot, discover and describe the device, expose local diagnostics, recover
  or establish mesh membership, receive authorized system updates, and report
  health. Core availability must not depend on the workload being supervised.
- **Appraised boot-integrity mode:** build families expose the SDK's
  `org.ozma.boot-integrity-claim/1` evidence envelope where an independent
  evidence provider exists. A relying mesh policy may require protected-mode
  evidence for a workload, accept a constrained flexible-mode Control revision,
  or admit development mode for non-integrity-dependent workloads. Self-reported
  mode, manifest signature, image digest, or A/B slot selection alone does not
  establish the current boot posture. Report evidence coverage, freshness,
  revocation and platform limitations; unknown is not protected. The SDK's
  `tools/boot_integrity.py` is a structural reference checker and pinned relying
  rule, not cryptographic verification or an OzmaOS enforcement provider.
- **Mesh-authenticated disk unlock:** capable Core builds support encrypted
  persistent storage whose normal boot can be authorized by an authenticated
  mesh identity, avoiding repeated passphrase entry when policy permits. Mesh
  authentication authorizes a device-bound key operation; it does not send or
  expose a reusable disk key to the network. Offline recovery and local unlock
  paths remain explicit and tested.
- **User-authenticated vaults:** desktop-class builds may keep user profile/home
  data encrypted and locked after machine/Core boot until that user
  authenticates, in a ChromeOS-style separation of system boot from user data.
  Machine mesh identity, local user authentication, and per-app volume grants
  are separate authorization layers; mesh membership alone cannot unlock a
  user's private vault.
- **Append-only bounded logs by default:** system and workload logs are written
  as append-only records into bounded circular stores with explicit per-class
  quotas, retention, rotation and backpressure policy. They do not grow without
  bound or silently consume storage reserved for persistent data or updates.
  Export is explicit and policy-authorized; secrets and sensitive device/user
  data are redacted or excluded before persistence/export.
- **Honest integrity claims:** append-only describes the normal write interface,
  not cryptographic tamper-proofing. If tamper evidence is enabled, chain or
  sign records/checkpoints with protected keys, report gaps/overwrites and
  distinguish local integrity from remote durable receipt. Circular overwrite
  is expected and observable; logs are not an audit archive unless a separate
  retention/export guarantee exists.
- **Explicit development mode:** capable machines may be installed or switched
  into a clearly marked development profile that permits read/write Core
  mutation, custom kernels/modules, local builds, unsupported runtimes and
  experimental settings. This is an intentional escape hatch for users who
  want to tinker, optimize, or break their setup—not a production guarantee.
  Development mode has visible boot/login/status warnings, records the active
  Core generation and unsupported changes, and provides documented recovery or
  reinstall paths. It must never be enabled remotely or silently by an app.
  Mode transitions are governed by current Control revisions. A policy may make
  disposal or re-sealing of data whose controls relied on production integrity a
  prerequisite to entering development mode; no universal wipe is implied.
  Flexible-mode restrictions are ordinary Control revisions, not a parallel
  package/install rules engine. ChromeOS and CachyOS are informative production
  and development reference points respectively, not Ozma qualification claims.

Immutable/A/B Core is a production build-profile requirement where the hardware
and boot chain support it, not a requirement that every development image or
vendor-OS integration use the identical mechanism. A constrained appliance may
implement mesh identity, capability reporting and safe device APIs without
hosting arbitrary workloads. Such an integration is an OzmaOS reference
profile, not falsely described as the full capable-host Core.
Development mode is separate from both the immutable production profile and
developer workloads inside an isolated sandbox. The user explicitly chooses
the risk boundary. A development image may disable verified-rootfs enforcement
or modify Core, but accurately reports which protections remain. Disk
encryption, account isolation and backup/recovery stay independently
configurable. Returning to protected production mode may require a clean image
reinstall and explicit user-data migration; mutable Core state cannot be made
trusted by flipping a mode flag.
Detailed log storage, privacy and integrity policy is specified in
[`logging-and-retention.md`](logging-and-retention.md).
Comparative lessons from NixOS, Plan 9, ChromeOS, OpenWrt, Kubernetes, Nomad,
Borg, Akka Cluster and image-based Linux systems are in
[`architecture-comparative-review.md`](architecture-comparative-review.md).

## Inspiration and design constraints

Ozagia's resource system is a useful precedent for four separable layers:

1. observe resources read-only and preserve unknown values;
2. perform admission against explicit requests and reserve headroom;
3. enforce budgets with the strongest available local kernel primitive;
4. report the enforcement mode and fallback reason rather than overclaiming.

OzmaOS extends this from local jobs to a federated resource graph. The graph is
the desired/observed model and coordination index; it is not itself a distributed
lock manager or an authority to run code. Leases are explicit, bounded, and
fenced; each node remains the final enforcement point.

Constraints:

- Rust is the production implementation language. Shell is limited to bootstrap,
  image assembly, and diagnostics; Python is not a runtime dependency.
- Userspace Rust remains the reference path. Kernel features are optional
  accelerators or isolation/enforcement mechanisms with capability probes and
  safe fallback.
- No remote root shell or ambient device control. A mesh grant is scoped by
  operation, resource, identity, policy, and expiry.
- Unsupported or unknown resources are visible as unknown/unsupported, never
  silently mapped to a weaker capability.
- Compute implementation is pluggable. Containers, VMs, microVMs, native
  services, WASM, and device-native actions are implementation choices behind a
  common workload contract, not one mandatory runtime.

## Repository boundary

New repository name: **`ozmaos`**. The local path `/applications/data/projects/ozmaos`
is currently unused. Confirm organization, visibility, and remote before
publishing it.

Initial workspace boundaries:

- `ozmaos-core`: node identity, boot/session lifecycle, capability and health
  model, signed local configuration, policy hooks, stable extension contracts.
- `ozmaos-agent`: native mesh membership, discovery, authenticated control
  plane, reporting, placement requests, local lease enforcement and telemetry.
- `ozmaos-resource-graph`: typed resource/topology graph, provenance,
  observations, desired state, snapshots, and graph query interfaces. Keep graph
  storage behind a trait so single-node SQLite, local files, and mesh replicas
  can evolve independently.
- `ozmaos-lease`: lease schema, issuance validation, renewal, expiration,
  fencing tokens, revocation, idempotency, and crash recovery.
- `ozmaos-workload`: portable workload declaration and lifecycle contract,
  independent of container/VM/native backend.
- `ozmaos-process`: backend-neutral process/workload lifecycle state machine,
  supervisor adapter contract, durable reconciliation and process-tree
  ownership. Native process supervision is not treated as a thin wrapper over
  one host service manager.
- The existing Ozma SDK owns the versioned native-app API and bindings for mesh identity,
  capability/resource discovery, workload intent, storage requirements and
  authorized volume handles. The SDK is the supported application boundary;
  applications must not need OS-internal graph or privileged storage APIs. The
  core app APIs/libraries must also have implementations for Windows and macOS
  (and other supported host OSes) so an Ozma app can run portably outside an
  OzmaOS image when its required capabilities are available there.
- `ozmaos-runtime-*`: separate adapters for OCI containers, VM/microVM, native
  services, WASM where applicable, and device-specific actions. Do not force a
  low-end embedded image to include desktop or VM machinery.
- `ozmaos-image`: reproducible image definitions, board manifests, SBOM,
  signing, update channel metadata, and image qualification records.
- `ozmaos-ui-*`: optional TV/desktop/operator surfaces; UI processes are mesh
  workloads, not privileged operating-system control planes.

The initial repository should contain the shared architecture contracts,
schemas, capability conformance suite, and build-family manifests before broad
runtime implementation. Start with one executable reference build, but keep
its image/base OS as one profile rather than defining the whole project. Existing
Ozma crates should be consumed through explicit versioned APIs; avoid copying
mesh protocol, crypto, auth, or device contracts.

All platform capabilities intended for native applications—including storage
characteristics and lifecycle—must be exposed through the versioned OzmaOS SDK.
See [`sdk-and-native-apps.md`](sdk-and-native-apps.md) for the contract boundary
and compatibility strategy. Process creation, readiness, health, shutdown,
recovery, and backend capability negotiation are specified in
[`process-and-runtime-management.md`](process-and-runtime-management.md).

## Native mesh membership

An OS node is a normal Ozma mesh member with an OS-specific agent profile. On
enrollment it proves node identity, negotiates protocol/version and capabilities,
receives scoped policy, and publishes signed observations. Mesh placement remains
advisory until a node's local admission controller accepts a specific workload.

Minimum integration contracts:

- reuse Ozma identity, enrollment, node/mesh protocol, crypto, revocation, and
  discovery; define explicit compatibility gates rather than parallel trust;
- advertise stable device identity separately from replaceable hardware
  observations and image identity;
- carry capability versions, evidence/provenance, freshness, and confidence;
- require mutual authentication and end-to-end confidentiality for control;
- authorize actions by signed policy and a scoped lease, not by mesh membership
  alone;
- support offline operation: existing local policy and unexpired lease behavior
  are deterministic without a controller, and expiry fails closed for new
  allocations;
- make lifecycle events and resource accounting observable through the existing
  mesh health/diagnostic path without exposing secrets or raw command arguments.

The Rust enrollment reference seam now requires a durable accepted revocation
snapshot before it consumes an enrollment grant. It checks the snapshot's
validity interval and matches the exact `(node_id, public_key_fingerprint)`
pair. Missing, expired, corrupt, or signer-mismatched revocation state blocks
authorization. This is process-local enrollment orchestration over private
files; it does not distribute revocation updates or evict already-issued live
credentials. The enrollment state model also rechecks the durable revocation
head before accepting caller-supplied certificate metadata and transitioning to
Enrolled. That metadata transition is not certificate validation or
installation, and the bridge does not establish production signer provenance.
`RevocationJournal::snapshot_at(now)` is the shared fail-closed read path for
enrollment and membership lease checks: it rejects missing, future-dated, and
expired state before returning a snapshot. Focused tests cover each boundary.
The journal still depends on a caller-supplied clock, has no rollback-resistant
external anchor, and establishes neither live revocation delivery nor
production trust.

`enrollment_revocation_anchor.rs` now defines an opt-in adapter seam for a
monotonic external head keyed by the exact pinned signer fingerprint. It binds
the sequence to SHA-256 over the canonical signed snapshot bytes and signature;
the anchor must atomically advance, reject lower sequences, and accept an equal
sequence only for the identical digest. The helper verifies signature and
validity before touching the anchor, then persists the local journal. A retry
test proves that an anchor advance followed by local journal failure can recover
with the identical signed head. A bounded owner-private file-backed development
adapter now persists signer-scoped heads using a single-writer lock, atomic
replacement, file flush, and parent-directory flush. Reopen tests reject lower
sequences and conflicting equal-sequence digests, and a restart test recovers a
local journal commit after the anchor already advanced. This adapter remains in
the same filesystem rollback domain: restoring a prior filesystem snapshot can
restore an older anchor. It supplies development restart evidence only. No
hardware, remote, rollback-resistant, or production anchor exists, and no live
revocation feed is connected. The gate remains open until an external adapter
with the stated atomic semantics is implemented and qualified.

`EnrollmentRuntime` now accepts an injected `RevocationSequenceAnchor` on its
snapshot-accept, grant-consume, and enrollment-completion paths. Snapshot
acceptance advances the anchor before writing the local journal. Before grant
replay consumption or transition to Enrolled, the runtime verifies the current
snapshot's time and identity scope, then binds its exact signed head to the
anchor. A stale journal head rejected by the anchor leaves the grant replay
journal and enrollment state unchanged. These APIs retain the existing wire
contracts and do not install the file-backed adapter in production `main`.
This composes the development anchor with the local enrollment control path; it
does not make the anchor rollback resistant or establish live revocation
delivery or authority.

`membership_credential.rs` defines a bounded signed membership credential
model. At each use, its pinned verifier checks the signature, exact node/key
pair, scope set, validity window, and current durable revocation snapshot.
These credentials are not issued or installed by `ozmad`; the verifier key is
only locally pinned test/configuration input, and no network membership
transport consumes the result yet.

`mesh_authority_simulator.rs` adds a bounded in-process conformance seam for
authority exchanges. It verifies the existing persistent node proof before
issuing a node/request-bound signed grant, then tests the real pinned grant
verifier and durable grant replay journal across reopen. The same harness
checks signed revocation snapshot sequence persistence and rollback rejection
after reopen, plus grant expiry and proof/request tampering. Its
`FakeAuthorityTransport` is gated to unit tests and the `qemu-smoke`
development feature, not exported in ordinary builds. It is a simulator: no
socket, controller discovery, mutual TLS, authority enrollment protocol,
certificate issuance, or live membership transport is implemented. These tests
establish model and local durability behavior only; they do not establish
production authority key provenance or live revocation delivery.

The enrollment runtime now has a joined selector across that simulated
exchange and its durable grant and revocation journals. It obtains a
request-bound signed grant, installs a current revocation snapshot containing
the exact node/key identity, and verifies that grant acceptance fails before
the replay journal consumes either marker. After accepting a newer
non-revoking snapshot, retrying the same grant authorizes once. This proves
local ordering and retry behavior only; it does not provide an authority
transport, distributed replay protection, or rollback-resistant revocation
freshness.

`mesh_enrollment_protocol.rs` adds an offline compatibility and credential
issuance model. It signs a node offer containing the request, identity key,
sorted supported versions, sorted capabilities, and nonce; a local development
authority negotiates the highest common version, intersects capabilities, and
issues a signed, time-bounded credential artifact. Adversarial tests reject
offer tampering, request/version/capability mismatch, missing version overlap,
and expiry. Deterministic development seeds are used only for local tests. This
does not establish external Ozma protocol compatibility, production authority
key provenance, or a qualified certificate format or issuance path. Its local
single-issuer journal provides durable idempotency for exact retries and rejects
conflicting/stale offers across reopen, but does not provide distributed replay
protection, revocation integration, or any network transport. Details
are in [`mesh-enrollment-compatibility-model.md`](mesh-enrollment-compatibility-model.md).

`mesh_enrollment_membership.rs` is a development-only bridge gated to unit
tests and the `qemu-smoke` feature. It verifies the offline enrollment offer
and credential with the pinned development authority key, then applies an
explicit capability-to-membership-scope map and issues a new bounded
membership credential under a separate signer. It refuses to reuse either
the enrollment authority key or the enrolled node key, and requires the current
durable revocation snapshot before issuance and membership use. Six focused
tests cover mapped scopes, unmapped capability denial, identity and signer
binding, expiry, missing/stale/revoked snapshots, and journal reopen. This is a
local composition of two development models, not certificate-format
interoperability, authority equivalence, live enrollment, production trust, or
qualification.

`membership_lease_authorizer.rs` is a model adapter for a verified membership
credential and an in-memory resource lease. It requires `mesh.lease.<operation>`
scope, current revocation state, the authenticated workload owner, and matching
node/key identity plus issuer/node fields before checking the lease token and
operation. It is not persistent or connected to the production admission or
process backend, so it does not establish live distributed lease authority.

`mesh_local_admission.rs` composes pinned membership verification, the durable
lease wrapper, and the local workload coordinator. It takes owner and node
identity only from trusted local context, pins placement to that local node,
checks scope and revocation before reservation and again before start, and
retains the reservation through uncertain stop/drain. It can be supplied a
`NativeProcessLeaseBackend`, which refuses process-group-only mode and requires
hard cgroup tree containment. The composition remains a local model adapter;
it has no remote authority, controller transport, or recovery path that can
reconcile a process reported `Lost` after backend restart. A restart regression
test also persists a reservation, advances the signed revocation journal to
revoke its node, reopens both journals, and confirms that the held capacity is
retained while backend start is denied. `stop_revoked_lease` now permits an
explicit local control caller to fence and drain an already-started lease only
when the current signed snapshot revokes the exact identity and the lease is
issued to that node. Missing, stale, or non-revoking snapshots fail closed;
uncertain backend stop retains the lease. `MeshWorkloadService::stop_revoked`
composes this check with durable desired Stopped state, revalidates the exact
identity/owner/workload binding before the backend effect, and holds capacity
until the matching stopped revision is observed. A fake-backend saga test covers
unrevoked denial, pending drain, and exact retry through release. This remains a
local control path, not automatic feed delivery, production revocation
enforcement, or distributed fencing.

`MeshWorkloadService::ingest_resource_observation` now verifies a node-signed
capacity record against the same pinned membership verifier and durable
revocation journal used by local admission, then commits its monotonic sequence
and budget through the same `LocalLeaseCoordinator` resource graph used by
Submit. The shared verifier helper also backs the standalone
`ResourceObservationIngestor`, avoiding a second graph writer in the workload
path. A focused restart test denies a credential without `mesh.resource.publish`,
persists a low-capacity signed observation, reopens the service, denies Submit
before backend effects, then accepts a newer sufficient observation and
completes Submit replay and Stop through a fake backend. This is an injectable
local API with a test-signed source; `main.rs` still does not wire an observation
feed or activate the mesh broker route. It establishes neither remote
coordination nor production membership authority, cgroup fencing, or workload
isolation.

`MeshLocalAdmission` now receives an explicit `RevocationSequenceAnchor` and
fails closed when none is installed. It binds the current signed journal head
before resource observation commits, membership-scoped lease reservation or
start, and revoked-lease cleanup. `RootPinnedMeshRuntime` opens a sibling
owner-private file anchor, advances it before seeding the journal, and checks
the journal head against it before accepting the runtime configuration. Tests
cover missing-anchor denial before reservation/backend effects and stale-head
denial on runtime reopen. The runtime uses a development file provider that can
be rolled back with its filesystem; `main.rs` does not install the mesh runtime
provider in the default profile. This is local fail-closed integration, not
rollback-resistant revocation, live feed, or production authority.

Disk-unlock integration is a separate high-risk authorization surface. The
enrolled device proves possession of a hardware-protected identity key, and an
authorized mesh authority issues a short-lived, nonce-bound unlock authorization
to the local trusted boot/unlock component. The device-bound key protector
releases/decrypts the volume key locally; the authority never receives the
volume key. Enrollment, mesh authentication, operator recovery, and data-key
rotation are distinct workflows and must have separate policy/audit events.
On desktop builds, user-vault unlock is a separate flow bound to local user
authentication and session isolation; a device-level mesh grant cannot
impersonate the user. Full details and acceptance tests are in
[`mesh-authenticated-disk-unlock.md`](mesh-authenticated-disk-unlock.md).

## Resource graph and lease model

Represent at least these typed entities:

- `Node`, `Device`, `Capability`, `ResourcePool`, `Workload`, `Placement`,
  `Lease`, `Policy`, `Image`, `Runtime`, `Observation`, and `Evidence`.
- Edges such as `has_device`, `provides`, `attached_to`, `depends_on`,
  `placed_on`, `reserves`, `authorized_by`, `observed_by`, and `derived_from`.
- Quantities include CPU shares/cores, memory, storage and I/O, accelerators,
  network bandwidth, power budget, thermal envelope, display/audio/input paths,
  and device-specific slots. Every quantity has a unit, source, timestamp,
  validity interval, and uncertainty where relevant.
- Storage is modeled beyond free capacity: media/device identity, topology and
  failure domain, usable capacity, block/sector geometry, filesystem and mount
  capabilities, read/write performance observations, latency distributions,
  I/O limits, health/wear/temperature signals where available, encryption and
  key status, trim/discard, snapshot/clone and replication capabilities, and
  persistence class. Each field is independently supported, measured,
  advertised, stale, or unknown; no unsupported characteristic is inferred.

Lease safety properties:

- A lease names the owner/tenant, workload digest, exact resource set and
  quantities, permitted operations, policy digest, issuer, node, issue/expiry
  times, renewal window, and monotonically increasing fencing token.
- A node grants a lease only after local admission. A coordinator's graph view
  is not sufficient evidence of available capacity.
- Leases are short-lived, renewable, revocable, idempotent, and bound to
  workload/image identity. Clock uncertainty is accounted for; expiration uses
  conservative bounds.
- V1 assigns one issuing authority per exclusive resource, keyed by canonical
  backing ID across mount aliases and nodes. The backend persists the highest
  accepted authority generation and grant counter independently of the issuer's
  journal. After restore or issuer transfer, halt issuance until the backend
  fences prior sessions and confirms a strictly newer generation. If both
  histories are uncertain, quarantine for operator recovery. No disconnected
  peer elects itself issuer; unrelated local nonexclusive work may continue.
- Every backend checks the current fencing token before starting, mutating, or
  stopping a workload. Stale commands cannot regain a resource after expiry or
  reassignment.
- A generation-management receipt is a record of a scoped operation disposition,
  not a lease or fence. `prepared` does not establish ownership; `release` does
  not establish that I/O has drained. After a lost reply, inspect the same
  request ID under current authority. If receipt coverage or effect state is
  uncertain, keep exclusive resources held/quarantined and do not launch a
  replacement owner. Only backend-enforced fencing and confirmed drain permit
  `safe_to_reassign`.
- Expiry ends authorization. For exclusive resources record `expired → fenced
  → safe_to_reassign`: the storage service, device broker or other enforcement
  point must durably reject the old epoch on **existing and new** access and
  drain outstanding effects before releasing capacity. Lost acknowledgements,
  partitions and restarts leave the resource held until reconciliation. If the
  backend cannot confirm a fence, automatic reassignment is unsupported.
- Preemption is policy-defined and workload-class-specific; no silent killing
  of user desktop sessions or safety-critical device work.

Graph facts must distinguish `desired`, `observed`, `reserved`, and `effective`.
Observation freshness and provenance are queryable. Graph replication is
eventual; lease safety comes from authority, fencing, and local enforcement,
not graph consistency assumptions.

The Rust reference now has a single-writer durable wrapper for its resource
graph lease model. It atomically snapshots observations, reservations, request
receipts, clock head, and fence state, then revalidates their relationships on
reopen. A SHA-256 checksum detects accidental or uncoordinated file edits; it
is not authentication against a local file owner. The wrapper is local crash
recovery for a model and provides no remote authority or backend-enforced
fencing. Host tests reopen after the grant receipt/reservation, exact request
replay, persisted fencing intent, and matching fence-and-drain acknowledgement.
They verify that capacity stays reserved through fencing and becomes available
only after the acknowledged release is reopened. Additional recovery tests
deny both a truncated snapshot and a semantically incomplete model even when
its checksum is recomputed. These are local process-restart consistency checks;
they do not demonstrate distributed authority or enforcement by a workload
backend.

`resource_observation.rs` adds a signed observation ingestion boundary for this
local reference: the node key signs a canonical, domain-separated capacity
vector, timestamp, and monotonic sequence; ingestion requires a current pinned
membership credential with `mesh.resource.publish`, checks revocation and
freshness, and atomically persists the sequence with the capacity observation.
The sequence survives restart and replay is rejected. This boundary does not
provide an observation transport, remote membership authority, or mesh-wide
trust; membership and revocation verifiers remain locally pinned inputs.

`local_lease_coordinator.rs` composes that wrapper with a backend contract:
persist the grant before start, persist fencing intent before stop, and retain
the reservation when termination or drain is uncertain. The backend must make
start and fence requests idempotent by lease/token and return an exact node,
newer-token, effect-drained acknowledgement. The reference adapter does not
itself create process namespaces, enforce a process-tree fence, or establish
distributed lease authority.

Its `NativeProcessLeaseBackend` bridge translates a lease into the native
workload lifecycle and only emits a drain acknowledgement after a successful
durable stopped revision is observed. It requires hard process-tree containment,
so the default process-group-only mode is rejected before start. If the native
backend restarts with an active process recorded, it reports `Lost` and the
bridge keeps the reservation held; recovery requires a separate trusted
backend reconciliation path.

At mesh scope, distinguish desired workload count, placement proposal, issued
lease, local instance state, and reported observation. The controller may
propose placement, but local admission and execution remain node-owned. Heartbeat
loss is suspicion, not proof that an instance stopped; partition replacement
requires workload-specific duplicate-execution safety or a backend-enforced
fence.

Core reconciliation is declarative: desired signed generation/configuration is
resolved to a digest, previewed, capability-checked and applied with durable
operation state. Observed drift is reported separately; it does not silently
rewrite desired state. Workload namespaces are constructed from granted
capabilities before start. Core rollback and workload-data compatibility are
separate, explicitly planned transactions.

The local workload controller exposes reusable test-only adapter checks for
idempotent running/stopped revisions and for retaining a `Lost` observation
after restart uncertainty. These check lifecycle state transitions in the
model; they do not verify host process ownership, containment, or cross-backend
behavior unless an adapter-specific fixture supplies that evidence.

The bounded [local mesh workload broker adapter](mesh-workload-broker-adapter.md)
now exposes the local membership/lease/workload saga through distinct typed
`MeshWorkload*` operations, preserving legacy workload routing. An optional
runtime handler denies by default. The development loader binds signed
membership to the local node identity, trusted app owner/artifact, and current
durable revocation journal. Host tests prove opt-in dispatch and fail-closed
config cases. Production `main` still injects no mesh handler because it lacks
a mesh lease coordinator and trusted observation source. Local key pins do not
establish production authority provenance, transport, distributed fencing, or
qualified workload isolation.

Storage discovery, nested backing/presentation layers, network reachability,
IOPS, metadata overhead, deduplication, reflinks, placement, and volume
lifecycle are specified separately in
[`storage-and-data-plan.md`](storage-and-data-plan.md). Capacity, I/O
reservations, device health, persistence, and data placement are distinct
resources and constraints; a free-space figure alone is not a placement signal.

## Workload contract and heterogeneous roles

Portable workload intent should declare an image/artifact digest, entrypoint or
device action, resource requests/limits, required capabilities, placement
constraints, network identity, persistent-data needs, health/readiness contract,
update policy, and security profile. Separate intent from backend-specific
implementation details.

Persistent-data intent must additionally specify capacity and growth bounds,
read/write and latency needs, persistence and durability class, sharing mode,
retention/backup expectations, data classification, encryption/key policy,
locality/region constraints, and whether migration or replication is allowed.
The storage planner may reject a workload if any required property is unknown.

Initial abstract workload classes:

- **Compute service:** container, VM/microVM, native process, or WASM module.
- **Interactive surface:** full desktop session, TV/10-foot UI, browser/kiosk,
  dashboard/home surface, media-centre shell, or remote display endpoint.
- **Media/device service:** audio output, camera, display, input, sensor, or
  actuator with explicit capability and ownership contracts.
- **Appliance function:** vacuum/robot/device-native operation exposed as a
  constrained service with safety interlocks, not arbitrary code execution.

Examples by device class (profiles must describe actual hardware):

- Speaker: audio sink/source, wake/sleep and power budget; may host a small
  service or voice UI only if CPU/memory and privacy policy allow.
- Vacuum: robot/device-native actions, sensors, charging and safety state;
  typically a low-power endpoint, not a general container/VM host.
- PC: desktop/TV UI, containers, VMs, media processing, and mesh services, gated
  by available resources and user consent.
- Raspberry Pi / embedded board: appliance or edge compute roles with board,
  thermal, storage, and accelerator constraints; optional lightweight runtime.
- TV: interactive display client and media endpoint; compute hosting is optional
  and profile-dependent.

“Standard PC stuff” should be available in the full desktop build family as
composable desktop/session workloads. Focused appliance builds may instead
provide dashboard/media-centre experiences (e.g. MagicMirror-/LibreELEC-like
roles) without carrying a full desktop stack. The same Ozma apps should target
the portable SDK and declare capabilities; build-family UI shells and host
integrations are presentation/runtime layers, not app-specific forks.

## Prefab image strategy

Prefab means a reproducible, signed base image plus a device profile and
first-boot enrollment—not one giant image with all roles enabled.

Image families:

1. **Mesh appliance** — minimal read-only/atomic Linux base, Rust mesh agent,
   device capability services, secure update, diagnostics, no container/VM
   runtime by default.
2. **Edge compute** — appliance base plus resource controls and one lightweight
   runtime; container backend only on qualified boards.
3. **PC desktop** — OzmaOS Core plus OzmaOS Desktop
   ([ozmad](ozmad.md#ozmaos-core-and-ozmaos-desktop)): a complete interactive
   desktop running under Core's `ozmad`, normal PC applications, media/device
   integrations, containers and an optional hypervisor backend for other
   operating systems.
4. **TV / media centre** — focused 10-foot shell, remote-control/input model,
   media pipelines and optional local apps; does not require the full desktop.
5. **Developer/reference image** — broader diagnostics, development toolchain,
   experimental backends, and an explicit Core read/write development-mode
   option; never the production default. Prefer immutable Core plus isolated
   dev workloads for ordinary development, and enable Core mutation only by
   deliberate choice.

Each board prefab declares boot source(s), boot chain, kernel/config, modules
and firmware, device tree, storage layout, state stores, secure boot/signing
status, update/rollback and anti-rollback mechanism, runtime adapters,
capability evidence, resource budgets, known limitations, and qualification
tests. Produce an SBOM, build provenance, image
digest, and signed release metadata. Start with QEMU and one supported Pi/board;
add speaker/vacuum/TV profiles only where hardware and vendor update paths are
known.

### Native host and base

OzmaOS hosts run `ozmad` as the Supervisor with no systemd. PID 1 is standalone
`ozma-init` or `ozmad` in init mode, which forks the Supervisor
([ozmad](ozmad.md)). Ozma owns image composition, signing, boot
generations, update, rollback and recovery. The base is a composition source
(Buildroot, Yocto, or Debian/Alpine packages assembled by Ozma tooling), not a
distribution update owner. The earlier Fedora IoT/rpm-ostree prototype choice
is withdrawn because its rollback and package set assume systemd.

Do not make the same image serve every product class. Keep PC/desktop profiles
separate, and treat speaker/vacuum/vendor appliances as board-specific ports
only when boot, driver, update, recovery, and support ownership are qualified.
The Phase 0 gate compares composition sources on the same board, storage,
update, recovery, SDK, supervision, container/VM, kernel-module, licensing and
maintenance criteria. See [`base-os-evaluation.md`](base-os-evaluation.md).

Prefab storage policy must distinguish boot/system, application, user, and
scratch data; report removable/flash/eMMC/NVMe/network storage separately; and
declare wear-aware write budgets, encryption/key recovery, update rollback
space, and behavior when a device is absent or unhealthy. Minimal appliance
images must not assume a disk-backed volume or advertise persistence they cannot
provide.

### Boot and installation sources

Boot media is a profile capability, not a Core requirement. A build declares one
or more sources:

- **Local signed slots:** an ESP, bootloader-managed deployment or equivalent
  local store selects a signed UKI/generation. This is the current QEMU
  reference evidence path.
- **UEFI HTTP(S) Boot:** firmware fetches a signed EFI image/UKI from a URL
  supplied by DHCP or a boot option and executes it in memory. The UKI may carry
  the kernel and initramfs; no local disk is required to boot. HTTPS protects
  the transport where firmware supports it, but the Secure Boot signature is the
  image-authorization anchor.
- **Network install:** a signed installer image writes and verifies signed
  generations on local storage when the profile provides it. Installation is
  distinct from network boot; a diskless profile does not need an installer.
- **Recovery:** a local signed recovery image, an HTTPS recovery URL, or both,
  with the same signature and freshness rules.

Every profile manifest declares `boot_sources`, `state_stores`,
`anti_rollback`, and `offline_boot`. A diskless profile must declare where
durable state lives: TPM/NVRAM-sealed identity, a remote block/file/object
store, or explicitly ephemeral state. The absence of local storage is not
evidence of persistence.

Trust rules:

- Secure Boot or an equivalent signed-chain verifier authorizes the image.
  Do not treat TLS as the sole authorization boundary: a validly signed older
  generation is still a rollback.
- HTTPS CA enrollment, hostname checks, redirect handling and certificate
  revocation vary by UEFI firmware. Record the exact firmware and CA behavior.
  If firmware cannot enforce the required TLS policy, use a signed image over
  HTTP and state that transport confidentiality is absent; do not claim it.
- Anti-rollback requires a monotonic counter or trusted freshness source (TPM
  NV, an authenticated UEFI variable, or an authoritative boot service). A
  profile that cannot enforce it must not advertise protected update/rollback.
- Trial state and health receipts need a declared durable store. A diskless
  profile cannot claim durable trial/recovery semantics from memory alone.
- Network boot depends on DHCP, DNS and the HTTPS server. Declare the offline
  behavior: a local fallback slot, a cached signed image, recovery media, or an
  explicit boot failure.

The local-slot QEMU profile remains a development and crash-model target, not a
requirement that every build use local storage. See
[network boot and installation](network-boot-and-install.md) for the UEFI
HTTP(S) flow, trust model, profile declarations, diskless state and 2N cases.

## Delivery phases and gates (normative)

### Phase 0 — decisions and contracts

- Confirm repository name/owner/visibility and supported base OS/update model.
- Map existing Ozma identity, mesh protocol, node capabilities, authorization,
  and revocation contracts; mark reuse vs gaps.
- Map each exclusive resource to its single v1 issuer and enforcement point.
- Define schemas for capabilities, observations, workload intent, and lease.
- Define storage observation/volume/reservation schemas and characterize one
  virtual disk plus one real target device without destructive benchmarking.
- Gate: threat model, protocol compatibility plan, and explicit non-goals
  approved before runtime control is implemented.

The current development-only reuse, issuer, enforcement, implementation, test,
and explicit gap assignments are indexed in
[`mesh-phase0-contract-map.json`](mesh-phase0-contract-map.json). Its validator
checks the pinned plan digest and source/test references; it does not establish
external protocol compatibility or run the referenced tests. Authority and
enforcement labels identify the intended boundary, including where it is still
unimplemented, and do not represent production authority.

### Phase 1 — Model contracts and build recoverable QEMU Core

The implementation branch starts with a Rust/musl `ozmad` bootstrap, bounded
NoCloud parser, non-authoritative CSR-enrollment state model, and signed
generation-intent verification against an explicitly pinned public key. These
are protocol/building-block prototypes; they do not establish signer policy,
boot-chain trust, enrollment authority, A/B transitions, or a production Core
image.

- Build and boot Core as a musl static binary in a QEMU initramfs. `ozmad` as
  PID 1 forks a Supervisor child, reaps it, applies bounded restart backoff and
  recovers durable desired state after child failure.
- Add reproducible signed image inputs, a test signer and a profile manifest;
  keep dev-kernel results distinct from pinned linux-next/QUIC qualification.
- Parse only the supported NoCloud subset. Seed data is input, not trusted
  enrollment authorization; mesh join requires separate CSR-bound authority.
- Qualify UEFI HTTP(S) Boot and network installation as a separate profile gate
  (2N). A signed UKI fetched over HTTPS boots under Secure Boot with no local
  disk; firmware TLS/CA behavior, anti-rollback, durable state and offline
  fallback are declared. Network install to local storage is a separate case.
- Implement graph/lease/admission models with fault-injected fake devices.
  Exercise expiry, revocation, skew, partitions, stale fencing and duplicate
  allocation; model results do not establish backend fencing.
- **Gate:** CI tests and Clippy pass, QEMU demonstrates the declared PID 1 and
  Supervisor restart/reconciliation path, and provisioning rejection cases
  pass. A pinned-key signature primitive test is software evidence only. The
  development CLI/profile are not a signing policy or bootable signed image.
  Signed A/B update and recovery remain separate gates. A profile advertising
  diskless or HTTPS boot must also pass 2N; the local-slot QEMU profile does
  not require it.

### Phase 5 — Federated placement (draft contract slice)

The initial Rust slice composes a target-bound dispatch intent with the
existing `ResourceLeaseRequest` and `ResourceLease` types. Its coordinator
authority and authenticated-peer connector are injected interfaces. The
dispatcher checks grant fields and expiry, binds the grant to the canonical
intent digest, verifies the connector's authenticated target identity, and
checks that the returned lease matches the request and is currently active at
the dispatcher's supplied time; future-issued and expired lease receipts are
treated as uncertain remote outcomes. The opaque authorization
proof is not verified by the dispatcher; the target adapter must verify it
against its accepted authority and current membership/revocation state before
local admission.

Retries preserve the exact request ID and body. A changed body under a reused
ID is a conflict at the target. A lost response or malformed receipt leaves
the remote outcome uncertain; reconciliation must inspect the same request
ID, and no replacement owner may start until lease fencing and effect drain
are established. The development fake-target tests exercise those boundaries
but do not establish durable remote idempotency.

This slice is a Core framework only. There is no production authority,
authenticated transport connector, target-side adapter, multi-node coordinator,
distributed fencing implementation, or qualified SLO. Remaining Phase 5 work
includes authority and revocation integration, durable target idempotency,
transport/version negotiation, local enforcement and drain evidence, and
partition/reboot qualification. See the Phase 5 work-ledger entry and the
development contract map for evidence and exact gaps.

### Phase 2 — first capable-host reference build

This legacy phase summary is superseded by the bounded sequence in
[Delivery phases and gates](#delivery-phases-and-gates-normative); do not schedule it as
an additional milestone.

- Integrate with Ozma mesh identity/control contracts and publish health,
  resources, capabilities, and provenance.
- Select one capable host platform as the first runnable build family; this is
  the reference implementation, not a constraint that all future builds use
  the same base OS, image layout, or service manager.
- Implement local lease enforcement and safe process/native-service backend;
  cgroup v2 resource limits where delegated, explicit fallback otherwise.
- Implement the backend-neutral workload lifecycle state machine, durable
  reconciliation, readiness and restart budget before adding more runtime
  adapters.
- Add dry-run plan, operator UI/CLI, audit events, and graceful offline behavior.
- Define development install/activation, visible mode reporting,
  unsupported-capability audit, and recovery/reinstall workflow separately
  from production image updates.
- Gate: unprivileged test suite plus disposable VM tests; no host-root action by
  default.

### Phase 3 — workloads and abstractions

This legacy phase summary is superseded by P4.4 and the independent capability
gates below.

- Define backend-neutral lifecycle and artifact contract.
- Add OCI container adapter; add VM/microVM adapter separately where supported.
- Implement and test core SDK libraries on Windows and macOS, with native
  adapters for storage, process lifecycle, device discovery, logs and networking;
  report host capability differences instead of forcing Linux semantics.
- Prove equivalent admission, identity, health, update, stop, and cleanup
  semantics across backends. Keep unsupported constraints explicit.
- Gate: backend conformance suite and workload portability fixture.

### Phase 4 — first qualified build families

This legacy phase summary is superseded by Phase 3's physical-prefab gates and
Phase 4's per-capability gates below.

- Build a QEMU reference and one embedded-board image with reproducible
  pipeline, signed updates, rollback, SBOM, and qualification report; record
  exactly which Core capabilities each profile implements.
- Bring up the declared `ozmad` PID 1/Supervisor layout on the QEMU reference
  and pass the qualification list in [`ozmad.md`](ozmad.md); then compare composition
  sources on the selected first board. Do not freeze a production base until
  hard gates in `base-os-evaluation.md` pass.
- Qualify separate PC-desktop and TV/media-centre builds; keep the desktop
  replacement goal explicit while allowing smaller appliance UI profiles.
  Validate normal desktop duties (users/sessions, apps, graphics, audio,
  networking, updates, accessibility, peripherals, sleep/resume and recovery),
  not just launching an Ozma dashboard.
- Add hardware-specific speaker/vacuum integrations only through bounded
  device-control APIs and vendor safety review.
- Gate: image boot/update/recovery, secure enrollment, lease expiry under
  disconnect, resource pressure, and hardware capability tests.

### Phase 5 — mesh placement and heterogeneous operations

This legacy phase summary is superseded by the bounded placement tasks in
[Phase 5 — Federated placement](#phase-5--federated-placement-draft-contract-slice).

- Add graph-based candidate ranking, capacity reservations, fair-share policy,
  topology/latency/power-aware placement, and federated resource views.
- Keep final admission local and lease acquisition atomic/fenced.
- Test partitions, coordinator failure, node reboot, noisy telemetry, device
  hotplug, overcommit, preemption, and rollback across multiple nodes.
- Gate: multi-node qualification with measurable SLOs and audited safety cases.

## Explicit non-goals for the first release

- No universal “run anything anywhere” promise.
- No distributed graph treated as a lock or source of instantaneous truth.
- No remote root shell, unrestricted actuator commands, silent preemption, or
  execution merely because a node joined the mesh.
- No mandatory container/VM layer on speaker, vacuum, or minimal embedded
  profiles.
- For now OzmaOS-managed Linux images ship a pinned **linux-next kernel with
  kernel QUIC**. The distribution choice is a userspace choice. Record the
  exact next tag and commit, board config, UAPI and matching userspace TLS
  helper; ship the kernel and signed QUIC module in the same Core generation.
  Gate promotion on the mesh dashboard status subscription: the OzmaOS endpoint
  must use kernel QUIC; authorize its peer for this subscription using the
  enrolled mesh identity and current trust/revocation policy. Preserve all
  required pin, TLS profile and ALPN checks. If the kernel/helper cannot enforce
  these, the gate is blocked. Exercise kernel↔userspace in both endpoint roles,
  reject wrong/revoked peers before status delivery, and record module presence,
  policy support and actual negotiated backend separately. Require stream and datagram exchange
  on the booted image and after rollback. A skipped test or userspace fallback
  cannot pass this gate. Keep userspace QUIC for sessions whose trust policy
  the kernel path cannot enforce. Native Windows/macOS SDK hosts retain their
  own kernels.
- No image release for boards without reproducible builds, update/recovery path,
  and a documented owner.

## Decisions needed before repository creation

1. Repository name `ozmaos` is confirmed.
2. GitHub repository `ozmalabs/ozmaos` is public and initialized with the
   architecture plan; implementation scaffold and maintainers remain to be set.
3. Choose the first image composition source. Update and rollback ownership
   is decided: `ozma-init`/`ozmad`.
4. Identify the durable fencing backend for the first shared test volume.
5. Select the first capable-host reference profile and embedded board, and
   decide whether the full desktop replacement build is included in the first
   release milestone or follows the appliance reference.
