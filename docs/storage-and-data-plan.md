# OzmaOS storage and data management plan

**Implementation map.** Start with [Linux discovery](storage-discovery-linux.md) for fixture observations and [local conformance](storage-conformance-runner.md) for provider recovery. [I/O rates](../core/ozmad/src/storage_io_rates.rs) need comparable samples. The [local volume fence](../core/ozmad/src/local_volume_fence.rs) protects writes made through its callback on one host. It cannot revoke an already accepted write, a raw device handle or a remote writer. Keep the allocation, cross-host loss, restart and destructive-operation tests below open until demonstrated for a named backend.

See [OzmaFS](ozmafs.md) for the brokered item and Git graph data services built
on admitted storage and their implementation and recovery gates.
The proposed [Storage IR](ozmafs.md#storage-ir) carries common topology and
qualified native details across Git, Ceph, S3, ZFS, Btrfs, LVM and XFS.

## Goal

Make storage characteristics discoverable and usable for safe mesh placement,
without confusing a snapshot of free space with a durable storage guarantee.
The mesh should be able to answer: what storage exists, what is it connected to,
what can it safely provide, how fresh is that evidence, what is reserved, and
what happens to data on failure, expiry, migration, or device removal?

Boot media, local state and remote state are distinct. A profile may boot a
signed image over UEFI HTTP(S) with no local disk and keep identity, settings,
logs and trial state in TPM/NVRAM, a remote block/file/object store, or an
explicitly ephemeral store. The profile must declare which state is durable and
what happens when the network source is unavailable; a network boot does not
make local storage or POSIX semantics mandatory, and it does not by itself
provide persistence.

The app-facing subset of this model is a versioned native SDK contract, not an
OS-private API. See [`sdk-and-native-apps.md`](sdk-and-native-apps.md). Apps may
query authorized capability summaries and request storage through declared
intent and scoped handles; they never receive direct authority to assemble
devices, edit host mounts, or bypass node-local admission.

Storage discovery is read-only by default. Formatting, mounting, encryption
setup, filesystem repair, discard, wiping, and device firmware changes are
explicit privileged operations with preview, policy authorization, and audit.

## Model: device, pool, volume, and lease are distinct

- **Storage device**: physical or virtual block device with stable identity,
  transport/topology and health evidence. Device identity must not be only a
  transient `/dev/sdX` path.
- **Filesystem/export**: formatted filesystem or remote export, mount and access
  capabilities, ownership/security options, and observed capacity.
- **Pool**: allocatable aggregate with declared redundancy/layout and known
  failure domains (for example a single disk, mirror, parity pool, or remote
  service). Do not imply redundancy from multiple paths to the same device.
- **Volume**: a logical allocation with size/quota, access mode, lifecycle,
  encryption, data classification, and optional snapshots/replicas.
- **Reservation/lease**: time-bounded claim over capacity and optional I/O
  budget. It is fenced and accounted locally; it does not itself create a
  filesystem or guarantee physical-media health.
- **Workload data contract**: capacity/growth, latency/throughput, durability,
  locality, sharing, retention, encryption, backup, and migration requirements.

Separate boot/system partitions, update slots, application state, user data,
cache, scratch/ephemeral storage, and swap. Scratch and cache must never be
reported as persistent user data.

The active OzmaOS Core image is immutable. Logs, mutable configuration,
workload images, caches, and user data live in explicitly characterized writable
areas with separate quotas and retention. Reserve enough independent space for
the inactive Core image/deployment, update metadata, and rollback/recovery; a
workload volume cannot consume that protected reserve. Circular logs are
bounded and append-only by default, and their overwrites/gaps are reported.

## Nested storage layers and accounting

Storage is a directed graph of backing and presentation layers, not a flat list
of disks. A typical path may be:

```text
physical media
  → partition / RAID member / remote block target
  → mdraid, LVM, ZFS, btrfs, device-mapper, or thin-provisioned pool
  → encrypted mapping
  → virtual disk / filesystem / subvolume / dataset
  → snapshot or clone
  → host mount / container bind mount / VM virtual disk / network export
  → workload-visible path
```

The actual order varies: encryption can be below or above a pool, filesystems
may span several devices, and network storage may itself be backed by another
pool. Model each discovered/configured layer as an entity with typed edges such
as `backed_by`, `member_of`, `maps_to`, `contains`, `exposes`, `mounted_at`,
`exported_as`, `snapshot_of`, and `clone_of`. Edges carry source, confidence,
observation time, and whether the relationship is complete or partial.

Requirements for nested topology:

- Preserve stable layer identity and parent/child relationships; a `/dev/mapper`
  device, filesystem UUID, mount path, and physical drive are not interchangeable
  identities.
- Represent multi-parent and multi-child relationships: RAID stripes/mirrors,
  pools spanning devices, one device with multiple partitions/filesystems, and
  one volume exposed through multiple namespaces or endpoints.
- Distinguish configured topology from observed topology. A configured mirror
  is not healthy redundancy if a member is missing, degraded, or shares a
  failure domain. Unknown ancestry remains unknown rather than guessed.
- Record the layer at which a capability applies. Reflink may be supported by
  the filesystem but not survive export; encryption may exist at the block
  layer but not on an unencrypted remote replica; IOPS limits may apply at a
  pool, volume, VM, or network service.
- Surface opaque boundaries, such as vendor appliances, cloud volumes, and
  network exports, as typed external backing with advertised/observed evidence
  and unknown internal layers.
- Detect cycles and contradictory mappings and report the graph invalid or
  incomplete; do not calculate capacity or redundancy from an invalid graph.

Capacity is layer-specific and must not be summed across the stack. Record
logical capacity, allocatable capacity, physical backing capacity, reserved
metadata/headroom, and observed usage at each layer. A thin volume's logical
size may exceed its backing pool; a compressed/deduplicated pool may report
logical and physical use; snapshots and reflinks may share extents. Summing
filesystem capacity, virtual-volume capacity, and disk capacity would triple
count the same storage. Provide a path-aware explanation for each reported
number, including where it is measured and which constraints can limit growth.

Reservations should be charged at the narrowest enforceable allocation layer
and propagated to backing pools for admission. When exact propagation is
impossible, use conservative worst-case backing consumption or mark capacity
unreservable; never claim a thin/dedup/reflink saving as guaranteed headroom.
Shared backends need an explicit authority and accounting boundary so multiple
nodes cannot independently reserve the same pool capacity.

## Discoverable characteristics

Every field carries value (or explicit unknown), unit, source, observation time,
freshness/expiry, confidence, and whether it is measured, kernel-reported,
filesystem-reported, operator-configured, or inferred. Preserve raw evidence in
bounded diagnostics without leaking serials or sensitive mount paths to peers.

### Identity and topology

- Stable device identifier where available, model/vendor/revision where safe,
  transport (NVMe/SATA/USB/eMMC/SD/virtio/network), controller and parent
  relationships, removable/hotplug state, and node-local failure domain.
- Do not publish serial numbers by default. Support salted or locally scoped
  identifiers; require policy for detailed inventory disclosure.
- Track device mapper/RAID/LVM/ZFS/btrfs layering as a graph. Distinguish
  physical devices from logical devices and avoid double counting capacity.
- For network storage, record protocol, endpoint identity, locality, security
  mode, negotiated features, and dependency on network path/service.

### Accessibility and network path

Storage has at least two separate reachability questions: can the node reach the
storage service, and can an authorized workload reach its mounted volume through
its namespace/network policy? Model both paths explicitly.

- Access path: local block, local filesystem, NFS/SMB, iSCSI, NVMe-oF, object
  API, distributed filesystem, or other typed backend; backend/version and
  negotiated features are recorded when available.
- Endpoint set and topology: DNS/service identity, addresses, interfaces,
  routes, gateways, network namespace, VLAN/overlay, MTU, and relevant mesh
  links. Do not expose credentials or sensitive endpoint details in public mesh
  capability advertisements.
- Reachability/health: last successful authenticated probe, latency and loss
  range, timeout, route/failure domain, dependency on controller/DNS, and
  observation freshness. Distinguish “network path up” from “storage operation
  succeeded”.
- Network accessibility policy: node/workload identities allowed to connect,
  read/write/export permissions, encryption in transit, firewall rules and
  trust domain. A volume being mounted on the host does not imply that a
  container, VM, TV client, or other mesh node may access it.
- Offline semantics: cache mode, dirty-write behavior, reconnect/conflict
  handling, lease behavior during partition, and whether reads/writes block,
  fail, or continue locally. Unknown cache coherence is not safe for shared
  multi-writer placement.
- Record observed path throughput/latency separately from storage-media
  performance. Network congestion and path failover can dominate backend I/O.

### Capacity and geometry

- Raw, partitioned, filesystem total, usable, free, reserved, quota remaining,
  and pool allocatable bytes as separate quantities.
- Block size, logical/physical sector size, alignment, discard/trim support,
  and filesystem features where detectable.
- Inode/file-count limits, maximum file size, case sensitivity, ACL/xattr,
  reflink, snapshot, sparse-file and direct-I/O support where relevant.
- Distinguish capacity configured for overcommit from physically guaranteed
  capacity. Report thin provisioning and its backing pool/overcommit policy.
- Track filesystem metadata/format overhead, reserved blocks, allocation-unit
  size, directory/index overhead and metadata exhaustion separately from data
  bytes. Report inode/dentry or object-count limits where exposed; a workload
  can run out of inodes or metadata space while byte capacity remains.
- Characterize small-file behavior and expected per-file overhead only as a
  measured estimate tied to filesystem, mount options, file-size distribution,
  and sample method. Never convert a generic “file overhead” estimate into a
  hard capacity promise.

### Performance and quality

- Advertised interface/link limits are not measured performance. Optionally
  collect bounded read/write throughput and latency distributions only on
  explicitly designated test files/volumes; never benchmark raw user data or
  issue destructive tests.
- Track IOPS by operation class (random/sequential, read/write, block size,
  queue depth, sync/async and concurrency) and latency percentiles, including
  fsync/flush behavior. “IOPS” without these dimensions is not comparable.
- Record provisioned IOPS/throughput limits separately from observed achieved
  rates, backend throttling, queue depth, saturation and shared-pool contention.
  State whether QoS is enforceable per volume/workload or only reported
  host-wide.
- Include metadata-heavy operations (create/stat/rename/unlink, directory
  traversal, small files) and fsync durability costs in storage profiling;
  bulk sequential throughput alone misses common appliance workloads.
- Report sample size, test method, cache state if known, concurrency, timestamp,
  and uncertainty. Placement uses conservative ranges and live I/O pressure,
  not one headline MB/s value.
- Expose kernel/filesystem queue and I/O pressure metrics when available; keep
  workload attribution separate from host-wide counters.
- The provisional two-snapshot helper derives host-device IOPS and throughput
  only when major/minor identity, counter freshness, and the bounded monotonic
  interval are valid. One cumulative sample is not a rate; counter resets are
  unknown.
  These counters do not establish per-filesystem or per-workload attribution,
  and are not admission or QoS enforcement.
- Wear, SMART/NVMe health, temperature, media errors, and remaining-life values
  are optional and vendor-dependent. Missing or stale health telemetry means
  unknown, not healthy.

### Persistence, durability, and security

- Persistence class: ephemeral, local persistent, mirrored/replicated, remote,
  operator-managed backup, or unknown. These labels describe declared
  configuration and evidence, not a universal durability SLO.
- Snapshot/clone/replication/backup/restore capabilities, consistency model,
  failure domains, retention and last successful verification.
- Deduplication: distinguish inline/block-level, file/content-addressed,
  application-level, and backup-target deduplication. Record scope (volume/pool/
  tenant), whether it is transparent or opt-in, algorithm/version if exposed,
  and measured/estimated savings with sample and timestamp. Dedup savings are
  not allocatable capacity until the backend guarantees them; account for hash
  indexes, reference metadata, rewrite/amplification, garbage-collection and
  privacy side channels. Cross-tenant deduplication is disabled unless its
  leakage and isolation risks are explicitly accepted.
- Reflink/clone: report whether file and volume reflinks are supported, the
  source/destination filesystem and pool constraints, copy-on-write granularity,
  snapshot relationship, quota accounting, and behavior when writes break
  sharing. Reflink is not equivalent to an independent copy or backup; identify
  whether clones share the same failure domain and physical extents.
- Compression, sparse allocation, thin provisioning, erasure coding and
  compression/dedup interactions are separate capabilities with policy and
  accounting semantics. Report logical vs physical bytes and amplification
  where exposed; never infer guaranteed savings from content type.
- Snapshots and clones must specify crash/application consistency (crash
  consistent, filesystem frozen, or application-coordinated), retention and
  copy-on-write space risk. A snapshot can consume additional capacity under
  divergence and must not be counted as a full backup by default.
- Encryption-at-rest state, cipher/provider if observable, key reference and
  recovery authority; never publish keys or key material. “Encrypted” is not
  asserted merely because a volume is mounted through a particular path.
- Boot-time disk unlock may be authorized by authenticated Ozma mesh membership
  so an unattended device need not require a user to type a passphrase every
  reboot. The mesh authorizes a **device-bound local key release**; it must not
  transmit the volume key or a reusable unlock secret. Hardware-backed key
  protection (TPM/secure element/TEE where available), measured/verified boot
  binding, short-lived nonce-bound unlock grants, replay protection, and local
  rate limiting are preferred. Each build reports its actual key protection and
  boot-chain assurance; software-only fallback is explicitly weaker.
- Mesh unlock must have defined trust dependencies and recovery paths: authority
  identity/policy, mesh reachability, enrollment and revocation status, time or
  nonce validation, device identity, boot measurement, and key epoch. Policies
  specify whether a previously enrolled device may unlock offline using a
  bounded cached authorization, requires an operator passphrase, or remains
  unavailable. Offline bypass is never silently enabled.
- Separate keys for boot/system state, user/workload data, logs and backups where
  practical; support key rotation/re-encryption, revocation, device transfer,
  secure decommissioning, and recovery-key escrow under explicit authority.
  Mesh membership alone does not grant arbitrary users or other nodes access to
  decrypted data.
- Disk unlock is an availability/security tradeoff: remote authorization
  reduces routine local passphrase entry but makes boot dependent on the mesh
  authority/network unless a carefully bounded recovery mode exists. State
  whether data is available before mesh authentication (normally no), and avoid
  placing credentials needed to authenticate the mesh only inside the volume
  that requires that authentication to unlock (bootstrapping cycle).
- Access mode and isolation: exclusive, read-only shared, multi-writer shared;
  owner/tenant, uid/gid mapping, ACL, MAC label, and namespace exposure.
- Data classification and locality constraints are policy inputs. Mesh
  membership alone must not make a volume readable or migratable.

## Graph and observation semantics

Represent `StorageDevice`, `BlockLayer`, `Filesystem`, `StoragePool`, `Volume`,
`Snapshot`, `Replica`, `Backup`, `StorageReservation`, and `StorageObservation`
as typed graph entities. Relations include `contains`, `backed_by`, `maps_to`,
`exposes`, `mounted_at`, `exported_as`, `member_of`, `replicates_to`,
`snapshot_of`, `clone_of`, `reserved_by`, `encrypted_by`, and
`located_in_failure_domain`.

Keep `desired`, `observed`, `reserved`, and `effective` state separate. Example:
the desired volume may be 100 GiB; observed free capacity may be 60 GiB; local
outstanding reservations not yet reflected in that sample are 40 GiB. With no
other reserves, 20 GiB is allocatable: reject the 100 GiB request. Admission
fixture: `(free, outstanding, already_reflected, headroom) = (60,40,0,0)` gives
20 GiB; `(60,40,40,0)` gives 60 GiB. Subtract only the unreflected portion
and unreflected headroom, flooring at zero. Two mount aliases of that pool
still expose one budget. If accounting scopes cannot be reconciled, refuse a
guaranteed reservation. The coordinator's graph copy
is advisory and eventually consistent; node-local admission is authoritative.

Storage telemetry must be bounded and rate-limited. Device hotplug and health
changes invalidate observations. Consumers can specify freshness requirements;
stale observations do not satisfy a strict placement requirement.

## Allocation and placement

An allocation request includes:

- initial size, maximum/growth quota and inode/file count where relevant;
- IOPS, throughput, latency percentile and burst requirements, if enforceable;
- file-count/inode and metadata-operation rate requirements; small-file profile;
- network storage protocol, authenticated reachability, path locality/latency,
  failure behavior and sharing/coherence requirements;
- whether deduplication, compression, thin provisioning, reflink, snapshots,
  or clones are required, optional, or merely beneficial, plus acceptable
  accounting/independence semantics;
- persistence/durability class and required number of independent failure
  domains;
- locality, data residency, data classification and allowed migration regions;
- exclusive/read-only/multi-writer access mode and consistency requirements;
- encryption, key custody, backup, snapshot, retention and deletion policy;
- startup/stop behavior, detach policy, and whether lease expiry may stop the
  workload or only block new writes.

Admission checks reserve capacity plus metadata/headroom, respect operator
reserves and wear/write budgets, enforce quotas where available, and reject
unsatisfied strict requirements. Placement ranking may consider latency to
compute and clients, power, media quality, current I/O contention, topology,
backup state, and data gravity; it must not claim properties that the backend
cannot enforce. For network storage, score both the storage service path and
the workload's authorized access path, including network contention and
partition behavior. For dedup/reflink/thin features, use worst-case physical
capacity unless guaranteed allocation semantics are explicit.

Leases reserve exact pool/volume IDs, capacity and I/O budget, access mode,
workload identity, policy digest, fencing token, expiry and renewal rules.
Renewal revalidates health and capacity. Expiry blocks new allocations and
applies the declared workload policy; it must not silently delete persistent
data. Reassignment must wait for fencing/revocation and backend confirmation.

## Volume lifecycle and failure behavior

Define explicit states: `planned`, `provisioning`, `ready`, `degraded`,
`read_only`, `detaching`, `detached`, `deleting`, `deleted`, `lost`, and
`unknown`. Each transition has an owning authority, idempotency key, timeout,
observable evidence, and recovery action.

- Provisioning and destructive operations require a preview and explicit
  authorization. Never format a device just because it joined the mesh.
- Device disappearance marks affected volumes unavailable/degraded and triggers
  workload policy; it does not trigger automatic destructive repair.
- A single-disk device must not be advertised as redundant. Replicas count only
  if placed in independent failure domains with verified replication status.
- Read-only remount, filesystem errors, SMART/NVMe warnings, and capacity
  exhaustion are first-class health events. Do not keep scheduling as if healthy.
- Snapshots are not backups. Backup readiness requires an independent target,
  retention evidence, and periodic restore tests.
- Migration transfers data under explicit lease and encryption policy; verifies
  content/checksums and destination capacity before cutover; and has a bounded
  rollback window. Remote delete/crypto-erase semantics must be stated honestly.
- On update/rollback, preserve persistent data schema compatibility and reserve
  enough space for the inactive image/slot and recovery metadata.

## First implementation scope

1. Read-only Linux discovery for block topology, filesystem capacity/features,
   mount options, I/O pressure, and safe health sources, with mocked sysfs/procfs
   fixtures and explicit unknown values.
2. Read-only reachability probes for configured network filesystems and
   workload-namespace access checks, without exposing credentials or mutating
   remote state.
3. A graph snapshot/CLI that lists devices, filesystems, pools, volumes,
   provenance, freshness and failure-domain relationships; no writes or mounts.
4. Characterization fixtures for IOPS/latency dimensions, inode/metadata
   exhaustion, small-file overhead, reflink/clone semantics, and any available
   dedup/compression accounting. Benchmarks run only on disposable test data.
5. Local admission for capacity and exclusive volume reservations in a durable
   state store, with restart recovery, lease expiry, fencing and concurrent
   allocation tests.
6. A disposable QEMU image with a virtual data disk, quota/reservation behavior,
   full-disk and device-removal tests, and update rollback-space checks.
7. One real embedded-board profile only after selecting the board and measuring
   its actual flash/eMMC/SD behavior and recovery/update path.

### Linux discovery scaffold status

The Linux discovery scaffold has fixture-injectable sysfs/procfs roots and a
configured collector that samples only root-policy mountpoints with read-only
`statvfs`. Runtime snapshots include block geometry, mount options and I/O
pressure, and per-device cumulative `/proc/diskstats` counters joined by
major/minor, with provenance/freshness and explicit unknowns for missing or
invalid fields. One counter sample does not establish I/O rates or workload
attribution. Fixture tests do not inspect the current host's devices or mounts. See
the [Linux storage discovery scaffold](storage-discovery-linux.md) for its API,
fixture command and remaining work. The fixture-only discovery and two-sample
host-device rate selectors now run through
`scripts/run-storage-discovery-conformance.py`, including in `scripts/check.sh`;
the retained report is `/tmp/ozmaos-storage-discovery-2026-12-12.json` (SHA-256
`a69e7ab33bcdf4e7735409cdd56eb8de0500b89536bab5952b142f1581d96e70`, 16
selectors passed). This adds repeatable development evidence, not host inventory
or production qualification.

The local `summarize_storage_capabilities` API exposes a redacted, ObserveOnly
diagnostic view of root-configured pool capacity and freshness. Consumers must
not use its values for admission or claim enforcement. It omits mount and device
identities and clears capacity across the entire configured set if any
observation is stale, missing, partial, invalid, or duplicated. This is only an
in-process summary; it adds no host inventory API, broker/SDK operation, peer
publication, or quota enforcement. Focused fixture tests cover fresh redaction,
stale clearing, and missing-pool fail-closed behavior.

A second fixture-only slice provides independent, injected read-only probes for
configured service reachability and workload-namespace access. Credential,
target, and namespace references stay opaque/redacted; expired deadlines and
stale observations remain bounded and explicit. This defines no network
filesystem backend and does not mount or mutate remote state.

The existing local admission journal has a pool-scoped storage reservation
model. It applies headroom once per canonical accounting-pool ID, denies a
duplicate exclusive volume claim, and retains reservations through restart
recovery while discarding monotonic-time pool observations. The authenticated
admitted-workload broker route now resolves storage scope and a fixed claim
limit from root-owned owner/workload policy, binds that trusted scope into the
receipt, and denies claims above policy. The signed-app QEMU smoke exercises
forged scope rejection, first claim, conflicting claim denial, stopped-state
readback, and reclaim after observed stop. The external broker reports the
denied submit as generic `Denied`; only the trusted local admission receipt
retains the specific `StorageVolumeBusy` reason. The guest's temporary 64 MiB
tmpfs and read-only `statvfs` observation provide capacity input only. Runtime
can sample configured mountpoints, but storage claims use `ObserveOnly`: this
demonstrates reservation accounting and lifecycle behavior, not filesystem
quota enforcement. The read-only provider now rejects distinct configured mount
paths with the same parsed major/minor and filesystem type instead of treating
their reported free capacity as independent. This is a conservative duplicate
guard; it does not resolve arbitrary backing-pool aliases or observe
independent subvolume quotas. The evidence remains development-only
(`qualification=none`).

Not in first scope: automatic RAID/ZFS/LVM assembly, filesystem repair, remote
formatting, arbitrary network filesystem support, global deduplication,
cross-node concurrent writers, or promises of durability without a qualified
storage backend.

## Acceptance gates

- Capacity accounting avoids double-counting layered devices and does not
  promise more than locally allocatable capacity minus reserves.
- Storage path reachability, media performance, and workload access are reported
  as distinct facts; network partition and stale-mount behavior are tested.
- IOPS and latency claims identify operation mix, block size, queue depth,
  concurrency and measurement method; metadata/inode exhaustion is not hidden
  by remaining data bytes.
- Deduplication or reflink savings do not inflate guaranteed capacity; clone
  independence, quota accounting, COW divergence, privacy and failure-domain
  semantics are explicit.
- Missing, stale, conflicting, or permission-denied observations remain
  explicitly unknown and can block strict placement.
- Concurrent reservations cannot overallocate an exclusive pool; process crash
  and restart preserve fencing and reservation state.
- Expired/stale lease cannot remount or restart an old workload; persistent data
  is retained unless a separately authorized delete is requested.
- Device loss, full disk, read-only remount and I/O pressure lead to documented
  health/degradation states, not false healthy status.
- Every destructive action has preview, policy authorization, audit record and
  fault-injection coverage.
- Benchmarking uses dedicated test data and is clearly separated from passive
  observations; no destructive tests run on production media.
