# Architecture comparison: lessons for OzmaOS Core

## Summary

The current OzmaOS direction—immutable active Core, recoverable image updates,
separate workloads, native mesh membership and bounded append-only circular
logs—is sound, but should be sharpened in four areas:

OzmaOS is the OS-level reference implementation, not one mandatory OS image.
Multiple build families are expected; compare their implementations against
shared contracts and capability conformance rather than forcing identical
kernel, root filesystem, update manager, or runtime on every device.

1. Treat a Core update as a **verified boot transaction with trial state and
   explicit commit/rollback**, not merely “write inactive slot then reboot.”
2. Make the full Core configuration/artifact closure **declarative,
   content-addressed and reproducible**, borrowing NixOS ideas without making
   Nix the mandatory package manager or runtime.
3. Give each workload an explicit **private namespace/resource view** and
   brokered handles, drawing on Plan 9's per-process namespaces and uniform
   resource interfaces without pretending everything is a POSIX file.
4. Separate immutable system rollback from **mutable-data schema evolution**;
   booting an old Core must not silently corrupt or misinterpret newer workload
   data.

## Comparative lessons

### ChromeOS / Android-style verified A/B updates

**Useful ideas:** authenticated update metadata and payload, verified root
partitions, distinct active/inactive slots, trial boot, boot-success marking,
automatic fallback, and careful interaction with firmware/kernel/rootfs
versions. ChromeOS's update process illustrates that rollback remains possible
only until the new deployment is committed; health/verity state is part of the
update protocol, not an afterthought.

**Apply to OzmaOS:** define update transaction states (`downloaded`, `verified`,
`staged`, `trial_boot`, `healthy_pending_commit`, `committed`, `rolled_back`,
`failed`) and durable boot metadata. Require signed manifest, image digest,
hardware/profile compatibility, anti-rollback policy, slot status, trial boot
count/deadline and health evidence. Keep recovery/factory path independent from
the mutable workload/data partition.

**Caution:** A/B can double required storage and does not by itself protect
bootloader/firmware, writable state, or data schemas. Do not commit the new slot
before required health checks; define behavior when power fails at every update
phase. Anti-rollback must allow a security-recovery path rather than trapping a
device on a known-bad image.

### NixOS / Nix store and generations

**Useful ideas:** declarative desired system configuration, immutable
content-addressed store paths, explicit generations and profile switching,
closure-based updates, garbage-collection roots, and the ability to inspect or
rebuild a complete system generation. This is valuable for reproducible builds,
auditability, and a clear answer to “what exact inputs produced this Core?”

**Apply to OzmaOS:** make every Core image a signed closure manifest of kernel,
base services, drivers, policy defaults, SDK/broker protocol versions and
firmware references. Use content-addressed artifacts, pinned source/build
inputs, provenance/SBOM, configuration digest, build reproducibility checks,
and retained known-good generations. Make mutable configuration a separate,
validated overlay with schema and migration version. Specify GC roots so active,
trial, fallback and recovery generations cannot be collected.

**Caution:** NixOS generations are not identical to a verified A/B boot chain;
declarative rebuild and profile rollback do not alone guarantee secure boot,
atomic disk writes, hardware recovery or data rollback. Nix's model can impose
storage and operational costs on low-flash devices. Borrow content-addressed
closures and declared state, not necessarily the Nix package manager.

### Plan 9: per-process namespaces and resource services

**Useful ideas:** each process can have a tailored namespace; resources from
local and remote services can be composed into that namespace; services can be
accessed through small, uniform protocols. This is a useful conceptual fit for
mesh-native workloads: a workload sees only the devices, volumes, logs and
network endpoints granted to it, rather than a broad host inventory.

**Apply to OzmaOS:** make namespace construction a first-class `prepare` step.
The workload's view includes scoped filesystem/volume handles, device APIs,
network endpoints, secrets-by-handle, telemetry and process IPC. Brokered
resource interfaces have typed operations, access mode, lease, identity and
failure semantics. A mesh resource may be remote, but its latency, reachability,
consistency and failure domain remain visible.

**Caution:** “everything is a file” is not automatically a good application
contract. Filesystem semantics can misrepresent actuators, expiring leases,
network partitions and transactional operations. Use uniform discovery and
namespace principles, while retaining typed SDK APIs for storage, devices,
processes and sessions. Do not let a mounted remote namespace bypass SDK
authorization or expose credentials.

### OpenWrt / immutable lower plus writable overlay

**Useful ideas:** a compact read-only base with explicit writable state is
valuable on embedded/flash-limited devices; a known-good lower image can remain
available when writable overlay state is damaged, and recovery mode can ignore
that overlay.

**Apply to OzmaOS:** keep Core binaries and the update/recovery path isolated
from workload-writable layers. Define a small set of durable state classes and
reset/restore tools. Make log, cache, package/image, user and workload-data
mounts separate so a full or corrupted overlay does not hide the only recovery
path.

**Caution:** a writable overlay on `/` can make changes look like system
updates, consume flash unpredictably, preserve stale configuration across
upgrades, and complicate accounting. Do not let arbitrary workloads write to an
overlay merged over Core. Prefer explicit data/config APIs and image
generations; only use overlay filesystems for deliberately disposable layers.

### Fedora IoT / rpm-ostree and Ubuntu Core

These provide useful image-based update models, but are not the OzmaOS app API.
Fedora IoT provides OSTree deployments/rollback and a conventional Linux
ecosystem; Ubuntu Core provides a tightly integrated immutable/confined snap
and device-update model. The exact device, kernel, support and packaging fit
must be qualified. OzmaOS takes design lessons from both but owns its own
update and boot-generation stack under `ozmad`, since both assume systemd or
snapd as the device's service manager ([ozmad](ozmad.md)).

## Distributed orchestration frameworks

### Kubernetes: control plane versus node agent

**Useful ideas:** central API/control-plane state expresses desired workloads;
controllers reconcile desired versus observed state; the scheduler proposes
placement; each node's agent owns local container lifecycle and reports status.
Node heartbeats/Lease objects help the controller detect stale nodes, while
conditions such as memory/disk/PID pressure influence scheduling. Container
runtime communication is behind CRI rather than embedded into the scheduler.

**Apply to OzmaOS:** use a control-plane/local-agent split. The mesh controller
may rank and propose a placement from fresh signed observations, but the target
node must independently validate image, policy, lease, local resources and
backend capabilities before execution. Keep scheduler, node supervisor,
workload runtime, and device broker as separate interfaces. Report node
conditions and observation freshness explicitly.

**Caution:** Kubernetes assumes a relatively stable cluster control plane,
API server, etcd and declarative service model; it is heavy for a speaker,
vacuum, Pi or home mesh. OzmaOS should not require a central API server for
local device function or copy Kubernetes object complexity. A disconnected node
may keep already-authorized workloads running according to local policy, but
must not invent new globally exclusive leases.

### HashiCorp Nomad: allocations, scheduler, and client agents

**Useful ideas:** a job specification declares desired tasks/resources; servers
perform evaluations and create allocations; clients execute allocations and
report status. Distinguish desired job, allocation identity, client, and task.
The architecture also makes disconnect/reconciliation behavior a policy rather
than pretending node disappearance immediately terminates the workload.

**Apply to OzmaOS:** use a durable `WorkloadSpec → PlacementProposal → Lease →
Instance/Allocation` chain with separate IDs and generations. Record why a
placement was feasible/refused, local allocation status, restart budgets and
reconciliation choice when a node reconnects. For partitioned nodes, choose per
workload whether to keep running, stop after a grace period, or allow a
replacement only if duplicate execution is safe or fencing can prevent both
instances from exercising the same exclusive side effect.

**Caution:** a cluster scheduler's allocation record does not prove the process
is alive, and a client status update can be delayed/lost. Use durable local
state plus observed backend identity. Avoid default replacement of stateful,
interactive, actuator, or exclusive-storage workloads on a mere heartbeat
timeout.

### Borg / large-scale schedulers

**Useful ideas:** separate resource admission, quotas, priority, placement,
overcommit policy, health, failure-domain spread, and preemption policy. Large
clusters use replicated control-plane state and explicit resource accounting.

**Apply to OzmaOS:** make resource requests, reservations, fairness, priority,
placement constraints, disruption budgets and preemption explicit in workload
intent. The graph can explain placement candidates and tradeoffs. Model
failure-domain spread for replicated data and services. Start with a simple
deterministic scheduler; retain an explainable feasibility interface so later
ranking policies can change without changing app contracts.

**Caution:** large-cluster centralization and global overcommit assumptions do
not translate directly to a heterogeneous, intermittently connected edge mesh.
Do not copy preemption behavior without measurements, safety classes, and
local enforcement support.

### Akka Cluster and split-brain handling

**Useful ideas:** a network partition and a crashed process are often
indistinguishable from the observer. Membership/leader election cannot by
itself prove the other side has stopped. Split-brain strategies are explicit,
and leases/fencing or quorum authority are required for exclusive ownership.

**Apply to OzmaOS:** treat heartbeats as suspicion/freshness signals only.
Partition behavior is defined by resource and workload class: local operation
may continue under an existing valid lease, while new exclusive allocations
require the designated authority. Fencing tokens are checked by the actual
resource/backend, not only by the scheduler. On reconnect, reconcile desired,
observed, and lease state before allowing a second owner.

**Caution:** an eventually consistent mesh graph cannot coordinate exclusive
writes or actuators alone. A lease without an enforced fencing point does not
stop a partitioned former owner. Some resources need a single authoritative
node, quorum, hardware fence, or explicit no-failover behavior.

## Recommended architecture changes

### Core system generation

Represent a signed Core generation as an immutable manifest containing:

- image and rootfs digests; kernel, initramfs, bootloader compatibility and
  required firmware versions;
- board/profile and hardware compatibility constraints;
- base services, drivers/modules and their signatures/ABI requirements;
- Core agent, broker, SDK protocol versions, policy schema and default policy;
- configuration schema, migration steps and compatibility declarations;
- SBOM, provenance, source/build inputs, signing key identity and revocation
  metadata;
- health checks required before trial-slot commit and explicit known-good
  fallback generation references.

The generation is complete and inspectable; it does not rely on mutable package
state on the device to become functional. Runtime download of workloads is a
separate signed artifact path.

### Declarative desired state versus observed state

Keep signed desired Core/workload configuration distinct from observed state.
Each reconciliation has an immutable generation/request ID, resolves into a
content digest, produces a preview/diff, validates policy/capabilities, and then
applies transactionally where possible. Report drift and partial application;
do not silently rewrite desired state to match observation. Reconciliation must
be idempotent and safe after process/device interruption.

At mesh scope, distinguish desired workload count, placement proposal, issued
lease, local instance state, and reported observation. Controller status is not
the source of truth for a node's current process tree. Agents reconcile locally
from durable intent and leases, and report uncertainty when state cannot be
confirmed.

### Namespace-first workload preparation

Before start, construct the workload's namespace and capability set from its
lease: filesystem/volume handles, device broker endpoints, network policy,
secret references, process boundary, log stream and telemetry. Verify the
resulting view against the declared intent before executing the artifact. The
SDK discovers capabilities from this granted view, not from unrestricted host
enumeration.

### Failure detection and partition contract

Define separately: heartbeat interval, suspicion threshold, lease expiry,
replacement delay, workload stop-on-disconnect grace, and data/side-effect
reconciliation policy. These are different clocks and must not be collapsed
into “node down.” Use monotonic local time for elapsed durations and bounded
wall-clock assumptions for signed expirations; expose clock uncertainty.

For each workload/resource, declare whether it is stateless/idempotent,
stateful, exclusive, interactive, or safety-critical. Automatic replacement is
allowed only when duplicate execution is safe or the resource enforces fencing.
For devices/actuators, default to no duplicate command authority. For shared
storage, enforce fencing at the storage service or keep single-node ownership.
After reconnection, an agent with an expired/stale lease cannot regain authority
just because its local process still runs; it must stop, remain isolated, or be
re-authorized according to policy.

### Recovery and data compatibility

Core update rollback and workload data rollback are separate transactions.
Each workload declares data schema and minimum/maximum compatible Core/runtime
versions. Upgrade order should be compatible-first (expand/dual-read where
needed); destructive migrations require backup/checkpoint and an explicit
rollback plan. If old Core cannot safely interpret new persistent data, boot
into recovery/maintenance mode and preserve data rather than launching the
workload or applying an unsafe reverse migration.

### Logs and audit

Keep append-only circular logs as default operational telemetry, but separate
the tamper-evident audit channel. Sign/chains of bounded segment checkpoints and
remote receipts are optional capabilities with explicit key protection,
retention and network behavior. Report overwrites, loss, clock uncertainty and
export acknowledgement. Do not imply an ordinary local circular log is an
immutable system journal.

## Questions to resolve

### Research-informed qualification priorities (2025–26)

| Result or standard | OzmaOS decision and falsifiable check |
|---|---|
| [The LogDrive, OSDI 2026](https://www.usenix.org/conference/osdi26/presentation/vickers) separates sequencing from durability in a shared log. | Give SDK events distinct local sequence, durable local checkpoint and acknowledged remote receipt. Disconnect the collector, fill the circular buffer and reconnect: the SDK must report a gap rather than infer delivery from sequence order. Keep lease epochs in durable control state independent of disposable logs. |
| [Basilisk, OSDI 2025](https://www.usenix.org/conference/osdi25/presentation/zhang-tony) uses the provenance of protocol state to derive safety invariants. | Model one shared volume, two writers and one authority before adding a distributed scheduler. For every accepted write, trace its fence epoch to a durable grant. Explore duplicate messages, lost acknowledgements and restored snapshots. Restoring a stale counter must require a fresh authority epoch before serving. Preserve counterexample traces for adapter regression tests; a bounded model is not a proof about hardware. |
| [PoWER, OSDI 2025](https://www.usenix.org/conference/osdi25/presentation/leblanc) specifies recoverability as a precondition of persistent writes. | Before each update record or key-policy change, identify the bootable, decryptable recovery state that survives interruption. Inject failure before and after each persistence boundary. Repeat on physical flash: a VM test does not establish controller flush semantics. |
| [RATS architecture](https://www.rfc-editor.org/rfc/rfc9334) and [EAT, RFC 9711](https://www.rfc-editor.org/rfc/rfc9711) separate device evidence, verifier appraisal and relying-party policy. | Challenge from the verifier, bind evidence to device/session, check endorsements, reference measurements and freshness, then disclose only the required posture result to the broker. Reject replay, unknown posture and stale appraisal policy. Boot measurements are point-in-time evidence, not proof of continuous runtime integrity. |

**First integrated gate:** run the same dashboard source and manifest on QEMU
Core and one non-Linux host. Interrupt a signed Core update with saved settings;
check recovery and settings after restart, with no user-vault unlock required
for Core diagnostics. Record build digests, injected fault and observed result.
Before shipping an appliance, also exercise recovery after loss of the *only*
controller and its signing key: designate an independent recovery custodian,
verify restore from backup, and record what remains inaccessible by design.

1. Is immutable Core mandatory only for production/capable profiles, with a
   developer image explicitly allowed to be mutable?
2. What is the minimum root of trust per board: TPM/secure element, verified
   bootloader, signed image, or clearly documented weaker profile?
3. Does workload execution use separate immutable/content-addressed artifacts,
   OCI images, or both? What is the artifact signing/GC model?
4. Which mutable state belongs in declarative configuration vs operator state,
   secrets, logs, workload data and caches? Who owns migrations?
5. What exact commit-health checks are mandatory, and how does headless recovery
   work if network, storage, or mesh credentials are unavailable?
6. What is the flash/RAM budget that determines whether A/B full images,
   OSTree deployments, or delta/streaming updates are viable?

## Sources consulted

- [ChromeOS Verified Boot design](https://www.chromium.org/chromium-os/chromiumos-design-docs/verified-boot/)
- [ChromeOS update_engine](https://chromium.googlesource.com/aosp/platform/system/update_engine/+/HEAD/README.md)
- [NixOS manual](https://nixos.org/manual/nixos/stable/)
- [Nix store reference](https://nix.dev/manual/nix/2.24/store/)
- [Plan 9: The Use of Name Spaces](https://9p.io/sys/doc/names.html)
- [OpenWrt filesystems](https://openwrt.org/docs/techref/filesystems)
- [Fedora IoT updates and rollbacks](https://docs.fedoraproject.org/en-US/iot/applying-updates-UG/)
- [Ubuntu Core](https://ubuntu.com/core)
- [Kubernetes cluster architecture](https://kubernetes.io/docs/concepts/architecture/)
- [Kubernetes nodes and heartbeats](https://kubernetes.io/docs/concepts/architecture/nodes/)
- [Nomad architecture](https://developer.hashicorp.com/nomad/docs/architecture)
- [Nomad glossary](https://developer.hashicorp.com/nomad/docs/glossary)
- [Akka Cluster split-brain resolver](https://doc.akka.io/libraries/akka-core/current/split-brain-resolver.html)
- [Borg: Large-scale cluster management at Google](https://research.google/pubs/large-scale-cluster-management-at-google-with-borg/)
