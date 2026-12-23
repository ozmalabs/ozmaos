# ozmad: the native OzmaOS host

## Position

This document describes the intended Core architecture, not the current
implementation inventory. The repository currently contains a development
PID 1/Supervisor prototype, durable state models, a read-only local health
endpoint, and model or prototype adapters. It does not yet implement the full
service manager, cgroup-owned workload tree, seat broker, live mesh authority,
or production boot/update path. See the
[project roadmap](project-roadmap.md) and profile capability report for
evidence-backed status.

OzmaOS is a native Ozma operating system, not a distribution with Ozma
packaged on top. On an OzmaOS host, Ozma owns process supervision, boot
generations, identity, admission and logging end-to-end. The host runs no
systemd; guests may.
Units, services, timers and sockets are Ozma graph records
(`org.ozma.service-dispatch/1` in the SDK); they are not translated from or
into another service manager's format.

This decision applies to OzmaOS hosts only. Ozma on Windows, macOS or a
conventional Linux distribution still runs as an agent over the native service
manager, through the adapters in
[process and runtime management](process-and-runtime-management.md). The SDK
`systemd-unit/1` round-trip profile remains the way to adopt such hosts
without residual. It is not an OzmaOS dependency.

## OzmaOS Core and OzmaOS Desktop

OzmaOS has two layers, built and updated separately:

| Layer | What it is | Status |
|---|---|---|
| **OzmaOS Core** | The immutable host: kernel, `ozma-init`, `ozmad`, mesh, seats, admission and the workload backends the build family selects (the hypervisor is one of them). Updated only by switching boot generations. | First step. Everything in this document is Core unless marked otherwise. |
| **OzmaOS Desktop** (optional) | A full user operating system that runs native Ozma apps, integrated with Core. It has its own image, state and update cycle and never writes into the Core image, but no service manager of its own. | Later. Depends on a qualified Core. |

A Core host without OzmaOS Desktop is complete: it can serve as an appliance, a
node, or a hypervisor for other operating systems and containers. A failure or
reinstall of OzmaOS Desktop does not change the Core generation, and a Core
rollback does not roll back Desktop data.

OzmaOS Desktop integrates with Core rather than running beside it:

- **No systemd and no separate supervisor.** Desktop services, user sessions,
  timers and sockets are service-dispatch records run by Core's `ozmad`.
  Desktop does not ship systemd, logind or another init or service manager.
- **Core services directly.** Desktop sessions get seats from the `ozmad` seat
  broker, devices and storage through Core leases, and mesh access through
  the Core mesh (`AF_OZMA` once the [kernel transport](#kernel-transport) is
  qualified), the same interfaces native Ozma apps use.
- **Desktop software must fit Core.** Packages that hard-depend on systemd or
  logind are patched, replaced, or served by the logind and libseat interfaces
  `ozmad` emulates (open decision 5). They are not satisfied by adding a
  service manager to Desktop.

OzmaOS Desktop therefore runs on the Core kernel, not in a VM. Its processes
sit in an `ozmad`-owned cgroup subtree, with a root filesystem from the
Desktop image. Which further boundaries apply (mount, user and IPC
namespaces, and what Desktop software may see of Core) is an open decision;
see below.

Other operating systems are different. They run as hypervisor guests with
their own init and service manager, and reach Core only through their soft
node and any leased passthrough devices. Core does not supervise their
services or share seats, storage leases or mesh sockets with them directly.

Each OzmaOS Desktop image declares the minimum Core contract versions it
needs. If Core rolls back below that minimum, `ozmad` does not start the
Desktop and reports which contract is missing; Desktop data stays in place
for when a compatible Core returns.

## Process structure

PID 1 failure panics the kernel, so the code that must never crash is kept
separate from the code that does most of the work.

| Process | Role | Must not |
|---|---|---|
| `ozma-init` (PID 1) | Mount the early filesystems, establish the cgroup v2 root, reap orphans, handle power and reboot signals, start `ozmad` and restart it with bounded backoff. On repeated `ozmad` failure, follow the boot-generation fallback rule. | Parse network input, configuration documents, or workload definitions. Hold mesh credentials. Allocate without bound. |
| `ozmad` | The Supervisor: durable operation journal, desired and observed workload state, leases, admission, service dispatch, workload backends, log collection, mesh RPC. | Assume it is PID 1. Assume its own restart preserved any in-memory state. |

`ozma-init` is small enough to review in full and to fuzz the few inputs it
does have (signals, the `ozmad` exit status, the boot-generation record). An
`ozmad` crash costs a supervisor restart and a reconcile under the existing
restart rules, not a reboot. After restart, `ozmad` enumerates the cgroups it
owns before starting anything, as in
[restart, shutdown and reconciliation](process-and-runtime-management.md#restart-shutdown-and-reconciliation).

## What ozmad owns

| Function | conventional Linux owner | On OzmaOS |
|---|---|---|
| Service lifecycle and dependencies | systemd | `ozmad`, from service-dispatch records. |
| Resource control | systemd over cgroups | `ozmad` is the only writer to the cgroup tree, so hard limits are enforced directly and reported as hard. |
| Socket and timer activation | systemd | Service-dispatch dispatchers. |
| Logging | journald | Bounded append-only circular logs ([logging and retention](logging-and-retention.md)). |
| Network configuration, DNS | networkd, resolved | `ozma-mesh` and the network profile. |
| Boot generations, trial, fallback | bootloader plus distro updater (greenboot, rpm-ostree) | `ozma-init` and `ozmad`, emitting the SDK boot-integrity claims. |
| Disk unlock | initramfs generator (dracut) | Ozma initramfs implementing [mesh-authenticated unlock](mesh-authenticated-disk-unlock.md). |
| Seats, DRM and input access | logind | `ozmad` seat broker (below). |
| Device hotplug | udev | `ozmad` reads kernel uevents directly; standalone udev included by default for libudev users (below). |

## Boot and installation sources

`ozmad` owns generation selection, signature verification, trial/rollback state
and recovery regardless of where the image came from. Supported sources include
local signed slots, UEFI HTTP(S) Boot and a signed network installer. A diskless
profile is valid when it declares durable state (TPM/NVRAM, a remote
block/file/object store) or explicitly ephemeral state; an image booting over
HTTPS does not by itself provide persistence.

Secure Boot signature verification, or an equivalent signed-chain verifier,
authorizes the image. HTTPS protects transport where firmware supports it; it is
not a substitute for signature, freshness or anti-rollback policy. Firmware CA
enrollment, hostname checks, redirect handling and revocation behavior vary and
must be recorded per profile. A profile that cannot enforce the required TLS
policy uses a signed image over HTTP and states that confidentiality is absent.

Anti-rollback requires a trusted monotonic counter or freshness source (TPM NV,
an authenticated UEFI variable, or an authoritative boot service). Trial state
and health receipts need a declared durable store. Installation is a separate
flow from network boot and writes only verified signed generations.

## Seats

### Account reservations implemented in the app host

The trusted catalog `/etc/ozma/apps-v1.json` can require an exact SDK account
lease on an app entry. For example, after granting account X a permanent
reservation on seat 0 with generation 2, include these fields:

```json
{
  "owner": "X",
  "account_lease": {"scope":"host", "resource":"seat:0", "role":"occupant", "generation":2}
}
```

The trusted host supplies the canonical owner. The SDK `AccountLeases`
authority publishes `/etc/ozma/account-leases-v1.json` privately (0600).
Publish after changes and refresh at least every 30 seconds. A missing,
unsafe, malformed, future or 60-second-old projection denies access. A
permanent reservation still requires fresh evidence. The process tracks
revision and clock floors; protect the database against rollback at restart.
Revocation is visible on publication. A failed publisher may leave old access
until the freshness deadline; withdraw the file immediately on failure.

`ozmad` checks `launch` before manifest admission and again at process binding.
It persists the generation with the PID binding and checks `use` on broker
requests in addition to the normal operation grants. Reassignment requires
updating the catalog generation and relaunching. Unrelated grants leave the
original binding valid. Entries without `account_lease` retain their existing
policy, so configure every path that requires the reservation. To verify the
SDK wire fixture run `PYTHONPATH="$SDK/python" python3 scripts/check_account_leases.py`.

### Seat devices and process cleanup

The runtime checks leased applications every 250 ms while idle. A failed
check revokes the session and stops its cgroup. Failed cleanup is retried.
The interval excludes time spent in policy I/O and process teardown.
The SDK publisher can refresh the snapshot automatically; a host must run
the publisher with trusted account and management callbacks.

The trusted compositor adapter calls `RuntimeAppHost::provision_seat` with
fresh evdev files or DRM lease/lessor pairs, then `focus_seat` with local
peer credentials. The registry supplies the account and lease generation.
Only an `occupant` binding can receive descriptors. Focus loss through
`unfocus_seat`, session loss, shutdown and failed lease checks revoke the
held files. The lessor stays private. Failed revocation quarantines the seat
until cleanup succeeds; provision fresh files before the next activation.
Tests cover retry with a mock revoker and `EVIOCREVOKE` on a virtual input
device in a signed-module guest. Physical inventory discovery, compositor protocol
integration, audio and hardware verification are still required.

### Device broker target

Seats are brokered by `ozmad`. A seat is a graph record binding display,
input and audio devices to one session; this is the model Ozma's multi-seat
planner already uses. `ozmad` opens DRM and evdev devices and passes file
descriptors to the session holder, revoking them on focus loss or lease
revocation.

Compositors expect logind or seatd through libseat. `ozmad` therefore
implements the libseat seatd protocol on a local socket, so unmodified
compositors and libinput users work. The seatd protocol has no external
stability promise, so each build pins the libseat/seatd release range it
emulates. Decision status: chosen for the first
build; revisit if the libseat surface proves too narrow for a target
compositor.

## Device management

`ozmad` does not depend on udev. It reads kernel uevents from netlink
(`NETLINK_KOBJECT_UEVENT`) and device attributes from sysfs, and records
devices in the graph by their own attributes, not by udev-assigned names.
The kernel loads firmware directly, without udev.

- **Full rescans.** Uevents report changes only. `ozmad` walks sysfs at boot,
  after each `ozmad` restart, and whenever the netlink socket reports a
  receive-buffer overflow (`ENOBUFS`), then reconciles the graph against what
  it found.
- **Device identity.** In order of preference: vendor and product IDs with a
  serial number; then a stable platform or firmware identifier; then the bus
  path. A bus-path identity changes when the device moves port and is recorded
  as such. Two devices that resolve to the same identity are reported as a
  clash and neither is bound by identity until resolved.
- **Permissions.** `ozmad` is the only authority over the owner, mode and
  access lists of device nodes it brokers, and opens them itself. udev rules
  shipped in Core must not set `OWNER`, `GROUP`, `MODE` or `uaccess` on those
  devices; `ozmad` checks the node's permissions after each udev event and
  reports and corrects any change.

Core images include a standalone udev by default (eudev or systemd-udevd built
without systemd as PID 1; to be selected in the bake-off). It is there for
other software that uses libudev to enumerate devices and read their
properties, for example libinput, Mesa, PipeWire and compositors, not for
`ozmad`. udev runs as an ordinary `ozmad` service. `ozmad` starts it, waits
for its initial coldplug to settle, and only then starts services that use
libudev. A build may omit udev only when it runs no such software, as in the
[embedded profile](#embedded-profile-ozmad-only). Decision status: udev
included by default and optional; whether `ozmad` should ever consume udev
properties is open, and no current requirement needs it.

## Workload backends

Native processes, OCI containers, VMs and WASM run as `ozmad` backends, each
in an `ozmad`-owned cgroup. A container image that expects systemd as its own
init is a backend capability `ozmad` must report (for example by running it
with a container-local init); `ozmad` must not assume it works.

Storage scopes for admitted workloads are configured only by the host in the
root-owned `/etc/ozma/workload-storage-scopes.json` file. Version 1 maps
trusted owner/workload pairs to canonical accounting-pool and volume IDs;
clients cannot provide those identities. Each entry also sets `maximum_storage_claim_bytes`; a claim
above that root-owned cap is denied before any admission reservation is
created. The bounded file and its parent directory must be owned by root and
not writable by group or other. Missing, malformed, duplicate, or untrusted
entries leave storage admission denied. This per-workload cap does not enforce
a filesystem quota, measure capacity, or grant storage access. A trusted fresh
pool-capacity observer and enforceable quota backend are still required before
storage claims can be enabled in runtime policy.

```json
{
  "format": 1,
  "entries": [
    {
      "owner": "user:alice",
      "workload_id": "dashboard",
      "accounting_pool_id": "pool-main",
      "volume_id": "dashboard-data",
      "maximum_storage_claim_bytes": 1073741824
    }
  ]
}
```

The read-only capacity provider also accepts a separate root-owned
`/etc/ozma/storage-pools.json` policy that binds a canonical accounting pool
to one exact mountpoint, a reserved byte headroom, and a freshness bound:

```json
{
  "format": 1,
  "pools": [
    {
      "accounting_pool_id": "pool-main",
      "mountpoint": "/srv/ozma-data",
      "reserved_headroom_bytes": 1073741824,
      "max_observation_age_ms": 5000
    }
  ]
}
```

At startup, the optional runtime collector reads `/proc/self/mountinfo`,
requires exactly one mount entry for each configured mountpoint, and then calls
read-only `statvfs` only on those configured paths. It does not scan arbitrary
host mounts or open devices. The injectable snapshot provider rejects stale,
unknown, ambiguous, or out-of-range samples and translates available bytes
into admission observations. A failed refresh removes the configured pool
observations while preserving active reservations, so new storage claims fail
closed. There is no periodic refresh yet. This observation is not a quota:
runtime hard storage claims remain disabled until an enforceable quota backend
and claim policy are wired.

## Hypervisor

Core can run as a hypervisor for any other operating system or container. A
guest that needs systemd, logind or a stock distribution runs unmodified in a
VM, so the host itself stays free of them.

- **One node per guest.** Each VM gets a soft node (`ozma-node --profile vm`,
  as `ozma-virtual-node` does today) that provides its keyboard, video, mouse
  and audio. The guest stays wired to its node, and a focus switch only
  reroutes input, as with physical machines.
- **QMP ownership.** A QMP socket accepts one client at a time. `ozmad` starts
  and stops the VM process; the guest's soft node is the only QMP client.
  `ozmad` does not open the socket while the node holds it.
- **Passthrough is a lease.** A GPU, USB controller or other device passed to
  a guest is granted as a lease, only when the IOMMU group isolates it. Each
  device declares whether it supports removal from a running guest; most GPUs
  and many PCI devices do not. On revocation, `ozmad` hot-unplugs a device that
  supports it, and otherwise pauses or stops the guest first. It grants the
  device elsewhere only after detachment, and reports a device it could not
  detach.
- **Resources.** CPU pinning, hugepages and memory limits for guests are set
  through the `ozmad`-owned cgroup tree and reported as hard limits.
- **VMM.** QEMU/KVM first, since the runtime already depends on QMP. Smaller
  VMMs are an open decision. The hypervisor backend is part of Core only in
  build families that select it; it adds QEMU to the protected image.

Guests are workloads, so they survive an `ozmad` restart: after restarting,
`ozmad` re-adopts running VM processes and their soft nodes from their
cgroups rather than starting new ones. A soft node that exited is restarted on
its existing QMP socket and node API port (7382+N), so the guest regains its
keyboard, video, mouse and audio without a guest restart.

## Kernel transport

OzmaOS builds its own linux-next kernel, so Ozma wire is native there rather
than layered on IP. Kernel QUIC assumes UDP/IP and remains only the IP carrier.

The [development kernel](../kernel/README.md) exercises the private socket
family and raw Ethernet between two guests. The `native-attachment` example
checks offline development enrollment and provisions TLS exporter keys.
It uses an eBPF socket filter for a single local test mapping. The negotiated
production design below remains a separate qualification target.

- **Language and tree:** Rust for Linux, carried out of tree on each
  linux-next rebase. Wire-independent `no_std` code (AEAD, replay windows) is
  shared with `ozma-crypto` where the kernel Rust toolchain allows.
- **`AF_OZMA` sockets:** addressed by mesh node ID and service selector.
  Workloads see no IP address unless the IP carrier is used.
- **No fixed frame format:** each attachment runs the frame codec its
  negotiated mapping carries, a BPF program under the SDK
  [BPF frame mapping v1](https://github.com/ozmalabs/ozma-sdk/blob/b2276e57c43cac4ff02ac0812fe0a98acb87db5e/spec/prose/protocol/bpf-frame-mapping-v1.md)
  codec ABI (SDK draft, pinned at `b2276e5`). It has no reference codec,
  userspace engine or registered edge contract yet, so this section is a
  design target until those exist.
  An out-of-tree module registers the codec's `encode`, `decode` and `flush`
  programs as a module-defined `struct_ops` type (Linux 6.9 or later) and
  provides the ABI operations as kfuncs: `ozma_seal`/`ozma_emit` (plaintext
  egress is unrepresentable), `ozma_plain_read`/`ozma_deliver`, host-owned
  retention and retransmission, and read-only flow parameters.
- **Carrier adapters:** raw Ethernet (own EtherType), USB gadget function,
  CAN-FD, Thunderbolt XDomain, serial and UDP/IP. Each declares its carrier
  class and guaranteed datagram size. A datagram adapter separates each
  attachment's datagrams by a selector fixed during the bootstrap. Adapters
  never split frames: a link whose datagrams are smaller than a frame is
  offered only as an ordered stream, with the adapter providing reliable,
  ordered octets.
- **Per-attachment keys:** under key schedule `01`, `ozmad` takes each
  attachment's secret from the TLS or QUIC exporter of the session that
  carried its bootstrap, with that attachment's bootstrap transcript and
  channel ID as context, so no two attachments share keys. Until the SDK
  defines a further key schedule, a non-IP carrier runs TLS 1.3 over its
  bootstrap channel, and frames are encrypted by both TLS or QUIC and the
  codec.
- **Per-attachment codec state:** each attachment gets its own loaded,
  verified instance of the codec object and its own maps, so attachment setup
  includes BPF verification time.
- **Handshake and keys stay in `ozmad`:** key agreement (including the hybrid
  post-quantum profile) and identity validation run in userspace; `ozmad`
  installs per-flow keys, as kTLS and IPsec do.
- **Admission:** the kernel loads a codec only after `ozmad` admits that exact
  descriptor digest. A peer offer never loads code.
- **Other hosts (decided):** non-OzmaOS runtimes run the same codecs in a
  userspace BPF engine implementing the codec ABI. Native codecs are used where
  performance matters, only for a digest they have been differentially
  qualified against; the BPF program remains the reference.
- **Input path:** HID-BPF on the controller's physical devices hands each
  report to the kernel transport as a payload for the focused node's
  attachment, which that attachment's `encode` program frames. HID-BPF
  programs do not call the codec kfuncs, since codec handles exist only inside
  a codec invocation. Focus is a map entry; a switch is one map update.
- **Enforcement:** cgroup device programs and `AF_OZMA` socket hooks implement
  leases; revocation takes effect in the kernel and emits a receipt event.

Qualification: two QEMU guests exchange an `AF_OZMA` stream over raw Ethernet
with no IP configured, using a codec negotiated by the mapping bootstrap;
replace the codec on a fresh attachment and repeat; a codec that calls `emit`
on an unsealed buffer is rejected by the verifier.

## Embedded profile: ozmad only

An embedded build may contain no executable in userspace except `ozmad`: one
static binary, no shell, no udev, no separate device service. Data files the
kernel or `ozmad` read, such as firmware blobs in `/lib/firmware` and the
boot-generation record, are still present.

- **Init is a mode of the same binary.** As PID 1, `ozmad` runs only the
  `ozma-init` loop, then forks itself to run the Supervisor. Crash isolation
  from the two-process split is kept without a second executable.
- **Single process where memory forbids the fork.** The Supervisor runs as
  PID 1 directly. This is an explicit exception to the process structure
  above: PID 1 then parses network input and holds mesh credentials, and any
  Supervisor crash is a reboot rather than a restart. The kernel panics when
  PID 1 exits and `panic=` reboots it; a hardware watchdog covers hangs and
  stalls, which do not panic. Repeated failure in a trial generation falls back
  to the previous one. The build declares which of the two modes it uses.
- **No udev.** `devtmpfs` creates nodes and `ozmad` handles hotplug from
  kernel uevents, as on every Core build. What is lost is udev itself: no
  `/dev/disk/by-*` or other rule-created links, and no libudev for other
  software, which this profile does not run.
- **Device IR placement is per system.** `ozmad` chooses where each Device IR
  program executes: in process (lowest overhead), in a forked `ozmad` worker,
  or another backend the system offers. In process relies on the interpreter
  enforcing the program's declared bounds, because a fault or stall there is a
  Supervisor fault; a forked worker isolates it at the cost of a process. The
  build declares which placements it supports, and each program instance
  records the one used.
- **Transport is `AF_OZMA`.** With the kernel transport, the node needs no IP
  stack unless the IP carrier is used.
- **Logs** go to the bounded ring; export is a mesh service, not a local shell.

Qualification adds: an image whose only userspace executable is `ozmad` boots, joins
the mesh over a non-IP carrier and serves a device IR program; killing the
Supervisor (fork mode) or panicking it (single-process mode) recovers as
declared.

## Consequences for the base

The base is now a kernel, firmware, a C library and a small set of userspace
components, composed into an Ozma-owned signed image. Distribution update
mechanisms that assume systemd (Fedora IoT greenboot, Ubuntu Core snapd) no
longer fit as the update owner. See [base OS evaluation](base-os-evaluation.md).

## Open decisions

1. udev implementation shipped by default (eudev or standalone
   systemd-udevd).
2. **Core C library: musl.** Core executables target static-capable musl
   binaries. Desktop and guest compatibility is a separate image decision;
   the Core and Desktop need not share a libc.
3. Image composition tooling (Buildroot, Yocto, or a Debian/Alpine package
   set assembled by Ozma tooling).
4. Whether Core ships D-Bus, and if so which Core services may depend on it.
   OzmaOS Desktop will need a session bus for most desktop applications; it
   runs as an `ozmad` service like any other Desktop service.
5. Which libseat and logind interfaces the PC/TV family must emulate for
   desktop applications beyond compositors.
6. The boundary between OzmaOS Desktop and Core on the shared kernel: which
   namespaces Desktop runs in, and which Core state, sockets and devices its
   software may see. (Decided: Desktop is not a VM guest and runs no service
   manager of its own.)
7. Whether VMMs other than QEMU (for example cloud-hypervisor or crosvm) are
   supported, and for which build families.

## Qualification

Each item is a test on the QEMU reference before it is claimed:

- `ozma-init` restarts a killed `ozmad`; `ozmad` reconciles running workloads
  without duplicate start.
- Repeated `ozmad` failure during a trial generation falls back to the
  previous generation and emits a matching boot-integrity claim.
- A hard memory limit is enforced and reported as hard.
- With udev stopped, `ozmad` still records a hotplugged USB device and brokers
  it to a session; with udev running, a libinput client sees the same device.
  A device plugged in while `ozmad` is down is recorded after restart, and a
  udev rule that changes a brokered node's mode is reported and reverted.
- An unmodified Wayland compositor, linked against the pinned libseat release,
  starts through the libseat socket, and loses
  input and DRM access when its seat lease is revoked.
- Mesh-authenticated unlock succeeds and fails as specified, from the Ozma
  initramfs.
- With nested KVM on the QEMU reference: an unmodified distribution guest
  boots; focus switches between two guests; a passed-through device is revoked
  and detached; restarting `ozmad` leaves both guests running with working
  soft nodes.
- After a Core rollback below the OzmaOS Desktop minimum, Desktop does not
  start, the missing contract is reported and Desktop data is unchanged.
- An OzmaOS Desktop session starts with no init or service manager in the
  Desktop image; its services appear as service-dispatch records under
  `ozmad`, and its compositor gets its seat from the `ozmad` broker.
