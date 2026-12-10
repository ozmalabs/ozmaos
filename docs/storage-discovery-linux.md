# Linux storage discovery scaffold

`core/ozmad/src/linux_storage_discovery.rs` provides a read-only snapshot API
over caller-selected sysfs and procfs roots. `discover_linux_storage` parses
`sys/block`, `/proc/self/mountinfo`, and `/proc/pressure/io`. The caller supplies
the observation timestamp, freshness interval, and optional filesystem capacity
samples. The API has no default root and does not call `statvfs`, open block
devices, invoke storage tools, mount filesystems, or write to the selected roots.

The current snapshot includes:

- block device major/minor, size converted from the kernel's 512-byte sector
  count, logical and physical block sizes, removable/rotational flags, direct
  partition parentage, and sysfs `slaves` names for backing relationships;
- mount IDs, device numbers, decoded mount points and roots, filesystem type,
  source, mount options, and superblock options from mountinfo;
- total/free/available bytes and inode counts from caller-supplied statvfs
  samples, including their own sample time and freshness interval, with checked
  arithmetic and explicit unknown values when absent or invalid;
- I/O pressure `some` and `full` averages and totals from procfs, with averages
  represented in hundredths of a percent;
- per-field units, source, confidence, observation time, freshness deadline,
  and an unknown reason; descriptive fields carry record-level source and
  freshness metadata from the interface they were read from.

For block-device backing relationships, an empty `backed_by` list is evidence
of no sysfs slaves only when `backing_topology_known` is true. If the `slaves`
entry is missing or unreadable, the list remains empty and the known flag is
false; callers must not infer a direct or independent device from that state.

Device sizes and mount capacities are kept as separate observations. The API
does not add filesystem capacity to block-layer capacity or infer an allocatable
pool size. Missing feature probes remain unknown. The limited sysfs device
`state` attribute is recorded as device state only; it is not a media-health or
SMART verdict. Device serials and device-model strings are not read.

The checked-in mock tree under
`core/ozmad/tests/fixtures/storage/{sys,proc}` covers a partition, a mapped
device with one backing relationship, escaped mount-point spaces, mount
options, synthetic statvfs samples, and I/O pressure. Focused tests also cover
overflow, absent capacity and health data, malformed mountinfo, and invalid
observation clock parameters. They do not read the machine's `/sys`, `/proc`,
mounts, or media.

A regression also makes the `slaves` entry unreadable in a fixture and verifies
that this produces unknown topology instead of a known empty relationship set.

Run the focused fixture tests with:

```sh
cargo test -p ozmad linux_storage_discovery --lib
```

## Remaining work

This is a parser and snapshot scaffold, not a live system collector or a
qualified storage graph. A caller must still provide a safe read-only statvfs
adapter. Filesystem feature discovery, transport and failure-domain details,
health telemetry, and diskstats/I/O attribution are not implemented. Network
filesystem reachability has only the injected interface described below; no
protocol backend or namespace-entry adapter is implemented. There is no persistent
observation store, graph CLI, admission integration, host-facing API, or peer
publication/redaction layer. Any future live adapter must make its root and
namespace explicit and must not turn absent or stale telemetry into healthy or
allocatable capacity.

## Read-only reachability interface

`core/ozmad/src/storage_reachability.rs` defines injected interfaces for
checking configured service reachability and access through an existing
workload namespace view. It has no mount, write, create, or repair operation.
Target and namespace references are validated opaque IDs; credential handles
and references are redacted from debug output. Reports keep service reachability
separate from workload access and carry bounded status, reason, latency, and
freshness fields.

Six fake-only tests cover independent observations, denial, unavailable service,
expired deadlines, invalid references/freshness, and diagnostic redaction. No
network filesystem backend, namespace-entry adapter, credential store, or real
remote service probe is included. These traits are scaffolding, not evidence that
any configured remote filesystem is reachable or usable by a real workload.

## Pool-scoped reservation model

`LocalAdmissionController` accepts a caller-supplied `StoragePoolObservation`
and a reservation scope containing canonical pool and volume IDs. It subtracts
reserved headroom once per pool, accounts reservations within that pool, denies
duplicate active exclusive volume claims, and holds reservations across journal
reopen until the existing recovery protocol resolves them. Monotonic pool
observations are discarded on reopen, so storage admissions require a fresh
observation after restart.

The Linux snapshot provider also rejects a policy batch that assigns the same
mountpoint to multiple accounting pool IDs. This prevents one observed
filesystem capacity from being counted more than once in a single observation
set. Policy mountpoints must use a single lexical spelling (no repeated or
trailing separators), so textual aliases cannot evade that check. This does
not canonicalize bind mounts or prove distinct mountpoints have independent
backing pools.

Focused model tests cover headroom, overcommit, volume exclusivity, stale and
unknown observations, and reservation recovery. Public workload and SDK routes
currently pass no storage scope. The coordinator accepts a trusted
owner/workload-to-scope resolver and binds its result into the request digest;
without a configured resolver, storage requests fail closed. A root-owned
resolver configuration, trusted observer, alias canonicalizer, route-level
request/receipt integration, and capacity integration remain required.
