# Linux storage discovery scaffold

`core/ozmad/src/linux_storage_discovery.rs` provides a read-only snapshot API
over caller-selected sysfs and procfs roots. `discover_linux_storage` parses
`sys/block`, `/proc/self/mountinfo`, and `/proc/pressure/io`; callers may supply
filesystem capacity samples. `ConfiguredLinuxStorageSnapshotCollector` first
matches each root-configured pool mountpoint against exactly one mountinfo
entry, then samples only those paths through an injected `StatvfsSampleSource`
and includes the sysfs and pressure observations in the same snapshot. The
runtime selects `/sys` and `/proc` explicitly and uses the read-only libc
`statvfs` adapter. Tests use copied fixture roots and a fake statvfs source; no
host storage paths are touched by the tests. Neither collector opens block
devices, invokes storage tools, mounts filesystems, or writes to selected roots.

`summarize_storage_capabilities` provides a local redacted observation summary
for root-configured accounting pools. It includes only the configured pool label,
capacity, informational available bytes after configured headroom, and sample
time; it omits mount paths, device identities, and raw diagnostics. The summary
is `ObserveOnly` and for diagnostics only: consumers must not use its values
for admission or claim enforcement. It emits capacity only when every
configured pool has a fresh valid observation; a stale, missing, partial,
invalid, or duplicate set clears
capacity for every pool and reports only `Stale` or `Unknown` state. This is an
in-process display seam, not a host-facing inventory API or broker/SDK route.

The current snapshot includes:

- block device major/minor, size converted from the kernel's 512-byte sector
  count, logical and physical block sizes, removable/rotational flags, direct
  partition parentage, and sysfs `slaves` names for backing relationships;
- per-device cumulative read/write operations, merged operations, 512-byte
  sectors, elapsed I/O times and in-flight count from `/proc/diskstats`, joined
  to sysfs devices by major/minor rather than transient device names;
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

Run the closed fixture-only discovery and two-sample rate suite with:

```sh
python3 scripts/run-storage-discovery-conformance.py --report /tmp/ozmaos-storage-discovery.json
```

The runner requires every named selector to match and pass, and records source
and fixture hashes, commands, counts, and limits. It is also part of
`scripts/check.sh`. This remains fixture evidence: it does not inspect host
storage or make production observer, workload-attribution, quota, or hardware
qualification claims.

The configured collector tests verify that mount preflight completes before
the fake statvfs source is called, block and pressure records are included,
and missing, unreadable, malformed, or oversized pressure files remain
explicitly unknown. Diskstats fixture checks cover major/minor mapping,
missing/malformed/overflow samples, duplicate major:minor rows, and unmatched
devices. The counters are cumulative snapshots: the discovery API derives no
rates or workload/filesystem attribution from one sample. Snapshot freshness
uses the shortest configured pool TTL; each statvfs sample uses the shortest
TTL among policies naming its mount.

`core/ozmad/src/storage_io_rates.rs` derives host-device read/write IOPS and
bytes per second from two typed snapshots joined by major/minor. It requires
both counter observations and snapshots to be fresh at the evaluation time,
and rejects counter resets, identity mismatches, and intervals longer than five
minutes. IOPS are represented in thousandths per second; throughput is integer
bytes per second rounded down. These host-device measurements are not
attributed to filesystems or workloads and do not drive admission or QoS.

## Remaining work

This is a read-only runtime collector and snapshot scaffold, not a qualified
storage graph. Filesystem feature discovery, transport and failure-domain
details, health telemetry, and workload-level I/O attribution are not
implemented.
Network filesystem reachability has only the injected interface described
below; no protocol backend or namespace-entry adapter is implemented. There is
no persistent observation store, graph CLI, host-facing inventory API, or peer
publication layer. The local summary is not peer publication, authenticated
inventory, or durable observation storage. Pool admission consumes only fresh
statvfs values for exact root-configured mountpoints and remains `ObserveOnly`; it does not
enforce quotas. A conservative duplicate guard rejects distinct mount paths
with the same major/minor and filesystem type, but does not resolve arbitrary
backing-pool aliases or prove that different device IDs have independent
physical pools. Missing, malformed, or stale observations clear prior capacity
samples and fail storage admission closed.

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

The Linux snapshot provider rejects a policy batch that assigns the same
mountpoint to multiple accounting pool IDs. It also rejects distinct configured
mount paths whose mount records share the same parsed major/minor and filesystem
type, since their `statvfs` capacity may describe the same backing filesystem.
This prevents recognizable bind/mount aliases from being separately counted.
Policy mountpoints must use a single lexical spelling (no repeated or trailing
separators), so textual aliases cannot evade the check. This is a conservative
duplicate guard, not general topology canonicalization: different device IDs
may still share hidden backing pools, and independent subvolume quotas are not
observed or admitted as separate pools.

Focused model tests cover headroom, overcommit, volume exclusivity, stale and
unknown observations, and reservation recovery. The coordinator binds the
root-resolved owner/workload-to-scope mapping into the request digest; storage
requests fail closed without that configuration. A canonical backing-pool
alias resolver and filesystem quota/fencing enforcement remain unimplemented.
