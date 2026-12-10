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

Run the focused fixture tests with:

```sh
cargo test -p ozmad linux_storage_discovery --lib
```

## Remaining work

This is a parser and snapshot scaffold, not a live system collector or a
qualified storage graph. A caller must still provide a safe read-only statvfs
adapter. Filesystem feature discovery, transport and failure-domain details,
health telemetry, diskstats/I/O attribution, network filesystem reachability,
and mount-namespace selection are not implemented. There is no persistent
observation store, graph CLI, admission integration, host-facing API, or peer
publication/redaction layer. Any future live adapter must make its root and
namespace explicit and must not turn absent or stale telemetry into healthy or
allocatable capacity.
