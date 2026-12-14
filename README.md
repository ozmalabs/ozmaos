# OzmaOS

Start with the [project completion roadmap](docs/project-roadmap.md), then use
the [bounded reference-build tasks](docs/reference-build-tasks.md) for its
dashboard-to-recovered-Core integration slice.

OzmaOS is Ozma's planned Rust-first reference implementation at the OS layer
for heterogeneous, native Ozma mesh members. It is not one mandatory distro or
image: multiple build families can target embedded appliances, edge compute,
PC/TV hubs, and constrained vendor-OS integrations while sharing versioned
Core, mesh and SDK contracts.

Portable Ozma apps should also run through native SDK/runtime implementations
on Windows and macOS without requiring OzmaOS. OzmaOS provides the richer
system-level Core and enforcement where deployed; it is not a prerequisite for
the app ecosystem.

Implementation currently centers on a Rust, musl-based Core init/Supervisor
development profile, with host-tested security and storage models, broker
integration, and provisional QEMU guest smokes. The current code is not yet a
qualified OS image; see the plan's milestone status before relying on any
capability. See
[`docs/mesh-platform-plan.md`](docs/mesh-platform-plan.md) for repository scope,
mesh membership, resource graph and lease design, workload/runtime abstractions,
prefab image strategy, safety constraints, and phased delivery gates.

[`docs/engineering-process.md`](docs/engineering-process.md) defines gate
closure, preflight checks, evidence lifecycle, CI reliability rules and the
work-in-progress limit. [`docs/failure-log.md`](docs/failure-log.md) records
recurring CI and gate failures with their fixes and preventions.

[`docs/storage-and-data-plan.md`](docs/storage-and-data-plan.md) defines storage
discovery, characteristics, reservations, volume lifecycle, placement, and
failure handling.

[`docs/sdk-and-native-apps.md`](docs/sdk-and-native-apps.md) defines the
versioned native-app API boundary for capabilities, workload requests, and
authorized storage access.

[`docs/ozmafs.md`](docs/ozmafs.md) defines the OzmaFS local item store, native
Git graph provider, indexing and recovery plan, with implementation gates.

[`docs/ozmads-implementation-plan.md`](docs/ozmads-implementation-plan.md)
maps those gates to the proposed Ozma Data Services broker, database and
telemetry providers, compatibility tests and rollout.

[`docs/process-and-runtime-management.md`](docs/process-and-runtime-management.md)
defines portable workload/process lifecycle, supervisor adapters, recovery,
resource enforcement, and the cross-OS SDK process API.

The capable-machine Core invariant is an immutable active image, trialed
recoverable updates, independently managed workloads, and bounded append-only
circular logs by default. Details are in
[`docs/logging-and-retention.md`](docs/logging-and-retention.md).

[`docs/ozmad.md`](docs/ozmad.md) defines the native host: `ozmad` as service
manager, seat broker and boot-generation owner, with no systemd on the host.
PID 1 may be standalone `ozma-init` or `ozmad` in init mode, which forks itself
to run the Supervisor. It separates immutable Core from
the optional OzmaOS Desktop that runs native Ozma apps, and lets Core host
other operating systems as VM guests.

[`docs/base-os-evaluation.md`](docs/base-os-evaluation.md) compares image
composition sources (Buildroot, Yocto, Debian/Alpine packages) for the
Ozma-owned image.

[`docs/network-boot-and-install.md`](docs/network-boot-and-install.md) specifies
UEFI HTTP(S) Boot, diskless and remote state, anti-rollback and network
installation for profiles that do not keep Core on local storage.

[`docs/logging-and-retention.md`](docs/logging-and-retention.md) specifies
bounded append-only circular logging, quotas, privacy and optional integrity
protection.

[`docs/architecture-comparative-review.md`](docs/architecture-comparative-review.md)
compares the Core and mesh design with ChromeOS, NixOS, Plan 9, OpenWrt,
Kubernetes, Nomad, Borg, Akka Cluster and image-based Linux systems, with
concrete design lessons and tradeoffs.

[`docs/build-families-and-conformance.md`](docs/build-families-and-conformance.md)
defines how distinct OzmaOS builds declare capabilities and conform to the
shared versioned contracts.

[`docs/mesh-authenticated-disk-unlock.md`](docs/mesh-authenticated-disk-unlock.md)
specifies device-bound mesh-authorized boot unlock and separate
user-authenticated encrypted vaults.

[`docs/vaults-and-secret-management.md`](docs/vaults-and-secret-management.md)
defines provider-neutral SDK access to Ozma-native, AWS, 1Password, and host
keychain secret backends.

[`docs/development-mode.md`](docs/development-mode.md) defines the explicit
read/write Core profile for users who knowingly want to hack or break their
installation, separate from protected production and isolated dev workloads.

## Principles

- Rust-first production implementation.
- Userspace behavior is the reference and fallback; kernel facilities are
  optional, qualified capabilities.
- Resource observations distinguish desired, observed, reserved, and effective
  state, with provenance and freshness.
- Placement is advisory until a node locally admits a workload and grants a
  scoped, expiring, fenced lease.
- Containers, VMs, native services, and device-native functions are selectable
  implementations, not mandatory abstractions on every device.
- Device profiles report actual capability; mesh membership is never ambient
  authorization to execute or actuate.
- Build families may differ in base OS, kernel, image layout and runtime, but
  publish capability manifests and pass the applicable shared conformance
  suites.

## Status

Development scaffolding is in progress: the repository has a Rust PID 1 / Core
Supervisor prototype, local state and security models, and QEMU development
smokes. These do not constitute a production image, qualified runtime, lease
authority, or hardware support. Track implementation stages and capability
evidence in the [project roadmap](docs/project-roadmap.md).

**Current focus (2026-12-12): close 2C.** The bounded 2N profile, bounded
3A/3B development slices, and hosted guest-tested 2B development gate have
passed. The active gate is native Windows Core services. Keep
provisional kernel and image inputs available for transitive work; their use
does not qualify production trust. After these gates, continue through the full
project roadmap. See the [delivery priority and scope freeze](docs/project-roadmap.md#delivery-priority-and-scope-freeze-2026-12-12).
