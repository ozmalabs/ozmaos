# OzmaOS

**OzmaOS is a Rust-first operating system for the [Ozma](https://github.com/ozmalabs/ozma)
mesh.** Its goal is to let PCs, TV hubs, edge servers and embedded appliances
run portable applications and share compute, storage and devices while each
machine retains control of its own resources.

For example, a TV could present a media library, a storage node could supply
the file, and a nearby PC could transcode it. Each machine advertises what it
can do and decides which requests to accept. Joining the mesh alone gives an
application no right to read a file or start a process.

**Development status:** The repository includes a Rust init and Supervisor
prototype, host-tested storage and security models, a broker and a Dashboard
client. Selected boot and recovery paths have been exercised in QEMU. There
is no production-ready OS image yet. See the [project roadmap](docs/project-roadmap.md)
for current milestones and the [reference build](docs/reference-build-tasks.md)
for the path from starting the Dashboard to recovering Core.

## Choose a development task

- **Read status in a terminal:** use the local Dashboard fixture below. No system installation is needed.
- **Check an application package:** [Dashboard package qualification](docs/ozmapack-dashboard.md) uses two development builds and a separate pinned validator. Reselecting a build tests executable recovery only.
- **Run a guest:** [desktop and guest services](docs/foreign-app-compatibility.md#native-development-desktop-and-guest-services) describes a development launcher. Hiding a guest leaves its reservation active. Saving inside a guest and exporting a host file are distinct actions.
- **Test a system update:** [Core A/B](docs/ozmapack-ab.md) owns boot promotion and recovery. Record boot identity and retained user state independently.
- **Plan data providers:** [OzmaDS integration](docs/ozmads-implementation-plan.md) separates host work from SDK contract tests.

## Try the Core Dashboard

You can exercise the application boundary without booting OzmaOS. On Linux,
with Rust, Cargo, a C11 compiler, Bash and Python 3 installed, run this from
the repository root:

```sh
./apps/core-dashboard-cli/test.sh
```

The script builds the [Rust-backed C interface](sdk/c-abi/README.md) and a
small C client, then starts a temporary broker on a Unix socket. The script checks system indicators, the private `dashboard.view` setting and
a sequenced log append against the fixture. Look for
`core-dashboard-cli fixture=passed`. This checks the client against a local
test broker. The [Dashboard guide](apps/core-dashboard-cli/README.md) covers
native Windows testing and running against a configured host.

## How OzmaOS fits together

| Component | Design responsibility |
|---|---|
| [Core and `ozmad`](docs/ozmad.md) | Boot the machine, supervise services, broker access to local devices and manage recoverable system updates. |
| [Ozma mesh](docs/mesh-platform-plan.md) | Discover resources and propose where work should run. The selected node checks local policy and grants time-limited access. |
| [Workload runtime](docs/process-and-runtime-management.md) | Manage native services, containers, guest VMs or device-specific functions according to host capabilities. |
| [Storage and data](docs/storage-and-data-plan.md) | Discover storage, reserve capacity and manage volumes. [OzmaFS](docs/ozmafs.md) covers local items and indexing; [Ozma Data Services](docs/ozmads-implementation-plan.md) extends the model to databases and streams. |
| [Build families](docs/build-families-and-conformance.md) | Let a small appliance, a headless server and a desktop use different images while sharing versioned contracts and conformance tests. |

## Portable apps and the optional desktop

The [Ozma SDK](https://github.com/ozmalabs/ozma-sdk) defines application
contracts. OzmaOS supplies a [native host](docs/sdk-and-native-apps.md) that
checks application identity, permissions and resource requests. The same
contracts are intended for native Windows and macOS hosts, so adopting an
Ozma app does not require replacing the operating system.

The application model separates tasks from their presentation. A shared Rust
core could drive native Ozma widgets, a locally executing WebAssembly app,
a terminal interface or a CLI. The proposed interface-intent model lets the
host adapt controls to available displays and input devices while preserving
requirements such as confirmation and feedback.

Core can run without a graphical session. The optional OzmaOS Desktop roadmap
includes a lightweight browser for machines with 8 GB of memory. That is a
design target, not a measured hardware requirement or a shipping browser.

## Engineering and design references

[`docs/engineering-process.md`](docs/engineering-process.md) defines gate
closure, preflight checks, evidence lifecycle, CI reliability rules and the
work-in-progress limit. [`docs/failure-log.md`](docs/failure-log.md) records
recurring CI and gate failures with their fixes and preventions.

The capable-machine Core invariant is an immutable active image, trialed
recoverable updates, independently managed workloads, and bounded append-only
circular logs by default. Details are in
[`docs/logging-and-retention.md`](docs/logging-and-retention.md).

The [native OzmaPack A/B proposal](docs/ozmapack-ab.md) describes how Core
generations would be distributed, trialed and recovered.
The [Snap, Flatpak and AppImage compatibility guide](docs/foreign-app-compatibility.md)
covers offline inventory and the proposed execution boundary.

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
