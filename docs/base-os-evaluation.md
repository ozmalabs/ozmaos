# OzmaOS base operating system evaluation

## Recommendation

OzmaOS is a native Ozma host: `ozma-init` is PID 1 and `ozmad` supervises
everything, with no systemd ([ozmad](ozmad.md)). Ozma therefore owns the image,
update, boot-generation and recovery stack. The base is a kernel, firmware, a C
library and a small userspace set composed into an Ozma-signed image, not a
distribution whose updater owns the device.

The earlier provisional choice of Fedora IoT with rpm-ostree is withdrawn as
the update owner: its health-check rollback (greenboot) and much of its package
set assume systemd. Ubuntu Core is excluded for the same reason (snapd and its
service model). The shortlist below now compares **image composition sources**
for the Ozma-owned image. Fedora and Ubuntu remain useful as package and board
enablement references.

This recommendation addresses a Linux OzmaOS build only. Ozma applications
must remain portable through shared SDK libraries and native host adapters on
Windows and macOS; they should not require the OzmaOS kernel or image to run.
The OS build supplies richer local integration and enforcement where present.

Build families may differ in board, kernel and composition source, but every
OzmaOS family runs `ozma-init`/`ozmad` and implements the same Core, SDK and
mesh contracts. Before a release, validate the exact supported board, kernel
configuration and maintenance policy, including whether and how the Ozma QUIC
module can be built, signed, updated and rolled back. A general Linux base is
not evidence of `CONFIG_IP_QUIC` or any other specific kernel feature.

Boot evaluation includes UEFI HTTP(S) Boot and network installation, not only
local disk images. A composition source must produce the signed EFI/UKI image
the profile boots; local storage is optional when the profile declares durable
state elsewhere. The exact firmware TLS/CA behavior, anti-rollback source and
offline fallback are part of the board qualification.

The Core invariant is Ozma's to implement: the active Core is immutable, with a
verified inactive generation staged for update and a known-good fallback.
`ozma-init` and `ozmad` own boot trial, health confirmation, rollback and
recovery; no composition source is credited with them.

Keep the app-facing SDK, workload declaration, capability graph, lease model,
storage contract and lifecycle API independent of any composition source or
non-OzmaOS service manager.

## Shortlist (image composition sources)

| Candidate | Strengths for OzmaOS | Risks / open questions | Best fit |
|---|---|---|---|
| **Buildroot** | Small, fully specified images; no init assumptions; reproducible cross-builds; good fit for one-binary appliances. | Narrow package set; GPU, desktop and VM stacks need Ozma packaging; security updates are rebuilds Ozma owns. | Constrained appliances and node images. |
| **Yocto / OpenEmbedded** | Board support layers from SoC vendors; init-system-agnostic; SBOM and license tooling; long-term branches. | Steep tooling and build cost; layer quality varies by vendor. | Vendor boards and products with BSP requirements. |
| **Debian or Alpine packages assembled by Ozma tooling** | Broad hardware, desktop, GPU and OCI/VM packages; Alpine is already built without systemd (OpenRC) and is used by the dev RISC-V node; Debian supports alternative init systems, but how much of its desktop set runs without systemd or logind is to be measured. | Ozma owns composition, signing, CVE response and removal of packages that hard-depend on systemd or logind; Debian desktop packages must be checked one by one. | PC/TV hub and edge compute; Alpine for small capable nodes. |

Fedora IoT, Ubuntu Core and openSUSE MicroOS/bootc remain references for
image-based update design (see the comparative review); they are not
candidates for the update owner. NixOS may be revisited for reproducible
composition.

## Decision criteria and proposed weighting

Score each candidate on a concrete first-board image, not brochure claims. Keep
hard gates separate from weighted preferences.

### Hard gates

- reproducible, signed image build with provenance/SBOM and pinned source inputs;
- verified boot or an explicit hardware root-of-trust plan, plus signed update
  and rollback behavior;
- encrypted-at-rest data with device-bound mesh-authorized unlock, defined
  offline/recovery behavior, key rotation and revocation;
- remote update recovery after power loss, disk exhaustion, and failed boot;
- board-specific kernel, device tree, firmware and out-of-tree module policy;
- offline enrollment/runtime behavior and a documented security-update owner;
- storage layout with preserved persistent data and tested rollback compatibility;
- workable Rust toolchain/artifact delivery, and packages that run under
  `ozma-init`/`ozmad` without systemd or logind;
- licensing and support terms compatible with the planned product.

If any hard gate fails for the first board, the candidate is not the production
base for that image, regardless of aggregate score.

### Weighted criteria

| Criterion | Weight | Questions |
|---|---:|---|
| Board enablement and driver quality | 20% | Boot/display/audio/USB/network/storage/GPU on actual target? Who owns fixes? |
| Update, rollback and recovery | 20% | Atomicity, A/B or deployment rollback, power-loss behavior, offline/air-gap and recovery workflow? |
| Security and trust chain | 15% | Secure boot, verified rootfs, signing key custody, confinement, SBOM/provenance, CVE response? |
| Runtime breadth | 12% | Native Rust services, OCI, VMs/microVMs, desktop/TV, device actions without forcing all into appliance profile? |
| Resource footprint and storage behavior | 10% | RAM/flash budgets, layered storage visibility, wear, metadata, quotas and update free-space needs? |
| Kernel lifecycle | 10% | Kernel cadence/config, module signing, QUIC module integration, ABI compatibility, rollback across kernel/module versions? |
| Developer and image tooling | 8% | Local QEMU/dev loop, CI builds, cross-arch build, testability and maintainability? |
| Lifecycle/support/license | 5% | Security-support duration, vendor/OS end-of-life, redistribution terms, support availability? |

Score 1–5 with evidence links and confidence; mark unsupported facts unknown. Do
not convert an unknown into a neutral 3.

## Build-family strategy

- **Embedded appliance image:** start with one Buildroot or Alpine-based
  prototype; compare Yocto where a vendor BSP is required. Minimize writable root and keep app/user data on separately
  characterized persistent storage.
- **Edge compute:** reuse the signed appliance base when board support fits;
  add an OCI backend only to qualified profiles. Where the hardware supports
  KVM, Core can host VMs for other operating systems ([hypervisor](ozmad.md#hypervisor)).
- **PC/TV hub:** Core plus OzmaOS Desktop, which carries the desktop
  packages; Core stays the same composition as on other hosts. A Debian-based
  composition may be more practical for the Desktop image's desktop, media and
  GPU compatibility. This is a full desktop
  replacement target, not merely an optional UI workload. Do not force
  immutable IoT restrictions where they harm interactive hardware support;
  retain signed, recoverable image/update policy at the product layer. TV/media
  centre can be a separate focused image/profile over the portable app SDK.
- **Speaker/vacuum/vendor appliance:** do not assume these can run the generic
  image. First establish boot-chain access, vendor firmware policy, drivers,
  resource budget, safety obligations and recovery ownership. If the vendor OS
  cannot be replaced, use an Ozma SDK agent/integration on that OS instead of
  calling it an OzmaOS prefab.

Every build family publishes a capability manifest, base/kernel/update identity,
supported SDK/Core contract versions, limitations, and conformance results.
Build differences are intentional and visible; shared contracts and tests—not
one identical disk image—define the OzmaOS reference implementation.

## First bake-off

Use one board that all serious candidates can actually boot and one QEMU
reference. Prefer a Raspberry Pi model already supported by the selected image
projects, but confirm the exact model/storage/boot path before freezing scope.
Build equivalent minimal images and run:

1. boot-to-mesh-enrolled and reboot/update/rollback timing;
2. interrupted update/power-loss recovery and failed-health rollback;
3. secure enrollment, revocation, offline lease expiry and agent recovery;
4. RAM/CPU/flash footprint, storage characterization and full-disk/update-space
   behavior;
5. Rust SDK app, native service supervision, OCI workload; VM only on capable
   hardware;
6. board functions: USB gadget/uinput, display/audio/network/storage, with
   actual probe/evidence rather than assumed distro support;
7. boot the pinned linux-next kernel with its matching QUIC module and TLS
   helper; verify actual kernel transport and kernel/module rollback as required
   by the [Core plan](mesh-platform-plan.md);
8. image reproducibility, SBOM, signature verification, build duration,
   maintenance effort and license/support review.

Keep a per-image qualification record with exact image commit, kernel/config,
firmware, board revision, tests, results, known gaps, and rollback evidence.

## Open decisions

1. First supported board and responsible hardware maintainer.
2. Required security-support horizon and whether commercial support is needed.
3. Which OzmaOS Desktop packages hard-depend on systemd or logind, and whether
   each is patched, replaced or served by the interfaces `ozmad` emulates.
   Desktop runs no service manager of its own
   ([ozmad](ozmad.md#ozmaos-core-and-ozmaos-desktop)), so a package that
   cannot work under `ozmad` is excluded from Desktop.
4. Which desktop build family best balances full PC replacement, hardware
   support, user-session management, native SDK distribution, and immutable
   recovery; it may use a different base from appliance images.
5. Decided: Ozma owns the boot/update stack end-to-end (`ozma-init`/`ozmad`).

## Sources consulted

- [Fedora IoT overview](https://docs.fedoraproject.org/en-US/iot/): describes
  immutable/image-based OS goals and rpm-ostree.
- [Fedora IoT updates and rollbacks](https://docs.fedoraproject.org/en-US/iot/applying-updates-UG/):
  documents staged upgrade and rollback operations.
- [Fedora Raspberry Pi support](https://docs.fedoraproject.org/en-US/quick-docs/raspberry-pi/):
  lists Pi 3, Pi 4 and Zero 2W official support (verify exact release/model at
  bake-off time).
- [Ubuntu Core](https://ubuntu.com/core): describes its immutable, strictly
  confined embedded OS and update/fleet model.
- [Ubuntu Core documentation](https://documentation.ubuntu.com/core/): details
  system architecture, storage, security, image building and deployment.
- [Debian stable release information](https://www.debian.org/releases/stable/):
  release/architecture baseline; Ozma's custom image/update duties are an
  architectural assessment, not a claim that Debian cannot be made immutable.
