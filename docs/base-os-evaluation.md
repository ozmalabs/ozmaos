# OzmaOS base operating system evaluation

## Recommendation

For one appliance-image prototype, evaluate **Fedora IoT with
rpm-ostree/OSTree** first. It is the best initial engineering fit among the
shortlisted options: an image-based Linux system with atomic updates/rollback,
a conventional Linux userspace, support paths for Raspberry Pi 3/4/Zero 2W and
amd64/arm64 IoT images, and a straightforward path to Rust services plus
optional OCI and VM tooling.

This recommendation addresses a Linux OzmaOS build only. Ozma applications
must remain portable through shared SDK libraries and native host adapters on
Windows and macOS; they should not require the OzmaOS kernel or image to run.
The OS build supplies richer local integration and enforcement where present.

This is deliberately a profile-specific prototype recommendation, not a
settled production base for all OzmaOS builds. Different qualified build
families may choose different OS bases and update mechanisms while implementing
the same applicable Core, SDK and mesh contracts. Before selecting Fedora IoT
for a release, validate the exact supported board,
kernel configuration and update maintenance policy—including whether and how
the Ozma QUIC module can be built, signed, updated and rolled back. A general
Linux base is not evidence of availability of `CONFIG_IP_QUIC` or any other
specific kernel feature.

For capable production builds, the base-OS choice is subordinate to the Core
invariant: the active Core is
immutable, with a verified inactive image/deployment staged for update and a
known-good fallback. If the selected distribution's native update mechanism
cannot provide the required boot-trial, health confirmation, rollback, and
recovery behavior on the target board, OzmaOS must add and qualify that layer
or choose another base. Merely calling an image-based distro “atomic” does not
prove the complete OzmaOS Core update contract.

Keep the app-facing SDK, workload declaration, capability graph, lease model,
storage contract, and lifecycle API independent of rpm-ostree, systemd,
containers, or any single distro. Base OS and runtime are replaceable adapters.

## Shortlist

| Candidate | Strengths for OzmaOS | Risks / open questions | Best fit |
|---|---|---|---|
| **Fedora IoT + rpm-ostree** | Image-based OS; atomic staged upgrades and rollback; conventional Linux userspace; Fedora documents IoT Raspberry Pi support and arm64/amd64 OSTree refs; systemd, cgroups, SELinux, OCI ecosystem. Familiar path for Rust, device services, and optional container/VM backends. | Release cadence and lifecycle must be pinned per product; board support is not uniform across every Pi/vendor device; kernel config/module signing and downstream patch maintenance are Ozma responsibilities; layered packages can weaken image reproducibility if overused. | First general-purpose appliance/edge prototype; potential common Linux base for embedded profiles. |
| **Ubuntu Core** | Immutable, strictly confined and transaction-oriented; signed component/update model, recovery/rollback and fleet-oriented lifecycle; good fit for tightly controlled appliance SKUs and certified hardware. | Snap-centric packaging and service model may constrain or reshape the desired SDK/runtime model; hardware-specific gadget/kernel support and Canonical certification/support economics need evaluation; VM/desktop/general PC flexibility is not the target. Custom kernel/module integration must be proven per gadget. | Locked-down speaker/TV/appliance product where supported hardware and snap model are acceptable. |
| **Debian stable + Ozma-managed image system** | Broad hardware/package availability, familiar development/desktop ecosystem, flexible Rust/OCI/VM support, strong fit for reference and PC installations. | Debian itself does not provide OzmaOS's desired fleet image/update contract as one integrated immutable device platform; Ozma would own image composition, signing, rollback, recovery, CVE response, lifecycle and board qualification. Avoid silently treating apt package updates as transactional appliance updates. | Development/reference, PC/desktop, or custom base only if Ozma commits to owning the image/update stack. |

Other systems (Yocto, Buildroot, NixOS, Alpine, openSUSE MicroOS/bootc-based
systems) may be revisited for specific product constraints. Avoid expanding the
initial matrix before one target board and its support owner are selected.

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
- workable Rust toolchain/artifact delivery and local service supervision;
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

- **Embedded appliance image:** start with one Fedora IoT prototype; compare Ubuntu
  Core on the same supported hardware if strict confinement and managed snaps
  are attractive. Minimize writable root and keep app/user data on separately
  characterized persistent storage.
- **Edge compute:** reuse the signed appliance base when board support fits;
  add an OCI backend only to qualified profiles. VMs are optional and generally
  PC-class/large-edge only.
- **PC/TV hub:** a Fedora or Debian-family build may be more practical
  for desktop, media, GPU and VM compatibility. This is a full desktop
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
3. Whether snap packaging/confinement is acceptable for any production profile.
4. Which desktop build family best balances full PC replacement, hardware
   support, user-session management, native SDK distribution, and immutable
   recovery; it may use a different base from appliance images.
5. Whether Ozma owns the boot/update stack end-to-end or integrates a vendor
   update system.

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
