# OzmaOS build families and conformance

## Principle

OzmaOS is the OS-level reference implementation of Ozma, not a single root
filesystem or universal distribution. Multiple build families are expected.
They may use different boot chains, base OSes, kernels, update mechanisms,
service managers, storage layouts, and workload backends. They remain OzmaOS
builds by implementing and declaring the shared contracts applicable to their
profile.

The compatibility anchor is the versioned contract set—mesh identity and
membership, capability/resource model, lease/security semantics, workload
lifecycle, SDK APIs, data/storage contracts, and conformance fixtures—not
identical implementation internals.

Application portability is a separate but equally important axis: core Ozma
libraries and SDKs should have native host implementations on Windows and
macOS, so a portable Ozma app does not require the OzmaOS kernel. OzmaOS adds
system-level composition, isolation and resource enforcement; other host OSes
implement the same app contracts to the extent their native facilities allow.

## Build-family manifest

Every build publishes a machine-readable, signed manifest containing at least:

- family/profile ID, version, supported hardware/architecture/boot chain;
- base OS, kernel, firmware, bootloader, image/update mechanism and recovery
  profile;
- active-Core immutability and verified-update/rollback capability level;
- Core, mesh protocol, SDK schema/API, lease and policy versions;
- supported workload kinds and runtimes (native, OCI, VM/microVM, WASM,
  device-native actions), with per-feature enforcement strength;
- process isolation, resource limits, storage/network/device features, and
  whether each is hard-enforced, best-effort, observed-only, or unsupported;
- storage and log persistence/retention profile, protected update/recovery
  reserve, and data migration compatibility;
- security properties: secure/verified boot state, image signature trust,
  measured boot if available, module signing, secret/key storage and audit mode;
- update channels, support owner/lifecycle window, known limitations and
  capability evidence provenance;
- image digest, SBOM, build provenance, source revisions, signing key identity,
  and conformance suite version/results.

Do not expose sensitive serials, keys, network credentials, or detailed
topology in a public manifest. Public capability claims may be redacted while
stable authorized query handles remain local/SDK-visible.

## Capability and compatibility rules

- Each capability is independently versioned and has explicit status:
  `supported`, `supported_with_limits`, `unsupported`, or `unknown`.
- State the enforcement level and scope; “supports memory limit” must say
  whether it is a hard cap, best-effort supervisor policy, or measurement only.
- Consumers negotiate minimum required and optional API/capability versions.
  Unsupported required features reject placement/start before side effects.
- Unknown enum/field handling follows the versioned schema's safety policy;
  unknown security-critical semantics fail closed.
- Core contract compatibility, SDK compatibility, workload artifact
  compatibility, and data schema compatibility are separate axes.
- Treat artifact digest, signature validity under a pinned public key, signer
  authorization/rotation, measured boot, and boot-slot selection as distinct
  claims. Passing one does not imply the next.
- A build may advertise mesh membership and constrained device APIs without
  advertising arbitrary workload execution or full capable-host Core features.
- Conformance is a per-contract/per-capability result, not one green/red
  `OzmaOS-compatible` badge.

## Conformance suites

1. **Schema and wire conformance:** golden fixtures, version negotiation,
   unknown fields/enums, typed errors, signatures and canonical digests.
2. **Mesh conformance:** identity, enrollment, revocation, reconnect, offline
   behavior, capability provenance, heartbeat uncertainty and lease validation.
3. **Lease conformance:** expiry, fencing, duplicate allocation, clock skew,
   authority outage, stale owner and restart recovery.
4. **Workload lifecycle conformance:** idempotent submit/start/stop/restart,
   readiness, cancellation, crash loops, process-tree ownership and status
   resynchronization.
5. **Storage conformance:** discovery unknowns, nested topology, reservations,
   quota/accounting, lease expiry, device loss, data compatibility and
   destructive-operation authorization.
6. **SDK conformance:** same native API semantics across OS/broker transports,
   least privilege, volume handles, workload ownership, secret/vault scoping,
   provider-neutral errors and capability failure.
7. **Image/recovery conformance:** signature/provenance, boot trial, health
   commit, interrupted update, rollback, recovery path and reserved storage.
8. **Profile-specific hardware suite:** only claims the actual board/device
   functions tested, with hardware revision, kernel, firmware and result evidence.

Run shared contract tests against fake backends on all builds, and run
backend-specific tests for capabilities that can only be verified on that OS or
device. Reports include skipped/unsupported results explicitly; a simulator
pass does not substitute for live hardware qualification.

## Suggested build families

- `core-qemu`: deterministic reference for CI, leases, updates, recovery and
  runtime conformance; virtual devices and explicit simulator labels.
- `core-appliance-*`: minimal embedded image, signed/recoverable Core, limited
  runtime set, board-specific device services and small resource budget.
- `core-edge-*`: appliance Core plus selected OCI/accelerator/storage backends.
- `core-hypervisor-*`: Core hosting other operating systems and containers as
  guests, each with its own soft node ([hypervisor](ozmad.md#hypervisor)).
- `core-desktop-*`: Core plus the optional OzmaOS Desktop
  ([OzmaOS Core and OzmaOS Desktop](ozmad.md#ozmaos-core-and-ozmaos-desktop)): a
  complete interactive PC desktop replacement with normal
  desktop applications, user/session management, display/audio/input,
  accessibility, software installation/update, containers and optional VMs;
  supports separate user-authenticated encrypted vaults.
- `ozma-host-windows-*` / `ozma-host-macos-*`: native host SDK/runtime adapters
  that let portable Ozma apps use mesh, storage, lifecycle, logging and device
  APIs without replacing the host operating system. Their capability manifests
  must distinguish native integration from OzmaOS-level system authority.
- `core-tv-*`: focused TV/media-centre shell, remote-control/input model and
  media pipelines without requiring the full desktop stack.
- `core-dashboard-*`: focused always-on dashboard/home surface, composable with
  device and media workloads rather than a separate application ecosystem.
- `ozma-agent-vendor-*`: constrained integration on a vendor OS; supports only
  capabilities the vendor OS and adapter can actually enforce.
- `core-developer-*`: developer tooling and diagnostic access; not a production
  security profile, and any mutable behavior is clearly labeled. It may offer
  an explicit read/write Core mode for unsupported experiments, clearly
  separated from isolated developer workloads.

Names are examples, not frozen product SKUs. Add a build family only with an
owner, reproducible build/update path, capability manifest, conformance record,
and support/maintenance plan.
