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

The initial family build matrix lives in
[`build-families/matrix.json`](build-families/matrix.json). It records a
target profile, input classes, and required evidence for each named family.
[`../scripts/validate-build-family-matrix.py`](../scripts/validate-build-family-matrix.py)
checks that declarations are complete and correspond to ledger entries. This
matrix is planning/build scaffolding only: it does not record a passed build,
sign a manifest, or grant qualification. Provisional QEMU kernel and image
inputs remain valid for transitive development; qualification still requires
the evidence listed by each family.

Capability manifests may set evidence to `none` when a capability has only a
design declaration and no execution result. This prevents planning artifacts
from being mislabeled as model-tested; `qualification` remains `none` for all
development manifests.

The `family-core-appliance` row has a machine-checked development profile at
`core/ozmad/profiles/core-appliance-dev.json`. Its board, kernel, and image
inputs may remain unspecified while profile and capability contracts develop.
The generic development image path now has a family-scoped QEMU build/boot
slice:
[`qemu-core-appliance-dev-smoke.sh`](../scripts/qemu-core-appliance-dev-smoke.sh)
uses the reproducible initramfs builder and retains a closed report over the
staged inputs, profile declarations, image, tools, guest log, and readiness
markers. The local run at
`/tmp/ozmaos-core-appliance-dev-2026-12-10/core-appliance-image-report.json`
passed with report SHA-256
`ea55cb4b623c584a575e4352dbc2cb0e30eaff9cdd34d08ec79411adcaf85aed`; its
relative artifact closure also validates after relocation. This is generic
development-image guest evidence, not an appliance artifact or hardware result.
The paired capability manifest keeps hardware, kernel/image, and secure
boot/recovery support `unknown`. Signed update, recovery, production trust, and
physical-board qualification remain open.

The `family-core-edge` row now has its own development profile and QEMU wrapper
in [`core-edge-development-scaffold.md`](core-edge-development-scaffold.md).
It reuses the appliance base boot while keeping OCI execution unsupported and
accelerator/storage backends unknown. This is a base-image scaffold only; the
matrix's runtime and hardware evidence gates remain open.

The `family-core-hypervisor` probe boots a generic Linux guest under external
QEMU and exercises QMP pause/resume/quit with a reopened process lifecycle
journal. Its closed report binds the named profile and family matrix. It does
not run QEMU through `ozmad`, provision a soft node, enforce guest resources, or
manage passthrough leases; the full Hypervisor family gates remain open. The
Rust Core workflow runs and uploads this probe, but hosted execution evidence is
pending.

The `family-core-desktop` scaffold defines a user-session ownership and
session-scoped device-policy boundary in
[`core-desktop-dev-scaffold.md`](core-desktop-dev-scaffold.md). Its capability
manifest uses `evidence=none` for design-only declarations. No compositor,
login authority, accessibility stack, desktop image, or update path is
implemented.

The `family-core-tv` scaffold in
[`build-families/core-tv-development-profile.md`](build-families/core-tv-development-profile.md)
defines provisional remote-input meanings and observed media-session state.
It does not implement a shell, input adapter, playback provider, or hardware
path.

The `family-vendor-agent` now has an initial adapter boundary and a conservative
development capability profile in
[`vendor-os-agent-adapter.md`](vendor-os-agent-adapter.md). It leaves host
identity and health unknown, and workload, storage, device, and secret control
unsupported until a vendor OS and enforcing APIs are selected. This is planning
scaffolding only; there is no native build, implementation, or host conformance
evidence.

Every family entry now pins the local C ABI at version 1.10 with
`development` maturity and the upstream OzmaFS profile at version 1, labeled
`draft` and pinned to SDK revision `292e4c2`. The validator reads the C ABI
version from the public header and checks both declaration labels and the
upstream revision. The family SDK build runner cross-compiles the shared SDK
crate for Windows GNU/MSVC and Apple Silicon, and checks the Core package for
x86_64 musl. Its closed report maps concrete builds to families and records
gaps: Core does not depend on the host SDK crate, the pinned OzmaFS draft has
no local executable artifact, and hypervisor, desktop, TV, dashboard, and
vendor-agent families have no build mapping. These are development compile checks, not
family SDK conformance or qualification. See
[`scripts/run-family-sdk-conformance.py`](../scripts/run-family-sdk-conformance.py)
and its retained local report in the work ledger.

Every build publishes a machine-readable, signed manifest containing at least:

- family/profile ID, version, supported hardware/architecture/boot chain;
- supported boot sources (local signed slot, UEFI HTTP/HTTPS, network install),
  the exact firmware/CA/URL policy, and whether local storage is required;
- state stores (local disk, TPM/NVRAM, remote block/file/object, ephemeral),
  what each makes durable, and the resulting persistence/anti-rollback claims;
- offline boot and recovery behavior, including the local fallback or the
  explicit no-boot outcome when the network source is unavailable;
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

The `sdk/c-abi/contracts/wire-vectors-v1.json` fixture now covers same-major
ABI negotiation plus one `settings_get` request with its canonical digest
input, SHA-256 request ID, exact ordered envelope, and success/denied responses.
Rust protocol tests serialize and parse the fixture; the C smoke checks exact
request and response bytes and ABI cases through a checked header projection.
`scripts/validate-sdk-wire-vectors.py` verifies the JSON semantics and keeps
that C projection synchronized. This is one golden case, not broad schema,
signature, authorization, or cross-language binding conformance.

Run `scripts/run-schema-wire-conformance.py` to execute the shared fault and
wire validators, the C ABI Rust test suite, and Linux C/C++ client smoke against
the local Unix fake broker. `--report PATH` writes a JSON record of commands,
tool versions, outcomes, and known limits. The root `scripts/check.sh` uses this
runner. It establishes development conformance for the checked-in vectors and
these local consumers; it does not execute native Windows/macOS providers or
qualify production authorization and transport security.

Run shared contract tests against fake backends on all builds, and run
backend-specific tests for capabilities that can only be verified on that OS or
device. Reports include skipped/unsupported results explicitly; a simulator
pass does not substitute for live hardware qualification.

The current workload suite has a reusable Rust unit harness for repeated
running and stopped apply requests plus observed-state convergence. It runs
against a deterministic fake adapter and the native-process adapter under its
test-only uncontained launch fixture. Native-specific tests separately exercise
process-group ownership, stop, restart uncertainty, and refusal to replace a
lost owner. The unavailable adapter and reconciliation tests cover denial
before side effects, while admission-coordinator tests keep reservations held
until the matching stopped revision is observed. This does not cover OCI, VM,
WASM, production cgroup qualification, continuous reconciliation, or
cross-platform lifecycle conformance.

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
  [`apps/core-dashboard-cli`](../apps/core-dashboard-cli/README.md) is an initial
  non-graphical development client over the existing status-read and private
  settings operations. Its fake-broker fixture checks the current wire calls;
  it does not satisfy dashboard runtime, authority, joined-reference, or
  profile-hardware evidence. The initial CLI was also signed and autostarted in
  the existing provisional runtime-app QEMU smoke; the retained report is
  `/tmp/ozmaos-dashboard-cli-qemu-2026-12-10/runtime-app-broker-e2e-report.json`
  (SHA-256 `40fd3deb90449cf86220653d85c6988d9594e87f7589be20f3f2dc4a91c92bb1`).
  This guest-tested status/settings read path is development-only and leaves
  qualification at `none`.
- `ozma-agent-vendor-*`: constrained integration on a vendor OS; supports only
  capabilities the vendor OS and adapter can actually enforce.
- `core-developer-*`: developer tooling and diagnostic access; not a production
  security profile, and any mutable behavior is clearly labeled. It may offer
  an explicit read/write Core mode for unsupported experiments, clearly
  separated from isolated developer workloads.

Names are examples, not frozen product SKUs. Add a build family only with an
owner, reproducible build/update path, capability manifest, conformance record,
and support/maintenance plan.
