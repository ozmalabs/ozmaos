# Core Edge development scaffold

The `family-core-edge` declaration now has a distinct, machine-validated
development profile at `core/ozmad/profiles/core-edge-dev.json`. The initial
QEMU slice intentionally reuses the Core appliance base-image builder because
the Edge OCI and hardware providers do not yet exist. Supply any readable
provisional Linux kernel, static musl `ozmad`, and BusyBox helper to
`scripts/qemu-core-edge-dev-smoke.sh`; their content is recorded by the nested
Core appliance evidence bundle.

The family report binds the complete nested appliance report and all of its
artifacts, then adds the edge profile, capability declaration, and deterministic
declaration provenance. A relocation check passed for the retained run:

`/tmp/ozmaos-core-edge-dev-final-repaired-2026-12-10/core-edge-image-report.json`

SHA-256:
`fee5f0a5ce25c5122e3cb081c921e5af25b42ef9ee7a05e8031f4fff2d756fcf`.
QEMU booted the generic Core base with provisional Linux 6.8.0-155, static musl
Core, and BusyBox under QEMU 8.2.2. This proves only the reused base-image
startup path. The outer report states
`scope=core-appliance-base-only`, `edge_runtime_conformance=false`,
`device_backend_conformance=false`, and `qualification=none`.

OCI workload execution is explicitly unsupported in this profile. Accelerator
and edge storage support remain unknown. No board, peripheral, production
kernel/image, Secure Boot policy, update/recovery path, or hardware
qualification is inferred from the QEMU run. The family matrix retains
runtime-conformance and profile-hardware-conformance as required future
evidence.

The `Rust Core` workflow runs this same wrapper with its provisional kernel,
static Core, and BusyBox inputs and uploads the closed report bundle. Hosted run
`48707610986` reached the Core checks but failed before the Edge QEMU step:
the checked-in declaration provenance still contained an older family-matrix
digest. The declaration report has been regenerated from the current profile,
capability manifest, and matrix. The retained report above remains local QEMU
evidence; hosted Edge execution is pending.
