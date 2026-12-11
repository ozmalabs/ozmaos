# Provisional kernel-enabled image run

The Secure Boot UKI runner can include an arbitrary kernel module and helper
payload for transitive development gates. Set `OZMA_QEMU_KERNEL` to a readable
kernel, `OZMA_QEMU_KERNEL_MODULE` to a readable module file, and
`OZMA_QEMU_KERNEL_HELPER` to a readable helper executable, then run:

```sh
scripts/qemu-secureboot-slots-dev.sh
```

For example, a local development run may use a distro kernel, any module file,
and `/usr/bin/busybox` as the helper. The runner puts the module and helper in
the initrd covered by the signed UKI and checks their presence in each A, B,
and recovery guest boot. After both wrong-signer and tampered UKIs are
rejected, it writes `kernel-enabled-image-manifest.json` in
`OZMA_SECUREBOOT_OUT` (or its temporary output directory). The closed manifest
hashes the three input artifacts, the runner, all five UKIs, and all five guest
logs. It is validated before and after writing; the input artifacts are copied
under the output directory for later verification.

The manifest validator is exercised with:

```sh
python3 -m unittest discover -s scripts -p 'test_kernel_payload_manifest.py'
```

This is a provisional image and packaging gate only. The payload module is not
loaded; ABI compatibility, module signer policy, production signing, and
kernel transport are not qualified. This run does not satisfy exact source and
build provenance requirements in 0B or the forced-kernel session in 2B.

The hosted Core workflow also runs a separate module-loader probe. It builds a
harmless unsigned module against the highest installed `/boot/vmlinuz-*` kernel
that has its exact matching headers, and against the highest installed
different kernel-flavor headers (the workflow installs generic and AWS header
metapackages). The negative header tree must expose a different kernel release
and `module_layout` CRC. QEMU must load and
unload the matching module and reject the negative module for that CRC
mismatch. The probe uses QEMU's `max` CPU profile to match the Core development
boot and records that profile and invocation in the closed report. The report
also records both header releases and `Module.symvers` digests, module hashes,
the booted kernel, and QEMU evidence. This probes one
loader compatibility check only; its provisional kernel and unsigned test
modules do not qualify general ABI compatibility, module-signature policy,
QUIC/UAPI, transport, or production trust. The GitHub Actions artifact is
`ozmaos-2k-module-loader-development-evidence`.

The workflow now runs that probe before Secure Boot image packaging and places
the exact `matching.ko` bytes from the probe into the signed A/B/recovery UKIs.
A link report compares the kernel and module SHA-256 values across both closed
reports and embeds the module-build provenance. This joins the tested build
tuple to the packaged payload. The probe still loads the unsigned module only
in its separate direct-QEMU boot; the Secure Boot image guests check that the
same module bytes are present and do not load them. Module signer policy,
general ABI compatibility, transport, and production qualification remain
open.

The link report's closed schema, source artifact revalidation, and exact
kernel/module digest comparison have focused regression tests. Run them with:

```sh
python3 -m unittest discover -s scripts -p 'test_kernel_image_module_link_report.py'
```

`scripts/check.sh` and the hosted Core workflow run this bounded report test;
CI runs it before the 2K QEMU module-loader and signed-image jobs. The tests
validate the reporting boundary; they do not replace those guest runs or
strengthen their qualification level.

## Runtime-tested provisional QUIC module in signed UKIs

On 2026-12-12, a retained provisional kernel QUIC candidate report was linked
to a new OVMF Secure Boot A/B/recovery image run. The candidate report recorded
the unsigned experimental module loading in a separate direct-QEMU guest and
passing its PSK loopback stream/datagram suite. The image run then packaged
those exact kernel and `quic.ko` bytes with BusyBox into the signed development
UKIs. A, B, and recovery booted with Secure Boot enabled, reported the QUIC
module payload present, and ran Core reconciliation; wrong-signer and tampered
images were rejected before guest startup.

The self-contained link report and child artifacts are at
`/tmp/ozmaos-0b-quic-uki-payload-2026-12-12-rerun/kernel-quic-uki-link-report.json`
(SHA-256 `e2fda14422bc52e5883e6d02a5e84f053990d96407d8e886282c3f3dcfba9077`).
The report links kernel SHA-256
`3d8ba4b1c3db27ba6cc078e00c9e05884cc1133f6ddead9908b9c2b8dd75d580` and QUIC
module SHA-256
`ac16793fd8593ff30c7e354db48af0b7bfb99d93bdf4748d85309c978da5f043` across
the runtime probe and signed UKI manifest. Run
`python3 scripts/kernel_quic_image_link_report.py --validate IMAGE_DIR` to
revalidate the closed bundle. CI now repeats this sequence with runner-provided
provisional kernel inputs and uploads the linked bundle.

This joins one experimental module build/load/runtime result to its signed
image payload. The module is not loaded inside Secure Boot guests; those guests
check payload presence. The peer is a same-guest PSK fixture, the bundled image
helper is BusyBox rather than the candidate `libquic`, and no production
provenance, signer policy, peer trust, QUIC qualification, or hardware result
is established. `qualification=none`.

The candidate-to-UKI report has focused tests for CLI validation, source-report
closure, exact module linkage, and artifact mutation rejection:

```sh
python3 -m unittest discover -s scripts -p 'test_kernel_quic_image_link_report.py'
```

Both `scripts/check.sh` and the hosted workflow run this test. The QEMU workflow
also exercises the candidate module before packaging its exact kernel and
module bytes in the signed UKIs.
