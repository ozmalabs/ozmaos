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
