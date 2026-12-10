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
