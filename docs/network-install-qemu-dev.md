# QEMU network install development probe

`scripts/qemu-network-install-dev.sh` is a standalone 2N development probe. It
builds signed test UKIs for A and B, constructs a 64 MiB GPT/FAT target image,
and embeds that image in a signed installer UKI. The installer boots over UEFI
HTTP Boot, checks that its virtual target is empty, writes the full image, and
compares the target's SHA-256 to the embedded image. The harness then extracts
and hashes both installed UKIs and boots the disk again with no NIC attached;
the local boot must report generation A with Secure Boot enabled.

The target image is deliberately prepared on the host. This probe exercises
the signed installer boot, empty-target write, byte verification and subsequent
local boot path. It does not qualify a general purpose partitioner or installer
policy. The installed UKIs only emit slot markers; they are not a Core image.

## Run

The probe needs QEMU, `dnsmasq`, `ip`, `sudo -n` for a temporary TAP device,
mtools, dosfstools, systemd UKI tools, the extracted systemd-boot EFI binary,
the local SnakeOil test key/certificate, the HTTP-Boot-enabled EDK2 Secure
Boot OVMF build, and a readable provisional kernel. The default OVMF path is
`/tmp/ozmaos-edk2-httpboot/Build/OvmfX64/RELEASE_GCC5/FV/OVMF_CODE.fd`;
the TLS-enabled OVMF variant rejects plaintext HTTP. Set the kernel and, where
necessary, the OVMF/tool paths:

```sh
OZMA_NETWORK_INSTALL_KERNEL=/path/to/vmlinuz \
OZMA_NETWORK_INSTALL_OVMF_CODE=/path/to/OVMF_CODE.fd \
scripts/qemu-network-install-dev.sh
```

`OZMA_NETWORK_INSTALL_PREPARE_ONLY=1` builds the A/B UKIs, installer UKI and
target image without starting QEMU. The full run writes
`network-install-report.json` and its logs, inputs and images under the
`OZMA_NETWORK_INSTALL_OUT` directory (or a generated `/tmp` directory). Run
`scripts/validate-qemu-network-install-report.py REPORT` to verify the retained
report and artifact hashes.

## Scope and limits

Passing is development-only QEMU evidence with a public test signing key and a
provisional kernel. The installer writes a prebuilt raw image wholesale; it
does not implement production partition selection, preservation/reinstall
policy, anti-rollback, update authority, trial health appraisal or recovery.
Only A is booted after installation; B is verified on disk but not selected.
QEMU does not prove physical firmware support, device compatibility or
power-loss durability.
