# Development initramfs SPDX inventory

`scripts/build-qemu-dev-initramfs.sh` now emits
`ozmaos-dev-initramfs.spdx.json` beside `provenance.json`. The renderer builds
an SPDX 2.3 JSON inventory from the existing manifest. It records observed
SHA-256 hashes for the externally selected provisional kernel, `ozmad`,
BusyBox, the uncompressed and gzip initramfs archives, the provenance file,
and each host build tool recorded by the manifest. It does not infer package
versions when none were observed.

Before assembly, the builder checks the ELF class, byte order, and machine ID
of static `ozmad` and BusyBox against the `architecture` in the QEMU development
profile. This catches a mismatched executable architecture before creating an
archive that could only fail when booted. It validates these two inputs for
this profile; it does not qualify the provisional kernel or image.

Before writing the SPDX document, the renderer reopens every input and tool
path and checks its bytes against the recorded digest. It checks both archive
outputs and sizes against the provenance manifest. Input paths are omitted from
the SBOM; component names, observed versions where available, and hashes
remain. Set `SOURCE_DATE_EPOCH` to select the normalized SPDX creation
date; the default is the Unix epoch. The document annotation identifies this
as a reproducibility value rather than a wall-clock creation claim.

Focused renderer tests cover deterministic output, provisional-kernel
classification, invalid digest rejection, and detection of changed referenced
bytes. The QEMU boot smoke report continues to bind to `provenance.json`; the
SPDX inventory is a companion artifact. Neither file is signed or attested.
This is a development input inventory, not a complete dependency SBOM,
production supply-chain statement, trusted boot claim, or image qualification.
