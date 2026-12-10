# Provisional 0B kernel-input bundle

`scripts/kernel_input_bundle.py` copies the kernel, matching development test
module, helper, module source, module build-provenance record, and the source
probe report into a closed local evidence directory. Its manifest binds every
copied file by relative path, byte count, and SHA-256. It records observed
kernel/module identifiers from the retained module-loader report and rejects
input bytes that do not match that report.

Production provenance and trust fields are explicit `unresolved` entries:
kernel source URL/commit, config, toolchain, module source commit and UAPI,
helper source commit, module signer policy, trust profile, update owner, and
update cadence. The closed schema requires every qualification flag, including
`ref_0b_passed`, to remain false. A complete manifest therefore records a
provisional input set; it does not claim that the production kernel tuple is
known, that kernel QUIC works, or that 0B passed.

## Retained development bundle

The 2026-12-10 bundle uses the already-retained QEMU module-loader inputs for
Linux `6.8.0-155-generic`, a harmless matching unsigned test module, and
BusyBox as helper. It reuses the existing module probe and does not build a
kernel, boot QEMU, or imply QUIC/UAPI compatibility. The source probe's own
qualification remains `none`.

- Manifest: `/tmp/ozmaos-0b-provisional-input-bundle-2026-12-10-rerun/kernel-input-bundle.json`
- Bundle SHA-256: `4da05ec145a64a153a0a77088b3a1644141eb0745f1f2e30e19717a5ae291e0d`
- Validate with `python3 scripts/kernel_input_bundle.py validate MANIFEST`

To create another bundle, supply a kernel, module, helper, module source,
module build-provenance JSON, and a retained module-probe report to:

```sh
python3 scripts/kernel_input_bundle.py create \
  --output /tmp/ozmaos-0b-input-bundle \
  --kernel /path/to/vmlinuz \
  --module /path/to/matching.ko \
  --helper /path/to/helper \
  --module-source /path/to/module.c \
  --module-build-provenance /path/to/module-build-provenance.json \
  --probe-report /path/to/kernel-module-probe-report.json
```

The output directory must be empty. The copied bundle generator is included in
the manifest so the retained record binds the code that produced it. This
provisional intake does not replace the missing owner-provided linux-next
source/UAPI/helper tuple or a reviewed enforcing trust profile.
