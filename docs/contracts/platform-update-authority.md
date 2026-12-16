# Platform Core boot authority contract (candidate)

Status: code scaffold, not a platform implementation or production update
path. `core/ozmad/src/platform_update_authority.rs` defines the API and
contract tests. The production fallback types return `Unavailable`; there is
no filesystem counter, QEMU variable, EFI writer, or software-backed authority
in this module.

## Rollback floor

A platform implementation must persist a rollback index bound to the accepted
generation ID and artifact digest in state that an attacker cannot restore by
replacing ordinary files or an old disk image. `compare_and_advance` must be an
atomic compare-and-advance across processes and power loss. Same-index identity
substitution, stale expected values, and non-increasing updates must fail.
Callers verify the readback and treat any mismatch or unavailable readback as
an unknown outcome. A failed or unavailable floor read blocks boot-metadata
staging.

The ML-DSA `PqcGenerationIntent` and persisted `GenerationEnvelope` now require
a nonzero `rollback_index`, and the canonical generation signature covers it.
The development selector checks the signed index against `read_floor`, but no
qualified platform adapter exists. `GenerationReference` and selector checks
do not establish trustworthy monotonic state or production rollback
resistance. The platform metadata transaction remains unwired into production
boot/update paths.

## Boot metadata transaction

One transaction describes active, optional trial, recovery, and one-shot trial
selection. The backend inspects the current revision, stages against that
revision and the exact protected floor read, then commits atomically. Commit
must recheck the expected floor as part of the platform transaction so a
concurrent floor advance cannot race an older selection into place. A commit
that may have succeeded must report `OutcomeUnknown`; callers inspect and
reconcile exact state and never blindly retry. The API does not advance the
floor. A future update coordinator may advance it only after the separately
trusted trial-appraisal path approves the exact generation.

Floor advancement takes the exact `BootMetadataSnapshot` expected by the
caller. Before attempting an advance, the API checks active, recovery, and any
trial entry against the proposed floor. The protected floor backend must
serialize this check and advance with boot-metadata commits, rechecking the
snapshot revision and complete state inside that serialization boundary. If a
metadata commit wins first, floor advancement sees the changed snapshot and
fails stale; if floor advancement wins first, later metadata commits see the
new floor and reject entries below it. Backends unable to provide this shared
ordering must fail with `Unavailable`; separate floor and metadata operations
without shared serialization are insufficient.

## Evidence boundary

The unit-test fakes are compiled only under `cfg(test)` and test stale-floor
denial, unsafe active/recovery/trial entries, metadata revision races,
compare-and-advance, readback mismatch, uncertain metadata commit
reconciliation, and unavailable production authorities. They verify API
ordering only. No test establishes hardware or firmware protection, EFI
durability, measured boot, health appraisal, power-loss behavior, or production
anti-rollback. The development selector checks through `ProtectedRollbackFloor`
but no qualified adapter is supplied; atomic boot-metadata commit/advance is
not wired into `UpdateTransaction` or production `main`.

## Candidate dual-slot TPM NV protocol (model only)

`core/ozmad/src/tpm_nv_boot_authority.rs` contains a transport-independent
state machine for a future UEFI `OzmaBoot` authority. One TPM NV monotonic
counter is the commit sequence. Counter value `n` selects only NV slot
`n mod 2`. The selected record contains the complete active/trial/recovery
metadata set and the generation rollback floor. To publish an update, the
writer validates the current sequence and expected snapshot, writes the full
next record to the other slot, reads it back and validates it, then increments
the TPM counter. The increment is the commit point. A cut before increment
leaves the old slot selected; after increment the new record is selected. A
lost increment response is resolved by reading the counter and selected slot.
Floor advancement uses the same record and counter, so it cannot race a boot
metadata commit through this API.

This is a host-testable protocol model, not a TPM transport or hardware
claim. NV indices and counter must be provisioned externally; runtime code
must never initialize missing indices. A real implementation must enforce
the complete record size against the TPM's reported slot capacity, serialize
all trusted writers, authenticate NV writes with platform policy, detect TPM
clear/index replacement, and fail closed on unavailable, malformed, or
counter-mismatched state. UEFI `OzmaBoot` must read the selected TPM record
before consulting any fallback source, verify the record and every signed
generation, and ensure active, trial, and recovery entries satisfy the
selected floor. ESP `loader.conf` and `LoaderEntryOneShot` cannot remain an
independent boot-selection authority. NV authorization must prevent an
untrusted OS process from rewriting the current record or lowering the floor;
the monotonic counter alone does not authorize metadata contents. Firmware
integration, TPM policy/provisioning, TPM clear recovery, NV endurance and
capacity, signed trial appraisal, and hardware power-loss evidence remain
open. `swtpm` tests would establish emulator behavior only.
