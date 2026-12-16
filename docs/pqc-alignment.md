# Ozmad post-quantum cryptography alignment

This is a development plan and inventory, not a production qualification.
OzmaOS is undeployed, so new runtime paths have no backward-compatibility
requirement. They must select a versioned algorithm explicitly and fail closed
when it is absent or unsupported. Existing Ed25519 codecs and vectors are
historical implementation evidence, not a reason to add a fallback reader.

## Current increment

Core generation descriptors use ML-DSA-65 v2, using AWS-LC-RS and the FIPS
204 parameter set. The signed statement binds the generation domain, profile
ID, suite byte, public-key-derived signer key ID, generation ID, and SHA-256
artifact digest. It now also binds a required, nonzero `rollback_index`; the
existing generation vector remains preserved as historical v2 evidence for
the prior unsigned-index contract and is rejected as a runtime envelope.
Public keys are 1,952 bytes and signatures are 3,309 bytes.

The undeployed Core-generation and A/B update runtime is ML-DSA-65 only.
`GenerationTrustKey` accepts only tagged `ml-dsa-65-v1` envelopes;
`CoreGenerationTrustPolicy` rejects the old `ed25519-v1` selector; journal
reopen rejects persisted v1 generation descriptors; and ML-DSA is required for
trial-outcome verification under its separate key and `core-trial-outcome-`
key ID. Ed25519 v1 descriptor and outcome codecs/signers remain only to
construct historical rejection fixtures. They are not accepted by runtime
verification. The old Ed25519 staging API and untagged descriptor type have
been removed; callers must use the signed-envelope API with ML-DSA trust.

Focused tests pass for root-policy load/rejection, ML-DSA journal initialize,
trial, approval/reopen, distinct generation and trial-outcome trust, rejection
of v1 journal descriptors and outcomes, and ML-DSA slot staging. Prior QEMU
selector and joined 3B runs exercised ML-DSA-65 signatures but predate the
signed rollback index and are retained as historical evidence. The selector
helper now fails closed because its QEMU image has no platform floor adapter.
The bootcount runner also requires `OZMA_BOOTCOUNT_GENERATION_ALGORITHM` and
accepts only `ml-dsa-65-v1`. Earlier hosted Ed25519 QEMU reports remain
historical evidence; they do not define an accepted profile for the new
runtime.

The startup generation-intent hook independently requires
`OZMA_CORE_GENERATION_ALGORITHM=ml-dsa-65-v1` and the pinned ML-DSA key. It
verifies an explicitly supplied intent only and does not control normal boot
selection. The `sign-core-generation` development CLI rejects its former
Ed25519 commands and provides ML-DSA sign/verify commands only.

A root-owned `CoreGenerationTrustPolicy` validates the trusted parent,
regular-file type, owner-only mode, single link, size bound, ML-DSA key length,
and `core-gen-<sha256(public-key)>` ID. Update journal initialization/reopen
can load that policy while requiring a separately configured trial-outcome
trust key. This is a policy/API contract and a QEMU development integration;
no production update orchestrator provisions or rotates trust, enforces an
anti-rollback floor or publishes boot metadata. The development selector now
requires a `ProtectedRollbackFloor` read and checks signed active/trial/
recovery indexes, rejecting below-floor and equal-index identity mismatches.
Read failure blocks loader and one-shot writes. The read and ESP write are not
one atomic platform transaction, and no qualified platform adapter is wired;
production boot selection and rollback enforcement remain open.

Portable-app publisher envelopes now have a separate ML-DSA-65 v3 signing
domain and profile (`OZMAOS-PORTABLE-APP-MANIFEST`,
`portable-app-manifest-v3`) with explicit algorithm, key ID, signer fingerprint,
manifest version, executable digest, and canonical manifest bytes in the
signed message. Runtime trust is selected by the root-owned catalog's
`signer_algorithm`; it does not inherit generation or trial-outcome trust.
The unpublished runtime catalog now accepts ML-DSA-65 v3 only; Ed25519 v1/v2
are rejected and the development signer exposes only the ML-DSA commands.
Regression vectors cover wrong key, downgrade, tampering, catalog algorithm
selection, and durable replay rejection after journal reopen. A focused
ML-DSA regression also reopens the journal under the same trust key, accepts a
fresh host challenge with the unchanged signed envelope, and rejects replay
of that challenge. This is model-level publisher challenge replay evidence.
The development signing CLI does not provide production key custody or
publisher enrollment. The portable-app publisher vector is byte-identical to
the SDK A6 candidate's vector at `92d81b1` (SHA-256
`3d98fc78628fb58bd07d1eb769ceb0c184432b444f0ee2e73dc233ed39f39ca7`), proving
the exact candidate signed bytes across the two consumers. This confirms the
registered `portable-app-publisher` prefix/profile; the SDK
`portable_app_a6_vector` test passes 1/1. The SDK branch is not a promoted pin,
and this does not transfer controller-capability trust to the app catalog.

The root-owned app-catalog QEMU smoke also passed on `b042cc3` using a
provisional Linux 6.8 kernel and static BusyBox. The guest validated the
ML-DSA v3 catalog and launched the configured app; the retained report records
`qualification=none`. Report SHA-256
`2f80eb3ab21be1c2b8acc55f9e35ade7c18c82b006fdf8e51df34e096d139d78`, guest
log SHA-256
`e7331b5e43351323eccf23013fcb38df9cf6eaa91d2adbefc75b120e2212ba75`.
Evidence is in
[`docs/evidence/portable-app-ml-dsa-catalog-2026-12-16`](evidence/portable-app-ml-dsa-catalog-2026-12-16).
This verifies catalog consumption and autostart in the development guest; it
does not qualify production publisher custody, enrollment, or runtime policy.

The separate A6 component-release/distribution domain has no OzmaOS signer,
envelope parser, distribution verifier, or runtime trust callsite in this
revision. It remains a controller-owned domain; portable-app publisher trust
is not reused for it.

OzmaFS also has opt-in `new_pqc_required` constructors for its remote
object-origin and HTTP-item transports. They preserve platform certificate
verification and configure rustls with only X25519MLKEM768 plus TLS 1.3 cipher
suites. Local handshake tests accept a hybrid peer and reject classical-only
and TLS 1.2-only peers. Existing constructors retain their prior TLS defaults;
the PQC profile is not selected by runtime policy yet.

The Core-generation and A/B update development path now rejects Ed25519, but
this does not establish production PQC qualification. Production trust
provisioning, key custody and rotation, anti-rollback, durable boot metadata,
platform boot selection, and trusted health appraisal remain undefined.
Enrollment, membership, revocation, status, node identity, and peer-wire
formats are separate trust work and are intentionally unchanged here.

## Alignment guidance

Use ML-DSA-65 for new long-lived release, boot, update, and publisher
authorities. Carry the algorithm and key ID in the signed envelope and in the
trust record; do not infer an algorithm from key or signature length. Because
the product is undeployed, do not carry Ed25519 forward for runtime
compatibility; retain old vectors only to explain or test historical code until
their readers are removed. Do not change SHA-256 content identifiers as part
of this signature migration.

The HTTPS profile uses ureq's `unversioned_rustls_crypto_provider` hook, which
ureq documents as unstable across semver-compatible upgrades. The current lock
pins ureq 3.6.0; dependency updates must rerun the profile construction and
handshake tests. The opt-in constructors do not change existing consumers.

Ozmad also uses `ureq` with rustls for HTTPS OzmaFS remote origins and HTTP
items. Keep certificate verification and endpoint identity checks as separate
authentication controls when enabling the opt-in hybrid profile.

## Remaining increments

1. Carry ML-DSA algorithm-tagged trust into production boot selection and slot
   staging. The 3A development selector now exercises both explicit profiles,
   but the optional startup intent hook and development QEMU path do not change
   production boot selection.
2. Wire the v2 trial-outcome signer into runtime/QEMU trust configuration and
   reject older outcome formats in new runtime paths.
3. Reconcile the portable-app v3 vectors with controller A6 and add shared
   positive/negative fixtures without transferring trust between domains. The
   OzmaOS fresh-challenge-after-reopen publisher vector passes; controller
   request-ID receipt replay and cross-domain signer/verifier interoperability
   remain separate and open.
   Migrate release/catalog publisher envelopes separately, preserving signer
   identity and authorization without a legacy verification fallback.
4. Review enrollment, membership, revocation, and status contracts separately
   before changing their signature formats.
5. Select the opt-in hybrid HTTPS profile through reviewed runtime policy and
   retain production-appropriate HTTPS compatibility evidence.

Each increment must identify its accepted algorithm policy and fail-closed
behavior.
Do not describe the whole OS as PQC-aligned until runtime trust paths, fixtures,
interoperability vectors, and the required release/update profiles enforce the
new policy.

## Protected rollback platform gate

`platform_update_authority.rs` defines a production contract, not a platform
adapter. `ProtectedRollbackFloor::compare_and_advance` must serialize with
`BootMetadataTransactions` across process restart and power loss, and must
reconcile unknown outcomes by readback. The current selector's protected-floor
read plus ESP `loader.conf` / UEFI `LoaderEntryOneShot` writes are separate
operations. A TPM NV counter alone cannot satisfy the trait: a crash between
metadata publication and counter advance can leave a selectable below-floor
entry, while reversing the order can leave no selectable generation.

Environment audit (2026-12-17): QEMU and `swtpm` 0.7.3 are available, as are
TPM2 runtime shared libraries and `/dev/tpm0`/`/dev/tpmrm0`. The TPM device
nodes are not accessible to the current user; TSS2 development headers,
pkg-config metadata and `tpm2-tools` are absent. No QEMU workflow currently
attaches a TPM. Emulator-backed tests could validate command handling and
transaction recovery, but cannot establish protected anti-rollback or hardware
qualification.

**Implementation prerequisite:** select and document an early boot policy
selector that reads the protected TPM state before it chooses or executes any
UKI. Define the TPM hierarchy/NV index attributes and provisioning/ownership,
how the signed generation identity is bound to the protected state, and a
crash-consistent transaction/recovery protocol spanning protected state and
boot metadata. systemd-boot's existing one-shot selection is not itself a
protected transaction. Until that contract and hardware-access runner exist,
keep the unavailable adapter fail-closed; do not count an ESP file, UEFI
variable, environment setting, or swtpm counter as a production floor.
