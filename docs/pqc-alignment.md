# Ozmad post-quantum cryptography alignment

This is a development plan and inventory, not a production qualification.
OzmaOS is undeployed, so new runtime paths have no backward-compatibility
requirement. They must select a versioned algorithm explicitly and fail closed
when it is absent or unsupported. Existing Ed25519 codecs and vectors are
historical implementation evidence, not a reason to add a fallback reader.

## Current increment

Core generation descriptors now have an ML-DSA-65 v2 format, using AWS-LC-RS
and the FIPS 204 parameter set. It binds the generation domain, profile ID,
suite byte, public-key-derived signer key ID, generation ID, and SHA-256
artifact digest. Public keys are 1,952 bytes and signatures are 3,309 bytes.
The Ed25519 v1 descriptor remains supported.

The optional Ozmad startup generation-intent hook now requires
`OZMA_CORE_GENERATION_ALGORITHM=ml-dsa-65-v1` and uses
`OZMA_CORE_GENERATION_PUBLIC_KEY` for the pinned ML-DSA key. Missing selectors,
Ed25519, and unknown profiles fail before the intent is read. The hook verifies
an explicitly supplied intent; it does not control normal boot selection.
The Ed25519 v1 descriptor codec remains in the generation model for retained
historical fixtures, but this startup invocation path no longer accepts it.

The update journal can persist and reverify either generation format when
opened with an explicit `GenerationTrustKey`. New `UpdateTrust` APIs separate
the generation artifact signer from the trial-outcome signer. Existing APIs
continue to select Ed25519 for both. The focused journal test exercises an
ML-DSA-signed active, recovery, candidate, and health outcome through reopen
and approval. Version 2 outcome signatures have a separate domain/profile and
`core-trial-outcome-` key ID; v1 outcomes omit the added algorithm/key-ID fields
and retain their serialized shape. The new trust type can explicitly permit
Ed25519, ML-DSA-65, or both during migration.
The host-side slot stager also has an explicit envelope API and a test carries
an ML-DSA candidate through copy verification into A/B trial selection. The
`stage_generation` compatibility helper is Ed25519-only; there are no
non-test slot-staging callers in this checkout.

`generation_trust_policy::CoreGenerationTrustPolicy` now provides a production-
usable parser for a root-owned `/etc/ozma/core-generation-trust.json` trust
record. Format 1 requires `algorithm`, `key_id`, and `public_key_hex`; the
algorithm is exactly `ed25519-v1` or `ml-dsa-65-v1`. The loader checks the
trusted parent, regular-file type, owner-only mode, single link, size bound,
key encoding/length, and `core-gen-<sha256(public-key)>` ID before returning a
typed `GenerationTrustKey`. It is an API and trust-record contract only: no
production call site loads it or calls `stage_signed_generation_envelope`.
`UpdateTransaction::initialize_with_root_generation_policy` and
`open_with_root_generation_policy` now load this policy before validating the
active, recovery, and trial envelopes in the durable A/B journal. Both helpers
require a separately typed `TrialOutcomeTrustKey`; generation trust does not
authorize health outcomes. The ML-DSA journal/reopen test now exercises these
helpers through trial outcome verification. No product update orchestrator
calls them yet. Production integration still needs a trusted provisioning and
rotation path, anti-rollback state, a root-owned trial-outcome policy, locked
update orchestration with durable boot metadata publication, and platform
boot selection/appraisal. The journal and slot stager alone cannot provide
those guarantees.

The joined 3B QEMU fallback path now has a root-owned `signature_algorithm`
selector for its development update journal. Its ML-DSA profile signs the
active, recovery, and trial generation descriptors with one deterministic test
key and signs the v2 trial outcome with a separate deterministic test key. The
Supervisor reopens under both explicit trust records, and its report validator
requires the ML-DSA algorithm and `core-trial-outcome-` key ID. The joined app
receives its expected outcome algorithm from the root-owned signed app catalog
and verifies the outcome with a separate pinned test key; it rejects algorithm
mismatch before issuing the synthetic boot claim. The guest run passed on a
provisional kernel and remains a synthetic health rejection, not production
health authority. The bootcount QEMU runner requires an explicit
`OZMA_BOOTCOUNT_GENERATION_ALGORITHM`; it no longer silently selects Ed25519.
Its Ed25519 profile remains available only when a caller explicitly requests
that historical development vector. Normal production boot selection and
slot-staging integration are not yet PQC-required.

The qemu-smoke update policy now requires format 2 and an explicit
`signature_algorithm` (`ed25519-v1` or `ml-dsa-65-v1`). Missing or unknown
algorithms and the old format are rejected instead of silently selecting the
Ed25519 compatibility profile. The fixture names `ml-dsa-65-v1`; the focused
root-policy test passed. This closes downgrade ambiguity in that development
fixture only; its deterministic test keys are not a production trust source.

The 3A bootcount QEMU runner now requires an explicit
`OZMA_BOOTCOUNT_GENERATION_ALGORITHM` policy (`ed25519-v1` or
`ml-dsa-65-v1`) and applies the same selected generation trust when seeding
and reopening the recovery journal. Report version 2 records the algorithm and ML-DSA `core-gen-` key ID;
its validator matches both seed and recovery guest logs to that trust record.
Local four-phase runs passed for both profiles with the provisional kernel.
Clean hosted workflow `49531188401` on `38533f2378f1430156865b3d5070eab2788c1021`
also passed both guest runs and report file-closure validators. Ed25519 report
SHA-256 is `c784a63bd3dae0336033875fe15bbef185918794e15adf6d4f16a8a764f184e4`;
ML-DSA report SHA-256 is
`bd98ec5d5c0a9b62e2c75a03f05fae56a3c7a4436f753353947d353f5cdcb7c1` and it
records key ID
`core-gen-3c0c693a14b7ad8fcc0272eacce507b514d865a06e8058087130f50ff43cc09b`.
Both reports bind the same provisional kernel digest and record a clean
worktree. This wires the development boot selector, not the production boot
chain. There are no production callers of the Ed25519
`slot_stager::stage_generation` wrapper; ML-DSA staging remains available only
through the explicit `GenerationEnvelope` plus `GenerationTrustKey` API and
its focused test.

Portable-app publisher envelopes now have a separate ML-DSA-65 v3 signing
domain and profile (`OZMAOS-PORTABLE-APP-MANIFEST`,
`portable-app-manifest-v3`) with explicit algorithm, key ID, signer fingerprint,
manifest version, executable digest, and canonical manifest bytes in the
signed message. Runtime trust is selected by the root-owned catalog's
`signer_algorithm`; it does not inherit generation or trial-outcome trust.
Ed25519 v1/v2 envelopes remain on their original verification paths. Regression
vectors cover wrong key, downgrade, tampering, catalog algorithm selection,
and durable replay rejection after journal reopen. A focused ML-DSA regression
also reopens the journal under the same trust key, accepts a fresh host
challenge with the unchanged signed envelope, and rejects replay of that
challenge. This is model-level publisher challenge replay evidence. The
development signing CLI does not provide production key custody or publisher
enrollment. Joint review with controller A6 confirms domain and algorithm
alignment but has not produced shared signed-byte interoperability fixtures; it
does not imply that controller capability signatures are trusted by the app
catalog.

OzmaFS also has opt-in `new_pqc_required` constructors for its remote
object-origin and HTTP-item transports. They preserve platform certificate
verification and configure rustls with only X25519MLKEM768 plus TLS 1.3 cipher
suites. Local handshake tests accept a hybrid peer and reject classical-only
and TLS 1.2-only peers. Existing constructors retain their prior TLS defaults;
the PQC profile is not selected by runtime policy yet.

This does not yet make the complete boot or update path PQC-required. Normal
production boot selection and any future production staging integration still
need a root-owned trust policy. The existing QEMU health-outcome caller also
remains on Ed25519 in the legacy profile despite the new ML-DSA-65 v2 model API.
Enrollment, revocation, membership, node identity,
status evidence, release catalog publishers, and several other trust boundaries
also remain Ed25519. No production trust provisioning, key custody, rotation,
or anti-rollback policy is defined here.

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
