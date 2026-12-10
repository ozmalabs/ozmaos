# Task 1D: disk unlock protocol model vectors

**Status:** specification vectors exercised by the local synthetic
`unlock_model` test module in `core/ozmad/src/unlock_model.rs`. The tests pass
with `cargo test -p ozmad`; they establish model behavior only, not cryptographic
attestation, hardware key release, or a production unlock provider.

The local integration also has an appraised path: `submit_with_appraisal`
requires an opaque `AppraisedBoot` returned by the test-only signed-evidence
verifier before it consults the fake protector. The joined path checks
authenticated session, device, generation, measurement digest, Control
revision, protected boot mode, observation freshness, and revocation
freshness/currentness. The appraised Control revision must equal the revision
bound into the unlock challenge, even when the local current-policy check
passes. Missing or mismatched/stale appraisal is denied with zero
fake-protector release attempts;
the user vault stays locked. Synthetic signing keys and evidence are created in
unit tests. The legacy `submit` path remains for the original structural
vectors, which do not exercise signed appraisal.

This supplements task [1D — Unlock protocol model](../reference-build-tasks.md#bounded-tasks)
and the protocol boundary in [mesh-authenticated disk unlock](../mesh-authenticated-disk-unlock.md).
An executable model may claim `model-tested` only after it runs these vectors.
It must not claim guest, hardware, or physical-board qualification.

## Model boundary

Use exactly three boot profiles: `protected-approved`,
`development-mutable`, and `unknown`. The fake verifier can issue one-use
challenge IDs and return synthetic evidence fields. The fake protector accepts
or rejects an abstract release decision. It must never contain or return a
DEK, key bytes, or a reversible encoding of key material.

Each unlock request binds all of the following fields:

```text
challenge_id
authenticated_session_id
device_id
generation_id
measurement_digest
volume_id
key_epoch
policy_revision
```

The verifier consumes a challenge at most once. The challenge binds the boot
profile supplied by the verifier from its synthetic evidence; the submitted
profile must match that stored value and is never trusted as caller authority.
A successful abstract decision requires an unexpired challenge, an exact match
for every binding and the challenged profile, current policy, a non-revoked
generation, and `protected-approved` boot evidence. A profile mismatch is a
typed denial. The model reports only `grant` or a typed denial. It must not
expose secret material in values, debug output, or logs. User-vault state
remains `locked` in every case; device-volume unlock does not imply user
authentication.

## Deterministic vectors

Each row starts from a fresh model state unless its steps say otherwise.
Fixture timestamps are logical counters; no wall clock or randomness is used.

| ID | Steps | Required result |
|---|---|---|
| V1 approved | Issue challenge `c1` for session `s1`; provide matching device `d1`, generation `g1`, measurement `m1`, volume `v1`, key epoch `4`, current policy `p7`, non-revoked generation, and `protected-approved` profile. | Return abstract `grant`; consume `c1`; keep user vault locked; response and captured logs contain no secret material. |
| V2 replay | Repeat V1 with consumed challenge `c1`, even with otherwise identical fields. | Deny as replay; no second grant. |
| V3 wrong session | Use a fresh challenge for `s1`, then submit the otherwise valid evidence under session `s2`. | Deny binding mismatch; challenge cannot be transferred or retried. |
| V4 wrong device, volume, or key epoch | In separate fresh fixtures, change exactly one of `device_id`, `volume_id`, or `key_epoch`. | Deny each mismatch; no grant. |
| V5 wrong generation or measurements | In separate fresh fixtures, change `generation_id` or `measurement_digest`. | Deny each mismatch; no grant. |
| V6 stale policy | Issue under `p7`, advance current policy to `p8`, then submit the old request. | Deny stale policy; no grant. |
| V7 revoked generation | Revoke `g1` after challenge issuance and before evidence acceptance. | Deny revoked generation; no grant. |
| V8 mutable boot | Issue a challenge bound to `development-mutable`; submit matching evidence. | Deny protected-volume release; no grant. |
| V9 unknown boot | Issue a challenge bound to `unknown`; submit matching evidence. | Deny closed; no grant. |
| V10 expired challenge | Advance logical time beyond challenge expiry before submission. | Deny expired challenge; no grant. |
| V11 profile substitution | Issue a challenge bound to `development-mutable`, then change the submitted profile to `protected-approved`. | Deny `profile mismatch`; never authorize from the caller-submitted profile. |
| V12 mismatched appraised Control revision | Issue an unlock challenge under `p7`; provide otherwise matching signed boot appraisal issued under `p6`, while the local current policy remains `p7`. | Deny appraisal mismatch before fake-protector release. |

For every denial and grant, assert the user vault remains locked and that
serialized inputs, outputs, errors, and captured logs contain no DEK or key
bytes. This is a model-level information-flow assertion over synthetic data,
not proof about a production implementation.

## Harness obligations

An executable model should test every vector, including each independent field
mismatch, and assert one-use challenge behavior under duplicate submission.
Keep the fake verifier and protector in test/model code; do not wire them into
`ozmad` runtime unlock paths. Record the command, source revision, fixture
revision, expected and actual typed outcomes, and retained test output. Passing
the vectors establishes only that the model follows this oracle. Hardware
attestation, key custody, and real protector behavior remain separate gates.

The synthetic wire harness accepts at most 8 KiB of JSON, rejects duplicate
keys and unknown fields, and emits only a bounded abstract decision. Parse
errors occur before challenge consumption or protector consultation. This
exercises protocol framing/shape behavior for the model and is not a runtime
unlock API.

The model bounds pending challenges to 1,024 and remembers at most 4,096
recently consumed challenge IDs for typed replay responses. Issuance reclaims
expired pending entries and returns a typed capacity error while the pending
limit is full. Unknown caller-supplied IDs are not retained. Once an old
consumed ID ages out of the replay window, a replay is reported as an unknown
challenge; it remains denied because consumed challenges are removed from the
pending set. These limits bound synthetic model memory only and do not define a
production unlock service's persistence or replay contract.
