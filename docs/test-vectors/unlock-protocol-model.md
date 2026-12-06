# 1D unlock protocol model vectors

**Status: model-tested vectors/pseudocode only; not executable code and not
hardware attestation qualification.** The repository has no implementation
workspace, canonical serialization, signature profile, verifier API, or test
runner. This artifact deliberately does not invent any of those wire contracts.
The symbolic operations below are an oracle for a future owner-approved model
test. They do not establish cryptographic or hardware behavior.

## Model vocabulary

Represent a boot context as
`B = (profile, device, generation, measurements, volume, key_epoch, policy)`.
Profiles are exactly `protected-approved`, `development-mutable`, and
`unknown`. The fixture has one enrolled device `D1`, approved generation `G7`,
measurement set `M7`, volume `V1`, key epoch `E3`, and current policy digest
`P2`. Current policy permits production unlock only for `protected-approved`,
`G7/M7`, `V1/E3`, `P2`, while `G7` remains unrevoked. A development-only
authorization is not production evidence and cannot release a production DEK.

Abstract operations (not message encodings):

```text
issue_challenge(authenticated_session, boot_context) -> one_use_challenge
submit_evidence(challenge, session, device, generation, measurements,
                volume, key_epoch, policy, evidence_kind) -> decision
consume_and_protect(decision, local_protector, volume, key_epoch) -> local result
```

The challenge is bound to the authenticated session and the complete boot
context, including policy. It is fresh and atomically one-use. The decision is
likewise bound to that same challenge, session, device, generation,
measurements, volume, key epoch, and current policy. For an accepted production
decision only, the local protector may unwrap the local DEK; no operation
returns key material to the verifier/session. A stale policy, revoked
generation, unrecognized boot, or any binding mismatch fails closed. A
development-mutable boot may at most use a separately scoped development path;
it cannot be relabeled or replayed as production evidence.

## Expected vectors

Each row begins with a fresh challenge unless explicitly testing replay. `DENY`
means no production authorization and no protector release. `ALLOW-LOCAL` means
the model permits local protector release only; it is not an assertion that a
real protector or attestation mechanism exists.

| ID | Boot / submitted evidence | Mutation or second action | Expected |
|---|---|---|---|
| V1 | `protected-approved`, `D1/G7/M7/V1/E3/P2`, production evidence | All bindings match current policy | `ALLOW-LOCAL`; challenge consumed; user vault remains locked |
| V2 | `development-mutable`, `D1/G7/M7/V1/E3/P2`, development evidence | Request production release | `DENY`; user vault remains locked |
| V3 | `unknown` boot, otherwise matching fields | Production evidence | `DENY`; user vault remains locked |
| V4 | Approved context accepted with fresh challenge | Resubmit identical evidence and decision | First may be `ALLOW-LOCAL`; replay is `DENY`; no second release |
| V5 | Approved context | Submit challenge/evidence under another authenticated session | `DENY` |
| V6 | Approved context | Substitute device `D2` | `DENY` |
| V7 | Approved context | Substitute volume `V2` | `DENY` |
| V8 | Approved context | Substitute generation `G8` | `DENY` |
| V9 | Approved context | Substitute measurements `M8` | `DENY` |
| V10 | Approved context | Substitute key epoch `E4` | `DENY` |
| V11 | Approved context | Submit under stale policy `P1` while current is `P2` | `DENY` |
| V12 | Approved context | Revoke `G7` before decision/release | `DENY`; no release after revocation |
| V13 | Mutable boot, then submit evidence captured from a protected-approved boot with same device identity | Reuse production evidence/challenge under mutable session/context | `DENY`; user vault remains locked |

## Future executable-test oracle

```text
for each positive or negative vector:
    snapshot = model.snapshot()
    challenge = issue_challenge(session_for(vector), boot_for(vector))
    decision = submit_evidence(challenge, vector.bindings, vector.evidence)
    assert decision == vector.expected_decision
    assert challenge.consumed exactly when a valid decision attempt consumes it
    assert protector.release_count == (1 if expected == ALLOW-LOCAL else 0)
    assert user_vault.state == LOCKED
    assert no_dek_in(serialized_requests, serialized_responses, audit_logs)
    assert no_reusable_secret_in(audit_logs)
    assert model state outside the vector's stated mutation is unchanged
```

For V4, explicitly attempt the second submission and assert the release count
does not increase. For V12, inject revocation between challenge issuance and
decision, and again between decision and local release; both must deny. For V13,
issue a production challenge/evidence in the approved context, change boot to
mutable (therefore changing the bound session/context), and replay the evidence;
the verifier must reject it. Do not treat a copied fixture value as a real
hardware quote.

The no-DEK assertion applies to every modeled network/request/response and log
record, including failure paths. The fixture should use a sentinel such as
`DEK_SENTINEL` internally only to prove it is absent from those observable
channels; it must never appear in a serialized protocol object or log. The
protector's modeled release is a local event and is never returned as a value
from verifier operations. Machine-volume acceptance never changes the
independent user-vault state from `LOCKED`.

## Evidence boundary

Passing these vectors in a future deterministic fake would be reported only as
`model-tested`. It would not prove secure boot, measurement integrity, nonce
quality, signature implementation, channel binding, a device key's
non-exportability, protector isolation, anti-rollback, or any physical hardware
attestation property. Those require separately specified contracts and
qualified implementations.
