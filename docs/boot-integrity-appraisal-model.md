# Local boot-evidence appraisal slice

`core/ozmad/src/boot_integrity.rs` adds a bounded, test-oriented evidence
envelope signed with a fixed test-only Ed25519 key. Its verifier checks the
signature, subject and boot incarnation, active generation ID and digest,
Control revision, transition receipt, observation expiry/age, and revocation
status/freshness. Unknown mode, a revoked generation, stale evidence, a wrong
signer, and mismatched bindings are rejected. A transition-model test consumes
the resulting appraisal and verifies that protected mode is admitted only for
the appraised generation.

This exercises local signature and binding logic. The signer is test material;
the evidence values are constructed by the test, and no firmware, TPM, secure
boot measurement, independent verifier, revocation service, or Control
authority produces or authenticates them. The envelope is not a producer for
the pinned SDK `org.ozma.boot-integrity-claim/1` schema. This remains
`model-tested` and does not qualify boot integrity or establish protected mode
on a running machine.
