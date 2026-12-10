# Focused local checks for reference gates 0D and 0E

[`scripts/run-reference-gates-0d-0e.py`](../scripts/run-reference-gates-0d-0e.py)
executes focused Rust selectors for the mapping-bootstrap and boot-integrity
work. It fails on a nonzero Cargo exit or a selector that matches no tests.
The selected cases cover the exact pinned mapping-bootstrap vector, admission
revocation after READY creation but before the responder reports its completed
write, the local broker flow and denial/replay paths (including expiry exactly
at the 30-second deadline), signed boot-evidence negative checks, and
transition consumption bound to the appraised target generation. The 0E SDK
claim adapter emits the pinned claim shape from an existing `AppraisedBoot`
and explicit references, checking the active generation/digest and evidence
coverage before serialization.

These are local `model-tested` results. Gate 0D still has no authenticated
carrier or independently proven peer/service/caller binding. Gate 0E still has
no measured-boot evidence producer, independent verifier, authoritative
revocation feed, or Control authority. The claim adapter is model-only: its
verifier, evidence, policy, revocation source, and references are caller-supplied
context, and it does not appraise measured evidence or establish authority. The
selectors do not raise either gate's qualification level.

## Test-only authenticated carrier probe

`core/ozmad/src/mapping_tls_carrier_tests.rs` adds a loopback Rustls mutual-TLS
test harness with a repository-local fake CA and client/server certificates.
The client certificate is pinned by fingerprint at the server; the client
validates the server through the fake CA and pins its certificate fingerprint.
Both TLS 1.2 session storage and TLS 1.3 tickets are disabled so every test
connection completes a new mutual-authentication handshake. A bounded test
carrier preface validates the trusted attachment, service-instance, and caller
tuple against server policy, checks a random nonce against a bounded replay
guard, and includes a Rustls TLS exporter in the status model's channel binding.
Only after those checks can the test send mapping-bootstrap records. The test
uses a non-first profile selection bound to the canonical development
descriptor fixture
[`status_mapping_descriptor_v1.json`](../core/ozmad/tests/fixtures/status_mapping_descriptor_v1.json)
(SHA-256
`b78f7dc40b6d5ee98f3bf57a29e9760c2cac2bd55e0d8b4c7353aad8d0f108b4`). It
refuses status before READY, then transfers 17-byte status snapshots containing
u64be generation, u64be sequence, and one `flags-v1` byte. The TLS tests cover
the golden record, accepted latest snapshots, idempotent and conflicting
duplicates, stale sequence/generation, reserved bits, and empty/trailing frame
rejection. Negative carrier cases also reject context mismatch, a wrong client
certificate pin, and reuse of a peer nonce on a fresh TLS connection.

A separate integration test uses `MappingBootstrapBrokerService` as the local
initiator while a mutual-TLS peer acts as responder. The local handler's OFFER,
CONFIRM, and final READY consumption are relayed over TLS; it reports `ready`
only after receiving READY, after which one status snapshot is accepted over
the same connection. This joins the bounded local broker request state with
the TLS fixture; the broker policy and trusted channel context are still
test-supplied.

The descriptor, certificates, private keys, tuple preface, and status packet
wrapper are local test fixtures, not SDK-standardized production wire contracts
or trust. This is a Rustls userspace loopback test only. It does not wire a
production broker carrier, establish external Ozma peer identity, prove
production service authorization or data-plane effects, or implement kernel
QUIC. Gates 0D and 1A remain unqualified.
