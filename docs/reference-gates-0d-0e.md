# Focused local checks for reference gates 0D and 0E

[`scripts/run-reference-gates-0d-0e.py`](../scripts/run-reference-gates-0d-0e.py)
executes focused Rust selectors for the mapping-bootstrap and boot-integrity
work. It fails on a nonzero Cargo exit or a selector that matches no tests.
The selected cases cover the exact pinned mapping-bootstrap vector, the local
broker flow and denial/replay paths (including expiry exactly at the 30-second
deadline), signed boot-evidence negative checks, and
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
uses a non-first profile selection, refuses the status payload before READY,
then transfers one `flags-v1` byte over TLS and accepts it after READY. Negative
cases reject context mismatch, a wrong client certificate pin, and reuse of a
peer nonce on a fresh TLS connection.

The certificates, private keys, tuple preface, and status packet wrapper are
test fixtures, not production trust or wire contracts. The selected profile is
a placeholder descriptor rather than a pinned dashboard mapping descriptor;
snapshot generation and sequence are test-side metadata. This is a Rustls
userspace loopback test only. It does not wire a production broker carrier,
establish external Ozma peer identity, qualify the canonical mapping descriptor,
prove live data-plane service effects, or implement kernel QUIC. Gate 0D and 1A
remain unqualified.
