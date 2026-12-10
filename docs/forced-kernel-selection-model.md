# Forced-kernel status selection model (2B)

`core/ozmad/src/model/forced_kernel_status.rs` records the fail-closed selection
contract for a session that requires kernel QUIC. The selector accepts only a
kernel token with a test-signed channel transcript matching the request's peer
identity and public-key pin, attachment, service, caller, status profile,
mapping digest, fresh revocation, and ordered/reliable/bidirectional
properties. The model verifies the Ed25519 transcript and pin before selecting
the route. Every transcript string must be nonempty and at most 256 bytes
before transcript construction or signature verification.

If the kernel token is absent, is not a kernel token, or has no authenticated
channel metadata, the model returns the typed `backend_unavailable` fault. Its
error has no status payload, starts no status session, and the selector has no
userspace fallback path. Mismatched or stale channel metadata returns `denied`
before session effects. The local vector is
[`2b-forced-kernel-selection-v1.json`](test-vectors/2b-forced-kernel-selection-v1.json).
The development-only [2B status trust profile](kernel-transport-trust-profile-v1.md)
also pins modeled TLS 1.3, ALPN, exact server name, QUIC bidirectional stream,
status capability, and revocation age. The selector rejects mismatched TLS,
ALPN, server name, transport, or capability metadata before any session or
payload effect. The request binding may choose a stricter revocation age, but
cannot relax the profile's 5,000 ms maximum; an attempted relaxation is denied
before session or payload effects.

Run the zero-match-safe 1A–2B suite with
`python3 scripts/run-reference-gates-1a-2b.py`. It checks the typed failure,
no-fallback behavior, metadata rejection, and a positive selection case whose
synthetic token carries all required channel metadata signed with a fixed test
key.

This is `model-tested` only. The test signature does not establish real peer
identity or channel authentication. The selector does not create a kernel QUIC
backend, establish an approved production trust profile, contact test peers, or prove transport
delivery. No kernel transport is present in the positive model case; it
demonstrates transcript validation order and fail-closed selection only.
