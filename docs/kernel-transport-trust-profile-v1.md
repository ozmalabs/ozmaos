# Kernel status transport trust profile v1 (development draft)

The machine-readable profile
[`2b-status-trust-profile-v1.json`](test-vectors/2b-status-trust-profile-v1.json)
records the checks the forced-kernel status selector models before delivering
payload. The model binds peer identity and public-key digest, TLS 1.3, the
`ozma-status/1` ALPN, an exact server name, a QUIC bidirectional stream, fresh
revocation metadata, `org.ozma.status.read`, and
`org.ozma.indicators/1`. Wrong TLS version, ALPN, server name, or datagram
transport are explicit zero-effect denials.

These are development test values, not production trust policy. The modeled
pin hashes raw Ed25519 key bytes; a production TLS adapter must define and
verify its certificate/SPKI pin representation. The modeled revocation bit
and timestamp have no trusted issuer or live feed. Pin rotation, production
service identity, certificate name policy, and authority for the five-second
revocation limit require review. `qualification=none`; this profile does not
qualify a kernel transport or close 0B/2B.
