# Provisional authenticated QUIC client handshake helper

The pinned `lxin/quic` candidate delegates TLS 1.3 to its GnuTLS userspace
handshake helper. Its unmodified client API discards the GnuTLS session after
the handshake and returns only an integer, which leaves the broker without
peer identity or an exporter binding. The source patch
[`transport/kernel-quic/lxin-a8132140-authenticated-client.patch`](../transport/kernel-quic/lxin-a8132140-authenticated-client.patch)
adds `quic_client_authenticated_handshake` to that client API.

The helper performs the existing QUIC-over-GnuTLS handshake and returns
bounded evidence only after all of these checks succeed:

- system certificate chain and requested DNS hostname verification;
- TLS 1.3 negotiation;
- exact negotiated ALPN match;
- SHA-256 pin match over DER SubjectPublicKeyInfo;
- successful derivation of a 32-byte GnuTLS TLS exporter.

The caller supplies the hostname, ALPN, and expected SPKI pin. Production use
must obtain these values from validated root-owned service policy, not app
requests. The helper clears its output on every error. PSK handshakes are not
accepted by this API.

This is a client-side handshake primitive, not a complete transport adapter.
It does not refresh or validate revocation data, authenticate a client to a
server when roles are reversed, create the socket, or feed `StatusRead`. The
development QEMU lane builds and records the helper symbol but continues to
run the existing PSK functional suite; it does not exercise this authenticated
API.

Core has an optional Linux `kernel-quic-helper` FFI bridge. It calls the
authenticated helper on the same descriptor whose `SO_COOKIE` it captures
before and after handshake and revocation lookup. The resulting uncomposed
`KernelQuicConnectionLease` binds that socket identity to trusted
`AppSessionContext` and `StatusBinding` fields and expires after one second.
The lease source currently returns no lease by default, and the unavailable
revocation authority refuses issuance. Runtime socket creation/ownership, a
trusted live revocation provider, authenticated server-role handling, helper
link packaging, and broker `StatusRead` composition remain open. These
scaffolds do not pass 2B or imply production trust or qualification.

The patch is pinned to candidate commit
`a8132140d1544fa3a9a0f14081153dda53a5b7d8`. `scripts/qemu-kernel-quic-candidate.sh`
applies and retains the patch, records its digest in build provenance, and
requires the resulting shared library to export the new entry point. The
source file compiled against GnuTLS 3.8.3 with:

```sh
gcc -Werror -Wall \
  -I<source>/modules/include/uapi \
  $(pkg-config --cflags gnutls) \
  -c <source>/libquic/client.c -o client.o
```

The reproducible QEMU candidate build remains `classification=development-only`
and `qualification=none`.
