# Synthetic package qualification

Run `sh verify.sh` here as an ordinary Linux user with `DESTDIR` unset,
Python 3.9+, OpenSSL 3 CLI and the service's offline Cargo dependencies.
The harness calls `../service/stage.sh` twice. Generations 1 and 2 represent
separate stages of the same source and may have identical payloads. The
service build cache remains; normal exit and Python exceptions clean up the
returned stage directories and temporary signing, verification and state files.

Each run pins a disposable P-256 public key outside both packages. OpenSSL
checks detached ECDSA/SHA-256 signatures over the original manifest bytes.
The verifier reconstructs the only accepted ASCII manifest: format marker,
expected generation, then SHA-256, four-digit octal mode and relative path
for broker, CLI and user unit in that order, single spaces and LF endings.
The tree must contain exactly those regular, singly linked files and their
parent directories. Signed paths are never used to select files to open.

Activation replaces a private text record of current and previous generation
numbers and manifest hashes with a same-directory rename. Normal activation
advances one generation. Rollback requires fresh package verification and
a separate signature by the test signer over the rollback marker and exact
current and previous identities. The exercise checks state preservation on
package, authorization and pending-file creation failures.

This simulates selection only. Nothing is installed, started or enabled. It
provides no production authorization or evidence of build provenance. It
trusts the builder, initial inventory, harness, external pin and local state,
and assumes a single writer and no concurrent filesystem changes. It does
not check ownership, directory modes, ACLs or extended attributes. There is
no durable anti-replay counter (approval can recur for the same pair), key
rotation, separate approval authority, crash recovery, secure key erasure,
or health check of a running service. Abrupt termination can leave temporary
files behind.
