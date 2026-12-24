# Linux broker integration

`cargo test --locked` builds the companion broker and client. Five processes
connect sequentially over an owner-only temporary Unix socket directory.
At startup the broker hashes its local `client`, signs a reusable ozmad v3
manifest with a disposable ML-DSA-65 key and drops the private key. The public
pin, envelope and replay guard live only for this run. Before each spawn,
the broker opens the client again, hashes that descriptor and calls ozmad's
`authorize_manifest_launch` with a fresh host challenge. It executes the same
descriptor via `/proc/self/fd`, checks kernel PID/UID/GID and compares
`/proc/PID/exe` with the admitted digest. `SessionAuthority` uses the returned
context and Health-only operations for liveness. No capabilities are requested.

The admission test rejects a different signer, changed executable digest,
corrupted signature and repeated challenge, then accepts a fresh challenge.

An independent synthetic grant allows the writer and reader. A missing session,
a Health-only client without an item grant, logout before consumption and
repeat consumption are refused. Only control frames, a channel-local alias
and fixed receipts cross the socket. Two dispatches are required. The broker
checks the synthetic value internally, reaps children and removes the fixture.

Use a trusted build directory: the broker signs what it finds at startup,
and an open descriptor does not prevent in-place writes before exec.
No production signer or live Supervisor issues
these grants. Descriptor forwarding, protected delivery and trusted approval
are outside this test. No general-purpose service is installed.
