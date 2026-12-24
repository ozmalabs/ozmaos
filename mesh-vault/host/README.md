# Linux broker integration

`cargo test --locked` builds the companion broker and client. Seven processes
connect sequentially over an owner-only temporary Unix socket directory.
At startup the broker hashes its local `client` and signs separate reusable
ozmad v3 manifests for the original app, workload and AI identities, each
with a disposable ML-DSA-65 key. It drops the private keys. Public pins,
envelopes and replay guards live only for this run. Before each spawn,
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

The `workload` and `ai` children share the client executable. The broker
selects their signed identities and distinct synthetic owners at launch.
Each connection gets a time-limited, single-use approval for `check-status`
in exactly one scope (`demo/workload` or `demo/ai`). The handler rechecks
the peer and session, accepts only the exact fixed frame and returns
`fixture-ready` on success. Both children require `denied` for unrestricted
read, the other scope, replay and a fresh approval revoked before use.
They receive no vault grant, handle or credential and add no dispatches.
The status is a constant; no service is contacted or secret inspected.

These are scripted fixtures with null stdin and no user-supplied payload,
model, agent runtime or external workload. Approval and revocation are
simulated in broker memory. Signatures cover manifests and the executable
digest; they do not attest to the mode argument or sign individual requests.
Use a trusted build directory: the broker signs what it finds at startup,
and an open descriptor does not prevent in-place writes before exec.
No production signer or live Supervisor issues
these grants. Descriptor forwarding, protected delivery and trusted approval
are outside this test. No general-purpose service is installed.
