# Linux broker integration

`cargo test --locked` builds the companion broker and client. Five processes
connect sequentially over an owner-only temporary Unix socket directory.
The broker checks the kernel PID/UID/GID against the expected child and hashes
`/proc/PID/exe` against its local test binary. The real `SessionAuthority`
checks process lifetime and context. Health is used only for liveness.

An independent synthetic grant allows the writer and reader. A missing session,
a Health-only client without an item grant, logout before consumption and
repeat consumption are refused. Only control frames, a channel-local alias
and fixed receipts cross the socket. Two dispatches are required. The broker
checks the synthetic value internally, reaps children and removes the fixture.

Build in a trusted directory. No production signer or live Supervisor issues
these grants. Descriptor forwarding, protected delivery and trusted approval
are outside this test. No general-purpose service is installed.
