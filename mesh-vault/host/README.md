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

## Audit and restart behavior

By default `trial.audit` lives beside the disposable fixture and is removed
with it. For restart protection, set `OZMA_TRIAL_JOURNAL_DIR` to the same
existing, trusted, private directory on each invocation. For example, after
`cargo build --locked`, with Cargo's default target directory:

```sh
export OZMA_TRIAL_JOURNAL_DIR="$(mktemp -d)"
./target/debug/broker
./target/debug/broker  # expected failure: create already reserved
```

The broker creates a mode-0600 file, holds an exclusive advisory lock,
syncs the directory and syncs each appended record before proceeding.
After a version header, only fixed action/result pairs are written. `read`
and `create` refer to the host's scripted operation; `status` covers all
decisions in the restricted handler, including rejected frames from either
role. No request data, identifiers, handles, values or error text are stored.
This records demo decisions, not every transport, startup or admission error.

There is exactly one logical create per journal. The broker syncs its
reservation before dispatch and records success or an unknown result before
replying. A pending reservation (including a crash before dispatch), unknown
result or success blocks another create. The script stops on refusal. An
invalid header, malformed record, conflicting transition, busy lock or I/O
failure also stops the run. The synthetic vault itself remains disposable.

This assumes a trusted local filesystem and cooperating writers. There is no
tamper or rollback protection, recovery of missing files, rotation, automatic
reconciliation, or atomic transaction with the provider. Deleting or replacing
the journal or changing directories can lose retry protection. Use a fresh
directory only for an independent fixture. Tests cover process restarts and
simulated interrupted writes; they do not simulate hardware power loss.
