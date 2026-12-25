# Linux broker integration

`cargo test --locked --test admitted_service` runs the service library inside
an isolated child process with the actual `SessionAuthority`. A separate
fixed-command client waits for its parent before opening a socket. The parent
verifies a disposable development manifest and registers the expected process
and session. The service checks executable policy, kernel PID, exact command,
one-use approval and session liveness before dispatch. The test rejects a
missing binding, a mismatched action and a session revoked before verification.
The successful cases exercise creation, verification and shutdown. The CLI
fixture is small so executable hashing fits the unchanged service deadline.

The embedded test and `session-service` use this additional hook. The staged binary uses
executable and command policy without a live Supervisor. The signed manifest
authorizes Health for session liveness; the fixture issues separate grants.

The `session-service` integration accepts only the pinned packaged CLI launched
by the harness or a measured browser helper whose browser parent belongs to
that harness. Each request verifies the development manifest with a fresh
challenge, binds its peer, checks liveness and consumes the temporary binding
before returning the decision. A separate command allowlist remains mandatory.
The process-family check is specific to this isolated test. Local signing,
process ancestry and the in-memory registry do not establish production
provenance, a real login, or protection against descriptor forwarding.

`cargo test --locked` builds the companion broker and client. In the default trial seven processes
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

## Signed native restart test

Run `cargo test --locked --test session signed_clients_across_native_restart`.
The test creates a temporary working directory and runs two broker processes
in sequence. It sets `OZMA_SYNTHETIC_RESTART` internally (`seed`, then
`resume`), clears the inherited environment and removes the fixture at the end.
These phases use only `synthetic-restart/` under that working directory and
ignore `OZMA_TRIAL_JOURNAL_DIR`. Use the test harness to manage their lifetime.

1. The first broker creates revision 1 in an encrypted Native store, then
   exits with a signed reader's authorization outstanding. The harness keeps
   the unused 32-character channel alias in memory via pipes. The internal
   broker handle stays in the first process.
2. The second broker reopens the same store and journal. The journal denies
   the original create ID before dispatch. A signed client without a grant
   fails. A separately launched client with a fresh session, binding and
   synthetic grant presents the old alias while its own authorization is
   pending. The old alias fails, the fresh one succeeds once, and replay fails.
3. Two more signed clients obtain authorizations before logout and lock,
   respectively. Both consumes find their handles invalidated. Only the lock
   case retains a live app session. Exactly one read dispatches after restart.

The test checks file identities, unchanged encrypted store bytes, the exact
journal and absence of the fixture value, passphrase and old alias in fixture
files after each exit. Both brokers construct the same **public test-only
passphrase** locally. Anyone with the fixture and source can decrypt it.
No item value or passphrase crosses a pipe or socket. This exercises a clean
process restart with simulated approvals and new disposable signing keys.

## Audit and restart behavior

By default `trial.audit` lives beside the disposable fixture and is removed
with it. For restart protection, set `OZMA_TRIAL_JOURNAL_DIR` to the same
existing, trusted, private directory on each invocation. For example, after
`cargo build --locked`, with Cargo's default target directory:

```sh
export OZMA_TRIAL_JOURNAL_DIR="$(mktemp -d)"
./target/debug/broker
./target/debug/broker  # expected failure: operation already reserved
```

The broker creates a mode-0600 file, holds an exclusive advisory lock,
syncs the directory and syncs each appended record before proceeding.
The v2 format uses fixed action/result pairs. Mutation reservations and
outcomes also carry a domain-separated SHA-256 digest of a broker-owned
16-byte opaque operation ID. Tags are stable and linkable; hashing does
not hide guessable inputs. Never derive IDs from credentials or item data.
`status` covers decisions in the restricted handler for both roles.
No raw IDs, request frames, handles, values or error text are stored.
This records demo decisions, not every transport, startup or admission error.

Create, replace and delete share a limit of 1,024 distinct IDs per journal.
Each logical mutation must retain its ID across retries. The broker syncs
the reservation before dispatch and syncs success or an unknown result
before replying. Pending (including a crash before dispatch), unknown and
successful operations block all reuse of their ID, even for another action.
Other IDs remain independent. At capacity new mutations fail without
eviction. Audit file growth itself is unbounded. The script stops on refusal,
invalid history (including v1 files without IDs), a busy lock or I/O failure.
The seven-child trial keeps its one fixed create ID and disposable vault;
journal tests exercise additional IDs, replace and delete via synthetic
callbacks. No additional client commands are exposed.

This assumes a trusted local filesystem and cooperating writers. There is no
tamper or rollback protection, recovery of missing files, rotation, automatic
reconciliation, or atomic transaction with the provider. Deleting or replacing
the journal or changing directories can lose retry protection. Use a fresh
directory only for an independent fixture. Tests cover process restarts and
simulated interrupted writes; they do not simulate hardware power loss.
