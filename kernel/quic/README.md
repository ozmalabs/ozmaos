# External QUIC development build

This directory contains the local-source build entry point for the pinned
`lxin/quic` external QUIC module. It builds in a private copy and uses the
selected kernel build output as a read-only Kbuild target. It never installs,
loads, or vendors the module into the kernel checkout.

Use the extracted `lxin/quic` snapshot `a8132140d1544fa3a9a0f14081153dda53a5b7d8`.
The normalized GNU tar digest including file modes is pinned to
`f42c8497bdd02f8c25caddd21c6bd1f5b7376748ad77935f3628e238fa092d2b`.
Install GNU autotools, libtool, GnuTLS development headers, pkg-config,
modinfo and the tools in the parent README. Use private directories and the
same `work`, `SDK` and `BUSYBOX` variables as the parent build:

```sh
kernel/quic/build.sh "$QUIC_SOURCE" "$work/linux" "$work/out" "$work/external"
export OZMA_QUIC_BUILD="$work/external"
python3 kernel/quic/smoke.py --artifacts "$OZMA_QUIC_BUILD/artifacts" --out "$work/func" --busybox "$BUSYBOX"
kernel/smoke.py "$work/out" "$SDK" "$BUSYBOX" "$work/with-quic"
```

`build.sh` applies the existing authenticated-client patch and adapts the
external kernel API to this pin. Its replacement for the removed socket
memory pressure predicate compares queued writes with the send budget;
production requires separate pressure and congestion qualification.
The functional test uses upstream PSK fixtures in a NIC-free guest. The
parent runner signs the reviewed unsigned copy for each selected slot and
packages it with its TLS library and UAPI. `pinned.py` tests TLS 1.3, exact
ALPN `ozma/1`, hostname, trust chain and SHA-256 SPKI pin before exchanging
stream and datagram data. A separate guest expects the wrong pin to fail.
The in-tree module and the external module are loaded in separate guests.
No fallback is allowed. The local QUIC server does not authenticate mesh
membership or provide dashboard authorization.

For the independent peer tests install Go 1.22 and set
`OZMA_QUIC_INTEROP=1`. The runner uses the repository's pinned quic-go
client and server against kernel endpoints in both roles, inside one
NIC-free guest per case. To also exercise the existing synthetic dashboard
session, build the Rust runtime probe and set its path before `trials.py`:

```sh
export OZMA_QUIC_INTEROP=1
RUSTFLAGS="-Lnative=$OZMA_QUIC_BUILD/build/source/libquic/.libs" \
  CARGO_TARGET_DIR="$work/status" cargo build --locked --release -p ozmad \
  --features qemu-smoke,kernel-quic-helper --bin qemu-2b-runtime-status-e2e
export OZMA_STATUS_PROBE="$work/status/release/qemu-2b-runtime-status-e2e"
```

The status tests use a root-owned development policy with `ozma-status/1`,
the generated server pin and a bounded revocation window. The revoked case
requires the independent server to observe no application request. This is
a synthetic `StatusRead` and does not establish a live dashboard subscription.
On the positive path the Rust runtime returned one online snapshot. On the
revoked path the handshake completed, lease issuance failed, and the Go
server observed the peer close without opening a status stream.

Set `OZMA_STATUS_SUBSCRIPTION=1` alongside `OZMA_STATUS_PROBE` and
`OZMA_QUIC_INTEROP=1` to add bounded polling. The same synthetic dashboard
session reads generation 7, sequences 19–21 over fresh kernel connections.
The one-second lease starts after authentication; the broker refreshes its
trusted clock before validating the token and again after I/O. After the
third response the guest replaces its disposable policy with a revoked pin.
The fourth handshake must fail lease issuance without opening a request
stream.

`OZMA_STATUS_PUSH=1` adds two single-stream cases alongside the existing
roles. A single `status_push` request receives three length-prefixed JSON
snapshots on one authenticated bidirectional stream. The client checks the
request ID, profile, cursor, timestamps, flags, lease, socket and revocation
before delivery. The second case replaces the policy after delivery two and
requires an explicit revocation failure and peer-observed closure. The test
fits inside the existing one-second lease.

Set `OZMA_STATUS_RENEW=1` with the push settings to exercise a second
connection after 1.1 seconds. The source reloads policy, authenticates and
obtains a fresh lease. It carries the last delivered cursor into the new
stream and includes it as `payload.after` on reconnect. The success case
deliberately delays the first frame past expiry. The client discards that
frame and socket and reauthenticates before delivering 7:19–7:24. A batch
allows up to three connections. If expiry interrupts a batch before its next
delivery, the new request resumes after the last successful callback. A
callback error or revocation ends the operation. The stale case repeats 7:21
and must fail before the delivery callback. The revocation case replaces
the policy between connections and requires lease denial and peer-observed
closure without a second request stream. `renew-local` uses a Unix socket
pair and a fixture registry. It requires denial before binding and before
READY, forced expiry after 7:19, resumption at 7:20, six ordered snapshots
in total, then EOF after the PID binding is revoked.

### Opt-in dashboard listener

Build ozmad with `kernel-quic-helper`. The root-owned selector
`/etc/ozma/forced-kernel-status.json` accepts the following development mode:

```json
{"format":1,"mode":"kernel-subscription","policy_path":"/etc/ozma/kernel-quic-status.json"}
```

Provision `/run/ozma` with the broker's protected directory permissions.
The listener requires a fresh `/run/ozma/dashboard.sock` path. A launched app
needs a recorded artifact digest, StatusRead and MappingBootstrap grants,
and the matching READY profile from the regular broker. Connect once and
read newline-delimited JSON without writing. Each line carries `profile`,
`generation`, `sequence`, `captured_at_ms` and `flags_v1`. Ignore incomplete
lines on EOF. A dedicated worker serves one consumer at a time; it checks
the process binding and account permissions before each write, and reopens
the authenticated QUIC stream after each batch while retaining the cursor.
Shutdown, backpressure, a changed binding, revoked policy or loss of READY
ends the subscription. The cursor belongs to the local connection. The
transport still requires development credentials and fixture revocation.

By default the loopback guests use QEMU `-icount shift=0,sleep=off -rtc clock=vm`.
The one-second authorization limit and expiry injection run on guest time.
Set `OZMA_QUIC_CLOCK=wall` to omit instruction counting. The harness reports
host elapsed time per guest, including boot and teardown. Earlier wall-clock
trials saw intermittent first-frame expiry. These functional checks do not
qualify real-time latency or deployment under load.

Rebuild the candidate if the kernel configuration changes. New builds
record the configuration hash in `build-info.txt`; capture checks that hash
before signing the module for either slot.

For the feature-enabled ozmad library tests, child processes clear their
environment. Link the test executable with the absolute path to the trusted
development library directory so those children can also resolve libquic:

```sh
lib=$(realpath "$OZMA_QUIC_BUILD/build/source/libquic/.libs")
RUSTFLAGS="-Lnative=$lib -Clink-arg=-Wl,-rpath,$lib" \
  cargo test --locked -p ozmad --features qemu-smoke,kernel-quic-helper \
  --lib -- --test-threads=1
```

Keep this host-specific path out of deployment builds.
