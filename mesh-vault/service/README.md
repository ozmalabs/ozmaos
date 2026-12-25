# Synthetic Linux broker

Independent Rust workspace. Run as an ordinary user on Linux with `/proc` mounted.
Default mode is control-only. `lock` changes the service state until shutdown.
The sample systemd unit does not request access to the fixture database.

`python3 -B verify_stage.py` stages the binaries privately and opts the test
server into `OZMA_SYNTHETIC_STORE=fixture`. This connects the service to the
encrypted [fixture backend](BACKEND.md). The harness owns a private runtime
directory shared across two starts. It checks that missing and wrong factors
fail between them. The lock command also locks that provider. No production unlock
policy or durable lock across restart is implied. Never use real credentials.

## Fixture launcher contract

For each new disposable store the trusted launcher generates 32 bytes with
the OS CSPRNG. Keep them in mutable memory across restarts and wipe them on
teardown. Each launch of the broker or embedding host requires a fresh anonymous
pipe on stdin (fd 0), owned by the service UID with no group or other permissions.
Write the same 32 raw bytes immediately, then close all writers. EOF is mandatory
within two seconds of the broker starting its read. No encoding or delimiter.
Never put the factor in arguments, environment, files or logs, or share the pipe
with clients. The host must reserve stdin for this read. See `random_factor` and
`launch` in `verify_stage.py`. Control-only mode ignores stdin.

The launcher is trusted for randomness and pipe exclusivity. A fresh store
accepts any correctly framed factor. Losing it requires a fresh disposable
runtime. Start fresh for stores from the former public-factor build as well.

Additional fixed commands are `savealpha`, `updatealpha`, `verifyalpha`,
`deletealpha` and the corresponding `beta` variants. A successful CLI exchange
can also use `verifysecondalpha` or `deletesecondalpha` (or `beta`) to pin
revision 2, as required by the browser confirmation dialog. An exchange
may report `denied`; always check the receipt. Neither arguments nor responses
can carry item values. Fixture mode refuses startup without an allowlist.
The staged verifier pins the packaged CLI on both starts.

## Enabling executable checks in `browser.sh service`

In the trusted harness, hash the final trusted binaries **before starting the
broker**. Use the native executable that opens the socket, including any final
stripping or packaging changes. Do not hash the shell wrapper or accept paths
or digests supplied by a request. Example for a CLI that prepares both items
and a browser that verifies and deletes them (adjust the exact commands to the
trial; add `savealpha,savebeta,updatealpha,updatebeta` to the browser list if
it also performs those actions):

```sh
set -eu
cli_hash=$(sha256sum < "$ctl")
browser_hash=$(sha256sum < "$browser_exe")
cli_ops=health,status,lock,shutdown,savealpha,savebeta,updatealpha,updatebeta,verifyalpha,verifybeta
browser_ops=verifyalpha,verifybeta,verifysecondalpha,verifysecondbeta,deletealpha,deletebeta,deletesecondalpha,deletesecondbeta
OZMA_SYNTHETIC_STORE=fixture
OZMA_SYNTHETIC_ALLOWLIST="cli:${cli_hash%% *}:$cli_ops;browser:${browser_hash%% *}:$browser_ops"
# Supply these two settings to the broker through the pipe launcher above.
```

Keep the existing private `XDG_RUNTIME_DIR`, readiness and cleanup steps.
If the launcher clears the environment, pass both variables inside that
boundary on every broker start. Clients need no new settings. A single
profile suffices when only one executable performs all operations. If both
paths invoke the CLI, the broker can identify only the CLI. Each profile
requires a distinct 64-hex SHA-256 digest and a nonempty comma-separated list
of exact commands. Only `cli` may list `health`, `status`, `lock` or `shutdown`.
Grant only the controls the harness calls, and invoke them through the pinned
CLI. A `browser` profile may list only item commands. Empty, duplicate, unknown or malformed entries and
configuration outside fixture mode fail startup. Control-only mode needs no list.

The broker uses Linux SO_PEERCRED and holds `/proc/<pid>` and its `exe` open
while reading a request. Before dispatch it hashes the executable (regular
file, at most 256 MiB), checks its device/inode again and matches the exact
command. The digest enters the grant binding. Unknown or changed binaries,
unreadable peers and disallowed commands fail closed. The broker needs a
matching PID namespace and readable procfs; hashing shares the one-second
deadline. In fixture mode unauthorized requests, including controls, receive
`denied` when the deadline permits. In control-only mode the same-UID check
continues to suffice for controls.

This synthetic check trusts the launcher, configuration and local runtime.
Identical copies share permissions. It does not authenticate scripts, loaded
libraries, signed launcher contexts or the sender of a passed socket, or
eliminate PID reuse before procfs lookup and concurrent exec races. Keep the
trial isolated and use only public fixtures.

## Build and run

```sh
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline
cargo doc --locked --offline --no-deps
stage=$(sh stage.sh)
```

Offline builds require cached dependencies. Staging creates a fresh private temporary DESTDIR under `target/`, prints its path and refuses a caller-supplied DESTDIR. It contains `usr/bin/mesh-vault-{broker,ctl}` and a sample systemd user unit. Nothing is installed, enabled or started. The unit uses package paths and is for inspection only. `cargo clean` removes staged copies.

Run the staged binaries directly in a disposable runtime:

```sh
export XDG_RUNTIME_DIR=$(mktemp -d "$stage/run.XXXXXXXX")
bin=$stage/usr/bin
"$bin/mesh-vault-broker" & pid=$!
while ! test -S "$XDG_RUNTIME_DIR/mesh-vault-synthetic/broker.sock"; do
    kill -0 "$pid" || break
    sleep 0.05
done
for cmd in health status lock status shutdown; do "$bin/mesh-vault-ctl" "$cmd"; done
wait "$pid"
```

The absolute runtime base and its `mesh-vault-synthetic` subdirectory must belong to the caller with mode 0700. The broker creates only the latter, locks its directory descriptor and leaves the directory in place to preserve the lock identity. It binds `broker.sock` (0600). Both ends check Linux SO_PEERCRED UID. SIGINT, SIGTERM and shutdown remove the socket if its identity still matches. On restart the broker reclaims a matching stale socket only after connection refusal under the directory lock.

One ASCII request per stream, LF then write half-close; response uses the same framing. Maximum 32 bytes including LF. `health` → `ok`, `status` → `ready` or `locked`, `lock` → `locked`, `shutdown` → `stopping`. Invalid frames are dropped. Connect is nonblocking; each side has a one-second exchange deadline (server starts at accept). Requests are serial, so an idle peer can delay other clients until timeout. Process tests use disposable directories and exercise graceful and forced restart, framing, deadlines, permissions and single-instance behavior.
