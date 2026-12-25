# Synthetic Linux broker

Independent Rust workspace. Run as an ordinary user on Linux with `/proc` mounted. No vault integration, authentication prompts, secrets, persistent data or privileged operations. `lock` sets one in-memory boolean. Each process starts `ready`, including after a crash.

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

The absolute runtime base and its `mesh-vault-synthetic` subdirectory must belong to the caller with mode 0700. The broker creates only the latter, locks its directory descriptor and leaves the directory in place to preserve the lock identity. It binds `broker.sock` (0600). Both ends check Linux SO_PEERCRED UID. All processes under that UID are trusted, including for shutdown. SIGINT, SIGTERM and shutdown remove the socket if its identity still matches. On restart the broker reclaims a matching stale socket only after connection refusal under the directory lock.

One ASCII request per stream, LF then write half-close; response uses the same framing. Maximum 32 bytes including LF. `health` → `ok`, `status` → `ready` or `locked`, `lock` → `locked`, `shutdown` → `stopping`. Invalid frames are dropped. Connect is nonblocking; each side has a one-second exchange deadline (server starts at accept). Requests are serial, so an idle peer can delay other clients until timeout. Process tests use disposable directories and exercise graceful and forced restart, framing, deadlines, permissions and single-instance behavior.
