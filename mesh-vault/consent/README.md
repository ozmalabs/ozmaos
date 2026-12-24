# V3.2 / V6.1 — native consent simulation

Standalone Linux Cargo workspace. From this directory, run one fixed prompt:

```sh
cargo run --locked --offline -- desktop
cargo run --locked --offline -- browser
```

The GTK3 dialog shows the synthetic requester, intended operation and scope.
Only activating **Allow once** within 10 seconds yields `SIMULATION allow-once`
(exit 0). Deny is initially focused and the default. Escape, window close,
timeout, invalid arguments and GTK initialization failure yield `SIMULATION deny`
(exit 1). A 15-second process alarm bounds a stalled display under normal Linux
signal handling. A crash, signal, missing output or other failure means denial.

The desktop app ID is a label. Browser mode calls the parent library's
`destination::check` before display and again on Allow once using constant HTTPS
page, form, TLS, frame and generation observations. No browser supplies these
values; this cannot detect a real navigation or verify an app's identity.
The demo never opens a vault, accepts credentials, fills forms, persists choices,
or issues grants. Its output and exit status must never authorize anything.
X11 clients can synthesize input; there is no trusted input or display path.

## Verification

Run `sh verify.sh` with cached Cargo dependencies, GTK3 and GLib runtime
libraries, a C compiler, Xlib headers and library, libXtst.so.6, Xvfb,
xvfb-run, xauth, GNU timeout and Python 3. The Rust FFI links Linux library
sonames directly. The harness uses a private X display, finds each mapped
dialog by title and drives real GTK keyboard controls with XTest (Space,
Tab then Space, Enter and Escape). It sends WM_DELETE_WINDOW for close and
leaves the prompt idle for each full timeout. It checks stdout, exit status
and timing, plus invalid invocations and an unavailable display. It does not
test pointer interaction, Wayland, accessibility or visual layout.
