# Ozma Browser · Linux host preview

![Ozma Browser home on Linux under Xvfb](home.png)

This Rust desktop application embeds WebKitGTK. It opens one temporary web
session with up to 16 live tabs and native navigation controls. WebKit runs page JavaScript in its
web process using JavaScriptCore. There is no Node runtime, shell command
handler or JavaScript bridge to OzmaOS. The UI does not acquire broker grants.

See the [browser and JavaScript DAG](plan/README.md), [first-wave results](plan/README.md#wave-1-results),
[pressure and admission results](plan/README.md#wave-2-results), and
[constrained Linux host trials](plan/README.md#wave-3-host-results).

## Build and start

Use a current Rust toolchain on Linux x86-64 with GTK 3, WebKitGTK 4.1,
JavaScriptCoreGTK 4.1, their runtime helpers, CA certificates, bubblewrap
and a working graphical session. Keep the distribution libraries up to date.
The Rust bindings link the runtime sonames. Run from `apps/ozma-browser`:

```sh
cargo build --release --locked
./target/release/ozma-browser --self-test
./target/release/ozma-browser
./target/release/ozma-browser https://example.org/
```

The standalone workspace keeps desktop dependencies out of Core. Use
`--no-js` to disable JavaScript in web pages. The browser's built-in welcome
message is computed once at startup in a separate, host-owned JS context.
`--native-start` selects its reviewed Rust equivalent. Neither option gives
page scripts access to native operations. A source pin mismatch stops startup.
The browser refuses the WebKit sandbox-disable override.

Use Ctrl+L to enter an address, Alt+Left/Right for history, Ctrl+R to reload
or retry, Escape to stop, Alt+Home for the start page and Ctrl+Q to quit.
Ctrl+T opens a tab, Ctrl+Page Up/Down cycles tabs and Ctrl+W closes the
current tab (closing the last tab exits). Ctrl+Shift+T opens a fresh request
for the last closed address. Up to eight committed HTTP(S) addresses, including
query strings, are kept in memory until exit. Live tabs keep independent
histories and share the temporary browsing context. Reopening does not
restore forms, POST bodies, JavaScript state or previous history.

The preview blocks popups, downloads, file selection, permission
requests, authentication prompts and script dialogs. Sites requiring those
features may not work. Network navigation uses WebKit's TLS validation.

## Scope and verification

### Experimental memory controls

`--native-home` displays a GTK start page for pristine tabs. On HTTP(S)
navigation the tab gets a WebKit view with the usual private context and page
settings. Returning Home after visiting a website retains the existing WebKit
path. This option is independent of `--native-start`, which selects the
implementation of the greeting and memory formatter. The normal launch
continues to use WebKit for Home.

![GTK Home with the page JavaScript setting enabled](native-home.png)

In the [six-session trial](plan/README.md#native-home-and-live-tabs), the GTK
page kept switching fast and deferred renderer startup to first navigation.
The [live-tab test](scaling/README.md) covers the separate cost of keeping
JavaScript-heavy sites open.

Use `--memory-budget-mib 384` to request a soft process-tree PSS threshold
of 384 MiB. The default has no budget. Only inactive pristine Home pages
are candidates. Selecting one recreates the local document. A live website,
an active tab or a tab that has visited a website is ineligible. A session
can remain above the threshold indefinitely. This is not a cgroup limit.

`--memory-status` samples the new command's own process tree and exits;
it does not attach to another browser. `--native-start` also opts into Rust
formatting of memory samples. The default formatter uses an isolated JSC
context. Neither path evaluates user-supplied code. `--profile-memory-format`
checks the two paths on synthetic values and prints JSON without opening
a window. See the [source review](graph/memory/README.md).

### Web session boundaries

Only HTTP(S) addresses are accepted; bare hosts default to HTTPS. Use an
explicit `http://` for a local HTTP development server. Ephemeral browsing
does not hide network traffic or promise deletion of operating-system logs.
Use a separate unprivileged desktop session without broker credentials.

`cargo test --locked` covers address handling, CLI rejection and JavaScript
equivalence. `--self-test` compares all 1,440 valid minute inputs without a
display. The optional offline `review_start.py` uses the Ozagia Python
environment to reproduce `src/start.graph`, check the embedded source pin
and reject three mutated operations. The graph is a review artifact. Only
the pinned operation is eligible; web scripts never use this selector.

See [desktop staging](packaging/README.md) for the icon, launcher, payload
tests and OzmaOS application-host limits. This preview has no signed package,
Supervisor registration or tested bootable image. It does not replace the
system default browser.

## Host evidence

Use Python 3.11 or later for the evidence checks. Browser GUI tests require
unprivileged user namespaces for WebKit's sandbox. A denied UID map during
the Bubblewrap check means the host cannot run this suite with its current
policy. Keep the sandbox enabled and use a compatible host.

```sh
bwrap --unshare-user --unshare-pid --ro-bind / / --proc /proc /usr/bin/true
sh check.sh
python3 -B tests/smoke.py "$PWD/target/release/ozma-browser"
python3 -B tests/home_probe.py "$PWD/target/release/ozma-browser"
python3 -B tests/tabs.py "$PWD/target/release/ozma-browser" --output target/tabs.json
./target/release/ozma-browser --profile-js > target/profile.json
python3 -B plan/verify.py target
xvfb-run -a dbus-run-session -- python3 -B verify_sandbox.py "$PWD/target/release/ozma-browser"
sh tests/wave2.sh
```

On Linux x86-64 with WebKitGTK and JavaScriptCoreGTK 2.52.6 and GTK 3.24.41,
the Rust tests, Clippy, staged binary self-test and desktop entry checks
passed. Local X11/XTest runs observed a DOM event, Promise and fetch callback,
the redirected URL, history, reload, rejection of typed `javascript:` URLs,
home navigation, retry after a disconnected response, navigation after
terminating the test renderer, and a `noscript` request in page-JS-off mode.
The independent renderer probe observed a different mount namespace,
`Seccomp=2`, `NoNewPrivs=1` and a JavaScript callback. This is evidence for
the tested host only. See also the [private Wayland session](wayland/README.md)
and [KVM guest with Ozma Core as PID 1](guest/README.md). The OpenSSL loopback probe observed a ClientHello and
no HTTP request with an untrusted self-signed certificate, followed by successful
navigation. A separate client that explicitly trusted the certificate received
HTTP 204. The server may see a reset instead of a specific TLS alert. Public
sites, other TLS failures, production Wayland admission, comprehensive permission denial and OzmaOS
image integration remain unqualified.

Startup order matters: initializing the standalone JSC greeting context
before WebKit stalled the initial request on this host. The ephemeral WebKit
context now initializes first. The sandbox probe exercises the default path.
