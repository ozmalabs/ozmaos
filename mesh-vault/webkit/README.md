# WebKitGTK 4.1 navigation trial

## Native browser trial

`sh browser.sh` builds Ozma Browser with the optional `vault-trial` feature.
It uses the HTTPS harness below, XTest (`libXtst.so.6`) and the browser's
existing X11 driver. With JavaScript off, the driver invokes the **Vault test**
toolbar handler through F8 for each operation. Only the exact verified fixture
URL `https://127.0.0.1:8443/a` is eligible. Save, update, internal verification,
delete and a new save use fixed markers. Moving to `/b` invalidates the trial
and a new operation is refused. Normal builds omit this control.

The native GTK chooser offers Alpha and Beta, two fixed test entries. Selecting
an entry does not authorize any action. A second dialog identifies the exact
fixed URL, selected account and intended operation. The driver saves both,
updates each, waits for the helper to exit after each update and verifies
distinct account-specific markers from a freshly reopened encrypted database.
Retired entries cannot be selected again within the same trial. Retiring both
ends the trial. Only the browser owns the temporary directory lifetime. The
helpers use a **public, fixed test factor** to reopen this fixture; it offers
no confidentiality against anyone with access to the image. Never use it for
personal data. Browser restart, navigation or cancellation discards the trial.
Every step requires **Allow once**. Deny is the default; Escape, dismissal or
a ten-second timeout cancel the request. The view is checked again after the
dialog exits. The driver verifies default denial, Escape and timeout before
the first helper starts, then refuses an update and verifies the original
revision is still available for a separately approved update. This verifies
the UI state machine; X11 input is simulated and is not proof of user identity.

The optional browser build spawns one disposable child of the same executable
for the encrypted provider. Key derivation and storage run in that child. The
GTK side uses a nonblocking private Unix socket, checks the live view before
confirming dispatch and checks again before displaying a fixed receipt. No
item bytes or unlock factors pass through the socket. One helper per browser
process limits concurrent Argon2 memory use. Switching tabs or navigating drops
the socket; this cannot undo an already confirmed operation. The launcher pauses
its helper before an update, verifies that navigation completes, resumes the
helper and checks it is reaped. A closed socket may produce a stopped-fixture
diagnostic. The helper is a test process, without production admission or
persistent custody. Never deploy it as a password manager. Identity and grants
are synthetic, the page has no form, and there is no trusted display path.
Session data is discarded on navigation. A browser crash can leave temporary
files outside the isolated launcher. The launcher uses a private tmpfs.

## Shared service trial

Both service variants use a new random factor per private directory. The
launcher provides the same 32 bytes on a fresh anonymous pipe for each start
and wipes its mutable buffer at teardown. It does not retain a recovery copy.
The public factor described above applies only to the browser-local profile.

`sh browser.sh session` runs a third variant with the [signed session host](../host/README.md).
It verifies that an intermediate process launching the identical packaged CLI
cannot lock the broker. The direct CLI and browser helper then run the shared
workflow. The host is a research executable, separate from the staged service.

For a second browser run, `sh browser.sh service` stages the Linux broker and
CLI, activates the `vault-service-trial` build and starts the server inside the
private HTTPS namespace. The browser helper sends only allowlisted fixture
commands. The CLI verifies both browser updates, locks the backend and checks
refusal. A fresh service process reopens the same database. Browser verification
and deletion follow; the CLI checks the tombstones. If the server fails, the
bridge does not fall back to the per-browser database. The service owns this
temporary store across tab changes until fixture teardown. The harness pins
the staged CLI and browser executable digests with distinct command lists. CLI
deletion must be denied even while browser deletion is authorized. Controls
require explicit CLI-only grants. This test trusts local build outputs. No general data interface is
available. The normal browser build has neither trial feature enabled.

## Standalone observation trial

Run from this separate Rust workspace with the parent `mesh-vault` crate in place:

```sh
cargo test --locked --offline
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo doc --locked --offline --no-deps
sh run.sh
```

The tests exercise the state transition and parent `destination::check` gates.
`run.sh` builds offline and runs the live assertions with a 45-second timeout.
Use this launcher for network isolation. It starts a private D-Bus session and
Xvfb inside a Bubblewrap network namespace, clears inherited environment
variables and uses temporary `/home`, `/run` and `/tmp` mounts. The host root
is otherwise mounted read-only; this is a harness for trusted fixed fixtures.
Run `fixture.py` only through the launcher. Inside that namespace it creates a
fresh one-day CA and a server certificate with IP SAN `127.0.0.1` on tmpfs.
The standalone launcher also serves a self-signed one-day leaf on loopback
port 8444 with the same IP SAN and serverAuth usage. It is absent from the
trust bundle. All private key files are removed before WebKit starts. Python
serves two fixed pages on port 8443 and checks the ordered GETs. A nested Bubblewrap mount
exposes the public CA as `/etc/ssl/certs/ca-certificates.crt` only to the trial
and its children. No host trust files change. The trial checks WebKit's
fail-on-TLS-errors policy and installs no certificate exceptions.

## Requirements

Linux with nested user/network namespaces permitted, Bubblewrap, Python 3 with
SSL, OpenSSL 3, a GIO TLS backend using the Debian-style CA bundle path above,
xdg-dbus-proxy,
dbus-run-session, Xvfb including xvfb-run, xauth, timeout, Mesa software rendering,
GTK 3, GObject and WebKitGTK 4.1 with its helper processes. The small Rust FFI
links directly to the Linux runtime sonames (`libwebkit2gtk-4.1.so.0`,
`libgtk-3.so.0`, `libgobject-2.0.so.0`). Use current stable Rust/Cargo, a C
toolchain for bundled SQLite and a populated Cargo cache for the lockfile.
GLX is disabled to avoid hardware driver initialization under Xvfb. A GTK
warning about unavailable hardware acceleration is expected. WebKit's own
sandbox is explicitly enabled and checked, as is ephemeral view mode. If
namespaces or sandbox startup fail, the trial fails; there is no fallback.

## Evidence and scope

* **Observed:** WebKit `load-changed` events for two `load_html` calls, the
  view URI at each commit, and `get_tls_info`. The documents contain only
  fixed paragraphs. Their HTTPS `.invalid` base URIs are labels supplied by
  the harness. Neither load makes a TLS connection. Both reported
  `tls_info=false` in the live test and both current-generation checks denied.
* **Observed HTTPS:** `load_uri` navigates to `https://127.0.0.1:8443/a` and
  then `/b`. At both commits WebKit returned the exact expected URI, TLS info,
  a non-null certificate and zero certificate errors. With this evidence the
  parent policy accepted the current generation at each commit. The mock
  approval staged at generation 3 was denied at generation 4.
* **Untrusted HTTPS (standalone only):** a fresh mock approval at generation 4
  becomes invalid when generation 5 starts. For `https://127.0.0.1:8444/a`,
  `load-failed-with-tls-errors` must report the exact URI, a certificate and
  only `G_TLS_CERTIFICATE_UNKNOWN_CA`. The handler consumes the failure without
  retrying. The trial requires `FINISHED` without a commit and the listener
  must receive no HTTP request. A separate policy check uses the failing URI
  as a candidate with a matching origin and generation and denies unverified TLS.
* **Host derived:** each `STARTED` advances a local generation and clears the
  committed state. The pending mock approval becomes invalid immediately,
  before the next commit in each pair. Its old generation is retained to test rejection.
* **Synthetic:** expected origin, action, main-frame flag, mixed-content and
  opacity flags. For the in-memory pair only, a positive control sets verified TLS to true and
  stages a mock approval at generation 1. On the second same-origin commit
  the parent policy accepts generation 2 and denies generation 1 with every
  other input identical. No live authorization is issued.

This does not establish coverage for other TLS errors, redirects, other failed loads, subframes,
same-document changes, process replacement or concurrent approvals. Unexpected
event sequences may abort the test. JavaScript is disabled. There is no DOM
inspection, form handling, vault access, secret delivery or broker integration.
