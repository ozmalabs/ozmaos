# WebKitGTK 4.1 navigation trial

Run from this separate Rust workspace with the parent `mesh-vault` crate in place:

```sh
cargo test --locked --offline
sh run.sh
```

The tests exercise the state transition and parent `destination::check` gates.
`run.sh` builds offline and runs the live assertions with a 45-second timeout.
Use this launcher for network isolation. It starts a private D-Bus session and
Xvfb inside a Bubblewrap network namespace, clears inherited environment
variables and uses temporary `/home`, `/run` and `/tmp` mounts. The host root
is otherwise mounted read-only; this is a harness for trusted fixed fixtures.

## Requirements

Linux with nested user/network namespaces permitted, Bubblewrap, xdg-dbus-proxy,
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
* **Host derived:** each `STARTED` advances a local generation and clears the
  committed state. The pending mock approval becomes invalid immediately,
  before the second commit. Its old generation is retained to test rejection.
* **Synthetic:** expected origin, action, main-frame flag, mixed-content and
  opacity flags. A separate positive control sets verified TLS to true and
  stages a mock approval at generation 1. On the second same-origin commit
  the parent policy accepts generation 2 and denies generation 1 with every
  other input identical. No live authorization is issued.

This covers missing TLS evidence, not certificate validation against a server.
It does not establish coverage for redirects, failed loads, subframes,
same-document changes, process replacement or concurrent approvals. Unexpected
event sequences may abort the test. JavaScript is disabled. There is no DOM
inspection, form handling, vault access, secret delivery or broker integration.
