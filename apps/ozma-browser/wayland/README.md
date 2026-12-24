# Private Wayland host trial

From this directory on Ubuntu Noble amd64, as an ordinary user:

```sh
python3 -B -m unittest -v test_probe
python3 -B probe.py
```

The second command is the integration test. It requires the existing
`../target/release/ozma-browser` matching the SHA-256 in `evidence.json`,
its GTK/WebKitGTK dependencies, working WebKit sandbox support, Python 3,
APT with authenticated Noble universe indexes and mirror access, and
`dpkg-deb`. Use a short writable checkout path for Unix socket limits.
`evidence.json` is the successful run's stdout. Failures exit nonzero.

The test copies and verifies the release, downloads Weston and libweston
13.0.0-4build3 with `apt-get download`, checks both archive SHA-256 pins
before use and extracts locally. No installation or index refresh occurs.
Only Weston receives the private library and module paths. It runs the
headless backend, Pixman renderer and kiosk shell with no Xwayland.

Children start with an explicit environment, temporary home and runtime,
unavailable private bus addresses and no inherited desktop endpoints.
GTK is restricted to Wayland. The existing browser sandbox checks remain
in force. A missing socket in the same owner-only runtime must give the
GTK display error before a page load. On the owner-checked live socket,
Weston's in-memory server trace ties an xdg toplevel to its wl_surface,
buffer commit and completed frame request. The loopback fixture mutates
a heading, checks visibility and layout after two animation callbacks,
then POSTs its rendered text. Only the expected body passes.

The harness terminates process groups, reaps orphan helpers as a Linux
subreaper, checks socket removal, closes the HTTP listener and deletes the
temporary tree. Raw protocol logs never go to files. The fixture uses no
credentials or tokens. An uncatchable kill can interrupt cleanup.

This is one Linux host smoke test. The private directory excludes other
ordinary UIDs; same-UID processes and local HTTP clients are trusted.
The missing socket checks endpoint selection, not compositor authorization.
Frame completion does not verify pixel contents. The test does not certify
sandbox policy, OzmaOS integration or production admission.
