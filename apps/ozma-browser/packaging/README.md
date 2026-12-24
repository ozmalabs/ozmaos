# Ozma Browser — Linux desktop staging

From this directory, as an unprivileged user with GNU coreutils, supply an
already-built GUI executable and a **new** absolute directory under a trusted,
writable parent. Use a fresh path after any partial copy failure.

```sh
DESTDIR="$PWD/browser-stage" sh stage.sh /absolute/path/to/ozma-browser
sh test.sh
```

The script only copies the executable, freedesktop entry and scalable hicolor
icon into a private `DESTDIR/usr` tree. It refuses existing destinations,
including `/`. It never runs the input, installs packages, refreshes desktop
databases or sets a default handler. The launcher expects `ozma-browser` on
`PATH` and passes at most one HTTP(S) URL. Tests use a dummy executable and
require `desktop-file-validate` (desktop-file-utils) and Python 3.

Runtime: Linux x86-64, a GTK 3 graphical session, WebKitGTK 4.1 with
JavaScriptCoreGTK 4.1 and matching web/network process helpers, system CA
certificates, and working WebKit sandbox support (including bubblewrap and
xdg-dbus-proxy where required by the distribution).

This desktop preview has no OzmaPack qualification or Supervisor registration.
The [OzmaOS development app host](../../../docs/app-host-runtime.md) separately
requires a root-owned trusted catalog, pinned ML-DSA-65 publisher, signed
portable-app manifest, executable digest, local capability policy, workload
UIDs, durable replay state and delegated cgroup v2 controllers. Its current
health and private settings grants do not establish graphical session access.
Display access and sandbox operation under the workload identity would need
separate validation. Staging needs no broker credentials or device grants.
