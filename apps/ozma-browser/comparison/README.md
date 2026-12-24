# B7.3 · Local browser controls

See also the [nine-session repeat](repeat/README.md) with rotated launch orders.

`evidence.json` records one sequential Linux host exercise per browser. The
`chromium` slot used **Google Chrome for Testing 159.0.8154.6**, the full GUI
binary in Playwright's Chromium cache (revision 1255). The exact unbranded
Chromium arm remains unqualified: no standalone build was found locally and
no downloads were permitted. Firefox was Playwright's GUI build (1509).
Ozma used the existing release executable; its digest identifies the artifact,
and its package version comes from the adjacent manifest.

| Build | 1 tab tree PSS (KiB) | 3 tabs tree PSS (KiB) |
| --- | ---: | ---: |
| Ozma 0.1.0 / WebKitGTK 2.52.6 | 245257 | 346730 |
| Mozilla Firefox 146.0.1 | 441412 | 512257 |
| Chrome for Testing 159.0.8154.6 | 509614 | 733196 |

All six observations had zero missing rollups. Each browser loaded each path
once, reported the same three expected results, exited with status zero and
left zero children at the subreaper. Renderer candidates all showed Linux
Seccomp filter mode and NoNewPrivs. Identification uses WebKit executable,
Firefox web process name or Chromium renderer argument; helpers and spare
renderers can affect counts. These indicators do not attest every sandbox
policy or map processes to tabs.

## Reproduce from this directory

Requires Linux user/network/mount/PID namespaces, `/mnt` as a mount point,
procfs rollups, iproute2, util-linux, GNU timeout, Python 3.11+, Xvfb, xauth,
X11/XTest, dbus-run-session, the sibling `tests` helpers and installed GUI
runtime dependencies. Use trusted local executables. No browser rebuild.

```sh
python3 -B control.py /absolute/firefox /absolute/chrome > evidence.json
python3 -B test_control.py
```

Each arm runs under `unshare -Urnpf` with private procfs and only loopback
up. A nested mapping runs GUI processes as non-root. A fresh temporary home
is bind-mounted privately at `/mnt` to keep Unix socket paths short and
removed on return. The environment is rebuilt; Xvfb and the session bus are
private. `bus.conf` omits service activation across all arms because the
default desktop bus opened a keyring prompt during Chromium-family startup.
No sandbox overrides. The harness bounds each isolated command at 55 seconds
plus a two-second kill grace. The PID namespace contains surviving helpers;
the harness checks browser exit after Ctrl+W and reaps adopted descendants
before namespace teardown. This does not exercise Supervisor cleanup.

The first URL opens at launch. XTest opens two more tabs, enters addresses,
then cycles 3 → 2 → 1 → 3. Identical no-store HTML constructs 2,048 rows,
mutates every third value in a Promise callback, and computes a weighted sum
from DOM text. The path supplies the tab number. Python checks both the
window title and loopback fetch against an independent calculation. The
document digest, ordered loads and callbacks are retained without profiles,
raw logs, addresses or screenshots.

`tests/tabs.py` samples the live browser tree after a one-second settle,
checking PID/start-time membership before and after reading smaps_rollup,
with up to five attempts. Incomplete totals are null; failed milestones are
absent with an abstention. Inspect the JSON and run the tests: emitting a
report alone does not certify completeness. Detached helpers outside the
browser tree, Xvfb, D-Bus and the harness are excluded from tree totals.
PSS includes browser UI, rendering and runtime costs together. This exercise
does not isolate JS or graph cost, measure peaks, impose memory pressure,
establish hardware suitability or support a performance ranking.
