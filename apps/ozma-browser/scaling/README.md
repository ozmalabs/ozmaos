# B7 · GUI tab scaling

Browser-tree PSS in KiB, one growing session per build:

| GUI build | 1 | 3 | 5 | 8 | 12 | 16 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ozma 0.1.0 / WebKitGTK 2.52.6 | 268330 | 431590 | 594663 | 820487 | 1122637 | 1409388 |
| Mozilla Firefox 146.0.1 | 429246 | 541712 | 645971 | 718621 | 876881 | 1020779 |
| Google Chrome for Testing 159.0.8154.6 | 592870 | 887545 | 1127689 | 1417096 | 1753525 | 1971624 |
| Ozma, subsequent `--native-home` build | 275212 | 431437 | 592059 | 812600 | 1115083 | 1417587 |

All four arms completed on their first attempt. All 24 samples had complete
rollups and matching renderer sandbox indicators. Each browser passed the
full state trace, exited with status zero and left zero descendants.

Ozma used SHA-256 `8937661339fe15f9eb23e268d4f06016d9f5949e147b71450cf0dea95005e9cb`.
Its package version comes from the adjacent manifest. The local Playwright
builds are Firefox revision 1509 and Chrome for Testing revision 1255
(`chromium` slot). Firefox startup overlapped the end of Ozma by about ten
seconds. PSS can change as other processes share pages. Treat these as
single-session observations on this host. They do not establish a ranking,
peak memory, a per-tab constant, or performance under memory pressure.

The final row is a separate follow-up using the [new ELF](../plan/results/native-admission.json)
with `--native-home`, after the first three sessions. It exercised the same
ledger and click-free keyboard checks. The development host also ran other
jobs during testing. A difference between builds is not attributable to GTK
Home alone. All tabs contained live websites at each milestone.

Each session grows from one tab to sixteen on one loopback origin. The
synthetic order ledger keeps 12,000 records with histories and a Map per
tab, filters and sorts them, and renders 4,000 rows with computed totals.
The Python oracle calculates a weighted checksum from the expected order,
amounts and histories independently of the browser. Each load must produce
both the expected window title and a matching HTTP callback.

At each milestone XTest cycles backward through every tab and wraps to the
newest (at one tab it checks in place). A `v` keystroke increments a JS
revision, edits a history entry and changes a DOM total. The page reads
all displayed totals and selected history values again. Each visit requires
a fresh checksum and revision in both channels. A complete trace has 16
ordered loads, 16 initial responses and 45 edit responses, including every
prior edit's effect. This checks selected live state; it cannot detect every
possible change to an unobserved field.

## Reproduction

Use the Linux dependencies in [comparison](../comparison/README.md). From
this directory, use a private copy of the existing release and absolute
paths to the installed GUI executables. Use fresh output filenames for
additional attempts, including failures.

```sh
set -C
python3 -B scale.py ozma /absolute/private/old-ozma-browser > new-ozma.json
python3 -B scale.py native /absolute/private/ozma-browser > new-native.json
python3 -B scale.py firefox /absolute/firefox > new-firefox.json
python3 -B scale.py chromium /absolute/chrome > new-chromium.json
python3 -B test_scale.py
```

`scale.py` imports `comparison/control.py` for display, version, sampling,
renderer checks and cleanup. It uses the same namespace and private bus
setup with a 110-second timeout plus two seconds of kill grace per arm.
Each launch gets user, network, mount and PID namespaces, private procfs,
loopback only, Xvfb, a clean environment and disposable home mounted at
`/mnt`. The nested mapping runs the GUI as non-root with browser sandboxes
enabled. Renderer candidates must show seccomp filter mode and NoNewPrivs;
these are indicators, not a complete policy audit. Ctrl+W closes tabs and
the child subreaper checks exit and remaining descendants before teardown.
Evidence omits raw logs, profile data, paths, ports and screenshots.

PSS is summed over the live browser process tree after a one-second settle.
The sampler retries up to five times for stable PID/start-time membership
and complete smaps rollups. Detached helpers outside the tree and harness
processes are excluded. Missing measurements stay missing. Inspect the
reports and run the tests; an abstention returns nonzero. The tests check the
archived files, not the `new-*` outputs. Both Ozma modes require their exact
release digests. The archives contain no compiled distributions.
The tests reject stale revisions, reloads, missing points or rollups,
absent renderer evidence, a changed release, failed cleanup and abstentions.
