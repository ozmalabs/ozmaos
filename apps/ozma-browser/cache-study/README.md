# Experimental WebKit cache model · ledger study

This directory holds a lab patch and measurements. The application outside
the lab has no new flag. The first baseline was built from an unmodified copy
of the app; the candidate was rebuilt in the same directory. Both used
`cargo build --release --offline --locked` (Rust/Cargo 1.100.1, x86_64 Linux).
Only the candidate received `--compact-cache`. Neither arm used native Home,
memory limits, or other flags.

## Results

Browser-tree PSS in KiB, in run order. Deltas are candidate minus baseline
within each pair; negative means less memory with the switch.

| Tabs | B1 | C1 | C2 | B2 | C1−B1 | C2−B2 | Mean delta |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 175943 | 150159 | 169593 | 144767 | −25784 | +24826 | −479 |
| 3 | 334361 | 316589 | 337429 | 314535 | −17772 | +22894 | +2561 |
| 5 | 494749 | 486217 | 506206 | 516193 | −8532 | −9987 | −9259.5 |
| 8 | 716951 | 713867 | 730205 | 788156 | −3084 | −57951 | −30517.5 |
| 12 | 1017903 | 1039106 | 1039852 | 1079463 | +21203 | −39611 | −9204 |
| 16 | 1314171 | 1386139 | 1344442 | 1372296 | +71968 | −27854 | +22057 |

All four attempts completed on the first try, including the 61 events per
session, 24 complete samples with matching renderer indicators and clean
teardown. At 16 tabs the pairs disagree (+70.3 and −27.2 MiB); the candidate
averaged 21.5 MiB higher (+1.64% relative to mean baseline). Only 5 and 8
tabs showed decreases in both pairs. There is no consistent saving across
the range. Other host work, including compilation, overlapped the study.
A separate clean replay build reproduced both [ELF hashes](results/builds.json).

## Scope

The switch calls [webkit_web_context_set_cache_model](https://webkitgtk.org/reference/webkit2gtk/stable/method.WebContext.set_cache_model.html)
on the ephemeral context before creating views. WebKitGTK documents the
default as WEB_BROWSER and [DOCUMENT_VIEWER (0)](https://webkitgtk.org/reference/webkit2gtk/stable/enum.CacheModel.html)
as disabling caching, including remote resource caching, for use cases such
as viewing one local document. The policy covers all views in the context.
WebKit controls the underlying caches. The patch makes no separate page
cache, script, graphics, process or sandbox changes. The benchmark verifies
the binary and arguments; it does not trace WebKit internals or cache hits.

The [ledger](../scaling/README.md) serves inline documents and callbacks
with `Cache-Control: no-store`. All tabs retain live JS objects and DOM rows.
This workload has little opportunity for remote resource reuse. A policy
that reduces reuse may add network traffic and revisit latency in everyday
browsing. Neither was measured. Keep the switch experimental.

## Method and reproduction

The order is baseline, candidate, candidate, baseline, in separate sequential
sessions. Each arm uses the existing `scaling/scale.py` with just the lab
digest lookup, launch flag and report annotations changed. The inner runner
checks each ELF against `results/builds.json` before launch. The original
namespace isolation, disposable home, loopback server, Xvfb, private bus,
renderer checks and cleanup remain in place. Seccomp filter mode and
NoNewPrivs are indicators only. Each complete session requires ordered loads
1–16 and 61 checksum callbacks (16 initial and 45 edits) with corresponding
titles, all six complete browser-tree PSS samples, and a clean exit with zero
remaining descendants. Measurements are snapshots; concurrent host activity
can affect shared-page accounting. Two pairs cannot establish significance.

Use the [host prerequisites](../comparison/README.md), GNU patch, the locked
Cargo dependencies cached locally, and a fresh destination outside the app.
From this directory:

```sh
python3 -B test_study.py
python3 -B test_study.py results
python3 -B run.py /tmp/opencode/ozma-compact-replay
python3 -B test_study.py /tmp/opencode/ozma-compact-replay/cache-study/results
cd /tmp/opencode/ozma-compact-replay
cargo test --release --offline --locked
```

The replay copies the app excluding `.git`, `target`, bytecode directories
and this study's archived results. It builds the baseline, applies `lab.patch`
in the copy, builds the candidate, then runs all four attempts. New results
stay in that copy. Failures retain their numbered reports; a missing JSON
response is recorded as an abstention. No automatic retries. The no-argument
tests pin the archived hashes and exercise rejection cases. The table command
checks the supplied directory against its own manifest and warns if builds
differ. Both reuse the existing scaling evidence validator, including its
WebKitGTK 2.52.6 version check.
