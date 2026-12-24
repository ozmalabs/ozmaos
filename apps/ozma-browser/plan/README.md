# Browser and JavaScript delivery DAG

![Dependency graph for the browser and JavaScript stack](browser.drawio.png)

The [editable graph](browser.drawio) is the dependency source. Each phase
has a `wave` and an `accept` criterion. Run `python3 -B plan/check.py` from
the application directory to reject cycles, missing joins and invalid phase
order, and print the acceptance criteria. A scheduled phase still needs its
own evidence. Passing this check alone does not qualify a phase.

| Wave | Work | Depends on | Evidence required |
|---|---|---|---|
| 0 | B1 Linux host | — | Sandboxed web process, navigation, JS parity and staged executable |
| 1 | B2 native tabs | B1 | Independent live documents and histories, close, switch, reopen, clean exit |
| 1 | B3 JavaScript and memory | B1 | Reviewed graph and profile for owned JS; complete browser-tree samples at tab milestones |
| 1 | W1 integrated acceptance | B2, B3 | Same release build passes B1, live tab tests, sandbox and profile verification |
| 2 | B4 native placement | W1 | Prove operation identity, input bounds, fallback, observable behavior and measured benefit before enabling a candidate |
| 2 | B5 residency | W1 | Recover eligible tabs under pressure; preserve edits and avoid replaying side effects |
| 2 | B6 OzmaOS integration | W1 | Signed admission, session-scoped grants, revocation and teardown |
| 3 | B7 device qualification | B4, B5 | Matched performance, correctness and recovery on low-memory hardware |
| 4 | B8 desktop image | B6, B7 | Boot, session launch, browser isolation, update and rollback on an image |

B2 and B3 can be developed independently. The live memory measurement needs
the tab UI, so run it at W1. B4 and B5 share the baseline but neither assumes
that native storage saves memory. B6 can proceed independently of hardware
testing. A deployed browser needs both device and OS evidence.

## Wave 1 results

**W1 passed on the Linux x86-64 host.** The same release executable passed
the original smoke test, JavaScript-off and renderer recovery cases, sandbox
probe, [tab lifecycle](results/tabs.json) and [owned JS profile](results/profile.json).
Nine Rust tests, four offline graph tests and staging checks passed. The
browser preserves live JS timers during switches and separate back histories.
Reopen made a fresh HTTP request. No disk session restoration was tested.

| Local pages | Browser tree PSS | Processes |
|---|---:|---:|
| One | 195.8 MiB | 8 |
| Two | 233.8 MiB | 14 |
| Three | 269.4 MiB | 20 |
| Close third | 233.2 MiB | 14 |
| Reopen, then close to one | 197.1 MiB | 8 |

These are five whole-tree samples in one Xvfb run. The process set changed
between milestones. Deltas do not establish exclusive memory ownership or a
stable cost per tab. B5 still needs matched pressure and recovery tests.

The [profile join](results/graph.json) matched the reviewed greeting's source
digest and 15 nodes. Across eight alternating batches of 5,760 calls per
implementation, the checksums agreed. A separate pass recorded 92,160 JSC
value handles and 576,000 output bytes; Rust returned the same byte count.
These observations include host conversions and do not count heap allocations
or predict browsing performance. The [graph](../graph/README.md) identifies
four static candidates. No third-party page code was profiled or replaced.

Run `python3 -B plan/verify.py` from the app directory to check the archived
profile and memory evidence. See the [host commands](../README.md#host-evidence)
for fresh measurements. See below for the subsequent Wave 2 host results.

## Wave 2 scope and reproduction

Run `sh check.sh` and then `sh tests/wave2.sh` from the browser directory.
The second command uses an isolated desktop for each arm, writes into a
fresh temporary evidence directory and prints its location. The 1 MiB
threshold deliberately forces pressure. It is not a proposed browser limit.
The default/budget and budget/default pairs each hold five inactive Home
tabs alongside three live sites. After activation, the test navigates those
Home tabs to five new sites. The final sample therefore measures eight live
pages. The test also revisits edited forms and checks exactly one POST per
arm. The negative control first checks host history behavior and then verifies
that a tab which visited a site before returning Home stays protected.

The [B4 operation](../graph/memory/README.md) is limited to browser-owned
memory values. The [B6 admission report](../admission/report.json) binds the
tested executable digest to the synthetic manifest test. Four library tests
exercised signature and replay validation, local policy, capability denial
and session revocation. A fifth tested owner-specific shutdown with a simulated
backend. Only Health was authorized. **B6 graphical admission remains blocked**
because the host lacks supported display/session grants and verified isolated
launch and teardown. No boot, hardware or image qualification follows.

## Wave 2 results

**B4 and B5 passed their bounded Linux host checks. B6 is partial.** B7 can
now test hardware; B8 still requires B6 and B7. No default changed. The
release build passed 16 Rust tests, the prior tab and sandbox probes and the
JS-off and renderer recovery cases. `python3 -B plan/verify_wave2.py` checks
the archived reports; `python3 -B plan/test_wave2.py` exercises refusals.

The [formatter profile](results/formatter.json) matched 4,096 inputs. Median
time per 4,096-call batch was 6.736 ms in JSC including the bridge and 0.250 ms
in Rust. This is an operation measurement, not a browser speed estimate.

| Order | Default PSS with five inactive Homes | Budget PSS | Difference | Budget minus default after all sites live |
|---|---:|---:|---:|---:|
| [Default then budget](results/pressure-ab.json) | 392,795 KiB | 286,746 KiB | −27.0% | +11,299 KiB |
| [Budget then default](results/pressure-ba.json) | 438,839 KiB | 280,890 KiB | −36.0% | −976 KiB |

Both budget arms suspended and restored five Home views. All four sessions
preserved the probe state, submitted exactly one POST and exited cleanly.
The negative test observed zero suspensions after a website visit followed
by Home. Its unbudgeted control required address navigation to revisit the
site, so it does not establish Back restoration across that transition.
Savings apply only during the controlled inactive-Home interval. Initial
PSS also varied between arms. There is no demonstrated saving for eight
live sites and no measured benefit for arbitrary website eviction.

## Wave 3 host results

**B7 is partial.** Four [Linux cgroup trials](../limits/README.md) passed
with 4,096, 2,048, 1,024 and 512 MiB effective limits and zero swap. Each
recorded all five tab milestones, the browser and both WebKit process types,
and a clean scope exit. Scope peaks were 218.3–219.7 MiB, with no OOM events.
The scope includes test infrastructure and charges shared pages differently
from PSS. The short workload did not reach its limits. It cannot establish a
minimum device size or replace target-board testing.

Both [1 GiB churn attempts](../churn/README.md) completed six suspend/restore
cycles with one POST, live edits preserved and no OOM. They overlapped in
separate scopes; use them for functionality only. The 1 MiB application
threshold forced transitions. [Six fresh JS profile pairs](../costs/README.md)
measure two owned operations including bridge overhead. No inference about
whole-page speed or web content allocation follows.

**B6 remains partial.** The [display model and probes](../admission/README.md)
denied crossed X credentials. [Two real teardown cases](../teardown/README.md)
drained all eight observed process identities each while preserving an
unrelated process. The forced case used a private cgroup, not the Supervisor.
The [staging test](../admission/staging/README.md) verified a detached
signature over the release executable, launcher and icon with a disposable
key. It is not a production package. B8 still needs authenticated compositor
access, real session revocation and cleanup, physical device results and an image.

Run `python3 -B plan/verify_wave3.py` from the app directory to cross-check
saved release identities, controls and host evidence. Reproduction commands
and host requirements are in each linked study.

### B7.3 · Local page controls

The [comparison](../comparison/README.md) exercised the same loopback DOM
and Promise workload. The available Chromium-family executable identified
itself as Google Chrome for Testing. Keep unbranded Chromium coverage open.

| Browser | One tab, tree PSS | Three tabs, tree PSS |
|---|---:|---:|
| Ozma Browser 0.1.0 / WebKitGTK 2.52.6 | 239.5 MiB | 338.6 MiB |
| Firefox 146.0.1 | 431.1 MiB | 500.3 MiB |
| Google Chrome for Testing 159.0.8154.6 | 497.7 MiB | 716.0 MiB |

Each browser produced the expected page results at both milestones. All six
samples had complete process rollups. These are snapshots of one run per
browser, not peak measurements or evidence that a specific JS operation
caused the differences. Browser features and process models differ.

### Rotated browser orders

The [repeat experiment](../comparison/repeat/README.md) used three fresh
blocks, rotating the launch order so each browser ran first, second and last
once. All nine sessions passed the page, renderer and cleanup checks. These
medians exclude the original observation above. The last column takes the
median of within-session differences, so it may differ from subtracting the
two displayed medians.

| Browser | One tab PSS | Three tabs PSS | Increase for two more tabs |
|---|---:|---:|---:|
| Ozma Browser | 239.3 MiB | 339.6 MiB | 100.3 MiB |
| Firefox | 431.3 MiB | 500.7 MiB | 67.4 MiB |
| Google Chrome for Testing | 503.1 MiB | 722.1 MiB | 219.8 MiB |

Ozma had the lowest observed totals. Firefox had the smallest increase in
each block. The small local document cannot predict memory growth for
arbitrary websites, longer sessions or more tabs.

### Home activation observations

`sh tests/wave2.sh` also records five selections per arm. Run
`python3 -B plan/activation.py DIRECTORY` on the printed evidence directory.
The original Wave 2 files predate this instrumentation and remain unchanged.

The first interval begins before Ctrl+PageUp and ends when the X11 window
title contains Home. The next interval includes typing the loopback URL and
pressing Return. The last begins when the key helper returns and ends on the
first matching JS title. The helper sleeps 12 ms per chord; the title poll
can add 50 ms, and the new document updates its title on a 200 ms timer.
The Home title may precede rendering, and work can overlap address entry.
These are coarse interaction observations, not paint times or a measurement
of reconstruction cost alone.

| Order | Default switch to title, median | Budget switch to title, median | Budget minus default PSS during inactivity |
|---|---:|---:|---:|
| [Default first](results/activation/pressure-ab.json) | 12.2 ms | 363.3 ms | −146,054 KiB |
| [Budget first](results/activation/pressure-ba.json) | 12.3 ms | 363.5 ms | −130,666 KiB |

Both budget arms restored five of five views. The additional observed delay
was about 351 ms in both orders. Median time from the address helper returning
to the first probe title was 200.8–200.9 ms in all four sessions. These host
results support keeping Home reclamation optional. Run `python3 -B plan/activation.py`
without arguments to check the retained observations.

## Native Home and live tabs

`--native-home` gives pristine tabs a GTK representation. The greeting still
comes from the chosen execution path; GTK owns the presentation until an
accepted navigation creates the WebKit view. The GTK controls use the normal
HTTP(S) policy. Historical pages stay in WebKit. The [GUI probe](../tests/home_probe.py)
checked for zero WebKit web processes at 1, 2 and 16 pristine tabs and verified
promotion, redirects, switching, closed-address recovery and JS-off behavior.

The [matched trial](results/native-home.json) ran default, budget, native,
native, budget, default on the [same release](results/native-admission.json).
Budget and native both used the 1 MiB application trigger. Each session held
five inactive Homes with three live sites, then navigated each Home to its own
loopback probe. All sessions retained form and JS state and submitted one POST.
Budget restored all five views each time. GTK Home required no suspensions.

| Mode, in order | Inactive PSS MiB | Switch → title ms | After Return → JS title ms | Full interaction ms |
|---|---:|---:|---:|---:|
| Default | 441.1 | 12.2 | 200.8 | 590.0 |
| Budget | 296.9 | 363.2 | 201.4 | 942.3 |
| Native | 289.7 | 12.3 | 454.7 | 843.5 |
| Native | 296.2 | 12.3 | 455.7 | 845.0 |
| Budget | 297.3 | 363.9 | 201.6 | 944.1 |
| Default | 440.4 | 12.3 | 200.9 | 589.5 |

Times are medians of five observations. The full interval includes XTest
address entry (~377 ms) and a page timer. The first default two-site baseline
was 214 MiB versus 255.7–257.1 MiB in the other sessions. Other host activity
and shared pages affect PSS. The observed 32.7–34.3% difference vs default
applies only during inactivity. After all eight sites were live, PSS ranged
from 462.5 to 467.6 MiB. GTK saves the wait on selection but delays first
navigation. Keep this mode opt-in.

```sh
python3 -B tests/home_probe.py target/release/ozma-browser
python3 -B plan/native_home.py plan/results/native-home.json
python3 -B plan/native_home.py --binary target/release/ozma-browser target/new-trial.json
```

The [16-tab ledger exercise](../scaling/README.md) found smaller Ozma tree
PSS than Firefox through five tabs, then larger totals at 8, 12 and 16.
All builds retained edits across 45 checks per session. Keep the two Ozma
builds separate. [Desktop integration gates](../admission/desktop-gates.md)
remain open for authenticated graphical authority, device and image testing.

## Renderer memory and guest boot

At 16 live tabs, [role attribution](../attribution/README.md) found 523,204 KiB
more renderer PSS in Ozma than Firefox, offset by 200,363 KiB less outside
the renderers. Anonymous memory accounted for most of the renderer difference.
Procfs cannot distinguish JS, DOM, graphics or allocator ownership within it.
The [cache model](../cache-study/README.md) gave inconsistent results. The
[pressure setting](../renderer-study/README.md) reduced 16-tab tree PSS by
40.4 and 43.4 MiB on replay. Neither change ships in the release.

The [Wayland probe](../wayland/README.md) exercised a private headless Weston
session. A separate [guest](../guest/README.md) booted the real Core PID 1 and
forked Supervisor alongside an unprivileged Xvfb browser fixture in 2 GiB
with no NIC. Two local builds of the final initramfs matched exactly. The
renderer sandbox, loopback JS, 16 pristine tabs and JS-off case passed.
This is development evidence only. B6 needs authenticated graphical grants,
B7 needs a physical board and B8 still needs a managed desktop image and
verified update/recovery. The companion fixture does not supply those grants.
