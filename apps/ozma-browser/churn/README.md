# B7.2 · Ozma loopback churn

From this directory, use a **fresh numbered output** for each attempt. Requires
the existing `../target/release/ozma-browser`, the Linux GUI dependencies in
`../tests/smoke.py`, readable process rollups, cgroup v2 memory and swap peak
counters, and an unprivileged systemd user manager.

```sh
set -C
systemd-run --user --scope -p MemoryMax=1G -p MemorySwapMax=0 -p RuntimeMaxSec=190 python3 -IB trial.py > trial-03.json
python3 -IB test_trial.py
```

The worker has 160 seconds. The outer scope bounds cleanup too. Keep failed
outputs; the evidence tests check the latest numbered file, including failure
or truncation. Reports omit titles, nonces, profile paths, addresses, raw logs,
PIDs and unit names. The binary digest identifies the executable tested.

One browser runs on private Xvfb and D-Bus with temporary HOME, XDG and scratch
directories and an allowlisted environment. Ozma enables and checks the WebKit
sandbox at startup. No override is supplied. This exercise relies on that
startup check; it does not independently audit renderer confinement.

`tests/pressure.py` supplies the loopback fixture and exit summary parser.
The GET page and POST receipt each contain a JS-edited input with no HTML
default. Each revisit requires the original random nonce and a later timer
tick after activation; the title only advances while the edit survives.
Request checks require one GET each for `live` and `submit`, one valid POST
for `receipt`, and zero replay GETs or malformed POSTs throughout the run.
Both documents share a single origin. Edits are scripted, without keyboard
input or autofill.

Six times, open one fresh Home, select the receipt for an eight-second hold,
reactivate Home, close it, then revisit both documents. Only one pristine
Home can be inactive in each round. Once reactivated it remains selected
until closed. The exit summary must therefore show exactly six suspensions
and six restorations. These are aggregate counts; there are no transition
timestamps. The explicit `--memory-budget-mib 1` forces policy pressure even
when the host scope has ample room.

The 1 GiB limit includes the harness, display, bus, fixture and browser.
`memory.events` and peak bytes cover that scope. PSS and RSS in KiB cover
only the browser tree via `tests/tabs.py`; membership is checked immediately
after each sample. Shared mappings can be charged to another cgroup while
contributing to browser PSS; PSS can exceed the scope peak. Cleanup requires
Ctrl+Q status zero and only the reporting
process remaining in the scope after session shutdown and profile removal.
This is a bounded host exercise. It provides no physical device qualification,
natural memory exhaustion threshold, cross-browser comparison, separate graph
or JS cost estimate, or Supervisor teardown evidence.

## Retained attempts

`trial-01.json` passed in 73.11 s with six pairs, 13 complete samples and
214.52 MiB scope peak. It predates a readability change to the tick predicate
and a guard against direct invocation of the private worker. The two attempts
ran in separate scopes with some time overlap; these are functional checks,
not independent performance benchmarks.

`trial-02.json` (final harness) passed in 73.11 s with six pairs, 13 complete
samples and 215.21 MiB scope peak. Both attempts preserved both drafts and
JS state, recorded one POST each, exited zero and left no session processes.
Swap peaks and all memory event counters were zero.
