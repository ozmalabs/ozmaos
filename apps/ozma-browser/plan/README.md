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
for fresh measurements. B4–B8 remain unqualified.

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
