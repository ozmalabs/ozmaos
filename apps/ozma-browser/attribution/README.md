# Ledger process attribution

One growing session each, Ozma `d2ff1cd7` (WebKitGTK 2.52.6) followed by
Firefox 146.0.1. Cells show **processes / PSS KiB**. Differences are Ozma
minus Firefox in KiB. All twelve samples passed on attempt one, including
the original continuity, renderer and cleanup checks.

| Tabs | Ozma tree | Firefox tree | Δ tree PSS | Ozma renderers | Firefox renderers | Δ renderer PSS | Δ renderer anon PSS |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 8 / 275048 | 7 / 430877 | -155829 | 1 / 150087 | 1 / 62092 | +87995 | +32745 |
| 3 | 20 / 357110 | 10 / 539047 | -181937 | 3 / 270222 | 3 / 152297 | +117925 | +99367 |
| 5 | 32 / 496727 | 12 / 598240 | -101513 | 5 / 407781 | 5 / 236690 | +171091 | +166763 |
| 8 | 50 / 716242 | 15 / 696182 | +20060 | 8 / 616681 | 8 / 354393 | +262288 | +266226 |
| 12 | 74 / 1013445 | 19 / 839244 | +174201 | 12 / 895751 | 12 / 507313 | +388438 | +396250 |
| 16 | 98 / 1311648 | 23 / 988807 | +322841 | 16 / 1175558 | 16 / 652354 | +523204 | +528734 |

At 16 tabs, equal renderer counts mask a 523,204 KiB renderer PSS gap.
Anonymous PSS accounts for 528,734 KiB of that difference; other backing
and rounding offset 5,530 KiB. Outside renderers, Ozma used 200,363 KiB
less PSS, even with 64 bwrap processes (16,172 KiB combined).

| 16-tab renderers, KiB | Private dirty | Shared clean | Shared dirty | Anonymous PSS |
| --- | ---: | ---: | ---: | ---: |
| Ozma | 1112916 | 2569336 | 0 | 1112916 |
| Firefox | 578512 | 1354628 | 147652 | 584182 |

The host was shared with concurrent work. CPU load and page sharing were
uncontrolled; Ozma tree file PSS alone fell from 159,866 to 87,966 KiB
between one and three tabs. These are observations at matched workloads,
not a repeatable crossover estimate or a causal explanation.

## Reproduce

Use the [scaling dependencies](../scaling/README.md) and Linux procfs with
`smaps_rollup` including `Pss_Anon`, `Pss_File`, `Pss_Shmem` and `Pss_Dirty`.
From this directory, run the arms sequentially. The harness checks the exact
Ozma release and Playwright Firefox revision 1509 executable hashes in `PIN`.
The Firefox digest covers the executable only. Keep new attempts separate:

```sh
set -C
python3 -B attribute.py native "$PWD/../target/release/ozma-browser" > new-native.json
python3 -B attribute.py firefox "$HOME/.cache/ms-playwright/firefox-1509/firefox/firefox" > new-firefox.json
python3 -B test_attribute.py
python3 -B summary.py
```

The first two commands validate their own output; any incomplete or invalid
run returns nonzero. Tests check the archived files and synthetic failures.
The summary reads `native.json` and `firefox.json` after validating both.
`attribute.py` imports the unchanged `scaling/scale.py`, redirects its launcher
to this entry point and a temporary directory here, and installs a measurement
hook in the isolated child. It retains `--native-home` for Ozma, loopback-only
network, private PID and mount namespaces, non-root GUI, Xvfb, private bus,
disposable profile, 110 s timeout and subreaper cleanup. The page is the live
ledger throughout sampling; no Home screen is measured.

The original exercise checks titles and callbacks on 16 ordered loads and 45
edits, revisiting every tab at each milestone. `test_scale.valid` checks the
entire synthetic revision/checksum trace, document hash, version, renderer
sandbox indicators, complete samples and clean exit with zero descendants.
The original renderer probe runs inside the sample and is returned to the
exercise from that same pass. Every candidate must show seccomp mode 2 and
NoNewPrivs 1. These indicators do not verify the full sandbox policy.

## Reading a sample

After one second, collect the browser and live descendants across threads.
Require identical PID, start tick and role maps before and after reading each
process rollup once and probing renderers; retry at most five attempts total.
This guards against observed churn and PID reuse. Reads are sequential and
cannot guarantee an atomic snapshot. Harness processes and detached helpers
outside the tree are excluded. Only fixed role labels and aggregates survive;
no process identifiers, raw commands, profile contents or logs are archived.

`browser` is the root. Renderer matching follows `comparison/control.py`:
Ozma argv[0] ends in WebKitWebProcess; Firefox comm starts with Web Content
or Isolated Web. Other names use fixed executable suffixes (Ozma) or comm
labels (Firefox); `other` retains all unmatched costs. Labels describe process
groups and do not establish which tab or subsystem owns a page.

All memory fields are KiB. Tree totals sum the very same rows as `roles`.
`pss_anon_kib`, `pss_file_kib` and `pss_shmem_kib` split PSS by backing,
with up to 2 KiB lost per process to rounding. `private_dirty_kib`,
`private_clean_kib`, `shared_clean_kib` and `shared_dirty_kib` partition RSS;
shared resident pages can recur across processes. Shmem PSS is a backing
category, distinct from shared RSS. Dirty PSS overlaps the backing categories;
SwapPss is separate. None of these counters identifies JS heap, DOM, allocator
overhead or reclaimable bytes.
