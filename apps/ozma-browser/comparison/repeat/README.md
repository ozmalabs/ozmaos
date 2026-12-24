# B7.3 · Three fixed blocks on Linux

`raw.jsonl` contains only this exercise, in execution order. Each block ran
sequentially once: **OFC**, **FCO**, **COF**. Each build occupied each position
once. There was no randomization, replacement of failures or pooling with
earlier measurements. `summary.json` binds the raw file by SHA-256.

* O: existing Ozma release (`../../target/release/ozma-browser`). Its package
  version is from Cargo.toml; the runtime query reads installed WebKitGTK.
* F: Mozilla Firefox from `~/.cache/ms-playwright/firefox-1509/firefox/firefox`.
* C: Google Chrome for Testing from
  `~/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome`. The inherited
  `chromium` field selects the launcher and renderer probe only. This exercise
  provides no evidence for an unbranded build.

## Results

All nine arms passed, including all 18 memory and renderer probes and nine
cleanup checks. Tree PSS in KiB, median [minimum–maximum] over three blocks.
Δ is computed per arm as three tabs minus one before summarizing.

| Build | One tab | Three tabs | Δ | Δ by block 1 / 2 / 3 |
|---|---:|---:|---:|---:|
| Ozma 0.1.0 (manifest), WebKitGTK 2.52.6 | 245065 [244611–245069] | 347774 [347569–347778] | 102709 [102709–102958] | 102709 / 102709 / 102958 |
| Mozilla Firefox 146.0.1 | 441659 [441031–444128] | 512727 [510267–513163] | 69035 [68608–71696] | 69035 / 68608 / 71696 |
| Google Chrome for Testing 159.0.8154.6 | 515221 [509737–515326] | 739391 [734535–740365] | 225039 [219314–229654] | 225039 / 219314 / 229654 |

## Reproduce here

Use the same local Linux prerequisites as [the controls](../README.md),
including Python 3.11+, enabled user namespaces, private procfs, `/mnt`,
iproute2, util-linux, GNU timeout, Xvfb, XTest, xauth and D-Bus. Use trusted
local builds. `capture.py` pins SHA-256 for the three executables, control,
bus configuration, X11 and memory helpers and HTML document. Hashes identify
the launch files, not entire dependency installations. Missing or changed
inputs stop preflight. Firefox and Chrome versions come from `--version`.

Verify the recorded run without installing or launching browsers. This checks
the helper files and document, and compares each archived binary digest to
its pin. Fresh capture additionally checks the local executables themselves.

```sh
python3 -B validate.py raw.jsonl
python3 -B test_repeat.py
```

For a separate nine-arm experiment, choose a new filename:

```sh
python3 -B capture.py fresh.jsonl
python3 -B validate.py fresh.jsonl
```

Capture opens its output exclusively, flushes each arm to disk, continues
after individual failures and validates after the last arm. A failed check
suppresses the summary and returns nonzero. Preserve partial files. No arm
is retried. Negative tests mutate copies in memory.

## Measurement boundaries

The launcher mirrors `control.isolated` with temporary homes under this
directory, a relative path to the original bus config and a Python `-B`
entry point importing unchanged `../control.py`. Each `control.run` has a
fresh profile, private Xvfb and bus, PID and mount namespaces, loopback only,
non-root GUI user and a 55 s timeout with 2 s kill grace. No sandbox overrides.
The observer wrapper records the expected substring after the original
title and callback check succeeds (1, 2, 3, 2, 1, 3). Full titles, paths,
addresses, diagnostics and profiles are excluded. Ordered loads and callbacks
must match all three independently calculated DOM checksums exactly.

At one and three tabs, `tests/tabs.py` settles for one second and allows up
to five internal attempts for stable process membership and rollups. Every
sample requires positive tree PSS, RSS ≥ PSS, zero missing rollups and a
positive renderer count below tree size, all candidates reporting Seccomp
filter mode and NoNewPrivs. These are process-name/argument heuristics, not
full sandbox attestation. Cleanup requires exit 0 and zero descendants at
the subreaper. Detached helpers outside the tree and test infrastructure
are excluded. These snapshots include browser UI and runtime costs; they
cannot establish peaks, isolate JS costs or support performance rankings.
