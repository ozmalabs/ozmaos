# B7.4 · two offline operation profiles

From `apps/ozma-browser`, with Python 3.9+ (stdlib) and the existing release
binary and its runtime libraries:

```sh
python3 -B costs/test_diagnose.py -v
python3 -B costs/diagnose.py
```

The second command prints a fresh sanitized report. `report.json` records one
shared-load run. Six sequential pairs each launch `--profile-js` and
`--profile-memory-format` in separate fresh processes, reversing launch order
every pair. Each invocation has a 15 s timeout. A failed check or process
aborts the report. Raw profiles, paths, process PSS and stderr stay out of it.

The runner pins both JS files and their reviewed syntax trees. It checks the
greeting graph evidence digest and source link; the formatter graph embeds a
source digest followed by the separately hashed tree. See `../graph/` for
graph regeneration. Static graph sites give no execution or allocation counts.
Python reconstructs four full minute cycles or 4,096 synthetic KiB inputs,
then hashes concatenated UTF-8 outputs with FNV-1a-64. Greeting exports two
checksums. Formatter exports one expected checksum; the release code checks
each timed batch internally. Parity, order and attribution rely on producer
claims; these checks cannot authenticate a binary or recover individual calls.

Each process warms one batch per arm and times eight pairs, JSC first on even
zero-based indices. Divide positive integer batch ns by 5,760 (greeting) or
4,096 (formatter) **once**. The report gives min/median/max across 48 batch
averages per arm, six ordered process medians, and same-index JSC/Rust ratios
overall and split by first arm. Ratios precede rounding. These are correlated
batch averages; individual latency distributions are unavailable.

| Warm call, ns (median [min–max]) | JSC | Rust | Median paired ratio |
|---|---:|---:|---:|
| Greeting | 1288.5 [1242.5–1482.7] | 19.7 [17.9–22.4] | 66.9× |
| Formatter | 1551.3 [1413.2–3710.0] | 60.3 [58.1–113.6] | 25.5× |

Formatter JSC setup (verification and context creation) took 2.858 ms median
[2.753–3.062], dividing ns by 1,000,000 separately. Greeting setup and Rust
setup are unavailable. Warm timings include ownership, checksumming and drop,
plus the JSC bridge. Shared scheduling may widen ranges.

Per process, greeting's separate untimed pass observed 92,160 owned JSC value
handles versus zero on Rust and 576,000 UTF-8 output bytes per arm. Formatter
estimates 65,536 versus zero handles from two per JSC call and 374,624 bytes
per arm from reference outputs over eight batches. These count handle events
and logical payload only. JS heap bytes, allocation counts, copy volume,
browser memory savings and whole-browser performance remain unmeasured.
