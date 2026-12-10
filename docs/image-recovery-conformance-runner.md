# Development image and recovery conformance runner

[`scripts/run-image-recovery-conformance.py`](../scripts/run-image-recovery-conformance.py)
keeps the retained Secure Boot 2A and trial/fallback 3A guest artifacts
checkable, while separately running focused update/recovery model selectors.
[`image-recovery-evidence-v1.json`](test-vectors/image-recovery-evidence-v1.json)
pins the retained log and UKI SHA-256 values and their expected markers.

Run the model selectors on any supported development host:

```sh
python3 scripts/run-image-recovery-conformance.py
```

On the evidence host, require the pinned QEMU files and emit a report:

```sh
python3 scripts/run-image-recovery-conformance.py \
  --require-retained \
  --report /tmp/ozmaos-image-recovery-conformance.json
```

The retained evidence check passed 2A signed A/B/recovery boots, both firmware
rejections (wrong signer and altered UKI), and the supplemental 3A A seed, B
trial interruption, A fallback, and manually selected recovery boot. The
runner verifies the recorded log and UKI hashes before checking markers. Its
model selectors cover lost-reply continuity, denial without continuity,
publication-cut recovery/uncertainty, signed counted-trial selection, and the
3A trial-write model's receipt/value bounds. The bounded model selector confirms
that exact receipt replay still works at capacity and a new mutation fails
without changing the committed revision.

Current retained run report SHA-256:
`1bfe32b21bd15fbb9871657ee20342fd40508d6ad641f29024e6fad4567a7bcd`.
Pinned evidence fixture SHA-256:
`94cb29641b5b64cb8e6e0e6889b6890ecfa07d7cfa5b5fb474d319cc5e5c7127`.

A fresh 2026-12-11 provisional boot-count run replaced an incomplete retained
directory and passed all four phases with a 60-second observation window per
QEMU boot. Its closed report is
`/tmp/ozmaos-bootcount-next-2026-12-11-60s/bootcount-trial-report.json`
(SHA-256 `bfbe2c19bac4a05ca6617a16be4566c1a46dd43789ae5949231d23122c079909`).
The updated conformance runner verified 2A, both 3A bundles, and provisional
2K payload evidence, then passed all nine model selectors. Report:
`/tmp/ozmaos-image-recovery-conformance-3a-write-bounds.json` (SHA-256
`1bfe32b21bd15fbb9871657ee20342fd40508d6ad641f29024e6fad4567a7bcd`).

The report keeps QEMU guest checks distinct from model tests. OVMF and signing
keys are development inputs; 3A uses a synthetic settings provider and boot
count harness. This does not establish production signing policy, a production
update authority, anti-rollback, hardware boot, physical power-loss behavior,
or the complete 3A persistence matrix. Without retained `/tmp` outputs the
runner records their absence while still running model selectors; use
`--require-retained` to require both sets.
