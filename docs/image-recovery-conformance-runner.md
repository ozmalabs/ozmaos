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
`d8a6963da8ddb9f99dc659a119bba43b8cb5588d7c00b854292e5ed050e3ae22`.
Pinned evidence fixture SHA-256:
`cc1658920e784c3894dc2580bab4db7f0863070ac42604d5cd80e22d26049349`.

The report keeps QEMU guest checks distinct from model tests. OVMF and signing
keys are development inputs; 3A uses a synthetic settings provider and boot
count harness. This does not establish production signing policy, a production
update authority, anti-rollback, hardware boot, physical power-loss behavior,
or the complete 3A persistence matrix. Without retained `/tmp` outputs the
runner records their absence while still running model selectors; use
`--require-retained` to require both sets.
