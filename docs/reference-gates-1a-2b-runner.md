# Local reference-gate conformance runner (1A–2B)

[`scripts/run-reference-gates-1a-2b.py`](../scripts/run-reference-gates-1a-2b.py)
executes focused model checks for gates 1A, 1B, 1C, 1D, 1E, and 2B. The
selected cases cover the `flags-v1` golden byte, snapshot sequencing, atomic
rejection of malformed generation reset, private-settings receipts,
exclusive-volume fencing, disk-unlock appraisal, transition receipts, and the
synthetic forced-status session. The forced-kernel selector contract also
checks typed `backend_unavailable`, zero payload/session side effects, no
userspace fallback, and channel metadata binding. Every Cargo selector must
match and pass at least one test. An optional JSON report records exact
commands and source hashes.

These results are `model-tested`. They do not qualify native host providers,
physical storage fencing, measured-boot evidence, hardware key release,
production transition authority, or kernel transport/trust. In particular,
2B's forced-kernel model proves the local no-fallback decision only; its
metadata inputs do not prove kernel selection, peer authentication, or transport.

The 2026-12-10 rerun includes the new malformed-generation-reset selector and
passes all 20 mapped selectors. Report:
`/tmp/ozmaos-reference-gates-1a-2b-updated-2026-12-10.json`, SHA-256
`af9b9d53259a5c24a8d48aa351d6b8db80ef2f1f900db30c2535e87baf155d6f`.
This adds a local model check only; authenticated 1A transport/profile binding
remains open.

The runner now also covers a strict bounded JSON wire path for the synthetic
1D verifier/protector model. It rejects duplicate keys, unknown fields,
malformed JSON, and oversized messages before challenge consumption or
protector effects, then completes a valid signed-test-appraisal request and
returns only the abstract decision. This remains test-only model evidence; no
unlock endpoint is wired into PID1 and no hardware protector or measured-boot
authority is provided.
