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

The latest local rerun passed 24 zero-match-checked selectors, including a
2B regression that denies a caller binding which relaxes the trust profile's
5,000 ms revocation-age ceiling. Report:
`/tmp/ozmaos-reference-gates-1a-2b.json`, SHA-256
`800b314e3c40568290a42e0e2ad25e083aff3d292a236bc4f2cfe0321d08361f`.
The forced-kernel model source SHA-256 is
`927a579a6c31700795e22684f4eb8685e8edaf5744e702bf510a3273440c8233`; its
updated selection vector SHA-256 is
`8f67b5ae76381d19444668d1f96e4b80346982d90b92ccabbe444483502c60fe`.
These checks remain synthetic model evidence and do not qualify kernel
transport, peer identity, or a production revocation source.

The 1D model now caps pending challenges at 1,024 and its recent replay-ID
window at 4,096. Expired pending challenges are reclaimed during issuance, and
unknown attacker-chosen IDs do not enter replay state. The focused selector
checks capacity denial, expiry reclamation, and both state-size bounds. Old
consumed IDs outside the replay window remain denied as unknown challenges.
This is bounded synthetic model behavior; it does not specify production
service persistence or unlock-provider semantics. The expanded runner passed
all 25 selectors; report `/tmp/ozmaos-reference-gates-1a-2b-challenge-bounds.json`
(SHA-256 `e13cf2513d1d3f1aa16795e126546a4cbcdb1f544538d05b427e2a03f68e1e96`).
