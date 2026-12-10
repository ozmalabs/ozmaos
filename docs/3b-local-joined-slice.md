# 3B local joined development slice

`transition_model::tests::joined_local_trial_rollback_settings_receipt_and_boot_appraisal`
joins four existing components on synthetic local inputs:

1. Test-signed generation descriptors initialize the local update journal; the
   test stages B, signs a health-rejection outcome bound to the exact trial
   revision, generation digest, and boot-attempt ID, applies it, reopens the
   journal, and confirms active A with no pending trial and the exact signed
   outcome retained. The outcome's boot-attempt ID is then used as the
   rollback receipt ID in the claim.
2. The process-crash private-settings provider commits revisions 1 and 2,
   reopens, recovers the original revision-2 receipt, and reads the latest
   value.
3. Test-key signed boot evidence binds A's descriptor digest, boot ID,
   Control revision, revocation observation, and retained trial-outcome
   receipt. The local
   verifier appraises this evidence and the transition model accepts the
   protected A rollback record.
4. A changed-generation request for B is denied by the evidence binding; the
   transition model also rejects protected activation of B when the available
   appraisal is for A.
5. The resulting `AppraisedBoot` and B-to-A rollback transition pass through
   the model-only SDK claim adapter. It emits active A with B recorded as
   `standby`, binds A's boot evidence to the appraisal, and preserves the
   rollback reason and receipt. The emitted document is compared with the
   deterministic [claim fixture](test-vectors/3b-local-boot-integrity-claim-v1.json).

The ordered assertions are captured in
[`test-vectors/3b-local-joined-slice-v1.json`](test-vectors/3b-local-joined-slice-v1.json).
Run `python3 scripts/run-3b-local-joined-slice.py --sdk-checkout /tmp/ozmaos-sdk-pinned-5a99252 --report /tmp/ozmaos-3b-local-joined-slice.json`
to execute exactly this Rust test and write a machine-readable report with the
source and fixture digests, tool versions, test count, trace steps, and limits.
When `--sdk-checkout` is provided, the runner checks the exact pinned SDK
commit/schema/checker digests and validates the claim fixture with
`tools/boot_integrity.py`; without it, fixture equality is still asserted by
the Rust test, but external SDK validation is recorded as not run.
The runner rejects zero-match or multi-test selectors so the report cannot
silently become an empty or broader test result.
The retained signed-outcome report is
`/tmp/ozmaos-3b-local-signed-outcome-join.json`, SHA-256
`a851615f4d6339c1c702c529d39bc14b98484b36a76e9a8615bcbf43617a96a7`. Its
trace fixture SHA-256 is
`ff21b654f5f78e01d3dd9f64ae9b39c9e561fefe95d5e797b34cf068fcbc049e`; emitted
claim fixture SHA-256 is
`4a6cb02ab17513eec38f7ef29ef44bf7d85b2baf7264cb96b0faa292cb7490bc`. The
fixture passed the pinned SDK `5a99252da31e8d0be9aaa2a19b164635be9a4349`
checker, whose schema and checker SHA-256 values are
`f2d5e43826f9c669040794f21f1ff32cfec4e0bf651fd1180937bbe91b53edc8` and
`91d5e7bfbea937526078e5304542097502d91855029fb84e0cb9a485e12d1e35`.

The separate joined local app subpath in
[`generation-management-local-provider.md`](generation-management-local-provider.md)
uses one signed app/session in QEMU for `status_read`, private-settings
put/get, and generation-manager reconcile/inspect/exact replay/release. Both
status and generation configs are root-owned mode `0600`; a second boot omits
only generation config and verifies status/settings still work while the
generation route is denied. This adds a `guest-tested` component to the work
ledger, but is not joined to `UpdateTransaction` trial/fallback/recovery or
boot appraisal.

### Separate-run evidence bundle

`scripts/run-3b-evidence-join.py` checks the 3A Secure Boot rollback/recovery
bundle, the 3B signed-app QEMU report, and a fresh run of the local model
selector. It verifies the 3A artifact closure, 3B guest source/artifact/log
hashes, current model source/fixture hashes, and the shared provisional kernel
digest. It then copies the child bundles into one relocatable evidence folder.
For the retained run:

```sh
python3 scripts/run-3b-evidence-join.py \
  --bootcount-dir /tmp/ozmaos-3a-selfcontained-2026-12-10 \
  --generation-app-dir /tmp/ozmaos-3b-joined-runtime-qemu-2026-12-10 \
  --output-dir /tmp/ozmaos-3b-joined-evidence-bundle
python3 scripts/run-3b-evidence-join.py \
  --validate-bundle /tmp/ozmaos-3b-joined-evidence-bundle
```

The joined report is
`/tmp/ozmaos-3b-joined-evidence-bundle/3b-evidence-join-report.json`, SHA-256
`f6ffee2215cccd395cc2577f4bc17831285a1713bfb640c8940bdf8f9421c649`. It is a
separate-run evidence join: the 3A and 3B guest tests do not share a boot,
process, or application session. The guest children use the same provisional
kernel digest; this does not join update trial/fallback to the 3B app's status
and settings operations. The SDK claim and update/boot appraisal remain
model-tested, and kernel transport, live authority, production trust, and
physical recovery remain unqualified.

The generation signer and boot-evidence signer are fixed test keys. The
rollback authorization is a test boolean, settings caller binding is supplied
directly by the test, and settings durability is process-crash only. This
local SDK claim adapter serializes model `AppraisedBoot` values with explicit
caller context; the checker accepts the claim's structure and consistency but
does not authenticate its provenance. It does not supply Control or revocation
authorities,
authenticated dashboard/transport, 0C receipt service, hardware evidence,
production boot selection, or power-loss qualification. The model trace and
joined app subpath do not satisfy the full 3B end-to-end gate.


## Same-run QEMU correlation

A later four-phase QEMU run adds a test-signed/model-appraised boot-integrity
claim to the fallback A app session after it reads revision 2 and replays the
original receipt. The claim names active A and preserves synthetic A-to-B
activation plus verified B-to-A rollback reason/receipt. Its retained report is
`/tmp/ozmaos-3b-joined-resume-2026-12-10/3b-joined-settings-report.json`
(SHA-256 `9acb8c50a0be2d3865f0b7094394ba5ebf81094cf207025636f309fbf6fb9b05`).
This correlates the app setting recovery and claim in one runner invocation; the
evidence signer, appraisal source, and transition references are synthetic and
do not establish independent appraisal, production authority, or qualified
transport.

The retained four-phase runner initializes Core `UpdateTransaction` trial
metadata in the seed boot, writes the counted `ozma-b+1-0.efi` alias, and sets
`LoaderEntryOneShot` to the lowercase glob `ozma-b*.efi`. The persistent
`loader.conf` default stays on A, so the next restart returns to A after the
one-shot B attempt. The glob matches systemd-boot versions that retain the
count suffix in the entry ID and versions that strip it. The runner reopens
that same journal in the recovery boot to record the synthetic
`trial-B` rejection. The 3B report validator checks those exact lifecycle
markers alongside the app's seed, unread trial write, fallback receipt replay,
and recovery read. This joins the metadata helper and app path in one QEMU run;
systemd-boot still performs counted selection/fallback, and the test-key outcome
is synthetic. It does not establish production health authority, slot writing,
independent boot appraisal, physical power-loss recovery, or the full 3B gate.

The corrected full run with systemd-boot 259.9 is retained at
`/tmp/ozmaos-3b-oneshot-2026-12-10/3b-joined-settings-report.json` (SHA-256
`530572e3ba173b731d6587e12120f268e1bbfe848ed0368e600eb7fff461abc7`). The
report validator requires the one-shot selection and consumed markers.

A fresh run using the already retained provisional kernel completed all four
phases and passed the closed report validator:
`/tmp/ozmaos-3b-joined-resume-2026-12-10/3b-joined-settings-report.json`
(SHA-256
`9acb8c50a0be2d3865f0b7094394ba5ebf81094cf207025636f309fbf6fb9b05`). The
report records the kernel as a provisional development input and
`qualification=none`. It reproduces the guest flow; it does not change the
production-authority, independent-appraisal, transport, or physical-durability
limitations above.

## CI status-profile freshness repair (2026-12-11)

Hosted runs `48556279319`, `48557207748`, and `48559127890` failed only in the
joined 3B QEMU step. The retained `48556279319` bundle showed that the final
continuity-disabled boot reached `status_read` after the synthetic profile's
five-minute freshness bound had expired during six 60-second boot windows.
This was a fixture-timing failure before the continuity assertion. The runner
now refreshes the synthetic profile timestamp in each guest before starting
`ozmad`, preserves the 300,000 ms freshness bound, and requires one emitted
refresh marker in each phase. The report validator checks that bound and all
six refresh markers.

A local six-boot run with the refresh passed and validates as development-only:
`/tmp/ozmaos-3b-joined-status-refresh-2026-12-11/3b-joined-settings-report.json`
(SHA-256 `851ae33be8581fca450e134d1fa8e4561a1b5127a942f9e7cdb4af635d43319d`).
Its provisional kernel, test signer, synthetic app authority, and boot
appraisal limitations still apply. Hosted reruns for the pushed refresh are
pending.

A second local six-boot run with the same profile passed using a 60-second
observation window:
`/tmp/ozmaos-3b-joined-settings-2026-12-11-agent2/3b-joined-settings-report.json`
(SHA-256 `be4714e4dca369c71bbe581b433ddd430d8ef1387293ec891299395d5cf56525`).
The closed report validator passed. The report records provisional kernel
SHA-256 `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`,
development OVMF test firmware, and `qualification=none`. It binds the exact
runner bytes and marks the worktree dirty at capture. The invocation explicitly
set 60 seconds; the runner's local default was 25 seconds at capture, while CI
already set 60. The local default is now aligned with CI, so the effective
timeout matches the validated run.

## Hosted joined run (2026-12-11)

Hosted CI run `48656090441` passed the six-boot joined scenario on commit
`377c6f8`. Its artifact report
`/tmp/ozmaos-ci-48656090441-3b/3b-joined-settings-report.json` (SHA-256
`fbf5f5742aab6de5a3b98ca53e91a7102e7ebcd43b462b450baccb7b80bc9f2f`) validates
with all retained files and records `worktree_dirty=false`. The same invocation
covers trial B, interruption, fallback A, settings receipt recovery, app status
and generation operations, and the recovery boot. This closes the bounded joined
3A/3B development slice at `guest-tested`, `qualification=none`. Full 3B remains
blocked on 2B and 2C; the synthetic authority/appraisal and provisional kernel
do not qualify production behavior or physical power-loss recovery.

## Protected status appraisal join (model-only)

The opt-in `AppraisedStatusSubscription` model wraps an activated status
subscription and checks an `AppraisedBoot` against the caller-pinned subject,
boot/session, device, active generation/artifact, measurement, Control revision,
and transition receipt before accepting or exposing a snapshot. It also
requires protected mode, current revocation, and a current validity interval.
Tests cover generation mismatch, expiry, the inclusive validity boundary,
flexible mode, and revoked evidence rejected during appraisal.

This joins two local models only. It does not wire the facade into the runtime
broker, authenticate the caller-pinned context, or establish hardware-backed
measurements, an independent appraisal authority, or production revocation.
