# OzmaOS engineering and closure process

## Why this exists

Most red CI runs and stalled gates have come from process drift, not design
failures: stale retained reports, renamed tests that left selector maps behind,
normative-document digest drift, lint on intentionally uncomposed scaffolds,
local/hosted environment differences, startup-order races, and adding breadth
faster than gates close. This process makes those failures cheap to catch and
hard to repeat.

It complements the [delivery priority and scope freeze](project-roadmap.md#delivery-priority-and-scope-freeze-2026-12-11).
The freeze defines **what** to work on; this document defines **how** work is
accepted.

## Mainline rules

1. **Green before new work.** Run `scripts/preflight.sh` before every push.
   Run the full `scripts/check.sh` before a gate-closing commit. If `main` is
   red, fixing it is the first task.
2. **One gate per change set.** Do not mix a gate closure with an unrelated
   capability, family, or refactor. Small commits are easier to review and
   revert.
3. **No new breadth while priority gates are open.** New FS, family, mesh,
   storage, or adapter tracks wait for the current priority list. If a new
   track is genuinely required, record why and move an active gate to `ready`
   first.
4. **Work-in-progress limit.** At most two gates may be actively worked at
   once. Everything else is `ready`, `blocked`, or explicitly paused. The
   ledger is not a list of everything that could be done.
   The ledger currently carries many `in_progress` entries from the broad
   phase. At the next checkpoint, triage them: `in_progress` means actively
   being worked, not merely partially implemented. Move the rest to `ready`,
   `blocked`, or a documented paused state.
5. **Review the failure log** at the start and end of a gate. Add an entry for
   every red CI run that required a fix.

## Definition of a passed gate

A gate may be marked `passed` only when all of these are true in the same
change set:

- implementation and focused tests are in the tree;
- the required QEMU, native-host, or model evidence is retained;
- the evidence report validates with the current validator, **or** exact
  historical provenance is registered with immutable source snapshots;
- `docs/work-ledger.json` is updated with status, evidence level, a short
  limitations entry, and every evidence path;
- the relevant plan/roadmap rows state scope and every deferred claim;
- `scripts/check.sh` passes, and hosted CI is green for the final commit (or a
  local-only exception is explicitly recorded and approved);
- the qualification label is honest: `model-tested`, `guest-tested`,
  `native-host-tested`, `kernel-path-security-qualified`, or
  `physical-board-qualified` are not interchangeable.

A partial matrix is `in_progress`, even when most cases pass. A blocked or
attempted probe is not a pass.

## Preflight

`scripts/preflight.sh` is the fast, pre-push gate. It checks:

- Rust formatting;
- pinned normative-source digests;
- threat-contract and mesh-contract references and selectors;
- build-family declarations;
- selector suites (zero-match selectors fail);
- whitespace errors.

Full `scripts/check.sh` remains the gate-closing and CI check. It now runs the
preflight first so format, digest, and selector drift fail before the long
builds and QEMU steps.

## Evidence lifecycle

Retained reports bind source, runner, validator, firmware, and artifact hashes.
A report is only current when those hashes still match.

- When implementation, runner, validator, firmware, or tool versions change,
  either **rerun** the report or **register historical provenance**: copy the
  exact runner/validator snapshots and record the report's original hashes.
- Never cite a report that no longer validates. A historical report is
  evidence of what happened then, not of the current tree.
- Prefer CI artifacts over absolute `/tmp` paths. If evidence is host-local,
  upload it to the PR/issue and record the digest in the ledger.
- Set an explicit staleness rule: if the source closure changed, refresh the
  report or mark it historical before touching the gate status.
- Keep `attempted`/`blocked` reports out of `passed` claims.

## Digests and selectors

Normative documents are pinned in `docs/contracts/threat-contracts.json` and
`docs/mesh-phase0-contract-map.json`.

- After editing a pinned document, run
  `python3 scripts/refresh-pinned-digests.py --write` and review the diff.
- `scripts/preflight.sh` runs the same script with `--check` and fails on stale
  pins.
- Renaming or removing a test requires updating every selector map. The
  preflight executes the selector suites; a selector that matches zero tests is
  a failure, not a skip.
- Do not delete a selector to silence CI unless the behaviour was intentionally
  removed and the contract/map is updated with the reason.

## CI reliability

- **Readiness, not sleeps.** Start the broker before apps, wait for explicit
  files/markers, and use bounded retries. The dashboard/startup race and the
  Windows PID lookup race both came from timing assumptions.
- **Pin the environment.** Record and pin QEMU, OVMF, systemd-boot, Go, kernel,
  and firmware versions. Keep a local/CI parity note; stock OVMF without HTTP
  Boot is not the same as the pinned build.
- **Capture on failure.** Upload partial logs and reports even when a step
  fails, including the guest serial log.
- **Split the pipeline.** Prefer separate check, boot, 3A, 3B, 2B, 2K, and app
  jobs over one monolithic core job. One late failure currently hides the
  status of later gates.
- **Separate required and experimental lanes.** Experimental probes may be
  non-blocking only with an explicit label and no gate claim.

## Failure log and review

Every red run that requires a fix gets an entry in
[the failure log](failure-log.md): symptom, root cause, fix, and prevention.
At gate closure, review the open patterns and update this process or the
preflight.

## Checklist

- [ ] `scripts/preflight.sh` passes.
- [ ] `scripts/check.sh` passes locally.
- [ ] Evidence validates against the current tree or is registered historical.
- [ ] Ledger status, evidence, limitations, and paths are updated.
- [ ] Plan rows list scope and deferred claims.
- [ ] Hosted CI is green for the final commit.
- [ ] No unrelated breadth or refactor in the same change.
- [ ] Failure log entry added if a red run was fixed.
