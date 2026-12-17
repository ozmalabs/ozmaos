# OzmaOS engineering and closure process

## Why this exists

Most red CI runs and stalled gates have come from process drift, not design
failures: stale retained reports, renamed tests that left selector maps behind,
normative-document digest drift, lint on intentionally uncomposed scaffolds,
local/hosted environment differences, startup-order races, and adding breadth
faster than gates close. This process makes those failures cheap to catch and
hard to repeat.

It complements the [delivery priority and scope freeze](project-roadmap.md#delivery-priority-and-scope-freeze-2026-12-12).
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
   Derive active work from the ledger at each checkpoint. Apply any tighter
   limit in the current roadmap.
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

`locally-validated` records integrated local checks for a candidate. It does
not imply hosted CI, native-host execution, or qualification.

`qemu-tested` records an exercised QEMU guest at the stated development scope;
`joined-development-tested` records a joined cross-component development
replay. Neither implies production authority or qualification.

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

## Debugging spirals

If the same hosted-only failure recurs more than three times:

- stop pushing probe commits to `main`; use a diagnostic branch or draft PR;
- reproduce with the closest local/hosted parity environment; if that is not
  possible, batch several probes into one CI run instead of one run per guess;
- timebox the diagnosis and write the hypothesis and result in the failure log;
- do not change production policy or weaken a security boundary while probing;
- if platform semantics block the design, narrow the gate or change the
  isolation mechanism rather than adding more probes;
- cancel or coalesce superseded CI runs; a queue of failing runs is not
  evidence.

The Windows restricted-token workload startup is the current example: repeated
hosted probes produced `0xc0000022` and `0xc0000142` without identifying the
failing initializer. Follow the ordered experiment in
`windows-restricted-workload-startup.md`: test console ownership, then a
GUI-subsystem control, and use loader snaps only if those fail. Batch the
diagnostic evidence and keep production token policy unchanged.

## Failure log and review

Every red run that requires a fix gets an entry in
[the failure log](failure-log.md): symptom, root cause, fix, and prevention.
At gate closure, review the open patterns and update this process or the
preflight.

## Development efficiency backlog

These changes are planned. Keep the existing preflight, full checks and
hosted closure rules until replacement checks demonstrate equivalent coverage.

### Make readiness computable

At `c55b0af`, 86 ledger entries comprised 4 passed, 1 active, 80 ready and
1 blocked. Of the ready entries, 72 had at least one unpassed prerequisite.
Two passed entries also had open prerequisites. The active Windows gate
depends on 1B, recorded as ready. Provisional development can be intentional.

Version the ledger and validator together. Separate implementation and
qualification status, development and qualification prerequisites, evidence
level, provisional inputs, exceptions and acceptance tests. Migrate each
existing dependency with owner review. Check missing IDs, cycles, WIP limits,
required evidence and unsatisfied qualification dependencies. Test that a
provisional input allows the intended development test while leaving the
qualification blocked. Preserve historical results and their limitations.

Generate active work, executable tasks, blockers, critical path, evidence
coverage, contract impact and roadmap tables from the ledger and validated
reports. Keep design rationale in architecture documents, decisions in short
decision records and historical runs in immutable reports and release notes.
Replace duplicate status paragraphs as generated views become available.
A new engineer should find the current objective and next test in five minutes.

### Reduce repeated CI work

1. Cover `contracts/**`, `transport/**`, `.cargo/**` and `scripts/**` in both
   push and PR triggers. Test path selection with single-file changes in
   broker, transport and Cargo configuration. Always run a small required job.
   Use dependency-aware selection for expensive jobs and full coverage when
   impact is unknown. Check unstaged, staged and merge-base diffs for whitespace.
2. Give the check orchestrator fast, unit, contracts, integration, guest and
   full stages. Keep the current no-argument full command. Run family,
   threat and mesh validation and selector suites once per input revision.
   Preserve zero-match failures and ensure skipping local selectors cannot
   skip full verification. Compare test inventories and timings before merging.
3. Isolate shared process state, environment, port and filesystem fixtures.
   Run independent tests concurrently and evaluate cargo-nextest grouping,
   partitioning and timing. Report original failures even when retrying.

| Proposed CI tier | Trigger | Initial time objective |
|---|---|---|
| Formatting, schemas and dependencies | Every change | Under 1 minute |
| Affected unit and contract suites | Every PR | Under 5 minutes |
| Native integration | Affected PRs | Under 10 minutes |
| Reference QEMU | Relevant PRs and main | Under 20 minutes |
| Full matrix and recovery | Nightly | Record baseline separately |
| Qualification | Gate closure and release | All required evidence |

Measure queue time, cold and warm cache duration, repeated tests and flaky
failures. Review trends by commit before enforcing time budgets.

### Reproducible tasks for engineers and agents

Generate each task from its gate ID, contract revision, permitted scope,
source paths, dependencies, prior evidence, acceptance commands, required
failure cases, deferred claims and closure criteria. Proposed commands are
`./scripts/task.py show <gate>`, `verify <gate>` and `evidence <gate>`.
The first should explain the next executable step, the second run the named
checks and the third collect provenance and limitations for review. Keep
approval of qualification claims separate. Supporting tests, tooling and
contract work must stay within the active gate and existing WIP rules.

## Checklist

- [ ] `scripts/preflight.sh` passes.
- [ ] `scripts/check.sh` passes locally.
- [ ] Evidence validates against the current tree or is registered historical.
- [ ] Ledger status, evidence, limitations, and paths are updated.
- [ ] Plan rows list scope and deferred claims.
- [ ] Hosted CI is green for the final commit.
- [ ] No unrelated breadth or refactor in the same change.
- [ ] Failure log entry added if a red run was fixed.

#### QEMU lifecycle smoke turnaround baseline

The hosted run `49254217798` measured the 3A boot-count trial wrapper at 245
seconds. It spent roughly one 60-second observation window on each of its four
QEMU boots, although the guest phase markers appeared earlier. The joined 3B
wrapper had no completed timing in that run. Commit `56e12b4` adds marker-driven
shutdown while retaining separate cold boots and the 60-second per-boot
deadline. Hosted run `49259337073` passed the updated 3A and 3B steps and their
report validation. On the hosted Linux runner with QEMU 10.2.1 TCG, 3A took 57
seconds, 188 seconds (77%) shorter than the 245-second observation; its uploaded
report SHA-256 is
`31dd640980e4e2355a88f36f827b87677fb18e5b85f0781dbc92bca749f98be8` and passes
`validate-qemu-bootcount-report.py --verify-files`. Joined 3B took 92 seconds,
with no previous completed timing for comparison. Its report and logs are in
the `ozmaos-3b-joined-settings-fallback-development-evidence` artifact; 3A is
in `ozmaos-3a-qemu-trial-recovery-development-evidence`. This is one hosted
comparison, not a stable budget. Preserve the same ESP, firmware variables,
and state disk through each scenario, and review repeat timings before setting
a target.

The QEMU job also shares `target/ozmaos-qemu-cargo-target` through the hosted
Rust cache. Runtime-app-broker and admitted-workload smoke builds now use this
shared target, so unchanged Rust dependencies can be reused on warm CI runs;
each scenario still keeps its own evidence directory, writable guest state and
boot sequence. This avoids recompiling the admitted-workload guest on every
run without substituting snapshots for the recovery boots. Hosted step timings
for admitted-workload QEMU were 127 seconds in run `49259337073` before this
script used the shared target and 67 seconds in run `49270927368` afterward, a
60-second (47%) reduction. This is one comparison, not a stable budget. Run
`49270927368` completed the full QEMU job and workflow successfully; its
admitted-workload report records QEMU 10.2.1, `result=passed`, and
`qualification=none`.

Follow-up run `49278479793` on `549b629` passed the full Rust Core workflow.
The same admitted-workload step then took 14 seconds, down from 67 seconds in
run `49270927368` (53 seconds, or 79%, shorter in this one comparison). The
retained report SHA-256 is
`a394b19bb5f4465d754503a1d2a7b1d9f45acbb8def533fe029f1d384bd592f6` and records
QEMU 10.2.1, `result=passed`, and `qualification=none`. Its phase timings were
1 second for Cargo build, 1 for base initramfs, 1 for signing/catalog setup, 1
and 2 for positive/negative guest setup, and 4 seconds for each QEMU run. The
guest now powers off after emitting its success marker, while the two isolated
boots remain. This is a single hosted comparison, not a stable budget; details
are in the `ozmaos-runtime-admitted-workload-development-evidence` artifact.

Run `49306179546` on `d2f14ae` exposed a setup cost larger than an individual
guest boot: installing QEMU development inputs took 252 seconds, while the
development initramfs QEMU step took 22 seconds. This is one runner observation,
but it makes package provisioning a stronger RTT target than guest snapshots.
Measure the remaining job steps, then evaluate a pinned prebuilt runner image or
package cache. Keep separate boots where restart, rollback, or recovery is the
behavior under test; reuse immutable build artifacts and copy-on-write base
disks for independent scenarios that do not require those boundaries.

#### QEMU checkpoint and reuse guidance

Use retained step timings to choose the reuse boundary. Current warm guest
steps have reached 14 seconds, while one hosted run spent 252 seconds installing
QEMU development inputs. Cache or preinstall those pinned inputs before adding
VM checkpoint machinery. Reuse the Cargo target, immutable initramfs/kernel and
firmware inputs, and a read-only base disk with disposable copy-on-write
overlays. Shut guests down on explicit success markers instead of waiting out
the full observation timeout.

An in-memory QEMU checkpoint is appropriate only when several cases share the
same initialized guest and do not depend on a cold boot, restart, rollback,
crash, or recovery boundary. Restore a fresh copy per case, and retain the
checkpoint inputs and QEMU version with the evidence. It cannot replace boots
that establish a lifecycle or durability claim. Measure a small checkpoint
prototype against the warm 14-second baseline before adopting it.

The nine signed-app StatusRead denial/READY cases are sharded into isolated
GitHub Actions matrix jobs. They each create a case-specific initramfs, peer
QEMU, guest QEMU, output directory, and report; no guest state is shared. The
matrix is capped at three concurrent runners. A parallel input-preparation job
builds and uploads the shared candidate bundle and static Core input so the
matrix does not wait for the long Core job to finish. The Core job still builds
its own candidate bundle for its other QEMU checks, so this improves case
feedback and removes about four minutes of serial steps from that job at the
cost of a duplicate candidate build and additional hosted runner minutes. Each
aggregate job runs the existing strict report validator on every matrix report
and requires each expected case ID exactly once with no missing, duplicate, or
cross-bound report. This tradeoff has not yet been measured on a hosted run.
