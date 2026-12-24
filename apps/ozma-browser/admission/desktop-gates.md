# Ozma Browser desktop integration checklist

**B6 and B7 partial; B8 blocked on both.** The [desktop profile](../../../core/ozmad/profiles/core-desktop-dev-capabilities.json) is development-only, qualification `none`. Only generic Core bootstrap has guest evidence. Keep desktop-session unsupported and device, accessibility and signed recovery status unknown.

## B6 · Supervisor and display

- [x] Rechecked the [archived host evidence](../plan/verify_wave3.py). The [report](report.json) digest `8937661339fe15f9eb23e268d4f06016d9f5949e147b71450cf0dea95005e9cb` identifies a **historical build**. Recheck each new ELF independently. The fixture authorized only `Health`. [Detached staging](staging/README.md) uses a disposable key. Neither establishes production trust.
- [ ] Select an authenticated login authority and isolated compositor. Bind the accepted executable, owner and session lifetime through [trusted_launcher.rs](../../../core/ozmad/src/trusted_launcher.rs#L427) and [app_session.rs](../../../core/ozmad/src/app_session.rs#L177). The [operation map](../../../core/ozmad/src/manifest_policy.rs#L355) lacks graphical authorization. Environment entries, test capability strings and [X cookie checks](display.json) confer no Supervisor authority. Require denial across users, logout and session restart, including endpoint reuse.
- [ ] Exercise [logout_desktop_session](../../../core/ozmad/src/trusted_launcher.rs#L782) through real login/logout. It revokes before stopping apps and then stops workloads by **owner**. [AdmittedWorkloadService already implements the trait](../../../core/ozmad/src/admitted_workload_service.rs#L252); production desktop wiring remains open. Verify failed-stop retry, complete WebKit descendant cleanup and survival of unrelated sessions. [Host teardown](../teardown/README.md) bypassed this orchestration.
- [x] Ran [two-session characterization](tests/owner.rs): **2 passed, 0 failed**. Both cases bound two live Linux peers in a private registry. [Revoking A](../../../core/ozmad/src/app_session.rs#L220) returned only A's PID. A lost `Health`, B retained it, and both workloads remained running with 80 units reserved. The subsequent [owner stop](../../../core/ozmad/src/admitted_workload_service.rs#L186) preserved those authorization results:

  | Owners | A workload | B workload | Reserved units after stop |
  | --- | --- | --- | ---: |
  | Distinct | Stopped | Running, unchanged revision | 40 |
  | Shared | Stopped | Stopped despite B retaining `Health` | 0 |

  All observed revisions matched desired revisions. The test calls the real session, admission, store and stopper APIs separately with a synthetic policy, clock and simulated backend. It exercises neither launcher admission nor OS process teardown.
- [x] The [trusted launcher](../../../core/ozmad/src/trusted_launcher.rs) checks one-to-one session/owner bindings before allocating a new app identity and when constructing the logout plan. Multiple apps in one session can use the same owner. Conflicting active mappings return an error before an owner-wide stop.
- [ ] **End-to-end isolation remains open.** The check covers the launcher's active app set. A session with no active apps, an independent workload submitter, a restart or another launcher can fall outside this set. The lower-level API still stops by owner. Require unique host-issued owners for the full lifetime of outstanding workloads, including failed cleanup.

Reproduce from `apps/ozma-browser/admission`. Both tests are ignored by default. `report.py` confirmed the original five successes and printed a fresh report without replacing the archive.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo test --locked --offline --test owner -- --ignored
python3 -B report.py ../target/release/ozma-browser
```

## B7 · Device qualification

- [ ] Obtain an identified low-memory board and record RAM, kernel, graphics stack, swap, browser versions and artifact hashes. Local inventory: x86_64, `MemTotal` 65,763,784 kB, DRM and KVM nodes present. No qualifying board identified. Node presence proves neither access nor device suitability.
- [ ] Repeat [rotated controls](../comparison/repeat/README.md), [pressure trials](../limits/README.md) and [churn](../churn/README.md) sequentially on target. Match workload, profiles and tab milestones; record correctness, latency, tree PSS, OOM events, recovery and cleanup. Include unbranded Chromium separately; the archived comparator was Chrome for Testing. Host cgroup limits cannot establish minimum physical RAM.

## B8 · Desktop image

- [ ] Produce a reproducible [desktop image](../../../docs/core-desktop-dev-scaffold.md) with login, compositor, session device policy, accessibility, browser runtime and trusted launch. The [X11 catalog shell and guest Wayland compositor](../../../docs/foreign-app-compatibility.md#L1067) serve foreign-app tests. The [desktop entry](../packaging/ozma-browser.desktop) assumes an existing session.
- [ ] Boot the image; capture authenticated launch, sandbox and cross-session denial, logout/restart cleanup, signed update, interrupted trial, rollback and recovery against image and browser hashes. [Generic recovery evidence](../../../docs/image-recovery-conformance-runner.md) covers separate development artifacts. No desktop boot command is defined by the profile.

## Recheck from the checkout root

Read-only host checks:

```sh
python3 -B apps/ozma-browser/plan/verify_wave3.py
sha256sum apps/ozma-browser/target/release/ozma-browser
grep input_elf_sha256 apps/ozma-browser/admission/report.json
uname -m
grep MemTotal /proc/meminfo
ls /dev/dri /dev/kvm
```

Optional development tests in a writable scratch checkout (build outputs; not run during inventory):

```sh
cargo test --locked --offline -p ozmad --lib desktop_session_logout_plan
cargo test --locked --offline -p ozmad --lib desktop_logout_waits_for_exact_stop_and_keeps_other_owner_running
python3 -B scripts/run-image-recovery-conformance.py
```
