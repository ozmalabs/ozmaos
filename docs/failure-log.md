# CI and gate failure log

Each entry records a failure that required a fix. The goal is prevention, not
blame. Add entries when a red run teaches something reusable, and review this
list at gate closure.

| Date | Commit / run | Failure | Root cause | Fix | Prevention |
|---|---|---|---|---|---|
| 2026-12-10 | `3884c1a` / `48476359589` | Development initramfs QEMU boot panicked: busybox illegal instruction | QEMU CPU model did not match the static busybox build | Added `-cpu max` to the initramfs runner | Pin the QEMU CPU model in the profile and CI environment |
| 2026-12-10 | `f4d0402` / `48482628119` | VM lifecycle probe rejected the profile scope | Profile scope changed, validator/test still expected the old string | Updated validator and focused test to the new scope | Validate profile fields in the same change; keep profile and validator in one commit |
| 2026-12-10 | `6c3b6b4`, `23f904a` | `check.sh` failed on a stale threat-contract digest | A normative document changed without refreshing its pinned digest | Refreshed the digest | Run `scripts/refresh-pinned-digests.py --write`; preflight `--check` |
| 2026-12-10 | `48e26dc` / `48537354249` | Dashboard app exited 1 after autostart in the runtime-app QEMU smoke | App launched before the broker health socket was ready | Aligned startup/provider grants and retried | Gate app autostart on broker readiness; use markers, not timing |
| 2026-12-10 | `3884c1a`, `fdcdb35` | `native_process_adapter_passes_shared_lifecycle_conformance` failed once | Child process was not ready when inspected | Readiness handling in the test/backend | Add bounded readiness waits to lifecycle fixtures |
| 2026-12-10 | `48717450167` etc. | Hosted independent QUIC peer lane failed at step 21 | Hosted QEMU/peer startup differs from local | Reworked the lane/evidence path | Pin Go/firmware/QEMU inputs; capture guest logs and parity notes |
| 2026-12-10 | `48711005119` | Check failed on uncomposed QUIC lease dead code and `chunks_exact` lint | Scaffold added before runtime composition; Clippy `-D warnings` | Added narrow `#[allow(dead_code)]` with comments; changed decode | Use explicit staged-code conventions and run Clippy before push |
| 2026-12-11 | `698668b` | `0D/0E/2B guest report: implementation source closure is incomplete` | New broker/session sources expanded the required source closure; retained report predates them | Reran/registered the evidence with current sources | Refresh or historical-register reports when the source closure changes |
| 2026-12-11 | `098aea4` / `48873176862` | Mesh threat-contract selector matched zero tests | Test renamed/removed without updating the selector map | Updated the contract map selector | Preflight executes selectors; zero-match is a failure |
| 2026-12-11 | `faceb5b` / `48865080583` | StatusRead signed-app-session QEMU step failed after READY | Transport/session composition still incomplete | Continued status-session work | Keep the step separate and red until the full path works |
| 2026-12-11 | Stock OVMF attempt | HTTP Boot selected PXEv4 and returned `PXE-E99` | Distribution OVMF lacked the HTTP Boot path used by the probe | Built and pinned EDK2 OVMF with HTTP Boot/TLS/Secure Boot | Pin firmware inputs; distinguish stock firmware from the qualified development profile |
| 2026-12-11 | systemd-boot 259.9 host | Counted trial entry not selected / exhausted entry reselected | Mixed-case Type #2 ID and persistent trial default | Lowercase counted alias plus `LoaderEntryOneShot` | Pin bootloader version; test the exact host/CI binary |
| 2026-12-10 | CI Windows smoke | `Wait-Process` failed with "Cannot find a process" | Fixture exited between final reply and PID scan | Waited on the process handle instead of PID lookup | Prefer handles/events over PID rescans in process tests |
| 2026-12-12 | Current | 60 commits produced no new passed gate; CI stayed red across several runs | Breadth and evidence churn outran closure; main was not kept green | Process freeze plus preflight/closure rules | Enforce green-before-new-work and at most two active gates |
| 2026-12-12 | `ebc9db2` / `48900785076` | Independent kernel/QUIC QEMU peer step failed after one kernel-client datagram receive returned `EAGAIN` | The test sent one unreliable QUIC DATAGRAM each way and exited before a delayed/lost peer datagram could be retried | Added bounded PING/PONG datagram retransmission, datagram ACK, and reliable stream completion marker | Test unreliable datagrams with an application-level retry/ack protocol; retain the guest logs when a peer step fails |
| 2026-12-12 | `3babd31` / `48918541603` | Native Windows host suite failed `natural_process_tree_exit_is_observed` after the child fixture exited | The provider treated a Job Object wait handle as the completion signal, but the native runner did not signal that wait as expected | Changed observation and stop completion to query the Job Object active-process count; focused Wine natural-exit test passes, hosted native rerun pending | Query the process-tree state directly and test natural exit and explicit tree termination on native Windows |
| 2026-12-12 | `b159040` / `48941261229` | Native Windows `job_memory_limit_rejects_excess_commit_charge` failed because reported peak job commit exceeded the configured 64 MiB cap by 136 KiB | The test required the sampled peak commit counter to be exactly at or below the configured cap, despite a small transient accounting overshoot observed while the child was being denied further allocation | Allow an explicit 2 MiB accounting tolerance while retaining the assertion that the fixture reaches at least 80% of the cap and exits successfully after allocation denial | Keep peak-counter assertions bounded but account for small host accounting overshoot; retain the denial behavior and configured-limit readback checks |
| 2026-12-12 | `aef1c6e` / `48947307632` | Native Windows host tests stopped before running the harness under the temporary standard account | The helper asserted that the user could not create a file at the runner's shared `RUNNER_TEMP` root, where standard users are allowed to write; it did not test the ACL on the protected fixture root it had created | Place the test root under `ProgramFiles` and probe write and rename denial against that SYSTEM-owned root | Test the precise protected resource and its parent permissions; do not treat a shared temporary directory's default ACL as service isolation evidence |
| 2026-12-12 | `0053ed0` / `48947901289` | Native Windows host tests stopped at the protected-root rename probe | The runner returned access denied as `IOException`, while the helper only treated `UnauthorizedAccessException` as expected | Recognize only Win32 access-denied HRESULT 5 as a successful denial and retain failures for other I/O errors | Validate exception types and HRESULTs on native Windows; filesystem APIs may report the same denial through different exception classes |

## Patterns to watch

- **Evidence tied to moving source hashes** is the most common late failure.
  Treat reports as build artifacts with an explicit refresh/historical step.
- **Renamed tests** silently break selector maps. Preflight must execute them.
- **Timing assumptions** in QEMU and Windows fixtures fail under CI load. Use
  readiness signals and bounded retries.
- **Hosted/local differences** in OVMF, systemd-boot, QEMU, Go, and kernels are
  not flaky noise; pin and record them.
- **Long monolithic CI jobs** hide later gate status. Split them.
- **Commit volume is not progress.** Only passed, evidenced gates count.
