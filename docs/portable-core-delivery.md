# Portable Core delivery plan

Reviewed OzmaOS `c55b0af` and SDK `0dfbc50` on 2026-12-12. The
[roadmap](project-roadmap.md) controls sequencing and the
[ledger](work-ledger.json) records status. This plan defines proposed
acceptance tests and experiments. It closes no gates.

The first demonstration is a Dashboard built from the same application source
and public manifest for QEMU Core and Windows. Show who authenticated it,
which services were granted, how settings survive restart, how logging behaves
at quota and how the application recovers a lost reply.

Retain Linux, Rust, immutable recoverable Core images, explicit build families,
capability grants, desired and observed state, item-based storage and the C ABI.
Continue provisional kernel development with separate qualification evidence.
Keep native providers available independently of an OzmaOS installation.

## Windows acceptance

Track these checkpoints inside the single active 2C gate. Reuse existing
evidence where its scope matches. Record the exact Windows edition and build,
runner image, backend/API, provider revision, executable and fixture hashes,
command, result, limitations and crash model. A hosted Windows runner establishes
results for its recorded environment. Test Windows 11 separately if it differs.

| Checkpoint | Evidence required |
|---|---|
| 2C.1 Identity and IPC | Exercise a live Named Pipe with authenticated process, instance and session. Deny substituted, stale and unauthorized peers before effects. |
| 2C.2 Manifest | Validate the real Dashboard with the pinned public SDK, build both native targets and compare negotiated capabilities and limits. Exercise missing required, absent optional and incompatible versions. |
| 2C.3 Settings | Commit and reopen durable state. Lose the reply, query and replay the same request after restart, conflict on changed content and deny another instance. Identify which component restarted. |
| 2C.4 Logs and failures | Check record, byte and rate quotas, drop reporting, typed errors and explicit unavailable providers. |
| 2C.5 Workloads | Exercise submit, get, stop, resource limits, child cleanup, concurrency and recovery through the authorized bridge. Record effective enforcement. |
| 2C.6 OzmaFS | Reopen durable owner-scoped items and file entries. Check paging, stale cursors, authorization changes and interruption during writes. |
| 2C.7 Service | Install, start, restart, recover and remove the composed service. Verify authority and storage survive the declared restart model and run the full provider suite. |

The sequenced-log provider increment adds a shared vector for ABI 1.16
append/head operations 44–45. Core memory, Windows memory, and Windows SQLite
must agree on head values, first commit, latest exact replay, stale/future/
mismatched retry conflicts, and unchanged records after denial. Core and
Windows SQLite also prove latest-receipt replay after reopen; the Windows
memory provider must report its declared volatile reset. This completes one
bounded cross-provider slice only; it does not close the full provider matrix,
change legacy operation 20, or define receipt expiry/retention behavior.
The local shared-vector increment passes in Core and in Wine for both Windows
providers; the Windows GNU test targets compile. The storage runner reports
35 passed checks and one Windows-native-only skip on Linux. Hosted run
`49420081591` on `9a95c47` also passed the native Windows host suite, which
logged both `windows_memory_sequenced_log_matches_shared_vector_and_volatile_reopen`
and `windows_logs::sqlite::tests::sqlite_sequenced_log_matches_shared_vector_across_reopen`.
The run's Core job was cancelled after this Windows job passed; no Core result
is claimed for that run. These are native development results for the two
Windows provider cells; the full 2C matrix remains open.

The changed-request-ID-body storage vector now has native Windows execution as
well. Run `49420081591` logged
`sqlite_private_settings_tests::windows_storage_provider_rejects_changed_request_id_body_after_reopen`
passing in the native Windows host suite. The vector still runs through Core
LocalItemStore, Core SQLite, Python SQLite reference, and Windows SQLite in the
local shared runner; the native selector confirms the Windows SQLite cell.
Request-ID conflict remains a provider-level assertion: the installed SCM
request ID is derived from operation and payload, so it cannot express this
same-ID/changed-body input. Keep the broader provider matrix open.

The current file-entry snapshot conformance increment adds the shared
`file-entry-snapshot-v1.json` vector. Core `LocalItemStore`, Core
`SqliteItemStore`, and Windows `SqliteFileEntryReadProvider` consume it to
check owner isolation, canonical bounded paging, cursor scope rejection,
cursor continuity across provider reopen, and invalidation after an item
revision changes. The focused Windows GNU selector passes under Wine. Hosted native Windows run
`49420081591` on `9a95c47` also logged
`sqlite_private_settings_tests::file_entry_snapshot_matches_shared_vector_after_reopen`
passing in the unfiltered host-boundary suite. This confirms the Windows
provider vector cell; it does not exercise the authorized SCM route, sidecar
path races, interruption during file-entry writes, or the full 2C matrix.
Qualification remains `none`.

The shared `file-entry-change-capacity-v1.json` vector adds independent
per-owner and global feed-capacity cases across Core LocalItemStore, Core
SQLite, and Windows SQLite. It attempts the owner denial with global headroom,
fills the final global slot for a second owner, and attempts the global denial
with owner headroom. Each denial preserves full revision, head, entry, item,
and feed state through reopen. The Core selectors and Windows GNU selector
under Wine passed locally. Hosted Windows run `49323206737` also passed the
native change-feed selector within a 212-passed/5-ignored host suite; this is
development evidence, not qualification. This bounded provider slice does not
close the full 2C matrix or durability gates.

The separate `file-entry-capacity-v1.json` vector tests the 16,384 per-owner
and global entry-row limits independently with test limits 3/5 and change-feed
limits 8/8. Core LocalItemStore, Core SQLite, and Windows SQLite compare full
revision, head, receipt, payload, entry, and feed state at both denials and
after reopen. Local conformance passed 46 checks with one native-Windows-only
group skipped; native Windows confirmation for this row-capacity selector is
pending. Keep the full 2C matrix and durability gates open.

The native SCM file-entry authorization case now also changes the content
revision of an already mapped item through the signed pipe route. It captures
an owner snapshot cursor first, requires that cursor to fail with
`invalid_request` after the item put, verifies file-entry row counts and the
path-to-item mapping remain unchanged, and confirms a fresh snapshot reports
the new item revision with an advanced content sequence. The SCM report records
the before/after snapshots, lookups, revisions, row counts, and denial; report
mutation tests require each invariant. Windows GNU harness compilation, all 61
report-validator tests, and `scripts/preflight.sh` pass locally. Hosted run
`49166819560` on commit `9e6ee3b` passed native Windows host-boundary,
service-configuration, SCM lifecycle, and report validation on Windows Server
2025 Datacenter build 26100. The SCM report SHA-256 is
`cec323ad3e11690dc24309c5faef41aa532368b6dab1530c5250e285135d3a74`; failure is
null and qualification is `none`. The full workflow's Core job remains in
progress. This validates the authorized cursor invalidation on that runner; it
does not close the full provider matrix or durability gates.

The same SCM case passed again in native Windows run `49168084258` on commit
`044f24b`. Its downloaded report validates locally, with SHA-256
`b420cfac41a336141b2f2c02a42d942a77901e220410744522c2c3d1c9f4bfaf`; failure
is null and qualification remains `none`. The run's Core job is still in
progress.

The shared `private-settings-provider-v1.json` vector now exercises the Core
file-backed provider through `CoreSettingsHandler` and the Windows SQLite
backend through its authorized settings dispatch seam. It covers put/get,
exact replay after reopen, same-ID changed-body conflict, stale CAS, app and
namespace isolation, and changed-instance replay denial. Same-ID changed-body
conflict is provider-level because the SCM frame contract derives the request ID
from operation and payload. The SCM harness checks exact same-ID replay after
service restart, then a payload-derived distinct-ID stale-CAS conflict and
unchanged stored value, with strict report validation. Core and Windows provider
selectors, storage conformance, validator mutation tests, Windows GNU
compilation, Clippy, and preflight pass locally. Hosted run `49171365041` on
`40f861d` passed native SCM lifecycle and report validation on Windows Server
2025 Datacenter build 26100. The restarted service replayed the exact original
request at revision 1, then returned a typed stale-CAS conflict for a distinct
payload-derived request ID and retained value `blue` at revision 1. The report
SHA-256 is `445d5fbd6fcd451aee08acde3bdc59013b36021d9a3b0ca83d20948162331341`;
failure is null and qualification remains `none`. This confirms the SCM
transport lifecycle case; the overall workflow and remaining 2C matrix remain
open.

The Windows SQLite `SqliteFileEntryReadProvider` now consumes the shared
`storage-provider-v1.json` vector for item operations. It checks initial
absence, committed revision/digest/bytes, exact receipt replay after reopen,
stale-CAS conflict, and unchanged head state after a second reopen. Windows GNU
compilation and the focused Wine selector pass locally. The provider returns a
terminal conflict receipt; the vector compares common state outcomes while
preserving provider-specific response shapes. Hosted run `49172732801` passed
the native Windows host-boundary suite containing this selector on Windows
Server 2025 Datacenter build 26100. The SCM report passed validation with
SHA-256 `4f40fd58426fec6bd14e746612e76d8d34b63e6ee334ab02559b1044b27ed166`;
qualification remains `none`. This does not close the broader provider matrix,
WAL/SHM sidecar race, or physical durability.

Hosted run `49063536842` on `0cc904a` passed the baseline native SCM lifecycle
and its report validator on Windows Server 2025 Datacenter build 26100. It
covers Settings/OzmaFS writes and replay, workload Submit/Get/Stop, concurrent
workload isolation, lost-stop replay, service restart and crash recovery,
active-workload drain, removal, ACE journal crash cuts, and current-manager
WindowStation/Desktop ACE cleanup with DACL baseline readback. The retained
report SHA-256 is
`c085e0e437ad8bf2ea4707fc36ba091dc58911fe99887ead5d8afa98c8408f09` and its
qualification label is `none`. This resolves the observed live ACE cleanup
failure for that hosted environment; 2C remains `in_progress` pending its full
provider matrix, legacy migration coverage, other Windows editions, and
remaining authority and durability claims. Hosted run `49098560941` later
validated named-job preservation across service termination and startup drain
on Windows Server 2025 Datacenter build 26100; this is development evidence for
that runner, not qualification.

The SCM harness now includes a composed 2C.1 stale-peer case. It signs a
catalog entry with the current process ID but a creation time one tick newer,
restarts the installed service to load that catalog, and sends Settings and
OzmaFS writes through its pipe. The harness requires both pipe requests to be
rejected while the service remains Running, confirms no revisions or receipts
were written, restores the valid signed catalog, and retries the same request
IDs. The Settings key must commit at its first revision; OzmaFS must leave its
global revision count and maximum unchanged on denial, then add exactly one
global revision whose head and receipt match the authorized retry. Report
validation checks these conditions. The first native attempt exposed a test
expectation that confused item-local and global revisions, followed by a stale
assertion with the same value; both failures are in the
[failure log](failure-log.md). The corrected harness, Windows GNU compilation
and 52 SCM report-validator tests pass locally. Native rerun is pending; keep
2C `in_progress`.

The current local hard-crash recovery increment persists a random named Job
Object identity before resuming a workload and drains recorded jobs before
startup ACE reconciliation or listener admission. The restricted workload
token must fail an actual named-job open. The SCM fixture is configured to
launch a direct child, hold both process handles across abrupt service
termination, require both to remain alive after that termination, then verify
startup drains the named job to zero before ACE reconciliation or listener
admission. It then waits for both process handles to signal. The report
validator correlates the durable job identity, token denial, at least two
pre-drain processes, `terminated=true`, zero post-drain processes, startup
ordering, and exact Submit replay without relaunch. Windows GNU compilation,
the fixture C cross-build, the Wine-supported workload suite, and report
validator tests pass locally. Wine skips restricted-token runtime checks and
does not establish native Job Object behavior.

Run `49083313533` showed that startup reported a zero-member drain
(`active_processes_before=0:terminated=false`) after the service had been
terminated while both workload processes remained alive. The recovery path
could not reopen the recorded named Job Object, but encoded that open failure
as if it had opened an empty job. The current local change fails startup on
`ERROR_FILE_NOT_FOUND`/`ERROR_PATH_NOT_FOUND`, preserves the active journal
identity, and emits `object=present` only after opening the exact job. The
recovery preflights every recorded job before terminating any workload, and
the report validator rejects recovery without the presence marker. At that
checkpoint, this closed the false success path but did not yet preserve the
named object through service death. A restricted helper was subsequently
added; hosted run `49098560941` validated its service-crash preservation and
startup drain, as recorded below. The separate keeper-crash cleanup case and
the full 2C gate remain open.

Hosted run `49076158723` passed its then-current lifecycle and report validator,
but the retained trace showed `active_processes_before=0:terminated=false`.
`KILL_ON_JOB_CLOSE` had already terminated the workload when the service
process was killed, so that run did not prove startup drained live processes.
The local change removes that flag while retaining job resource limits and
adds best-effort job termination on normal Rust drop paths; abrupt service
termination leaves the named job for mandatory startup reconciliation. Graceful
shutdown still drains workloads explicitly. If SCM recovery is exhausted,
workloads may continue running inside their constrained jobs until the service
can restart and drain them. A native SCM rerun with the revised live-process
sequence is required; 2C remains `in_progress`.

The 2C.6 interrupted-transaction audit adds process-termination cuts during
SQLite OzmaFS item and file-entry writes and verifies reopen recovers an atomic
state. The focused `sqlite_private_settings_tests::interrupted_` selectors pass
2/2 under Wine, Windows GNU test compilation passes, and the SCM report
validator suite passes 41 tests. This is process-crash evidence only; it does
not establish physical power-loss durability or close the remaining 2C.6
provider matrix.

Hosted run `49101426276` also passed the native Windows host-boundary job on
Windows Server 2025 Datacenter build 26100. The job runs the complete host
library test harness under a temporary standard account, including the
interrupted item-put and file-entry-write cases and their SQLite reopen
assertions. This is native process-termination evidence for that runner; the
remaining owner/paging/cursor and interruption matrix, SQLite path-replacement
race, and physical power-loss model remain open.

The 2C.6 authorization-change test obtains an OzmaFS file-entry snapshot cursor
through the signed Named Pipe/Core route while the app has `org.ozma.fs.read`,
closes and reopens the SQLite provider, then presents the cursor from the same
app instance/owner under a new signed catalog without that grant. It requires
typed denial before provider access and unchanged revision, entry and change
row counts. The focused Wine selector passed 1/1. Hosted run `49105530666` on
commit `55b3d4d` passed the full native Windows standard-user host suite on
Windows Server 2025 Datacenter build 26100 (154 passed, 0 failed, 5 ignored),
including this test. The overall workflow later failed in the separate SCM
resource-limit case; this is native development evidence for the cursor
authorization transition only. SQLite path-replacement race, full owner/paging
matrix, physical power-loss durability and 2C.6 closure remain open.

The next 2C.6 local test adds four SQLite feed entries for one owner interleaved
with entries for a second owner. It consumes the first bounded page, closes
and reopens the provider, resumes the cursor without skips or duplicates,
rejects the foreign owner's cursor, then rejects the saved cursor after a new
commit. The focused Windows GNU test compiles and its Wine execution passes.
Native hosted confirmation is pending; this is provider-test evidence, not
2C.6 closure.

The follow-up extends snapshot paging through the signed Named Pipe/Core route.
It obtains page one, closes and reopens the SQLite provider, resumes the cursor
without skipping entries, obtains a separate valid cursor through another
signed owner session, then checks that foreign cursor and a stale cursor are
denied after a subsequent commit while confirming the denials leave the
change-row count unchanged. Windows GNU host-test compilation passes and the focused
`signed_named_pipe_file_entry_snapshot_resumes_after_sqlite_reopen` selector
passes under Wine. This is simulated local development evidence; native hosted
confirmation, the remaining 2C.6 matrix and power-loss durability remain open.
Hosted run `49116689837` on `79736f0` subsequently passed the native
`windows-latest` host-boundary suite, including this signed-route paging test,
plus service configuration, SCM lifecycle and report validation. This is
native development evidence for that runner, not qualification; physical
power-loss durability and the remaining 2C.6 matrix stay open.

The 2C.5 authorized-bridge concurrency increment adds a bounded concurrent
Named Pipe listener. It authenticates each connection before starting a worker,
keeps a first-instance-protected pipe slot alive, caps active workers, and
drains authorized requests before workload shutdown. Workload Get/Submit/Stop
dispatch through cloned per-session lifecycle factories; other Core operations
retain serialized bridge dispatch. The service uses eight workers and a
30-second exchange timeout. The signed Named Pipe test blocks Submit inside
the Core provider and requires separate Get and Stop clients to finish before
the gate is released. Additional tests hold the sole worker at its cap and check that a
queued Get completes after release, then request shutdown during a blocked
Submit and verify the listener waits for the worker to drain. A fourth signed
bridge test uses identical concurrent Submit requests, holds the first receipt,
then checks replayed status, matching revisions and a single provider effect.
All four focused tests pass under Wine; Windows GNU service and test harness
compilation pass, and `scripts/check.sh` passes locally. Hosted run
`49129039343` on `eba883b` passed the native Windows host-boundary suite,
service configuration, SCM lifecycle and report validation on Windows Server
2025 Datacenter build 26100. The SCM report SHA-256 is
`3a26f5557247b785315c31bdd7bfa6d879155144e77c62f298be91638f7c9d83` and
records `qualification=none`. This is native development evidence for that
runner and includes all four bridge concurrency tests. Its SCM report still
defers the full provider suite, broader workload concurrency/retention limits,
other Windows editions, SQLite path race and power-loss durability. The
workflow's Core job is still running. Keep 2C `in_progress`.

The follow-up saturation test blocks eight signed Submit requests at the
configured worker cap, confirms a ninth request cannot enter or receive a
response until one worker is released, then confirms it is admitted without
exceeding eight active provider calls. It requests shutdown with eight calls
still blocked and verifies listener shutdown waits for all workers to drain.
The focused test passes under Wine, and Windows GNU test-harness compilation
passes. This local test is newer than hosted run `49129039343`; native
confirmation is pending. It does not expand the hosted evidence or close the
broader 2C.5 matrix. Keep 2C `in_progress`.

Hosted run `49130714908` on `6c9abda` passed the native Windows host-boundary
suite, including the eight-worker saturation test, and passed service
configuration, SCM lifecycle and report validation on Windows Server 2025
Datacenter build 26100. The retained SCM report SHA-256 is
`29d198b162d0f929c4fad26d738490c6fbe8c58759c5126b2aeadb0d100af698`; it
records `qualification=none`. The overall Rust Core workflow remains in
progress. This native development result does not close the full provider
suite, broader workload concurrency/retention limits, other Windows editions,
SQLite path replacement or power-loss durability; keep 2C `in_progress`.

Windows OzmaFS migration coverage now exercises both supported receipt schema
predecessors: the layout before `payload_bytes` and the intermediate layout
before `outcome`. The focused test opens each populated database and verifies
receipt payload/accounting, committed defaults, revisions, heads and file-entry
rows survive. Windows GNU host-test compilation passes and
`ozmafs_open_migrates_supported_legacy_receipt_columns_without_data_loss`
passes under Wine. This adds local simulated migration evidence; it does not
close the remaining 2C.6 migration matrix or establish native durability.

The `payload_bytes` schema addition and backfill now run in one SQLite
transaction. A child-process crash cut after `ALTER TABLE` but before backfill
then reopens the database and verifies rollback followed by a successful retry
with the original receipt bytes accounted. Windows GNU test compilation and
`interrupted_ozmafs_receipt_migration_reopens_and_backfills_receipt_bytes`
pass under Wine. The strengthened snapshot route test also obtains a valid
cursor through a second signed owner session before checking cross-owner
denial. Hosted run `49118447562` on commit `107d7a0` passed the native
`windows-latest` host-boundary suite, including both migration tests and the
signed-route test, plus service configuration, SCM lifecycle and report
validation. Its SCM report SHA-256 is
`fae6755bfc5272460a172f45994836872a5f1ffe8de223f39a8f0cc9810a297f`; it
records Windows Server 2025 Datacenter build 26100 and `qualification=none`.
Service binary SHA-256 is
`6de63d2084fb4072c1260772609e4f953c9caaf13c4ae59d9b724ba3b828bda8`, and
keeper binary SHA-256 is
`64d336b1ef6761b23c09d43990832ba5d7d8e53a46ca9bfff11241d25753b129`. The
report defers the full provider suite, workload concurrency/retention limits,
other Windows editions, physical power-loss durability and SQLite path
replacement qualification.

The 2C.6 revision-cap test seeds 8,192 valid global revisions across 2,048
items, then attempts a fifth revision on an existing item. The provider returns
and replays `QuotaExceeded`, while the item's head and global revision count
remain unchanged after provider reopen. Windows GNU compilation and the
focused Wine selector pass. Hosted run `49133700786` on `e2657c9` passed the
native Windows host-boundary suite, including this test. Its later SCM
lifecycle stage failed in the separate stale-peer test because of an obsolete
revision assertion, as recorded in the failure log. This is native provider
development evidence, not a passing SCM report; the remaining 2C.6 matrix is
open.

The signed SCM lifecycle harness now adds a global revision-cap case on the
authorized OzmaFS route. With the service stopped, it seeds valid revisions
until the database contains exactly 8,192, preserving the original
`lifecycle/item` snapshot. The installed service must return and replay a
terminal `QuotaExceeded` receipt with no new revision, first for an exact retry
after restart and then for a distinct request followed by its own restart and
replay. Revision heads and payload totals stay fixed while receipts advance;
cleanup removes only the synthetic revisions, head and two quota receipts, then
checks the original snapshot is restored. The Windows GNU harness compiles, 76
report-validator tests pass, and `scripts/preflight.sh` passes locally. Hosted
run `49270927368` on `9d8525f` passed native Windows host-boundary tests, SCM
lifecycle and strict report validation on Windows Server 2025 Datacenter build
26100. The report contains 32 cases and 53 stages, `failure=null`, and
`qualification=none`; its SHA-256 is
`8b77cfcad10907a4ee55ce72a9eafc57ad4cd005db56edd8ecd5c726e6b3d84e`. The
database reached exactly 8,192 global revisions, returned and replayed two
distinct terminal quota receipts across service restarts, retained revision
and payload state, and restored the original state after removing 8,184
synthetic revisions, one head and two receipts. This is hosted development
evidence for the recorded runner; 2C.6 and qualification remain open.
Opening the intermediate no-`outcome` schema repairs zero `payload_bytes`
left by an earlier interrupted split migration, in the same transaction that
adds the outcome column. A separate fixture verifies repair when that older
migration had already added `outcome` before interruption; startup repairs
only committed receipts with a nonempty payload, preserving byte counts for
conflict and quota receipts.

The current 2C.6 local path-replacement increment adds a lifetime Windows
handle lease for each configured SQLite database used by Settings, OzmaFS,
Workloads, and Logs. It opens path components from the volume root toward the
database without delete sharing, compares pinned and reopened handles by
volume and file ID, repeats ACL/reparse validation while pinned, and creates a
missing database leaf atomically. Provider tests require ancestor rename to
fail until each provider closes; a helper test checks database rename denial,
SQLite WAL creation, and rename after releasing the lease. Windows GNU test
compilation and all five focused tests pass under Wine. WAL/SHM sidecars remain
separately path-checked because SQLite creates and removes them dynamically.
Hosted run `49109437819` on `4c31331` passed the native Windows host-boundary
suite on Windows Server 2025 Datacenter build 26100: 159 passed, 0 failed,
5 ignored. The suite includes all four provider lifetime tests and the helper
test for leaf/ancestor replacement denial and WAL creation. The composed SCM
lifecycle and report validator also passed. Its report SHA-256 is
`72001a523abb66c052a8332da28f76dc88679be5988c8b5fd181f216fef03fe7`; service
binary SHA-256 is
`e3c0b422811727d5e6091daf36a6ecb9ed6b167f3423aef044f5ece43c93c767`; keeper
binary SHA-256 is
`cdd7d7b1d1583bb72d10d761abb0f2ed9289ad9cabd110f31d6446e137551716`. The
report also verifies the one-process Job Object readback, child creation quota
failure, `Lost/ProcessExited`, root exit, Stop commit, and fixture policy
restoration. This is native development evidence for the recorded runner;
qualification remains `none`, and the overall Rust Core workflow is still in
progress. WAL/SHM sidecars remain separately checked and unpinned. Physical
power-loss durability and the rest of the 2C.6 matrix remain open.

Hosted run `49078162140` passed native host-boundary and service-configuration
tests, but did not reach crash recovery: the workload root stayed active and
the harness found no direct fixture child. The report's process snapshot
identified only the root, parented to the service. The cause is not established.
The fixture now selects child mode with an explicit `--child` argument and
records an early child exit code. Native SCM rerun remains required; 2C stays
`in_progress`.

Hosted run `49079994525` passed native host-boundary and service-configuration
tests, install/start, and Settings/OzmaFS writes. WorkloadGet returned
`Unavailable` after Submit, and the fixture's early-start check recorded child
exit `0xC0000142` (`STATUS_DLL_INIT_FAILED`), encoded as root exit
`0xE4000142`. The fixture also launched its direct child with
`CREATE_NO_WINDOW`. The restricted workload startup investigation identifies
that flag as a hard failure condition for console-subsystem children that need
to inherit the service's console. The local follow-up retains the explicit
`--child` argument and copied Unicode environment while omitting that flag; its
focused source regression passes. This is a stronger hypothesis than the
environment change, but native SCM validation remains required.

Hosted run `49081908501` on commit `3f93097` passed native host-boundary and
service-configuration tests, install/start, Settings/OzmaFS, workload lifecycle
and restart/replay. Hard-crash recovery stopped before service termination:
the workload root exited `0xE2000718` because its descendant `CreateProcessW`
returned Win32 1816 (`ERROR_NOT_ENOUGH_QUOTA`). The process snapshot found a
fixture process left by the candidate-token diagnostic, not a direct child of
the workload root. That diagnostic ran the fixture's normal descendant-spawn
mode, terminated only its root, and left its child occupying one of the job's
two active-process slots. The local fix makes the diagnostic use `--child`
mode while preserving the production limit of two; its focused command
regression passes. Native rerun remains required.

Hosted run `49082661051` on `d1c5aef` passed native host-boundary and service
configuration tests, Settings/OzmaFS, workload lifecycle and restart/replay.
The hard-crash test terminated the service and observed the workload descendant
remain alive (`WaitForSingleObject(..., 0)` returned `WAIT_TIMEOUT`), then failed
because the harness called `GetExitCodeProcess` on its `SYNCHRONIZE`-only handle.
The restricted process DACL correctly denied that query with Win32 5. The local
harness now uses the wait result alone to establish liveness. At that point,
startup drain and ACE reconciliation remained unverified; hosted run
`49098560941` later validated them as described below.

The keeper increment adds a separate restricted helper process
that retains only Job Object synchronization, receives an explicit ready-event
handshake, and waits on a service-owned release event. SQLite schema v5 adds a
durable `preparing` and `release_pending` outbox: the preparation intent is
written before job creation, successful Submit commits the job identity while
clearing that intent, and Stop or startup recovery records release before
clearing the active job identity. Startup preflights active and preparing jobs
before draining, then signals and removes release intents. Graceful service
shutdown uses the same durable release path after each job is drained, so its
keeper is signaled before runtime teardown. A focused journal test verifies
that the job identity is cleared and release signal is issued.
Hosted run `49098560941` on commit `17ec471` ran on Windows Server 2025
Datacenter build 26100. Native host-boundary and service-configuration suites
passed; the GUI-subsystem keeper reached readiness; and the SCM report passed
`scripts/validate-windows-service-scm-report.py`. It records service termination
with the root and descendant still alive, startup drain of the exact named job
to zero before ACE reconciliation, then process exit and exact Submit replay
without relaunch. Report SHA-256
`b924b4609348577430d5c0e3e8fd8f2e81813034ee04b17999a5624642d7d51f`; service
binary SHA-256
`16f694b60fc97cb3bf974887f3a5175d9cf70d3117cdebb351cd2d04e6851457`; keeper
binary SHA-256
`0477f32353e2960261a6fceccdfc5c7919d5536927db44e50c492c589b782adc`. This is
native development evidence for that runner, with `qualification=none`; it does
not close 2C or establish behavior on other Windows versions.
Hosted run `49088949295` failed before SCM crash recovery: the then-current
workload synchronize-access assertion was too strict, and the hosted inherited
token fixture returned `Unavailable` before descriptor validation. The current
local revision restores the expected workload denial and validates recovery
through the inherited service token without enabling test bypass. The native
rerun is recorded below; 2C remains `in_progress` pending the rest of the
2C.1–2C.7 matrix.

The Job Object now requires `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` in strict
resource-policy readback. These are separate crash models: abrupt service exit
must leave the workload alive because the restricted keeper still owns its
synchronization handle, so startup can observe and drain the exact job. If the
keeper itself exits unexpectedly, its handle becomes the last reference and
Windows must terminate every remaining job member. Normal release is signaled
only after the workload is empty and durable state no longer references it.
Hosted native Windows evidence verifies service-crash preservation and startup
drain for run `49098560941` on Windows Server 2025 Datacenter build 26100.
Keeper-crash cleanup remains unverified; Wine cannot establish either Job
Object behavior. Keep 2C `in_progress` pending the full provider matrix and
remaining service, authority, and durability requirements.

Hosted run `49092802478` on `5e4c402` reached native Windows host-boundary
tests, which failed four retained-job and keeper-token cases before service
configuration or SCM lifecycle. The trace showed a nonnull but invalid
restricted SID while parsing `TokenRestrictedSids`: `has_expected_keeper_sid`
advanced an 8-byte header offset in `u64` units, reading 64 bytes into a
48-byte buffer. The parser now casts to a byte pointer before applying that
offset. The report validator failed because the baseline SCM report was not
produced. Native rerun is required; 2C remains `in_progress`.

Hosted run `49093486016` on `8505b73` passed the keeper restricted-SID parser
cases, then failed the two retained-job reopen/replay tests with `Denied` in
`verify_recovered_job_security`. A Wine reproduction confirmed the inherited
service impersonation token was redundantly duplicated for `AccessCheck`, even
though its handle lacked `TOKEN_DUPLICATE`; recovery now uses that token
directly. Wine also showed `AccessCheck` needs owner, group, and DACL in the
reopened Job Object descriptor; recovery now requests all three. The focused
inherited-token AccessCheck regression and both retained-job reopen/replay
tests pass under Wine. SCM WorkloadSubmit reached `job:keeper:start` but returned
`Unavailable`; that run did not record the helper substage or Win32 error, so
the cause remains open. The current increment adds bounded helper startup
stages and inherited-handle/readiness evidence without changing privilege or
access policy. 2C remains `in_progress`.

Hosted run `49094958831` on `acdfc83` passed the native Windows host-boundary
and service-configuration suites, including retained-job recovery. SCM
WorkloadSubmit created the keeper and validated its restricted token, but the
readiness event timed out after 10 seconds (`WAIT_TIMEOUT=258`). The report
did not say whether the helper exited or stayed alive. Run `49095525024` on
`0531fb9` passed the same host-boundary and service-configuration suites and
recorded the helper exit code `0xc0000022` (`STATUS_ACCESS_DENIED`). An earlier
console experiment kept a restricted console-subsystem child alive after the
service allocated and hid a console. The keeper is created before the existing
workload console experiment, so the current increment gives it that same
console inheritance while preserving token and ACL policy. Run `49096197399`
on `4c2a668` confirmed the keeper still exits `0xc0000022` with console
inheritance. The current increment adds BUILTIN Users to the keeper token's
restricting SID list alongside the service-specific keeper SID. Earlier
boundary evidence showed Users grants read/execute access to required system
DLLs; Job Object and event DACLs still grant synchronization only to the
private keeper SID. Run `49096781896` on `9a6fa7b` still exited
`0xc0000022`, showing Users plus console inheritance was insufficient. The
run `49097235970` on `a704fc8` then exited `0xc0000142`
(`STATUS_DLL_INIT_FAILED`) with BUILTIN Users, NT AUTHORITY\\RESTRICTED, the
private keeper SID, and console inheritance. Run `49098034110` on `c791f9c`
used a GUI-subsystem keeper sidecar with the same token and handles. It reached
readiness and the complete native SCM sequence passed: Submit/Get/Stop,
restart/replay, hard-crash job recovery, shutdown drain, service removal, and
ACE-journal crash reconciliation. The report validator rejected only the
hard-crash marker field order (`workload` preceded `object=present`); that trace
was corrected. Hosted run `49098560941` then passed the corrected report
validator and recorded the GUI sidecar digest. The result is scoped to its
Windows Server 2025 Datacenter build 26100 runner and has `qualification=none`;
2C remains `in_progress` pending the remaining provider matrix and other open
requirements.

The GUI-subsystem keeper sidecar starts runnable as soon as Windows creates it,
after receiving only the explicit job-wait, release-wait, and readiness-event
handles. Its private command mode validates all three handle values and
performs only the wait, ready signal, and handle closure. This removes the
crash cut where a suspended helper could retain the job forever without
observing a release signaled during service recovery. Install the sidecar
beside the service executable. The service validates the helper token and
readiness before creating a workload process; native SCM must verify this
handoff ordering.

The first native rerun, hosted run `49068930028`, failed before workload
launch: the service runs as `NT AUTHORITY\\LocalService` and Windows rejected
SYSTEM as the Job Object owner with Win32 1307. The descriptor now assigns
ownership to the running service account while retaining the SYSTEM/service
allow list; startup validates that owner. Windows GNU compilation and the Wine
host suite (128 passed, 5 ignored) pass after the correction. Native rerun is
pending.

Hosted run `49069385026` found the same new production guard rejected the
tokenless trusted-root fixture used by the standard-user host unit suite. This
path is now permitted only in test builds; release service builds still fail
closed without a restricted token. Wine passes 128 tests with 5 ignored, and
native host plus baseline SCM reruns remain pending. That run's separate
non-gating private WindowStation diagnostic also failed as previously recorded.

Hosted run `49069938666` passed native host and service configuration tests and
reached hard-crash recovery, but the harness counted resume markers from earlier
workloads when verifying the crash Submit order. The harness now correlates
trace positions for the crash workload's exact job identity, token denial, and
final resume. Windows GNU harness compilation and the report-validator suite
pass; native SCM rerun remains pending.

Hosted run `49070306642` passed native host and service configuration tests but
found the C fixture never spawned its descendant: the quoted
`--spawn-descendant` argument ended in a quote that the fixture parser rejected.
The parser now accepts that delimiter; cross-build and native SCM rerun remain
pending.

Run `49071522668` still found no live child; the root remained active, so the
crash and removal cases were deferred. Run `49073227284` then showed process
enumeration found only the root, with the SCM service as its parent. The
fixture now marks child mode through an explicit entry in a copied, sorted
Unicode environment block instead of parsing command-line text. Environment
setup and `CreateProcessW` failures have distinct root exit codes. A source
regression, MinGW fixture cross-build/import check, Windows GNU test compile,
and focused Wine test pass. Hosted run `49074269827` stopped during fixture
compilation because MSVC lowered the environment-copy loop to CRT `memcpy`,
which the fixture excludes. The copy now uses volatile writes; optimized
MinGW linking confirms there is no CRT import. Native SCM rerun remains
required. Run `49074680085` compiled and started the service but the first
SettingsPut lost its pipe response (Win32 233), before any workload case. The
listener now reports connect, first-byte, authorization, and exchange timeout
stages separately. The harness retries only transport failures for its exact
idempotent SettingsPut/OzmaFsPut requests and records attempt counts; native
SCM rerun is pending.

The Windows Core bridge now has an injectable development log provider for
operations 20–22, with owner/app-scoped append, tail and digest-bound NDJSON
export, exact append replay, bounded retention, per-minute record/byte quotas,
and dropped-count reporting. Export returns NDJSON as a compact UTF-8 JSON
string; the digest remains over the exact NDJSON bytes. Without an explicitly
configured backend, these authorized routes return `Unavailable`; missing
operation or capability grants are denied before provider effects. The
in-memory backend is volatile and is not installed by the normal service
composition. It caps app scopes and streams at 256 each, receipts at 4,096,
retention at 256 records per stream, and retained payloads at 16 MiB. Its
host ceilings are 100 records/minute, 1 MiB/minute and 8 KiB/record. The
follow-up now intersects these ceilings with record, rate and total-byte limits
from the signed public manifest and deployment mapping, carries the result in
the authority-derived `AppSessionContext`, and fails closed if a log grant has
no valid limits. Focused negotiation, contract and Windows log tests pass;
Windows GNU test-target compilation passes. The Dashboard translation has five
local checks; five pinned-SDK checks are skipped locally because the pinned SDK
checkout is absent.
The current full Wine Windows-host run had 118 passed, 18 failed, and 5
ignored; failures cluster in restricted-token and Job Object workload tests,
including Wine's unimplemented `NtQueryInformationToken` class 11. The focused
log tests pass, but Wine does not establish those native workload semantics.
The memory backend remains volatile and is not configured in the Windows SCM
service; native service routing and durable provider evidence remain pending.

The current 2C.4 increment adds an optional `stores.logs_database` path to the
strict Windows service configuration. When selected, the service opens the
private SQLite log provider before enabling signed log grants; when omitted,
log grants remain stripped and routes stay unavailable. The SQLite provider
commits append receipts, rate events, records, retention state and dropped
counters transactionally, and it reopens the same receipts and counters after
a process restart. Its focused reopen, replay, isolation, quota and retention
tests pass under Wine, and Windows GNU test-target compilation passes. The
native SCM fixture now drives record-size, byte-rate and record-rate rejection,
drop reporting, tail, export digest and restart replay through the authorized
pipe. The provider currently retains at most 4,096 append receipts globally;
the receipt expiry/reset policy and sustained-operation behavior at that cap
remain open. Hosted run `49102301063` on `efa5e82` passed the native SCM case
and report validation on Windows Server 2025 Datacenter build 26100. Report
SHA-256 `3506d8a48d308dc2cc360cea9728761f178533bce195a330c4f1c706240e3356`.
The report includes all three typed quota failures, persistent drop counts,
the exported NDJSON content and matching digest, and exact receipt replay
after service restart. SQLite path replacement, receipt-cap operations and
physical power-loss durability remain open; keep 2C.4 and 2C `in_progress`.

The receipt-cap audit found that memory and SQLite both replay-check before
the global 4,096 receipt cap, then reject every new unique append permanently
at capacity; SQLite receipts survive process restart. The public request ID is
derived from operation and payload, so two intentional identical appends also
collapse into one replay. Do not add a backend TTL or prune receipts under the
current contract: a late exact retry could otherwise append a duplicate. A
bounded replacement needs a versioned per-stream expected-sequence append:
replay the latest exact request, accept only the current head, and reject stale
sequences after a later append. Clients must preserve the pending sequence and
payload across retries and reconcile after restart. Add a head query for
append-authorized clients and keep legacy semantics explicit during migration.
Implement the broker and C ABI contract before changing receipt retention;
test intentional identical records, exact replay, stale retries, restart, cap
behavior, and memory/SQLite parity.

The local ABI 1.16 increment implements that migration. Broker operations 44
and 45 provide sequenced append and append-authorized head lookup. The Core
memory store and Windows memory/SQLite providers replay only the latest exact
request per stream, accept a new append only at its current head, and return
Conflict for stale, future, or mismatched retries. Legacy operation 20 and its
receipt store remain unchanged; migration preserves existing v1 receipts,
while sequenced receipts stay bounded beyond the legacy 4,096 cap. The C and
C++ SDK preserve the caller's expected sequence and payload when reusing a
request ID. Core tests (590), C ABI tests (25), Windows sequenced-log Wine
tests (4), Dashboard probes and SCM report-validator tests (47) pass;
`scripts/check.sh`, Windows GNU test compilation, and the Windows pipe Wine
smoke pass. The SCM fixture and validator now require head, append, exact
replay after restart, stale conflict, and exported records. Hosted run
`49114713730` passed the native Windows host-boundary suite (165 passed, 0
failed, 5 ignored), service configuration, SCM lifecycle, and report validation
on Windows Server 2025 Datacenter build 26100. The SCM report SHA-256 is
`1304b45cf2d89c1cd29e335f2b9b014e79c268abcf29a4b22a89608d20994856`; service
binary SHA-256 is
`883768fb9255a472ec62553e2686f2198b5f72ed4cc8867c74dda07ff7d33c68`; keeper
binary SHA-256 is
`e075fc45212680c47ef86850a4af02cbb17c702a59ff458e62568d0667789e82`. The
report confirms head 3, append sequence 4, restart replay, head 4 after restart,
stale conflict, three typed quota failures, retained drop counts and matching
NDJSON digest. This is native development evidence for the recorded runner,
not qualification; 2C remains `in_progress`. A subsequent native Windows host
suite in run `49420081591` also logged the two sequenced-log shared-vector
selectors passing for Windows memory and SQLite; that run's full Core job was
cancelled as superseded after the Windows job completed.

ABI 1.17 adds typed create and move for logical file entries (operations 46
and 47). The C ABI clients derive stable request IDs from the operation and
payload; local Ozmad and Windows development providers store exact owner-scoped
responses atomically with entry and feed mutations. Exact retries replay the
stored response and same-owner request-ID reuse with changed content conflicts.
The SCM fixture adds a crash before receipt insertion, then checks rollback,
retry, service-restart replay, and feed integrity. Keep this development slice
separate from full 2C closure until native hosted evidence passes; it does not
establish production provider authority or power-loss durability.

The SCM log fixture now composes the legacy receipt-cap migration with the
installed service. After the normal append and restart-replay checks, it stops
the service, seeds the legacy SQLite receipt table to 4,096 with constraint-
valid historical rows, and clears only this app's rolling rate-event rows as
deterministic fixture preparation for an expired one-minute window. It then
requires a new operation-20 append to return `ResourceExhausted` without
growing the legacy receipt table, reads the stream head with operation 45,
appends at that head with operation 44, restarts, and verifies exact v2 replay
while the legacy table remains capped. Local Rust formatting, Windows GNU SCM
harness compilation and all 53 report-validator tests pass. Hosted run
`49135483109` on `71d658f` passed the native Windows host-boundary suite,
service configuration, SCM lifecycle, and report validation on Windows Server
2025 Datacenter build 26100. The report SHA-256 is
`7b6f72d237ccd77d1b3215a8431fa3351c25490279f194a0e020326748abe8f6`; service
binary SHA-256 is
`2a6fd37c45c24e06a41264c74068aededb9d6e9608008529c1d70f7ed441b027`; keeper
binary SHA-256 is
`fde309dc3b9ed31a7bdc6fbed97e606222bb17375c364cb841edaabf73f5c7fb`. The
report confirms operation 20 remains exhausted at 4,096 legacy receipts,
operation 44 appends sequence 5 after operation 45 reads head 4, and exact
replay survives another service restart. It records that the rolling rate
window was expired by the stopped-service fixture reset; this is test setup,
not a user-facing reset policy. Evidence is native development evidence for
that runner with `qualification=none`; keep 2C `in_progress`.

Hosted run `49102965887` on `bfeea9e` repeated the full native standard-user
Windows host suite, service configuration, composed SCM lifecycle and report
validation on Windows Server 2025 Datacenter build 26100. The retained SCM
report SHA-256 is
`2ca586083d71a5394328c7748b15c4ec15f857b71bf838500b3b04487c1dd079`; service
binary SHA-256 is
`933daa2be191f4fbc02c804d8052ec62fa6b3ad267efaecae66dd5f4b54cc340`; keeper
binary SHA-256 is
`2c38abde612c1ac9f399a124fc7157c65ccb4a81c0beb6e1c6fff31ebddb67da`. The
report validates and confirms the three typed log quota errors, persisted
drops, exact export digest, and receipt replay after service restart. The
workflow's Rust Core job is still running. The evidence applies to the recorded
runner and is native development evidence; receipt-cap lifecycle, SQLite path
replacement, power-loss durability and full 2C closure remain open.

Publish 2C.1–4 as a bounded portable-app result when proven. Keep 2C.5–7
and existing gate requirements visible until full closure. Keep compact
transport tests separate. Dashboard fixture evidence cannot qualify production
authority, physical power loss or the complete service.

### Manifest migration

The [internal parser](../core/ozmad/src/portable_app.rs) still accepts a
different shape from the SDK. The Dashboard's
[author manifest](../apps/core-dashboard-cli/app-manifest.json) now validates
against the public schema at SDK revision `86be6a6230b714756cad06b2cd337ea3f339c535`.
An explicit [versioned deployment envelope](../apps/core-dashboard-cli/deployment-v1.json)
maps the portable settings/logging declarations to the existing OzmaOS grants
and keeps status, log-read and workload-observation capabilities platform
specific. A translator produces the legacy Core manifest used by the current
development fixture; the Core parser itself has not migrated to the public
schema.

The SDK schema requires `package_digest` but does not define its hash input.
The Dashboard therefore uses a domain-separated, deterministic development
source-input digest over the public manifest with `package_digest` omitted and
the enumerated `dashboard.c` bytes. The report separately hashes the deployment
envelope, SDK C ABI/build inputs and each built target executable. This scoped
value is a local proposal, not the SDK package-index or signing contract; it
does not bind SDK dependencies, toolchains, or cross-target artifact identity.
The existing native Windows log fixture still proves an aggregate byte quota,
not SDK per-minute rate enforcement. Required/optional negotiation is covered
by focused migration vectors, but identical behavior through two independent
native providers remains open. Resolve the signed package index and digest
semantics before claiming byte-identical authoring inputs across targets.

In downstream CI, obtain the pinned SDK and run its validator against the
actual app. Compare normalized fields through signing, admission and session
negotiation. Reject lost quotas, ambiguous capability aliases, duplicate keys,
altered target metadata and unsupported required semantics. Bind identity to
host evidence. Run identical behavioral vectors on both hosts and retain
per-case results, including typed denials. Keep SDK code independent of Core.

Generate a compatibility report from full SDK revisions and individual profile,
schema and fixture digests. Include package, ABI, service, provider and transport
versions separately. Preserve the reviewed FS0 baseline at `292e4c2` until
migration. Compare exact JSON number handling, pinned and following opens and
stream gaps against `0dfbc50` before advancing that pin.

### Workload responsiveness and recovery

The [process manager](../platform/windows-host/src/workload_process.rs) holds
shared state during image hashing, launch and termination waits. The process
wait can be unbounded before the 30-second job drain. Records and replay
receipts accumulate for the manager lifetime.

The 2026-12-12 local Windows provider increment reserves scoped mutations,
exposes `Starting` and `Stopping`, hashes and terminates outside the shared
state and journal locks, and uses bounded process/job waits. SQLite Submit
receipts reconcile an uncertain committed reply into a `Lost` observation
without relaunch; stop retries consult the durable receipt. Windows GNU/Wine
tests pass 59/59 with two child-fixture tests ignored, and target-neutral
runtime services pass 27/27. The natural Job Object exit case is skipped under
Wine and still requires native Windows CI. Deterministic tests hold hashing and
stopping while unrelated Gets must complete within two seconds; they also
cover same-request Submit retry, in-memory revision CAS, and stable replay
revisions across a concurrent Stop.

The concurrency matrix now repeats the blocked Submit and Stop cases through
the durable SQLite manager. During image verification, unrelated Gets must
complete within two seconds; a changed-body retry conflicts, an exact Submit
retry launches once, and reopen preserves the receipt and revisions. During a
blocked Stop, Gets observe `Stopping`, an exact concurrent retry replays, and
the committed receipt survives reopen. Windows GNU test-target compilation
passes. Wine cannot execute these process-launch cases because its Job Object
resource-limit API is unavailable. Test-only reservation-wait signals make
each exact retry reach the in-flight reservation before the effect gate is
released. Hosted run `49121649039` on `69947da` passed the native Windows
host-boundary suite, service configuration, SCM lifecycle and report
validation on Windows Server 2025 Datacenter build 26100. The retained SCM
report SHA-256 is
`a94e8e3d3a94b38ffa941305ae90cd5db016d53deaa94dcac335c1b54aafc07c`; service
binary SHA-256 is
`ebe6b2b641bfce01443d9195e165344bb9c61f73dd53bfc9f2fd5237157cd160`, and
keeper binary SHA-256 is
`5043783465cc9ecae863e84a022645be2bc86952e0d11ee12efcb4acb5063741`. This is
native development evidence with `qualification=none`. These provider tests
do not prove concurrent request dispatch by the single-instance Named Pipe
listener.

The durable Windows workload journal now has a cap-boundary regression. It
fills the SQLite receipt table to 4,096, reopens the manager, verifies an exact
Submit retry still returns its original receipt, and verifies a new Submit is
rejected with `ResourceExhausted` without changing the store revision, workload
records or receipt count. Windows GNU host-test compilation passes and the
focused test passes under Wine. Hosted run `49119984681` on `3fad958` passed
the native Windows host-boundary suite, including this receipt-cap selector.
This covers receipt retention behavior, not workload concurrency limits or
the full 2C.5 gate.

The Submit receipt ceiling now reserves up to one additional durable Stop
receipt per workload record. This keeps the total receipt table bounded at
8,192 while allowing existing workloads to be stopped after the 4,096 Submit
receipt ceiling is reached. A reopen test fills the ordinary receipt budget,
loads a previously lost workload, commits Stop, and verifies its exact retry.
Both receipt-cap selectors pass under Wine. Hosted run `49120748676` on
`563edef` passed the native Windows host-boundary suite, service configuration,
SCM lifecycle and report validation on Windows Server 2025 Datacenter build
26100. Its retained SCM report SHA-256 is
`68ee8b81ae2d75d2e1099b6dbb509f4c33f8b6310f2979297ef4d47ee4f55bb3`; service
binary SHA-256 is
`8e8f3892ef8046fb256a69b20dfc50d8feac7e7e8f2027abd5035148c500532d`, and
keeper binary SHA-256 is
`39c6ab65d8b6e6b37b9a358d67a4bd2a1db25a46d8d71b89d7eddbdf58cb36c3`.
This is native development evidence with `qualification=none`; other Windows
editions and the broader 2C.5 matrix remain open. No receipt pruning or expiry
semantics are introduced.

A two-Stop boundary case fills the durable receipt journal to 8,190 while two
lost workload records remain running. It holds both Stops before commit and
requires both reserved operations to commit, bringing the journal to 8,192;
reopen then verifies both stopped records and exact Stop replay. Reservation
accounting discounts each pending Stop from the active-workload reserve because
its receipt slot is already reserved. The focused test passes under Wine.
Hosted run `49122227936` on `7dd5881` passed the native Windows host-boundary
suite, service configuration, SCM lifecycle and report validation on Windows
Server 2025 Datacenter build 26100. The retained SCM report SHA-256 is
`bb1f55ccbf6eabdf66d7ac3a79947afcf3ea4088fc14c4ae44d8a1060dccb365`; service
binary SHA-256 is
`0215a7adee920037bce45fb8d0173d6971622a2ad82045c1b80e77d6f3f27c55`, and
keeper binary SHA-256 is
`e701c49d29bebf6f1965e54713484025cb348e33b31bf8e316e6ee16c26d5a3a`.
This is native development evidence with `qualification=none`; Windows 11,
other Windows editions and the broader 2C.5 matrix remain open.

The workload-record cap test fills the SQLite journal to 4,096 records with a
lost running workload, reopens it, verifies exact Submit replay, and confirms a
new Submit is rejected without changing the store revision or records. Stop
for the existing workload still commits at capacity, and its exact receipt
replays after another reopen. Windows GNU test compilation and the focused
Wine selector pass. Hosted run `49131259558` on `2cd5bae` passed the native
Windows host-boundary suite, service configuration, SCM lifecycle and report
validation on Windows Server 2025 Datacenter build 26100. Its retained SCM
report SHA-256 is
`c1ed1d991c6f079c0509a4c98fb58908cab76bc1d3b72bf1c8ffe210a5cd6c4a` and it
records `qualification=none`. This is native development evidence; the full
provider suite, broader workload concurrency/retention limits, other Windows
editions, path replacement and power-loss durability remain open. Keep 2C
`in_progress`.

The follow-up host-owned launch policy applies a 50% CPU hard cap, 512 MiB
aggregate Job commit limit, and 16-process ceiling per artifact by default.
The provider configures and queries these limits before creating the child,
and fails closed on invalid policy, API failure, or readback mismatch. Native
tests cover exact readback, active-process denial, memory pressure and CPU
budget; only bounds and invalid-policy denial run under Wine because Wine lacks
the CPU Job Object API. Hosted run `49101426276` passed the full host test
harness under a temporary standard account on Windows Server 2025 Datacenter
build 26100, including those native enforcement tests. This is provider-level
native development evidence. The current local revision adds the composed
authorized route case: it temporarily changes only the signed fixture mapping
to an active-process limit of one, checks the Job Object readback immediately
after Submit, tests the cap, and restores the normal limit of two before
shutdown coverage. Hosted run `49104444505` failed waiting for `Lost`; a
diagnostic rerun (`49105530666`, report SHA-256
`85fc6807807958f060c9b4d1086f548476f7eeaad655d57b10122dbe7e4e1cb3`) captured
provider Get traces showing `Stopped`/`ProcessExited`, process exit
`0xe2000718` (`ERROR_NOT_ENOUGH_QUOTA`), and `get:ready`. The shared Core
WorkloadGet validator rejects failures paired with `Stopped`, so the route
returned `Unavailable`. This confirms the cap denied child creation. The
provider now reports an unexpected exit from an active job as `Lost` with
`ProcessExited`, and the runtime-services contract test covers valid Lost and
rejected Stopped-with-failure responses. Hosted run `49106483873` then failed
at the readback assertion because it omitted the `submit:process:` trace prefix;
the report trace contained the exact verified one-process policy. Report
SHA-256 `de2df97042f87d1bb91fb434c1c4d89b3b5bc1363cdb5d9ddecd3b89f4669cfc`.
The fixture and validator now require the full prefixed marker and capture it
immediately after Submit. Hosted run `49106934019` on `3f493b0` passed the
native host-boundary suite, composed SCM lifecycle and report validator on
Windows Server 2025 Datacenter build 26100. Its report SHA-256 is
`7779a169c4159b808365cec32f843c3f239d83b20a1905e77b5d0baef95452f4`; service
binary SHA-256 is
`449c482d02a27d5b4be129f844a480f9620d130677ee1a47a732a93729afdf81`; keeper
binary SHA-256 is
`c45a016cb6f829a04a541e47b214ccf259ebcc00f41f3c8ef6f02cdb1da2b302`. The
report proves the signed one-process mapping, exact native Job Object readback,
`ERROR_NOT_ENOUGH_QUOTA` on child creation, `Lost/ProcessExited`, root exit,
Stop commit, no descendant, and restoration of the fixture limit to two. This
is native development evidence for the recorded runner, not production
qualification. The overall Rust Core workflow remains in progress. Job memory
limit is commit charge, not RSS or physical resident memory. Production
launcher authority and the remaining 2C.5 matrix remain open; keep 2C in
progress.

The current 2C.5 launch-authority increment adds a configured `TrustedLaunchRoot`
and fails closed when a registry has no root. It accepts only an unprivileged
inherited token with the ordinary Windows user privileges `SeUndock` (21),
`SeChangeNotify` (23), `SeIncreaseWorkingSet` (33), and `SeTimeZone` (34).
These do not bypass the launch-root ACL or grant token, backup, restore, or
process-control authority. `SeShutdown` is excluded because it permits host
shutdown. Other present privileges are rejected, including disabled ones that
the child could enable. It verifies
SYSTEM/TrustedInstaller ownership, a protected root DACL, effective mutation
denial, and absence of untrusted write-capable ACEs. DACL parsing accepts only
standard allow/deny ACEs and rejects object, callback, audit, mandatory-label
and unknown ACE forms. It
rejects non-local roots, reparse components, and image or working-directory
paths outside the root; UTF-16 ordinal comparison checks canonical Windows
paths. Root ancestors, image parents, working directories, and verified image
handles remain open through `CreateProcessW`. Tests now cover no-root denial,
unsafe roots, outside-root images, Unicode/component boundaries, reparse
denial, and image/parent replacement while handles are held. Windows GNU
compilation and test-harness compilation pass, focused privilege-policy and
DACL-form tests pass under Wine, and the full local `scripts/check.sh` passes.
Wine allows a parent rename and skips native ACL/reparse fixtures; hosted Windows
under the temporary standard identity must prove those cases. The host crate
still lacks a composed Windows service that configures the root, and recovery,
durable OzmaFS, and service lifecycle remain open. These results do not close
2C.5 or 2C.

Hosted run `48959127957` on `87c5d43` passed the native standard-user host
boundary suite after correcting the AccessCheck descriptor: retrieve and
validate the owner and group SIDs with the DACL, convert the self-relative
descriptor returned by `GetSecurityInfo`, and retain its absolute buffers for
the access checks. The hosted Windows run also passed target-neutral Core
runtime services, live Named Pipe and Dashboard pipe smokes, and authenticated
report validation. The full Core/QEMU job remains in progress. This confirms
the current native launch-root checks; it does not close 2C.5 or the broader
2C service, recovery, OzmaFS, and lifecycle requirements.

The current service-composition increment adds `serve_core_runtime_listener_until`
to carry the authorized session and original request values through a
`CanonicalRuntimeBridge` for each sequential listener request. It shares its
dispatch path with the one-connection bridge and has a focused forwarding test.
`CoreServicesRuntimeBridge::open_sqlite_with_native_workloads` now opens
separate durable settings and workload databases, attaches the Windows
workload manager, and requires a configured `TrustedLaunchRoot`. The focused
composition test passes under Wine, and Windows cross-target library and test
harness compilation pass. This is a bounded Core-serving entry point; native
SCM installation, restart recovery, durable OzmaFS, and full 2C acceptance
remain open. Hosted run `48961002729` on `0ae3ef5` passed the native Windows
host boundary, target-neutral runtime-services, live Named Pipe, Dashboard
Named Pipe, and authenticated report-validation steps; its overall Core/QEMU
job is still in progress.


Hosted run `48970987235` confirmed that install, recovery configuration, and
service-account ACL setup pass, but start still times out in the trusted-root
initialization. The service runs with an elevated virtual-account token that
contains service privileges rejected by the workload launch policy. Keep this
policy strict: the current increment creates a separate primary restricted
workload token, removes every source-token privilege except
`SeChangeNotifyPrivilege`, and adds BUILTIN\Users as a restricting SID. The
fixture grants that SID read/execute on launch objects only; service state and
control/configuration files remain outside that grant. Service pipe descriptor
validation rejects BUILTIN\Users allow ACEs and non-basic ACE forms so the
workload restricting SID cannot satisfy a broad pipe grant. A code review found and
fixed a restricting-SID byte constant that had represented Administrators
instead of Users. Windows GNU all-target compilation and `scripts/preflight.sh`
pass after the correction. Hosted runs `48972993914` and `48973673874` both found `CreateRestrictedToken`
returning Win32 87. The first fix removed `LUA_TOKEN` but did not resolve it.
The API documentation identifies the actual parameter errors: restricting SID
attributes must be zero, and `DISABLE_MAX_PRIVILEGE` ignores the explicit deletion
list. The current revision uses flags 0 and deletes every source privilege except
`SeChangeNotifyPrivilege`. Native Windows SCM validation must still show start
reaching workload launch and exercise the complete lifecycle; Wine does not
implement the restricted-SID information query and is not qualification.



Hosted run `48974101593` on `e18303f` passed the Windows host boundary suite
(97 passed, 5 ignored) and service configuration tests; the SCM report shows
service start reached Running. The first Settings request then failed reading
the pipe with Win32 233, so settings, workload, restart, and removal cases were
deferred. The report lacked the service state and runtime trace at that point. The
current diagnostic increment records service runtime/pipe authorization outcomes
and captures SCM status plus trace on first pipe failure. Run `48974840480` on
`ec69571` showed the service remained Running, validated its pipe security
descriptor, then rejected the peer identity. Run `48975183288` identified
`PeerProcessUnavailable`: the virtual service account could not open the runner
process before impersonation. The current fix queries the PID-bound process while
impersonating the pipe client, then reverts before catalog authorization. Native
SCM rerun remains required; this is not lifecycle pass evidence.

Run `48975591072` on `4247a2d` passed native host-boundary and service
configuration tests, SCM install/start, and the Settings/OzmaFS pipe writes, but
WorkloadSubmit returned `not_found`; subsequent workload and lifecycle cases were
deferred. The public handler intentionally masks provider denials, and the report
did not identify the provider stage. A debug-only private trace now records
authorized-session digest scoping, registry lookup, image verification,
process creation, and journal commit. The SCM harness includes this trace and
service status on Submit failure. Windows GNU all-target compilation,
formatting, and preflight pass; native Windows rerun is required. The diagnosis
is pending and 2C.5–2C.7 remain open.

Run `48976572004` on `47fdbd1` repeated the native boundary, service
configuration, install/start, Settings, and OzmaFS passes. Provider tracing
showed the signed session's digest grant and registry entry both matched, then
image verification returned `Denied` before process creation; the service
stayed Running and cleanup passed. The next diagnostic increment records
containment, launch-root policy, directory ACL, image open, metadata/final path,
image ACL, and hash stages. The exact image-validation denial remains
unresolved, and 2C.5–2C.7 stay open.

Run `48976984471` on `bd820a9` traced the failure to the start of
`TrustedLaunchRoot::validate_for_launch`. That method rejected the privileged
service process token before checking the explicitly configured restricted
workload token. The service token is not inherited by the child; validation
must apply to the restricted token used for launch. The unconditional service
token check is removed for configured restricted-token launches, while the
legacy no-token path remains fail-closed. Native SCM validation is pending.

Run `48977297568` on `6a64a56` passed root policy, launch-directory and image
ACL checks, and image digest verification. The provider then returned `Denied`
inside `create_contained_suspended`, before Submit could commit. The service
remained Running. The next diagnostic increment separates job creation and
limit setup, `CreateProcessWithTokenW`, and process-to-job assignment. Native
Windows evidence is still required to identify the failure and exercise the
remaining lifecycle cases.

Run `48977759084` on `1ea605a` showed Job Object creation and resource-limit
configuration/readback succeed, then `CreateProcessWithTokenW` returns Win32 5
(`ERROR_ACCESS_DENIED`); assignment is not reached. The new trace records the
caller process's `SeImpersonatePrivilege` presence/enabled state and the target
token's type, session, and restricted status. This error alone does not identify
the failing access check. Keep the restricted token policy intact pending the
native diagnostic rerun.

Run `48978262796` on `5efa354` confirmed the caller privilege is present and
enabled and the target is a restricted primary token in session 0. Microsoft
documents that `CreateRestrictedToken` returns a handle with the same access
mask as the source handle. The source requested `TOKEN_QUERY | TOKEN_DUPLICATE`,
but `CreateProcessWithTokenW` also requires `TOKEN_ASSIGN_PRIMARY`. The current
fix duplicates the already restricted token with those exact launch rights;
however, hosted run `48978663793` on `d14abca` still returned Win32 5 with
those rights present. The caller's `SeImpersonatePrivilege` was enabled, and the
target remained a restricted primary token in session 0. With a null
`lpDesktop`, `CreateProcessWithTokenW` adds the target user's permission to the
inherited window station and desktop; with an explicit desktop name, the caller
must add it. The launch provider now uses the exact inherited `station\desktop`
name after provisioning its ACLs. Require the exact
virtual-service user SID and service-specific restricting-SID ACE, caller
`WRITE_DAC`, and a passing restricted-token access check before calling it,
then verify target-token access after the API returns; terminate the suspended
child if the post-creation check fails. The current diagnostic increment checks
target-token read/execute on the image and traversal on the launch directories,
and records caller `SeIncreaseQuotaPrivilege`. Do not grant BUILTIN Users broad
access to shared window-station objects. Map station `GENERIC_ALL` to
`WINSTA_ALL_ACCESS` (`0xF037F`) and desktop `GENERIC_ALL` to `0xF01FF`. The
current helper adds the virtual-service user and service-specific restricting-SID ACEs to the inherited
station and desktop and does not restore their prior DACLs; their lifetime and
cleanup policy remains an open 2C security item.

Run `48979894855` on `5e92896` confirmed that the restricted token passes
positive image read/execute and launch-directory checks, yet
`CreateProcessWithTokenW` returns Win32 5. The caller lacks
`SeIncreaseQuotaPrivilege`, so `CreateProcessAsUserW` is not available without
an authority change. Hosted run `48980354984` on
`1b208f62313076612343a5f7baace9a7d93724e2` (report SHA-256
`a0390ef1c18514d2181268d4eb652a414d1ee0ca80114da161c17fc126f31617`)
confirmed read-only AccessCheck returns false for target-token `GENERIC_ALL`
on both the inherited window station and desktop, while caller `WRITE_DAC`
returns true for both. `CreateProcessWithTokenW` still returns Win32 5.

The current local increment replaces BUILTIN Users with a distinct,
deterministic service-specific Ozma workload-only SID. It grants traversal and
read-attributes on the configured root, read/execute on launch objects, and the
required access on the inherited station and desktop. The token retains and
enables `SeChangeNotifyPrivilege`, which lets it traverse ancestors without
changing shared system-directory ACLs; every ancestor is still checked for
reparse points and workload mutation access. The pipe ACL rejects this SID
namespace; service state and service-control ACLs exclude it. Workloads of one
service share this SID, so this design does not establish cross-workload
isolation within that service.
The SCM fixture provisions the filesystem ACEs for its temporary launch tree;
at this checkpoint a general installer/provisioner for arbitrary trusted
launch roots was still absent. Native SCM launch and complete lifecycle
validation remain required; 2C stays `in_progress`. Hosted run `48983302032` on `539f3b6` failed one native
host-boundary test because it sampled Job Object active-process count
immediately after the process signaled exit; the service-config and SCM
lifecycle steps were skipped. A bounded wait for Job Object emptiness now
precedes the assertion, and hosted rerun remains required.
Hosted run `48983926160` on `017e900` passed the native host-boundary suite but
failed SCM fixture setup: Windows PowerShell 5 rejected a trailing comma in
the inline ACL script, so no SCM lifecycle cases ran. The comma is removed
locally; the next hosted run must exercise the fixture and lifecycle.

The current local 2C.5/2C.7 increment closes the missing install-time
launch-root ACL path. After registering the service and configuring SCM
recovery, install resolves the configured service account, opens the existing
local directory without following a reparse point, applies a protected
SYSTEM-owned DACL by the pinned directory handle, and verifies owner/DACL
readback. The service gets read/execute; its service-derived restricted
workload SID gets traversal/read-attributes. The SCM fixture no longer writes
the root ACL itself and reports the native ACL readback for validation; it
continues to provision the fixture image ACL. Provisioning is non-recursive and
does not secure package children or prove image immutability. If provisioning
fails, install attempts to remove the newly registered service. Linux
`scripts/check.sh`, `scripts/preflight.sh`, Windows GNU harness compilation,
all 54 report-validator tests, and three focused provisioner tests under Wine
pass locally. Native Windows service-account lookup, SYSTEM ownership changes,
SCM lifecycle, and ACL report validation remain unconfirmed: hosted run
`49140906576` on `d5399c5` passed the Windows host-boundary and service
configuration suites but failed install with `Denied` during root provisioning; the report SHA-256 is
`47e9094e89ca828b8874b4f81ace67df6979b460b0a30f253b2234f56939660e`. It
records cleanup and service removal. Run `49141970709` on `81a375a` also failed during service-account SID lookup;
its report SHA-256 is
`02cbdcd4eaea7d92accafb8b3ced854450026023c9856f8c00d289758f7978a9`. The
first diagnostic run did not identify the stage. The follow-up captured a
successful exact `NT SERVICE\<configured-name>` lookup classified as
`SidTypeWellKnownGroup (5)`; the implementation had incorrectly required
`SidTypeUser (1)`. The local correction accepts the group type only for the
exact configured virtual service account and keeps managed service accounts
restricted to `SidTypeUser`. A focused account-kind regression was added. Native run `49143057634` on
`0f7f20d` then passed host-boundary and service-configuration tests but failed
`SetSecurityInfo` with Win32 1307 while assigning SYSTEM ownership; report SHA-256
`90293fcc26b4889fad4a51b1ea91485054940d150fe51477c302517e58fb3ed8`. The
local correction temporarily enables `SeRestorePrivilege` for that
handle-based owner/DACL update and restores its prior token state. Native run
`49143824302` on `db87a85` then passed owner assignment but failed readback
verification: the protected DACL was valid and 124 bytes, but whole-ACL byte
comparison rejected the returned representation. Report SHA-256
`700e764ae1a23a960a6d89fd7b90d18e774054fc76c54ea624f1b7f17f8be282`. The
native run `49144958218` on `c9c6cf1` then showed the expected generic
read/execute mask (`0xa0000000`) is returned as its Windows file-specific mask
(`0x001200a9`). The current local verifier maps generic file rights before
comparing the exact ACE multiset independent of order. It preserves SID,
flags, ACE count and all other ACE bytes, and rejects non-allow ACE types.
Focused regressions cover allow-ACE reordering, changed masks, deny-ACE
rejection, and generic-to-specific mapping. Hosted run `49145821589` on
`630398f` passed native Windows host-boundary, service-configuration, and SCM
lifecycle/report validation on Windows Server 2025 Datacenter build 26100.
Install, service-account ACL setup, start, Settings/OzmaFS/log writes, stale
peer denial, workload submit/restart/replay/recovery/limits, crash recovery,
ACE journal recovery, stop, removal, and cleanup passed. SCM report SHA-256 is
`748ce89cf257c291193ca66e5a3661429b9aae38df5673586f4206d2bf893a77`; the
report records `qualification=none`. This confirms the launch-root install
increment as native Windows development evidence. The overall Rust Core
workflow's QEMU job remains in progress, and the broader provider matrix stays
open. Wine does not verify Windows ownership or SCM semantics. Keep 2C
`in_progress` and qualification `none`.

Hosted run `48997380258` on `94ed91e` (Windows Server 2025 build 26100;
SCM artifact SHA-256 `eac0ce20edcc973cddc7193ba951160d149b09a456422624d2928666249e12d7`)
passed service install/start, Settings/OzmaFS writes, and cleanup. Full station
and desktop checks passed, but restricted-token and source-service-token
`CreateProcessWithTokenW` both returned Win32 5. The inherited-token
`CreateProcessW` control with the same image, command, directory, desktop, and
job created a suspended child, assigned it to the job, then terminated and
waited successfully. WorkloadSubmit and later lifecycle cases remain open.
Hosted run `49002755631` on `a6e60f3` (Windows Server 2025 build 26100; report
SHA-256 `c5ee0bf661164ace7ba520783125d408464599dae579836f6d1614c9cda9b23d`)
passed native host-boundary and service-configuration suites, service
install/start, Settings/OzmaFS writes, and cleanup. Explicit Unicode service
environments did not change either token-based call: both returned Win32 5 /
NTSTATUS `0xC0000023`. The inherited-token `CreateProcessW` control again
created a suspended child, assigned it to the same job, terminated it, and
waited. The environment hypothesis is falsified; WorkloadSubmit and later
lifecycle cases remain open. The next diagnostic compares documented
`CreateProcessAsUserW` using the restricted token, same launch inputs, explicit
environment, and suspended job containment. The service lacks
`SeIncreaseQuotaPrivilege`; do not grant it for the diagnostic. Treat
`RtlGetLastNtStatus` as secondary evidence rather than a proven root cause.

Run `49003679275` on `4146fb1` reached service Running and authorized the pipe
client but failed the OzmaFS request write with `ERROR_INVALID_HANDLE` before
WorkloadSubmit. The SCM test helper checked `CreateFileW` for null, although
Win32 returns `INVALID_HANDLE_VALUE` on failure. The helper now checks the
documented sentinel and retains the original open error; native rerun is needed
to verify pipe setup and reach the `CreateProcessAsUserW` control.

Run `49004101653` on `e65a354` confirmed the pipe fix and passed Settings and
OzmaFS, then reached WorkloadSubmit. `CreateProcessAsUserW` successfully
created a suspended child with the restricted workload token, assigned it to
the same job, terminated it, and waited; `CreateProcessWithTokenW` still
returned Win32 5. This was a control, not an accepted workload. Production now
uses `CreateProcessAsUserW` with the same restricted token and an explicit
minimal `SystemRoot` environment instead of inheriting the service environment.
Native SCM validation must prove Submit/Get/Stop, durable replay, and recovery.

Run `49005084549` on `1d14534` exercised the production API switch: the
WorkloadSubmit receipt was returned, but the test never received a WorkloadGet
response matching Running during its 30-second wait. It discarded each query
error and did not attach service status or submit trace, so the cause remains
unknown. The harness now preserves the last query error and attaches those
diagnostics on timeout. No workload-running acceptance is claimed.

Run `49005757809` on `630f30a` captured Win32 233 while the SCM service remained
Running. Run `49006792770` on `b6b16fc` then showed each WorkloadGet reached
Core dispatch and returned `Unavailable`; Submit had passed creation, job
assignment and durable commit. The provider trace was missing from the report
because the SCM harness attached it to the wrong error path. The local harness
now includes that trace for the WorkloadGet timeout, so the next native run can
identify the failing provider stage. Child running state and Get remain
unproven.

Run `49007598503` on `94f72e0` then failed earlier, at SettingsPut: the listener
reported `dispatch:error:operation=6:Unavailable` while SCM remained Running,
and the client observed Win32 233. The service's 500 ms listener polling
deadline was also being used as the accepted exchange deadline, so synchronous
provider work could consume the remaining poll budget and be discarded after
commit. The report does not include elapsed time, so this is a code-supported
cause rather than a measured proof for that specific request. The listener now
supports a separate per-request timeout; the service grants 30 seconds while
continuing to poll accepts for stop requests every 250 ms. A 700 ms delayed
dispatch regression passed under Wine with a 500 ms listener deadline and 3 s
exchange timeout. Hosted native SCM verification is still required. Run report
SHA-256 `360b692d0fe5f24cebb2db09ee1db5e7c3c99ce823c13446f6c1f00b74a87104`;
artifact SHA-256 `46f6420882af506728c7f0074e6cf2ccf6a2b023f25c910bbd237c44e82ac0e1`.

Run `49008887279` on `24ef2a7` passed the Settings/OzmaFS stage and returned a
Submit receipt after process creation, job assignment and journal commit. The
Get provider trace now shows the record was found and observed as
`Stopped / ProcessExited`; the request path succeeded, but the child had
already exited, so Running acceptance still failed. Inspection found the SCM
fixture copied Windows `ping.exe` but passed it the unrelated
`--ozmaos-workload-fixture` option. The local test now builds and launches a
dedicated native wait-loop executable with that argument, avoiding network and
interactive-session dependencies. Its Windows target and SCM test compile;
hosted native verification is pending. Run report SHA-256
`ac744d8d0182ff949871cc5c31ee810fa82ad65ee79c36ee4b94fe650691ef33`; artifact
SHA-256 `4fc4fc0888bc1e181919f4e8121b1918ad65ab321efea973fa878a390d06f78d`.

Run `49009633073` on `53ac98c` passed the same Settings/OzmaFS and Submit
stages, but its Rust fixture exited before Get observed Running. The follow-up
run `49010676530` on `ee07fd3` captured exit code `0xc0000022`
(`STATUS_ACCESS_DENIED`). Local code now builds a tiny native C workload with
`cl.exe` and `/MT`; its only operation is `Sleep(INFINITE)`, avoiding Rust
runtime initialization under the restricted token. The Windows-native compiler
is provided by the workflow's MSVC developer environment. Hosted SCM rerun is
pending. Run report SHA-256
`0dfe515e1df5144af764c73dfb7629fbbf3b1b5005d80c791c1e958a5eca7858`; artifact
SHA-256 `55e3ea2566e1f3fdfedce3327e8306fa55cbd56f6f3b18f493ad3a35f43be897`.


Hosted run `49011615103` on `de871fb` disproved the hypothesis that Rust runtime
initialization alone caused the workload exit. On Windows Server 2025 build 26100,
SCM setup and Settings/OzmaFS passed; Submit created the process, assigned it to the
Job Object, and committed the journal, but Get observed `Stopped / ProcessExited`
with `0xc0000022` (`STATUS_ACCESS_DENIED`) even with the static `/MT` C fixture.
The run's provider trace repeatedly reports WorkloadGet `Unavailable`, and later
lifecycle cases were deferred. Report SHA-256
`d9e8847752a79d37c22e9e2566d423843495c13e81f924182875bf46d050f98b`; artifact SHA-256
`9d7f6c70903c044ebcaa4f3f9bb2aa78aae6c7c80327afe945cb28f913c1159c`. The leading
(unproven) hypothesis is access denial during system DLL/process initialization
under the single private restricting SID. Before changing token policy, add native
diagnostics for restricted-token access to the actual system DLLs and isolate loader
initialization from desktop/profile/environment setup. Keep 2C `in_progress`.

Hosted run `49012832664` on `2ab4cac` repeated the failure: process creation, Job
assignment, and journal commit passed, but the static `/MT` C child exited with
`STATUS_ACCESS_DENIED`; station/desktop AccessCheck passed. Report SHA-256
`3923a4eaa0ef8116cbab1dfd95c40fa753417663c8c3d53803d777e1258875e1`; artifact ZIP
SHA-256 `6b2ee56c6ce8fef08b43a26030e0189764b5e74c3902a03d0caab548ebf79a02`. The next
revision adds debug-only token-access comparisons for System32 runtime DLLs. Keep
2C `in_progress` until native workload and remaining service lifecycle evidence passes.

Hosted run `49013608252` on `b93bda1` confirmed an OS-file access gap: the
restricted token fails read/execute AccessCheck on System32 `ntdll.dll`,
`kernelbase.dll`, and `kernel32.dll`, while the service token passes. The child
still exits `0xc0000022` after creation/job assignment/resume. Report SHA-256
`62e76e317b83fcde10e27ef2f3f0157eca3b08a010d98331a42b3f78995ca562`; artifact ZIP
SHA-256 `a2fcc69e644137f9723fa07da7b032bcc2119f99a4f63835743f409a3ca9bba2`. The
current debug-only diagnostic compares candidate restriction SIDs against the real
DLL ACLs. Choose the narrowest SID that resolves access and retain pipe denial
before changing production token policy. 2C remains `in_progress`.

Hosted run `49014598035` on `6f103a1` screened candidate restricting SIDs with the
service token: BUILTIN Users passed on all three DLLs, while the App Packages token
controls failed with Win32 87. Because this was not the actual restricted workload
token, the production child remained unchanged and exited `0xc0000022`. Report
SHA-256 `0ada6b0c97fb37d7e0a644351c3d4fa16b208de54ee1a3bac444366450146cdf`; artifact ZIP
SHA-256 `79bbb68c31ec79be0e17cd2e5d0d9d9216d9ec2adbb67f8e9084c260eaa80fa7`. A new
probe now preserves the actual private restriction and removed privileges while
testing candidates. Users is not adopted until pipe, service state/control, and
filesystem reach are checked. Keep 2C `in_progress`.

Hosted run `49014884412` on `225644c` showed the candidate method was invalid: a
second `CreateRestrictedToken` call on the already-restricted token returned Win32
87 for all candidates. The production workload token was unchanged and continued to
fail system-DLL access. Report SHA-256
`304898363e41d3528f4aa335698ebe1e730a98a1c30ab7a7e073462a3cee8337`; artifact ZIP
SHA-256 `ed88add61507758814542268d8b2d260848cef0cbf828379bca62eb19b7edae1`. The
local probe now constructs candidate tokens in one call from the original service
token, retaining the private SID and production privilege deletions. Keep 2C
`in_progress`.

Hosted run `49015411497` on `0fbda54` returned success from the one-call Users
candidate creation but failed its candidate-token presence check before AccessCheck;
App Packages probes returned Win32 87. This is an inconclusive diagnostic, and the
production child still fails DLL access. Report SHA-256
`d424d05f87f5db8067d100841a156e9a34f7d34e1d79b76d149b9520a5a9412c`; artifact ZIP
SHA-256 `eaf643f313ae3fad932077197055f2ae2131b89e91233a32bc05ccf19960ffb8`. The next
probe separately reports private-SID retention and candidate-SID insertion.
2C remains `in_progress`.

Hosted run `49015936790` on `e35457a` verified the private SID survived candidate
token creation, but BUILTIN Users did not appear in the restricted SID list and no
DLL candidate AccessCheck ran; App Packages candidate creation returned Win32 87.
The production token remains unchanged and still fails System32 DLL read/execute.
Report SHA-256 `8813a11439d146c702869f50191dafcbb2e652da4bd0d001418cd3327d262e87`; artifact ZIP
SHA-256 `0cc5269791f6f3e3f0279351dbda4f7f0565f29724273f9722c917569fb67fe4`. The pipe
validator now rejects BUILTIN Users allow ACEs. A probe now tests S-1-5-12 with the
private SID and production privilege removals. Keep 2C `in_progress`.

Hosted run `49016546885` on `3e990f5` did not reach candidate AccessCheck. The
probe was still calling `CreateRestrictedToken` on the existing restricted token,
which omitted Users and S-1-5-12; App Packages candidates returned Win32 87. This
does not establish that the SIDs are unusable. Report SHA-256
`93ea4440eed73adc6ca417498ee9a71203c07aee890ea4dd750ad8935c835f24`; artifact ZIP
SHA-256 `ae510adabdb8f1e8132f4374ddc89c5546aaf4e4ddc8a211fa4907d8085773eb`. The local
probe now builds candidates from the original service token with both the private
SID and production privilege deletions, and logs the restricted SID entries. Keep
2C `in_progress`.

Hosted run `49017763124` on `d7b66c3` confirms the corrected candidate probe now
builds from the service primary token in one call and records both the private
SID and candidate SID. On Windows Server 2025 build 26100, the candidate BUILTIN
Users token passes read/execute AccessCheck on `ntdll.dll`, `kernelbase.dll`, and
`kernel32.dll`; the S-1-5-12 token is present but denied on all three, and both
App Packages token creations return Win32 87. The production workload token
remains unchanged and the child still exits with `0xc0000022` before Get observes
Running. Settings/OzmaFS and Submit receipt pass; service remains Running. Report
SHA-256 `552286c9249611b854ab4def5cbe8cc14f1350928463dd86b948a04680ab81be`;
SCM artifact digest `sha256:4cc700afca75e989c0bca7fd3e1520c50ac13844b1e4d2e9a9baf61f326d383f`.
The candidate result does not prove service pipe, control/config, state, or launch
object safety. A debug-only probe now checks the candidate against the opened
launch image and directory plus the workload journal file and parent, recording
their final paths, file identities, and expected allow/deny AccessCheck results.
Native evidence from that new probe is pending. The pipe validator rejects Users
allow ACEs. The debug probe also checks read/write access against the configured
pipe DACL and opens the service through SCM under each candidate token, recording
query rights and requiring denied control/configuration rights. These new results
still need native Windows evidence and report validation before any production
token change. 2C remains `in_progress`.

Hosted run `49021849467` on `72383b1` exercised the new exact-token launch and
state checks on Windows Server 2025 build 26100. The BUILTIN Users candidate
passed read/execute on the fixture launch image and directory, had no tested
write/delete rights there, and was denied access to the workload journal file
and state directory. Its SCM manager connection was denied with Win32 5 before
individual service rights were attempted. The configured pipe check did not run:
the SDDL-derived descriptor lacked owner/group and the absolute conversion helper
rejected it. The production token is unchanged; the workload still exits with
`0xc0000022`, so Get/Stop/recovery remain open. Report SHA-256
`0588e106d89eb668afa70ac4c5fdb20780ec395f0017a88df72eeb7115eb7f9b`; SCM artifact
digest `sha256:6e197445b42983de3772d646e9026c9f200085a8526632126ea6a4ee5a56f4ea`.
Next support valid owner/group-free DACL conversion and represent SCM connect
denial as a boundary result, then rerun native SCM.

Hosted run `49023367487` on `41b7bb7` ran the corrected SCM boundary report on
Windows Server 2025 build 26100. The BUILTIN Users candidate retained both
restricting SIDs; launch image/directory and journal/state checks passed, and
SCM `CONNECT` denial (Win32 5) explicitly blocked all six service-control opens.
The pipe DACL converted, but both AccessCheck calls failed with Win32 1338
(`ERROR_INVALID_SECURITY_DESCR`) because the SDDL omitted owner/group. WorkloadGet
still observed `Stopped / ProcessExited` with `0xc0000022`, so lifecycle report
validation rejected the deferred cases. Report SHA-256
`8e48c47487013d1bc596847dc4c819102bf12322e9ac3643e646b5f9e57da65d`; SCM artifact
digest `sha256:825cf5594a60e06c3e8b3cb799616ce655b39ed0291f55bb8358812b89a374ed`.
The debug-only probe now fills only missing owner/group fields from the service
token before AccessCheck and preserves the configured DACL; a focused Wine check
passes. Native confirmation remains required.

Hosted run `49024783341` on `e372e21` confirmed native candidate pipe denial:
read/write AccessCheck succeeded and denied the BUILTIN Users candidate. Launch
image/directory access passed expected checks, journal/state access was denied,
and SCM `CONNECT` denied with Win32 5, blocking the six service-control opens.
The production private-SID child still exited `0xc0000022`, so Get/Stop/recovery
remained deferred. Report SHA-256
`56b1cfe781c1c830a55bd267ee81aaeebd66c21d7e8f3221bd1595770dae2ecb`; SCM artifact
digest `sha256:7bb7e8cd53046e3b1cfe95f6037b2e69209a5525c7ca3e9f648edf487b76cb98`.
Next screen Authenticated Users as a narrower restricting SID and launch the
static fixture diagnostically under candidate tokens. Window station/desktop
candidate access and ACE cleanup are still unproven; keep 2C `in_progress`.

Hosted run `49026098031` on `7a8eaf0` confirmed the full BUILTIN Users candidate
boundary, including station/desktop access, pipe denial, journal/state denial,
and SCM connection denial. Authenticated Users failed the three System32 DLL
read/execute checks, so it cannot replace Users for the observed loader access.
The production child still exited `0xc0000022`, and Get/Stop/recovery remained
deferred. Report SHA-256
`d17916e4fc42b7f557344c817793397b585bc47376a8048a97bbee0fc6562fc2`; artifact
digest `sha256:aacef01b80cd3fe0ab6dc12bc33f874d991efbd5dca59030c10ab778ac3d1867`.
The next debug run launches the static fixture under the Users candidate and
reaps it before production launch. Shared station/desktop ACE cleanup and
production-token selection remain open.

Hosted run `49026939817` on `3509d2c` confirmed the candidate boundary checks,
including window-station/desktop access. The Users candidate launch itself was
denied by `CreateProcessAsUserW` with Win32 5 before Job assignment because the
candidate token preserved a limited source access mask. The production child
still exited `0xc0000022`. Report SHA-256
`7a065c75d7bb0504ace1bbc8c57d118aaafdae7f4162f5773190def0d5ae0875`; SCM artifact
digest `sha256:16f68489bf3e5c651e8e911449c5f42dfb111a3fb4aaca80dfb45bf108ab28a2`.
The debug probe now duplicates the candidate token with the launch access mask;
rerun native launch before selecting a production restriction.

Hosted run `49027419914` on `26ef4bd` passed native host/configuration tests,
service install/start, and Settings/OzmaFS. The BUILTIN Users candidate passed
the measured DLL-file, launch/state, station/desktop, pipe, and SCM-manager
boundary checks. Its diagnostic process was created with explicit launch rights,
assigned to the constrained job and resumed, but exited `0xc0000022` before the
two-second wait; the production process exited with the same status. Authenticated
Users failed read/execute checks on the three core System32 DLLs. The report SHA-256
is `613db284a9ab61ee8dee6ff9714c003f8f1a58178dd0b7e61ea66e38e03df807`; artifact
digest is `sha256:bd4ad39e3d0a062a34c2454db2d0a8f0935430c6f9636e5325f4d9cd41e9a8e1`.
The next debug-only increment probes candidate access to `\\KnownDlls` and the
named core DLL section objects; native results are pending. Workload launch, full
lifecycle, and station/desktop ACE cleanup remain open; production token policy
is unchanged and 2C remains `in_progress`.

Hosted run `49028654046` on `ad64809` confirmed the object-manager gap: the
BUILTIN Users candidate was denied opens to `\\KnownDlls` and its three core DLL
section objects, while the NT AUTHORITY\RESTRICTED-only candidate opened them
but failed the matching DLL file read/execute checks. The Users candidate child
still exited `0xc0000022`; Get observed the production process exit with the same
status, so lifecycle tests were deferred. Report SHA-256
`4d06e0f365fa9b149f658033e649bcde50b965d90622e79edb5cd345dcf45471`; artifact
digest `sha256:a7866b03087e2210415c3a1fcaefd5333010e69a0fadb826ea0d56b7d0ee5223`.
The diagnostic matrix now also tests a candidate carrying both SIDs together
with the private service SID. Production token policy remains unchanged pending
native startup and boundary evidence; 2C remains `in_progress`.

Hosted run `49029331570` on `eeb5c7b` showed that the combined
BUILTIN Users + NT AUTHORITY\RESTRICTED candidate passes the measured DLL-file,
KnownDll, launch/state, station/desktop, pipe, and SCM checks. Its diagnostic
`/MT` Sleep fixture exited `0xc0000142` (`STATUS_DLL_INIT_FAILED`) after resume;
the production child still exited `0xc0000022`, so later lifecycle cases were
deferred. Report SHA-256
`6a16fefbff5a24676a4df3c3053de748f3d753735b20d4fe211eca91cb38f64c`; artifact
digest `sha256:2d1503dc67adea0d6327c3fcc1f03e3a19876fd4365153c9aa037da543b4ba59`.
The harness now builds a custom-entry no-CRT fixture that imports only
`ntdll.dll` and checks that import table before the hosted run. This isolates the
NTDLL launch path; it does not qualify Kernel32, CRT, or general workload
startup. Production token policy remains unchanged.

Hosted run `49030114471` verified that the fixture imported only `ntdll.dll`,
but the combined Users+NT AUTHORITY\RESTRICTED candidate still exited
`0xc0000142` (`STATUS_DLL_INIT_FAILED`) after resume. The diagnostic candidate
continued to pass the measured file/object and pipe/state/window/SCM boundaries;
production Get still observed `0xc0000022`. Report SHA-256
`e99034e2e1acc219e52a5c987b04faea12e8ce1c5c846986bf0e355088afebe0`; artifact
digest `sha256:5d69e5d02fa8db626266fbe0af5812517722b637573c1699b66e090643622447`.
CRT and explicit Kernel32 imports are not the sole cause. The Windows service
console ownership experiment is implemented in the debug-only SCM path; its
hosted result follows.

Hosted run `49032475004` confirmed that the service allocated and hid a console
and that the combined Users+NT AUTHORITY\RESTRICTED candidate stayed alive for
the bounded check. It was terminated and reaped from its Job Object. The normal
production launch still exited `0xc0000022` because it used the existing
private-SID-only token. Report SHA-256
`78b0ac4b16500863857711dba5d7ad0ad4a9347be0c3118f6de7725f58915c6b`; SCM
artifact digest
`sha256:4d9364fadbcbc261e609f640f5b1f10c460f742f47b0fc2623d201577ffbaad2`.
Hosted run `49033388042` used the measured combined candidate for the diagnostic
workload launch. Submit/Get observed Running, but a Get during restart and
durable replay returned `Unavailable`; recovery and later service lifecycle
cases were deferred. Report SHA-256
`8f41cbbef075000e572d0bab4a740241558b5b496f6cbfcdb1b1425b6b16c3d7`; SCM
artifact digest
`sha256:41e5aea0eb579964446cc00d871f5567c5e090bdfc1d9a14395693df2f7dd4ec`.
Hosted run `49034030428` retained these traces and showed the Windows provider
returned `Lost` with no failure code; Core rejected that response as
`Unavailable` under its WorkloadGet contract. Report SHA-256
`0d92028ecba51dbdb4f5fe128249adb3e0908ed9989baca5763e4bc91128c48a`; SCM
artifact digest
`sha256:c47645f49315484e3f853685ea47bde8cf6eb93685e209fdd7c2285de40cb1ed`.
The local fix maps recovered Lost workloads to `ProcessExited` and adds a
regression test. Hosted run `49034542658` confirmed Submit/Get, restart,
durable replay, Lost recovery, Stop, and stopped Get. Crash-recovery verification
hit a harness wait failure because the process handle lacked `SYNCHRONIZE`.
Report SHA-256
`1320c59dc30c8bc977755f0eee02e47161e699e16c18c5260e2371f21c012e85`; SCM
artifact digest
`sha256:b06047780b788a69a2aff9524fda400aaf40e6ba310354c5ce6b9ce4fa8f52a2`.
The harness now requests that right and distinguishes wait failure from timeout;
crash recovery, service stop/removal, and station/desktop ACE cleanup remain open.

The current 2C.6 development increment adds a durable SQLite OzmaFS item and
file-entry provider for the Windows host. Reopen validates integrity, required
columns, primary/unique/foreign-key constraints, foreign-key consistency,
bounded page count, WAL/FULL settings, and the database plus WAL/SHM path
security before use. Item writes retain owner scope, monotonic revisions,
bounded receipts and quotas; file-entry reads enforce owner-bound paging and
stale-cursor checks.
The three-store Core constructor rejects path collisions. A composed restart
regression commits settings and OzmaFS items through the bridge, drops the
composition, reopens all stores, replays the exact request IDs, and reads both
values. Focused provider and bridge cases pass under Wine. These are local
development checks: the full native Windows provider matrix, the broader
interruption matrix for file-entry writes, and the SQLite WAL/SHM sidecar
identity race against trusted directory writers remain open. The main database
and its ancestors are pinned against rename while SQLite is open; sidecars are
checked by path before and after initialization but are not held by identity.
The SCM fixture now provisions a state directory writable by the
service identity, then runs a
real restricted workload that tries to create a WAL-like sidecar and rename an
existing state sentinel. The report validator requires both operations to
return access denied, the sentinel to remain unchanged, and the workload to
remain running across repeated observations. This tests the untrusted-workload
boundary; it does not make SQLite's sidecar open atomic against trusted
directory writers. Hosted run `49148154724` on `54ccfac` passed the native
Windows host-boundary, service configuration, SCM lifecycle, and report
validation jobs on Windows Server 2025 Datacenter build 26100. The retained
SCM report SHA-256 is
`16bae7218809dcc9149a53cc3c6deddc7d816840a9331eb7b0824f4b69486d63`. Its
`sqlite_sidecar_path_acl` case records `ERROR_ACCESS_DENIED` for both create
and rename, an absent destination, unchanged source, and five stable Running
observations. This confirms the restricted-workload boundary for that runner;
it does not protect the open interval against trusted directory writers or
establish physical power-loss durability. The overall workflow's Core/QEMU
job is still in progress, so this is not a full workflow result.
The follow-on regression on `b8b0d95` passed in hosted run `49149375465`: its
native Windows host-boundary suite accepted a BUILTIN Users full-control ACE
as an unsafe parent grant and rejected the provider path. Native service
configuration, SCM lifecycle, and report validation also passed on Windows
Server 2025 Datacenter build 26100. The retained SCM report SHA-256 is
`a8313fe3a7f66967d71fb2dea43cad363ad58bd515d8e88efcfffcd476727ca2`;
qualification remains `none`, and the workflow's Core/QEMU job is still
running.

The next local 2C.6 crash-cut test replaces an existing file-entry path, then
terminates the child after the old row is deleted and the replacement row is
inserted but before the transaction commits. On reopen it requires the original
path-to-item mapping and bytes, baseline revision/head/file/change counts, and
feed entry to survive, with no replacement revision. The new focused test and
the existing interrupted-insert case pass under Wine; Windows GNU test
compilation passes. Native confirmation is pending, so this adds process-crash
model coverage but does not close the full provider matrix or establish power
loss durability; native confirmation follows below.

Hosted run `49150264342` on `c49bd35` passed the native Windows host-boundary
suite, service configuration, SCM lifecycle, and report validation on Windows
Server 2025 Datacenter build 26100. This confirms the replacement crash-cut
regression natively. The retained SCM report SHA-256 is
`5970f50e476ab4c6110392767d52b8977f89056eb673356ecdc721f874911732`; its
sidecar ACL case also passed, while qualification remains `none`. The overall
Core/QEMU workflow is still running.

The following local 2C.6 test fills the valid file-entry change feed to its
65,536-row cap in one SQLite transaction, then attempts a new entry. It
requires `ResourceExhausted` and, after reopen, unchanged revision, head,
file-entry, and change counts with no overflow item. The focused test runs in
0.59 seconds under Wine and Windows GNU compilation passes. The native Windows
host-boundary suite, service configuration, SCM lifecycle, and report
validation in hosted run `49151254547` passed on Windows Server 2025 Datacenter
build 26100 with this test included. The retained SCM report SHA-256 is
`54edd247bd3726a93ff0960cc7b8794dc36338f9e7ca02b3ed0f318777656b86`; failure
is null and qualification is `none`. The overall Core/QEMU workflow remains
in progress. This does not close the broader provider matrix or establish
power-loss durability.

Another local 2C.6 integrity regression inserts an orphaned `heads` row into
an otherwise valid database with foreign-key enforcement disabled. Reopen must
fail closed, and a raw readback verifies the failed open preserved both the
orphan and every baseline row count. The focused test and Windows GNU test
compilation pass. Native run `49151834405` confirmed this test in the Windows
host-boundary suite on Windows Server 2025 Datacenter build 26100. Its SCM
report SHA-256 is
`7503b4d28f9aab51cd153832b0ac9ac92c36e212d4c1b4f1003c5feaf130f8a7`.
This exercises the provider's foreign-key corruption check but does not
establish physical durability.

The SCM suite now has a local 2C.7 increment for the live file-entry routes.
The signed catalog grants operations 35–37; the installed service is exercised
for lookup, feed paging, and snapshot paging, then restarted and required to
preserve lookup results and resume both owner-scoped cursors. Runtime assertions
and report validation check complete records, including entry IDs, feed kind,
revision, and replacement metadata; mutation tests reject missing or altered
fields. The validator requires the service PID to change and checks cursor
watermarks and terminal pages. Windows GNU SCM harness compilation and 58
validator tests pass locally. Native run `49154545397` on `66e24f1` passed the
Windows host-boundary suite, SCM lifecycle, and report validation on Windows
Server 2025 Datacenter build 26100. The file-entry case passed with service
PIDs 1992 and 2488 and item revisions 3 and 4. SCM report SHA-256 is
`c20eddf2c756a3f18df0465e0682ca5f3b3390d2bdbeb0c3a204369072823d50`; failure
is null and qualification is `none`. Earlier run `49151834405` on `9a94af3`
also passed the orphaned-row reopen test in its host-boundary suite; its SCM
artifact predates this service-route case. The full provider matrix,
WAL/SHM sidecar identity race against trusted directory writers, and power-loss
durability remain open.

A follow-up local 2C.6 provider test fills the 4,096-receipt cap while retaining
one real committed receipt. It requires an exact retry to replay at capacity,
a new request to return `ResourceExhausted`, and reopened revision, head,
receipt, and payload state to remain unchanged. Windows GNU test compilation
and the focused Wine test pass. The native host-boundary suite in run
`49154545397` passed with this regression on Windows Server 2025 Datacenter
build 26100. The broader provider matrix and power-loss durability remain open.

A new local 2C.6 quota regression fills all 16,384 permitted file-entry rows
with one item revision, then attempts an additional path. It requires
`ResourceExhausted` and checks unchanged revision, head, entry and change-feed
counts, baseline mapping and bytes, feed contents, and the absent overflow path
both before and after reopen. Windows GNU test compilation and the focused Wine
test pass. Native run `49157467399` passed the host-boundary suite on Windows
Server 2025 Datacenter build 26100 with this regression included.

The SCM harness now extends file-entry paging to cover a real foreign-owner
cursor, stale feed and snapshot cursors, and removal of the signed
`org.ozma.fs.read` grant across a service restart. It records unchanged
owner-specific entry/change counts for denials, then restores the catalog and
requires exact page results to resume. The validator checks distinct service
PIDs, denial types, row counts, catalog digest, and restored entry records;
mutation tests reject altered or missing evidence. Windows GNU harness
compilation and all 59 validator tests pass locally. Run `49156690779` exposed
missing `/scm/b` linkage fields in the report; the correction adds them. Native
run `49157467399` on `607bdc7` then passed the host-boundary, service
configuration, SCM lifecycle, report validation, Dashboard Named Pipe smoke,
and authenticated portable-app report validation steps on Windows Server 2025
Datacenter build 26100. SCM report SHA-256 is
`32122584985c40bafb8e1d6cd476278c8436a0ff37c5b831ed0e1b52c22b10b7`; failure
is null and qualification is `none`. The Dashboard and SCM still use separate
app sessions: the SCM catalog is currently a dedicated administrative test
session rather than one derived from the Dashboard runtime manifest. That
composition requirement from the 2C closure boundary remains open.

The local follow-up composes a second, PID-bound Dashboard catalog entry from
the pinned-SDK-rendered runtime manifest. The Windows workflow builds the
Dashboard and renders that manifest; the SCM fixture stages both the executable
and manifest, launches the child suspended, signs its actual PID, creation time,
SID, image path and executable digest with the manifest-derived grants, then
resumes it for a Settings put/get and optional log append smoke. It restores the
admin-only catalog and restarts the service before stale-peer checks. GNU
cross-compilation of the SCM test target, Dashboard C compilation, formatting,
and all 61 report-validator mutation tests pass locally. Native run `49161161583`
on `5a62cb2` passed the manifest-bound Dashboard case, including scoped
Settings and log calls, then failed at the later receipt-cap fixture because
the Dashboard append added one row to its global seed count. The fixture and
validator now expect four prior rows; a full native rerun is pending.
Qualification remains `none`. Native run `49161821502` on `94ae1bc` then passed
the complete SCM lifecycle, but report validation found that Windows CRLF
checkout bytes gave different source and runtime-manifest digests from Unix
validation. Source digests now normalize line endings; the rendered runtime
manifest now uses indented JSON bytes with a single LF terminator, preserving
the native Dashboard smoke's declared input format. Native validation of this
correction was pending in run `49162637644` on `87823b0`, which passed the SCM
lifecycle and report validator but the separate Dashboard smoke rejected the
earlier compact runtime manifest because its development broker expects
indented JSON. The runtime renderer now preserves that format while keeping
LF-only output. Native run `49163374536` on `9ce2a8f` passed Windows
host-boundary, service configuration, SCM lifecycle and report validation,
Dashboard Named Pipe smoke, and authenticated portable-app report validation
on Windows Server 2025 Datacenter build 26100. The SCM report SHA-256 is
`9ff06990fb29fe817a959d42654da3297640559c5b192135196b33e85a45b79b`; it records
failure null and `qualification=none`. The Dashboard report SHA-256 is
`1544d94f6c8c8ae7df33605c4201006e4389c796257a4c8e91c154ea2437fdc8`; its
development-only report validates. This records the bounded native 2C slice;
the broader provider matrix and other declared deferrals remain open.

Hosted run `49205086143` on `9ac965c` passed the native Windows host-boundary
suite, complete SCM lifecycle, strict SCM report validation and later Windows
smoke steps on Windows Server 2025 Datacenter build 26100. The refreshed signed
Dashboard catalog peer replayed the exact SettingsPut and LogAppend requests;
the report verifies one original settings receipt and one log receipt/row under
the preserved app/session/owner/grants and a new process identity. Its SHA-256
is `74c108f7a9457f11f5f3d0a119e2c1fcafb9f3912ea0affc1608311b9416a7fc`; the
report validates with `failure=null` and `qualification=none`. The Core/QEMU
job remains in progress, and 2C remains open.

The Core composition now opens a persistent `.ozmaos-state.lock` in each
distinct database parent with no sharing before initializing the three
SQLite stores and retains the handles for the bridge lifetime. A second
composed open fails closed, and the focused test confirms reopening succeeds
after the first bridge drops. GNU Windows compilation and the focused Wine
test pass. This coordinates Core compositions; direct maintenance must run
while the service is stopped. A privileged or same-service-identity process
that ignores the lock can still change sidecars, so the pre-acquisition
trusted-writer race remains outside this guarantee. Hosted run `49207581958`
on `b1eb233` passed the native Windows host-boundary suite containing the lock
contention/reopen test, complete SCM lifecycle and strict report validation on
Windows Server 2025 Datacenter build 26100. The SCM report SHA-256 is
`3a758e3e4aed3d1fe4e3133a50d33171b40ce92d79b9176fe29cb2da7dbdfdb4`; it
validates with `failure=null` and `qualification=none`. The overall Core/QEMU
job remains in progress; the privileged-writer and full provider-matrix gaps
remain open.

The SCM runner and strict-config service executable now compose the signed
catalog, trusted launch root, native workload manager, three SQLite stores,
explicit pipe DACL, and Core listener. Service control has bounded start/stop,
reports unexpected runtime exit as failure, and installs configured recovery
actions with rollback if recovery setup fails. Native Windows CI now runs the
service configuration tests and an opt-in SCM integration test. That test
creates an isolated virtual-account service, binds a temporary signed catalog
to its live test client, exercises Settings/OzmaFS pipes and receipts across
service restart, verifies a running workload recovers as Lost without relaunch,
tests SCM crash recovery, and records stop/removal/cleanup. It includes a report
validator and mutation tests. The Windows GNU integration test cross-compiles
and validator tests pass locally. Hosted runs `48968715838` and `48969342663`
reached the native SCM harness and confirmed install rollback and cleanup. The
diagnostic run on Windows Server 2025 isolated Win32 5 in
`SERVICE_CONFIG_FAILURE_ACTIONS`: restart actions also require `SERVICE_START`,
but recovery setup reopened the service with only `CHANGE_CONFIG`. The handle
now requests both rights. Windows cross-compilation and `scripts/preflight.sh`
pass; hosted validation of this fix is pending. The test explicitly leaves the
full provider suite, concurrency
limits, power-loss durability, and the WAL/SHM sidecar identity race open. 2C.7 and
2C stay `in_progress` until the native workflow result is reviewed.

Hosted run `48969791018` confirms the recovery-action access fix: service
installation and service-account ACL setup passed. Start then remained pending
for the configured 30-second deadline, so no pipe or lifecycle cases ran. The
next run `48970466973` retained the debug trace and SCM status: catalog
verification completed, but `TrustedLaunchRoot::open` did not reach its ready
marker. Three configured SCM retries ended with the service Stopped and
service-specific exit 1. The trusted-root validator now reports token policy
and each directory open, ACL, and final-path stage to the trace. A native rerun
is required to identify and fix the failing check.

Hosted run `48954032290` found a primary-versus-impersonation token query error
and a settings ACL test fixture that relied on Administrator bypass. Both are
being investigated after run `48955072075` still failed during token validation
and child creation. The next increment logs API stages and ACL state; native
validation on that exact commit is pending, as recorded in the
[failure log](failure-log.md).

Diagnostics from `48956075872` identified the exact issues: a padded token
buffer length and an SDDL `WD` right that meant `WRITE_DAC`, not `FILE_ADD_FILE`.
The current fix passes the API's required byte length and grants only directory
mask `0x00000002` during fixture setup. Focused Wine checks pass; native Windows
validation remains pending.

Hosted run `48956690522` confirms those token and settings ACL paths now pass,
but safe launch-root construction still returns `Denied`, leaving 22 workload
tests failed. Per-component ACL, path, and AccessCheck diagnostics are being
added for the next native rerun.

1. Reserve the scoped request and revisions under a short lock. Serialize
   conflicting work per workload and expose starting or stopping observations.
2. Verify and launch or stop outside the global lock with a bounded deadline.
   Preserve image verification, job containment and process identity checks.
3. Commit against the reservation. Reconcile a timeout, crash or conflicting
   revision against observed effects before allowing another launch.
4. Define receipt age and capacity limits, terminal record collection and
   handle release. Preserve retry safety after expiry and across provider
   restart with durable reconciliation where promised.

Delay one stop and hash a large image while reading another workload. Require
the unrelated read to complete before releasing the delay. Race identical and
conflicting retries, interrupt each phase and check for duplicate children,
orphaned jobs, leaked handles and unbounded memory during repeated cycles.

## Shared runtime architecture

Extend [runtime services](../core/runtime-services) as a second provider
needs each function. Avoid a bulk crate split. These are candidate boundaries.

| Component | Shared responsibility |
|---|---|
| Contracts and runtime | Wire types, validation, negotiation, routing, errors and service composition |
| Identity and policy | Session context, capability decisions and accounting using native evidence |
| Receipts | Scoped request replay, revisions, conflicts and uncertain outcomes |
| Workloads and storage | Desired state, observations, recovery and domain-specific guarantees |
| Events | Scoped subscriptions, snapshots, resume and delivery limits |
| ozmad and platform providers | Assembly, supervision, native identity, persistence and enforcement mechanisms |

For settings, storage, leases, workloads and generations evaluate a common
mutation context containing authenticated scope, operation, request ID, expected
revision and normalized payload digest. Preserve each service's key scope.
Test committed, replayed, conflict, denied, unavailable and uncertain outcomes.
Commit transactional effects and receipts together where possible. External
effects such as process creation require observation and reconciliation.

Use snapshot plus cursor for workload, resource, storage, collaboration, app,
mesh and health updates. Specify monotonic scope, bounded replay and queues,
backpressure, explicit gaps, authorization on resume and delivery, and prompt
revocation. Multiplex compatible watchers. Test slow consumers, reconnects
and resnapshot after eviction without leaking another scope's changes.

## Performance experiments

These are starting hypotheses for reference hardware. Establish baselines
before adopting regression limits. Record commit, build profile, hardware,
OS, enabled providers, data set, concurrency, repetitions and latency
distributions. Separate kernel, Core userspace, optional services and graphics.

| Proposed measure | Embedded | Edge | Desktop/TV |
|---|---:|---:|---:|
| Idle Core userspace memory | 32 MiB | 128 MiB | 256 MiB |
| Idle CPU | <1% | <1% | <1% |
| Local broker p95 | 5 ms | 2 ms | 1 ms |
| Idle connections sustained | 16 | 128 | 512 |
| State recovery | 5 s | 5 s | 10 s |

- Measure cold boot to usable broker, settings commit and recovery, launch
  and stop, lookup and snapshot paging, subscription fan-out, mesh reconnect
  and long-running memory and handle growth.
- Compare equivalent operations over in-process simulation, Unix sockets,
  Named Pipes, userspace networking and kernel transport where supported.
  Track setup, concurrency, CPU, memory per connection, recovery and small
  and large payload throughput. Keep required kernel QUIC qualification paths
  intact. Use the measurements to prioritize further specialization.
- Exercise OzmaFS at 1,000, 100,000 and one million items with background
  indexing. Compare keyset paging, bounded snapshots, incremental indexing,
  shared subscriptions, streamed content, deduplication, cache limits and
  batching within declared durability guarantees. Report foreground impact.
- Generate family dependency graphs and measure incremental image size and
  runtime cost. Test minimal builds without desktop, Git graph, media,
  collaboration, full search, unused workload backends or federation.

## Sequence and expansion

The time ranges are planning estimates contingent on available engineering
capacity and host access. Advance on evidence.

1. **Stabilize 2C, estimated 1–2 weeks.** Establish the manifest regression,
   workload concurrency tests and baseline measurements. Take the
   [CI and ledger improvements](engineering-process.md#development-efficiency-backlog)
   in isolated changes under the roadmap's scope rules.
2. **Portable integration, estimated 2–4 further weeks.** Join native settings,
   receipt recovery, logs and shared handlers on both hosts. Publish the bounded
   result, then finish remaining 2C service and provider work before full 3B.
3. **Recovered Core.** Join startup and persistent state, interrupt an update,
   demonstrate rollback and readback, retain reproducible images and reports.
4. **Adoption.** Prioritize the Rust client, simulated developer runtime,
   application inspector, diagnostics and unified packaging with the SDK.
   Exercise macOS separately. Evaluate resource-aware placement, offline sync,
   WASI workloads and distributed installation before larger desktop shell
   and hardware investments. Select those investments using measured demand.

## Local StatusRead increment (2026-12-14)

The Windows Core bridge now supports an explicitly configured
`simulated_development` StatusRead snapshot for the manifest-bound Dashboard
SCM smoke. The fixture checks the selected profile, generation, sequence,
capture timestamp and flags on initial start and after service restart. The
ordinary bridge leaves StatusRead unavailable when no source is configured;
the route retains the shared capability authorization and host-clock freshness
checks. Report validation requires the source to remain labeled simulated and
does not treat this as a real status authority. Local GNU Dashboard/service
builds, SCM harness compilation, report-validator tests, preflight, and
manifest validation pass. Hosted run `49211999795` passed the native Windows
host-boundary suite, service configuration, SCM lifecycle, and strict report
validation on Windows Server 2025 Datacenter build 26100. The report records
StatusRead passed on initial start and restart with the same explicitly
simulated snapshot. Its SHA-256 is
`eed5da3623b166b4dcaf83678dced1baaef91a1ee53311455f933ee9ef96bafc`; artifact
digest is `sha256:1af7507214494ed1ccc217f2dbe360dff2b1136e685873378ac8e7c97c9a5384`.
Independent strict validation passes with `failure=null` and
`qualification=none`. Keep 2C `in_progress`; this does not close the broader
provider matrix, deferred 2C cases, or physical power-loss durability.

The simulated StatusRead source is now rejected by release service
configuration; Windows CI runs a release-mode regression for this rule. A
focused 2C.5/2C.7 recovery increment adds a debug-only crash cut after the
service shutdown transaction durably records a `release_pending` keeper row and
before signaling the keeper. The SCM harness checks the stopped service's
durable workload/outbox state, restart release before listener readiness, Lost
Get, and exact Submit replay without a new launch. The existing exact ACE
cleanup assertions remain in place on the final normal stop. Local Windows GNU
SCM harness compilation, release configuration test, 71 SCM report-validator
tests, preflight, and diff checks pass. The pre-signal cut passed hosted run
`49219551784`. Both the pre-signal and post-SetEvent cuts passed the native
Windows host-boundary, service-configuration, SCM lifecycle, and strict report
validator on run `49227219530`, Windows Server 2025 Datacenter build 26100.
Its SCM report SHA-256 is
`51a8e03b5443726f634ccd8752d43739eef007256f191ab54e22772686165394`, with
`failure=null` and `qualification=none`. The post-SetEvent cut records a
durable release row before the crash, then missing-event reconciliation before
listener readiness, Lost Get, and exact replay without relaunch. Keep 2C
`in_progress`; the broader matrix and deferred cases remain open.

Native run `49216653804` reached the first cut but failed its harness
assertion because the intentional crash prevents the post-release completion
marker. The harness now requires the Job Object's zero-member trace before the
pending-release marker and rejects the post-release marker at the cut. Hosted
run `49219551784` passed the native Windows SCM lifecycle on Windows Server
2025 Datacenter build 26100; SCM report SHA-256
`e65a90f3c29da72f8451cf57c8e78ccc2cf156bca81f9966dfb8f73c7e0d00d0`,
`failure=null`, `qualification=none`. This run covers the pre-signal pending
cut only. A separate follow-up now adds a second debug-only cut after SetEvent
succeeds and before outbox deletion, proving restart treats the consumed/missing
keeper event as complete and deletes the durable row before listener readiness.
That follow-up passed in hosted run `49227219530`. The overall Core run
`49219551784` failed its forced-kernel 2B
report-validation steps: each runtime smoke itself passed, but the report
generator serialized required capabilities in the old order and the strict
validator expected an older Dashboard guest-log marker. The producer now takes
capabilities from the retained signed manifest, and the validator expects the
verified status/settings response-bounds marker. The Dashboard entry grants
operations 30 and 5; optional log operations 44/45 may be denied, so the guest
marker makes no claim that they ran. The retained hosted report has not been
regenerated with these corrections; a fresh hosted run is required, and the
failed run is not 2B evidence. No
broader 2C closure or qualification is claimed. The new SCM
harness compiles for Windows GNU in debug and release; 72 report-validator
tests, formatting, ledger JSON validation, and diff checks pass locally.

The latest signed-app QEMU report audit found the Dashboard smoke's optional
`org.ozma.log.append` grant carried a 65,536-byte/minute total while the public
portable manifest and deployment intersect to 1,024 bytes/minute. The strict
report validator rejected the retained run `49209164726` artifact for this
scope mismatch. The smoke now derives Dashboard capability and effective log
limits from the checked-in app/deployment sources, and the validator requires
the same effective limits. Focused validator mutations reject both the prior
overbroad limit and missing/unexpected optional grants; 15 tests pass locally.
Hosted regeneration and report validation are pending, so the prior 2B result
remains scoped to run `48875592364`; no evidence is claimed from the rejected
artifact.

For the first distributed demonstration use two physical machines and one
application. Separate presentation from compute, place storage explicitly,
disconnect one machine and demonstrate bounded local operation, reconnect,
conflict handling and recovery. Later expand to a TV interface, workstation
compute, home storage and edge resources, with independent capability grants.

The local 2C follow-up snapshots existing WAL/SHM file identities before the
SQLite lease acquisition and requires the acquired handles to match those
objects. A sidecar absent at preflight can only be created by that acquisition;
if a file appears first, the lease is denied. Deterministic regressions replace
a captured WAL and inject an SHM after an absent snapshot. The WAL case preserves
the original uncheckpointed WAL object and bytes, then reopens the database and
checks integrity plus recovery of the committed row; the SHM case preserves its
test-owned injected file, then reopens and checks integrity and the committed
value. Both new tests and the existing sidecar replacement/sharing regressions
pass under Wine with Windows GNU. Focused commands:

```sh
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine cargo test -p ozmaos-windows-host --target x86_64-pc-windows-gnu --lib sqlite_preflight_rejects_ -- --nocapture
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine cargo test -p ozmaos-windows-host --target x86_64-pc-windows-gnu --lib sqlite_sidecar_ -- --nocapture
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine cargo test -p ozmaos-windows-host --target x86_64-pc-windows-gnu --lib sqlite_shm_sharing_violation_preserves_wal_for_reopen -- --nocapture
```

Hosted run `49250938124` on commit `7be51f9` passed the native Windows
host-boundary suite on Windows Server 2025 Datacenter build 26100, including
both pre-acquisition sidecar regressions. Its SCM lifecycle and strict report
validator also passed. Report SHA-256 is
`d19f656d31d620a4ed82208eee0e737420cebbf27daf13b63bc271ef4a5d1da5`; it
records 29 cases and 46 stages, with `failure=null` and `qualification=none`.
The current validator passes the retained artifact. This confirms native
process/filesystem behavior for this race; the full native provider matrix,
other Windows editions, and physical power-loss durability remain open. Keep
2C `in_progress` and qualification `none`.

The local SCM follow-up now sends `StatusRead` through the installed
service as the signed administrative catalog caller, whose grants omit
`org.ozma.status.read` and whose operation map omits operation 30. The test
requires a typed `Denied`; the manifest-bound Dashboard path still requires a
positive StatusRead against the explicitly simulated snapshot. The SCM report
validator cross-binds the denied caller PID and missing authority to the
administrative identity, retains the positive Dashboard result, and rejects
mutations to the grant, operation, profile, fault, or caller. Local report
mutation tests pass 73/73, Windows GNU SCM harness test-target compilation,
formatting, and `git diff --check` pass. Hosted run `49250938124` passed this
native SCM case and strict report validation. The retained report records
typed `denied`, `capability_granted=false`, and `operation_allowed=false` for
the admin caller while Dashboard StatusRead remains passed. This adds one
integration authorization case; the wider provider matrix remains open and
qualification remains `none`.

The next local 2C increment adds the complementary authorized-caller case:
operation 30 and `org.ozma.status.read` are present in a temporary signed
catalog entry, the optional `status_source` is removed, and the installed SCM
service must return typed `Unavailable` while remaining Running. The harness
restores the original service configuration and Dashboard catalog before the
existing replay lifecycle proceeds. The strict report validator binds the
caller, grants, absent source, no-fallback result, typed fault and service
state; mutation coverage rejects missing or weakened evidence. Local report
mutation tests pass 74/74 and the Windows GNU SCM harness test target compiles
with `cargo test -p ozmaos-windows-host --target x86_64-pc-windows-gnu --test
windows_service_scm_lifecycle --no-run`. Preflight passes. Native Windows
execution passed in hosted run `49256504771` on commit `c983640` on Windows
Server 2025 Datacenter build 26100. The SCM report SHA-256 is
`ce8677ac2587365294b76f5ac0100b1e78163d2e60356a887f6d759cee8048b5`; the
report validates with 30 cases, 47 stages, `failure=null`, and
`qualification=none`. Its `status_read_unavailable_source` case records the
authorized grant and operation, absent source, typed `Unavailable`, no
fallback, and Running service state. This remains development evidence; the
broader provider matrix stays open and qualification remains `none`.

#### QEMU smoke turnaround measurement

Hosted run `49254217798` measured the 3A boot-count trial wrapper at 245 seconds,
approximately four 60-second QEMU observation windows plus setup and checking.
The joined 3B run did not complete with a timing result. Commit `56e12b4` changes
the wrappers to stop each QEMU process after its expected guest marker, retains
the 60-second per-boot deadline, and forces interruption after the durable
trial marker. Local QEMU 8.2.2 TCG smoke runs passed both wrappers: the 3A
report at `/tmp/ozmaos-bootcount-marker-check-c983640/bootcount-trial-report.json`
has SHA-256 `1a97171780e57e7fcf7c97898924e78d3896ce9d3457e79141ac6c1d9feba3e0`
and passes `validate-qemu-bootcount-report.py --verify-files`; the 3B report at
`/tmp/ozmaos-3b-joined-marker-check-c983640/3b-joined-settings-report.json`
has SHA-256 `e9cc472adab86f12850ca2dc97a610757d934d4e745313a8d0ad0d66b6778868`
and passes its strict validator. The reports identify HEAD `c983640`; the
marker changes were uncommitted, so these are local smoke results rather than
commit-bound hosted evidence. Hosted run `49259337073` on `56e12b4` passed both
wrapper and report-validation steps. The 3A step took 57 seconds versus 245
seconds in run `49254217798`, a measured 188-second (77%) reduction. Joined 3B
took 92 seconds; no completed baseline is available for comparison. The CI
artifacts `ozmaos-3a-qemu-trial-recovery-development-evidence` and
`ozmaos-3b-joined-settings-fallback-development-evidence` retain the reports,
logs and images. The 3A report SHA-256 is
`31dd640980e4e2355a88f36f827b87677fb18e5b85f0781dbc92bca749f98be8`; local
`validate-qemu-bootcount-report.py --verify-files` accepts it. The hosted QEMU
was version 10.2.1 using TCG. This is one hosted comparison. The change
preserves separate cold boots and carries the same mutable EFI variables, ESP,
and state disk through each sequence.

The local 2C.7 SCM increment exercises the durable workload Stop-reserve
guarantee through the installed service after hard-crash recovery. With SCM
stopped, the harness verifies the existing `lifecycle-ping` Submit receipt and
record, then seeds structurally valid Submit receipt rows in the signed
administrative session scope up to the 4,096 Submit-receipt cap. On restart,
the service loads the seeded journal; the harness requires the hard-crash
workload Get to remain Lost, exact Submit replay without launch, Stop to commit
at the cap with desired phase `stopped` and observed phase `lost`, exact Stop
replay after another restart preserving that state, and a new Submit to return
typed `ResourceExhausted` without changing records or receipts while SCM stays
Running. It removes only its synthetic seed rows while SCM is stopped so later
lifecycle cases retain Submit capacity. The strict validator binds scope,
counts, request IDs, original receipts, restart PIDs, service state and launch
markers; mutation tests cover missing and altered evidence. The previous hosted
attempt `49268254399` reached Stop but exposed the invalid observed-state
expectation; the correction now requires `lost` through exact replay. The report
mutation suite passes 76/76; Windows GNU harness compilation and preflight pass.
Hosted rerun `49270927368` passed the native Windows host-boundary suite, SCM
lifecycle and strict report validation on Windows Server 2025 Datacenter build
26100. It preserves desired `stopped` and observed `lost` after Stop and exact
replay. The report has 32 cases/53 stages, `failure=null`, `qualification=none`,
and SHA-256 `8b77cfcad10907a4ee55ce72a9eafc57ad4cd005db56edd8ecd5c726e6b3d84e`.
The wider provider matrix remains open.

The signed SCM lifecycle now verifies the OzmaFS 4,096-row receipt cap. At the
global cap, an existing exact Put receipt replays; an unseen request returns
`ResourceExhausted` without writing a receipt, including after service restart.
After the stopped-service fixture reclaims its 4,086 synthetic rows, the same
request ID commits as a first execution. The harness hashes all non-seed
receipts across owners, binds payload headroom to revision and receipt totals,
checks SQLite integrity, and restores the baseline receipt digest after cleanup.
The first hosted attempt `49292322318` exposed an incorrect expected digest after
commit; see `docs/failure-log.md`. Hosted run `49295774537` on `174ffd7` passed
the full Rust Core workflow and strict SCM report validation on Windows Server
2025 Datacenter build 26100. The report SHA-256 is
`b940711badcce1264a0aae654f29ddba9e0a01dc57bc3d0ce3288a904c0f6969`; it records
34 cases, 55 stages, `failure=null`, `cleanup=passed`, and `qualification=none`.
This adds bounded `native-host-tested` evidence; the full provider matrix and
other declared deferrals remain open.

The 2C.6 provider-parity slice now defines the logical OzmaFS byte budget as
committed revision payload plus payload lengths for all retained Put receipts.
A successful Put charges both its revision and receipt; a new conflict or quota
receipt charges its request bytes once; exact retry adds no charge. A quota
denial preserves revision state and retains its terminal receipt, while receipt
table exhaustion continues to reject an unseen request without storing one.
The Windows physical database/page guard remains a separate provider-specific
constraint. The new `ozmafs-byte-capacity-v1.json` vector reaches an exact
12-byte test limit and checks denial/replay across Core memory, Core SQLite,
the broker, and Windows SQLite; a stale-CAS conflict also proves that its
retained request receipt adds the payload charge without changing revisions.
The shared storage runner passes 42 checks with one Windows-native-only skip;
report `/tmp/ozmaos-byte-capacity-parity.json` SHA-256
`b116204d98c2643b0278416a8e0bbcedd8c81abb7bfc0a6022c6cffaf38c6762`. Core and
Windows GNU/Wine focused selectors pass locally. Hosted run `49340667956` on
`bcf6456` passed the native Windows host-boundary suite containing the byte
capacity selector, service configuration, SCM lifecycle, and strict report
validation on Windows Server 2025 Datacenter build 26100. Legacy LocalItemStore
receipts without payload lengths remain zero-charge for compatibility. This
remains bounded native development evidence; the broader 2C provider matrix
stays open, with 2C `in_progress` and qualification `none`.

The file-entry row-capacity vector now has native Windows evidence. Hosted run
`49329798798` on `51c6f76` passed the unfiltered native standard-user host
suite, service configuration, SCM lifecycle, and report validation on Windows
Server 2025 Datacenter build 26100; the suite includes the row-capacity
selector. The overall run later completed with failure because its macOS SDK
job was cancelled. Run `49340667956` on `bcf6456` passed the same native Windows
jobs, independently confirming the selector. This does not qualify 2C.

Core file-entry process-interruption coverage now exercises the actual
LocalItemStore create, create-replacement, move, and move-replacement routes at
all four catalog publication stages (16 child-process cuts). Reopen compares
both owners' item snapshots, payload reads, receipts, file-entry snapshots,
and feeds, and checks temporary cleanup. Core SQLite covers create,
create-replacement, and move-replacement after entry mutation, feed insertion,
and commit, plus destination deletion where applicable (11 cuts); complete
table snapshots and SQLite integrity checks prove rollback before commit or
complete state after commit. Both focused host selectors pass. These tests
cover process termination after completed publication/transaction steps, not
partial writes or physical power-loss durability. Commit `bcf6456` is pushed;
its hosted Rust Core run `49340667956` is still in progress. Keep 2C
`in_progress`, qualification `none`, and the remaining provider matrix open.

The installed signed-SCM workload path now includes a record-count-cap case.
With SCM stopped, the harness fills `workload_records` to 4,096 using valid,
unique, stopped records under the signed administrative owner. After restart,
it retries the original `lifecycle-ping` Submit and requires the original
receipt without another process resume, then submits a new workload and
requires `ResourceExhausted` with unchanged store revision, record/receipt
counts, and full sorted-table digests. It stops SCM, removes only its prefixed
records, checks that both table digests and the SQLite integrity check return
to baseline, then restarts SCM. The strict report validator binds request IDs,
the signed scope, exact cap counts, PIDs, service continuity, replay behavior,
denial behavior, and cleanup; its mutation suite passes 80 cases. Hosted run
`49420081591` on `9a95c47` passed the native Windows host-boundary suite, SCM
lifecycle, and strict report validation on Windows Server 2025 Datacenter
build 26100. The SCM report records 36 cases and 57 stages, with
`failure=null`, `cleanup=passed`, and `qualification=none`; report SHA-256 is
`5d598dc1ddb0bb8439a645e580bb7df4bdcd6567db4a811e35299a418db1d160`, and
artifact digest is `sha256:2a2d364019f214c4e8fa7d24e9a2c80cc1c586a77c80eca0ff4c7f5cd2045ebf`.
The record-cap case reached 4,096 records, replayed the original Submit without
launch, rejected a new Submit as `ResourceExhausted` without persisting a
record or receipt, then removed its 4,093 scoped seed rows and restored the
baseline table digests and SQLite integrity. This is native development
evidence, not qualification; keep 2C `in_progress` for the remaining provider
matrix and declared deferrals.

Hosted run `49423942116` on `be329b2f255b5713c9f3ed3554b9e30b1a6550ab`
completed successfully across all six jobs, including the full Core QEMU
workflow and the native Windows SCM lifecycle/report validator. Its SCM report
SHA-256 is `bb4193fb66395139cf7698de46adf09c529708ff47cd16f7af5d6c4d829e4329`,
and the artifact digest is
`sha256:10035ed8352a61ea21a7c8a82f8d8e26d16ff0651c1d378411d736d18c6cb5ff`.
The report records 36 cases/57 stages, `failure=null`, `cleanup=passed`, and
`qualification=none`; it includes the record-cap and signed file-entry
content-update interruption cases. This is full-workflow development evidence
for that commit, not 2C qualification.

Run `49427274718` on `eed1dff8e3579aafb6442456eaa1940b37f0c1cd` completed
successfully across all six jobs, including Core QEMU and native Windows SCM
lifecycle/report validation on Windows Server 2025 Datacenter build 26100.
The SCM report SHA-256 is
`491ea4cd64daa42d80cc42050c255ca59736cd1e0f2cda208418bc0c6c48d30e`; artifact
digest is
`sha256:5b8253b47ed77d9c4ec51aae43cbff8f1e40d4d25309ff7aabdb1bb4b583648b`.
It records 36 cases/57 stages, `failure=null`, `cleanup=passed`, and
`qualification=none`. This is full-workflow development evidence for that
commit, not 2C qualification.

The signed SCM `OzmaFsPut` path now exercises the shared 12-byte logical
capacity vector. Hosted run `49446354268` on `df66327b92e4a6eb8e14ce05a2484fd3bee6e95c`
completed successfully across all six workflow jobs, including Core QEMU and
native Windows SCM lifecycle/report validation on Windows Server 2025
Datacenter build 26100. The SCM report records 37 cases/58 stages,
`failure=null`, `cleanup=passed`, and `qualification=none`. Its SHA-256 is
`ae00eb5c252de0df26d7dd84b7d7521d01e2fc9f69f0fe187b518997c6938932`; artifact
digest is `sha256:07bbeedb025eb4986d641fd458b7ff98790af5ee430d3a05543948e6a3a423aa`.
The signed case reached the exact logical limit, replayed a committed Put at
capacity and after restart, charged the stale-CAS receipt, denied the overflow
Put, replayed the quota receipt after restart, and restored the baseline item,
receipt, and service-config state. The Windows GNU integration target compiles
and all 81 SCM report-validator tests pass locally. This is full-workflow
development evidence, not 2C qualification; keep 2C `in_progress` and
qualification `none`.

### Hosted SCM catalog-transition rerun (2026-12-16)

Hosted run `49608843595` on `3d5a03dd9128f99313a8b6816623d6578d7b4c47`
passed the native Windows SDK job, including SCM lifecycle and strict report
validation on Windows Server 2025 Datacenter build 26100. The retained report
has SHA-256
`2d6e3d08f5f0ff6d6e53182b5dece0884c4bdf941be3522796b8f685217bda4a`; it
records 38 cases, 58 stages, `failure=null`, `cleanup=passed`, and
`qualification=none`. The `file_entry_cursor_authorization_matrix` passed,
including stop completion before catalog transitions, committed-feed recovery,
foreign-owner isolation, and cleanup. The strict report validator accepted
the complete artifact. This verifies the wait-before-transition correction for
the native host case; it remains development evidence, not 2C qualification.
The Core QEMU job and all other completed jobs passed; the native macOS job was
canceled, so the overall workflow conclusion is failure because that job did
not complete. This is not a Core QEMU or Windows SCM failure. Keep 2C
`in_progress` and qualification `none`.

### Ozma reconciliation checkpoint (2026-12-16)

The joint A4 field-map review is complete at candidate level against
`/applications/data/projects/ozma-wt/sdk-a44/spec/prose/core/controller-capability.md`
("Pending joint review"). ABI 1.1 carries principal and session references
as qualified `{mesh,id}` identities and carries `context.provider_grant` with
qualified provider selectors and opaque `pg1_` tokens. No unqualified identity
fallback or old-contract compatibility is required: this contract has not been
deployed. Controller route authorization and provider grant validation remain
independent checks. The OS O1 schema-v2 envelope already has the matching
qualified provider-grant shape, validates unique provider selectors, redacts
and zeroizes tokens, and binds provider identities plus token digests into
receipts. Candidate contract/vector review and consumer adoption remain open;
historical SDK pins `549db9b` and `cb78be1` are unchanged.

A6 remains aligned at the boundary: the SDK suite at `92d81b1` defines six
separate signing domains and maps ozmad's `ml-dsa-65-v1` spelling and suite
bytes explicitly. This does not transfer trust between publisher and
controller-capability domains. Enrollment, membership, revocation, status and
peer-wire formats remain outside that signing review.

A4 pilot dispatch-to-workload coverage is partial. O1 can carry a trusted
`dispatch` target and `provider_grant`; prepared admission prevents backend
apply before Start, and the local synthetic P2 fixture covers Prepare/Start,
readiness, interrupted reply, restart/reconcile, revoke, stop and cleanup. The
production listener does not yet forward O1 into `RuntimeHandler`'s existing
admitted workload owner, nor resolve trusted dispatch and provider claims into
the effect admission/completion path. The `MeshWorkloadService` development
path has a separate workload store and is not safe to compose as a second
mutable owner. O1 implementation is owned here; its backend should implement
the `WorkloadBackend` contract (`capabilities`, `inspect`, `apply`,
`prepare_launch`) in `core/ozmad/src/workload.rs`, with ozmad retaining spawn,
restart, containment, adoption and launch delivery. The controller should
retain observation and host fence-generation/readmit hooks only.

Lease records are not yet reusable end-to-end for A4 dispatch. Ozmad has a
`ResourceLease` with fencing token, durable lease journal/coordinator, and a
worker channel binding SDK lease identity separately from resource lease
identity. The local `NativeProcessLeaseBackend` currently maps the resource
lease ID directly to `WorkloadId`, while P2 fixtures deliberately distinguish
`resource_lease_id` and `sdk_lease_id`. A4.4 lease delivery, exclusive-lease
epoch delivery and hot-swap hand-off therefore remain open at the OS boundary;
future adapter work must preserve both identities and carry epoch through
launch/adoption without granting worker-side authority from the SDK identifier.

Hosted Rust Core run `49702280857` (commit `5f8f7fc`) passed local conformance,
the QEMU Core boot, appliance and Edge scaffolds, generic and ozmad-managed
guest lifecycle, and the complete signed-app StatusRead matrix. Native Windows SCM
lifecycle/report validation failed in `file_entry_cursor_authorization_matrix` while waiting for
`wait_before_restore_file_entry_read_grant`: the service remained `Running`
(PID 9608) for 30 seconds after Stop, with no SCM error code. The SCM report
SHA-256 is `ce7acd1dd260f7f48ba2a9dbde3b045b0a27e0d1c7314f8183505c3e3a5b4835`;
cleanup passed and the event artifact is an empty JSON array. The strict SCM
validator correctly rejects this partial report because later required cases
were not reached. This is a recurrence of an intermittent stop timeout, not
a passing SCM result. The Core job advanced through the boot and generic/ozmad guest lifecycle, then
was canceled while continuing into the admitted app workload slice so current
fixes could take priority. The signed-app matrix completed successfully. Keep
2C in progress and qualification none.

**SCM stop responsiveness follow-up (2026-12-16):** The intermittent failure
above can occur because the concurrent Windows pipe listener polls SCM stop
while accepting, but synchronously waits for the first frame byte after a peer
connects. That frame wait used the full 30-second exchange deadline, matching
the stop timeout in the report. The listener now polls `PeekNamedPipe` for
queued bytes and checks shutdown every 10 ms before starting the overlapped
read. This avoids canceling a pending read at a polling boundary, which could
consume the byte in a completion race. The Windows GNU target compiles with
`cargo check -p ozmaos-windows-host --target x86_64-pc-windows-gnu`; native SCM
rerun is pending. Hosted run `49702280857` advanced through forced-kernel
StatusRead and into admitted app workload Submit/Get/Stop before it was canceled
as superseded. This fix addresses the stop latency path but does not yet prove
native SCM behavior.

**O1 composition review:** The production listener already has the right
serialized integration point: `BrokerListener::run_with_ready_and_owner_work`
can poll `CapabilityControlRequestOwner` with zero timeout while reusing the
same authorizer and handler instances. The O1 forwarded listener remains
transport-only. Production lifecycle composition is still blocked on moving
O1 dispatch effects into the `RuntimeHandler`-owned admitted workload state
and injecting trusted dispatch resolution, provider-grant registry, receipt
journal and launch/readmit state. `CapabilityLifecycleHandler` stays
QEMU/test-only because its `MeshWorkloadService` owns a second workload store.
No backend or identity fields are made backward-compatible for this unpublished
contract.

The listener follow-up now also has a Windows-native regression case,
`concurrent_listener_shutdown_interrupts_idle_client_prefix_wait`: it waits
until the server accepted a connected client with no frame bytes, signals
shutdown, and requires listener exit within two seconds. This exercises the
specific full-deadline wait implicated by the SCM trace. The native Windows job for `5acfec3` failed before SCM execution because the
new test moved `pipe_name` into its server thread and then reused it in the
client. The code now clones the server pipe name;
`cargo check -p ozmaos-windows-host --tests --target x86_64-pc-windows-gnu`
passes. The next hosted revision will compile and execute the regression case
and rerun SCM.

Hosted run `49706118844` on `eb9a3e8` compiled the Windows regression test and
ran the native host suite; the new test failed because it measured total server
thread teardown while its client pipe remained open (4.22 seconds). The test
now times delivery of the `shutdown-during-client-prefix` observer event, then
closes the client before joining the server. Its Windows test target compiles
locally with `cargo check -p ozmaos-windows-host --tests --target
x86_64-pc-windows-gnu`; the corrected native run is pending. The SCM report is
still not evidence from this run because the host suite failed before SCM
lifecycle execution.

**O1 shared-store foundation (2026-12-16):** `MeshWorkloadService` can now
borrow a `LocalWorkloadStore` instead of opening a second store, and
`RuntimeHandler::with_workload_store` provides a scoped callback to the exact
store held by its admitted runtime owner. The borrowed mode keeps the normal
owned development fixtures unchanged; its pointer-identity regression test
proves the callback targets RuntimeHandler's store. Local evidence from the
isolated implementation worktree: `cargo check -p ozmad --features qemu-smoke`,
workspace-targeted ozmad Clippy with warnings denied, and the focused
`authenticated_session_dispatches_owner_scoped_workload_lifecycle` and
`mesh_workload_service_can_borrow_the_runtime_workload_store` tests pass.
Commit `9d44b9c` is locally cherry-picked and awaiting push with this checkpoint.
This foundation does not expose or share the backend, controller authorization,
provider-grant resolution/effect journal, O1 receipt journal, or launch/readmit
registry; it does not enable the production O1 listener. Those integrations and
the complete P2 production-owner lifecycle remain open.

**Hosted development update (2026-12-16, run `49708538876`, commit `c520950`):**
The joined 3B settings/fallback appraisal passed. Provisional 2K source-report
linkage, module-loader pair, kernel-enabled image payload, QUIC-to-UKI linkage,
and packaging the runtime-tested QUIC module into Secure Boot UKIs all passed.
The complete signed-app StatusRead matrix passed. Native Windows host-boundary
passed 225 tests (5 ignored), SCM lifecycle passed all 6 cases, and the
Dashboard Named Pipe smoke passed. The strict SCM report records Windows
Server 2025 Datacenter build 26100, `failure=null`, `cleanup=passed`,
`qualification=none`; SHA-256 is
`21b362979d7258789c2bd174d2e16ffb0f7a588392055c432dce97e735f9e6cd`.

The sole failed workflow step was the bidirectional independent QUIC peer
exchange. Logs show handshake, stream, and initial datagram success; then the
kernel client closed after queueing `DGRAM-DONE`, before the Go server's
completion read. The local correction exchanges `SERVER-DONE` and
`DGRAM-DONE-ACK`, retries the datagram ack, ignores late duplicate ping/ack
packets, and returns `SERVER-ACK` over the reliable stream. Go peers build
locally, and the C kernel client compiles with `-Wall -Werror` against the
pinned UAPI and helper from this run. The QEMU rerun is pending. Keep the
2K evidence provisional and qualification `none`; the Windows result does not
close the full 2C provider matrix.

**A4/A6 coordination review (2026-12-16):** SDK candidate
`controller-migration/a44-contract` at `89695df` uses qualified `{mesh,id}`
principal/session references and provider grants in HTTP, RPC, and
effect-capable event contexts. Both controller route authorization and
provider grant are required. Pins `549db9b` and `cb78be1` remain evidence only;
the unpublished candidate has no backward-compatibility requirement. Ozmad
already defines `ResourceLease`, fencing tokens, and a durable lease
journal/coordinator. Before commit `25261ee`, the OS worker boundary did not
deliver the full SDK lease identity or epoch. Commit `25261ee` closes
the bounded worker-delivery slice: worker handshake v2 returns the qualified
SDK lease scope and distinct OS resource lease ID/epoch, readiness echoes the
exact tuple, and dispatch snapshot envelope v4 persists it. Higher generations
must advance the resource epoch within the live launch registry. Focused tests
and preflight pass. Epoch history is volatile across Supervisor restart;
durable adoption and hot-swap reservation/transfer remain open.

The A6 review retains six separate domains for component releases, device
updates, portable-app publishers, core generations, trial outcomes, and
controller capabilities. The `ml-dsa-65-v1` mapping and suite byte are
explicit; three OzmaOS domains have real cross-domain rejection vectors, while
controller-capability and six-domain cross-consumer vectors remain open.
Publisher trust does not transfer to controller capabilities. Enrollment,
membership, revocation, status, and peer-wire formats remain out of scope.

Hosted run `49712332470` on `a2603d5` passed the complete Core/QEMU job,
including the fixed independent QUIC peer handshake, joined 3B, provisional
2K linkage and payload slices, and admitted app workload evidence. The signed
app StatusRead matrix passed. Native Windows host-boundary passed 225 tests
(5 ignored), but SCM lifecycle again hit the 30-second Stop timeout at
`wait_before_restore_file_entry_read_grant`; the service remained Running
(PID 7204). Strict validation correctly rejected the partial report because
seven required later cases were not reached. The Windows Server 2025
Datacenter build 26100 report has SHA-256
`4736ad5571ec8eafec1b0da0700a424b61b31ed51ecd984fdd1dd36bb95030b5`,
cleanup=passed, failure non-null, and qualification=none. Keep 2C in progress;
the successful Core/QEMU result does not close the full Windows matrix.

Hosted run `49716217886` on `a37f5e1` passed Core local conformance and every
Core QEMU step except the independent QUIC peer exchange. The 3B and
provisional 2K report/module/image/QUIC-to-UKI slices passed. The peer logs
showed Go had completed its exchange while the kernel client returned
`Transport endpoint is not connected` before receiving the final stream reply.
The final client ACK now uses a newly opened bidirectional stream (the original
stream had already sent FIN); Go returns FIN on that stream and waits for the
client endpoint to close. Both peers compile against the run's pinned QUIC
helper/UAPI, and the exact candidate pair passed local QEMU four times. The
hosted rerun is pending; qualification remains none.

The same run's native Windows host suite passed 225 tests (5 ignored), while
SCM again timed out stopping the service at
`wait_before_restore_file_entry_read_grant` (PID 1652, service remained Running
for 30 seconds). The strict report is Windows Server 2025 Datacenter build
26100, SHA-256
`39a7cbfcef7d40edd67e70331c97670cd76ea96e9c43df2af55c560000b6a09c`, cleanup
passed, failure non-null, qualification none. The final-instance trace contains
idle pipe accept timeouts but no STOP/shutdown markers. Commit `8118ecd` adds
PID-tagged diagnostic events without changing lifecycle behavior; its hosted
verification is pending. Keep 2C in progress.

Hosted run `49720762724` on `b7bd6ea` passed all workflow jobs. Core/QEMU
passed joined 3B, provisional 2K source/report linkage and module-loader/image
payload, QUIC-to-UKI packaging, the revised bidirectional kernel/quic-go peer
exchange, and admitted app workload execution. All signed-app StatusRead cases
passed. Native Windows host-boundary passed 225 tests (5 ignored), SCM
lifecycle passed all 6 cases, and strict report validation passed on Windows
Server 2025 Datacenter build 26100. The SCM report SHA-256 is
`af6da102136aa3691446191745fcbd295741b9e943f8fbbe91b3a20939b02af2`;
`failure=null`, `cleanup=passed`, `qualification=none`. The intermittent Stop
timeout did not reproduce with PID-tagged diagnostics enabled. Keep the full 2C
provider/edition matrix open; these are development results, and the kernel/2K
artifacts remain provisional.

### Host active-workload admission cap (2026-12-17)

Candidate `fdcd888` adds a strict service-configured, host-owned
`max_active_workloads` limit (1–4096; library registries default to 64). Apps
cannot select this ceiling. Admission counts pending Starts and keeps a slot
occupied while a Stop is pending against a still-Running durable record. The
SCM fixture exercises full-cap `ResourceExhausted` with unchanged journal and
launch state, concurrent Starts with one admitted effect, a racing Stop that
does not free capacity before commit, and successful readmission after Stop.
Focused unit selectors verify pending Start/Stop accounting and reject
resubmission of an existing stopped workload ID.

Local evidence passed: `scripts/preflight.sh`, Windows GNU cargo test-target
compilation, the service-config bounds selector under Wine, both focused
workload-cap selectors under Wine, `cargo fmt --check`, `git diff --check`,
and validator Python compilation. One existing Wine launch lifecycle selector
failed during process setup with `Unavailable`; Wine launch execution is not
claimed. Native SCM hosted proof of the new cap fixture remains pending. Keep
2C `in_progress` and qualification `none`.

The cap regression now also reopens a durable journal with a reduced host
policy. It persists a desired-Running workload with a named empty Job Object,
then verifies startup recovery durably changes the observation to Lost and
clears the job name while preserving the desired-Running slot. A new Submit is
denied with `ResourceExhausted` and no state, receipt, or launch effect; an
authorized Stop releases the slot and allows a replacement reservation. The
focused Windows GNU test passed under Wine. This closes only the local policy
revalidation case; native SCM confirmation and the broader 2C matrix remain
open.

### Consolidated O1 / 2C CI checkpoint (2026-12-17)

The QEMU admitted-workload failure in run `49968268988` on
`4a741d614de9ddfa17e7e3569d65be5ea0ab1a79` was reproduced locally and traced to
fixture arithmetic and grants: the app consumed the full CPU budget, backend
limits exceeded the admitted 100m/1-PID claim, and the negative boot withheld
hard-admission configuration too early. The correction in `d5c6030` supplies
bounded backend and budget configuration to both boots, keeps workload routes
only in the positive catalog, and checks the aggregate budget/claim. Local
provisional QEMU passed positive Submit/Get/Stop and exclusive conflict/stop/
reclaim, plus negative Submit denial without a catalog grant. Report SHA-256
`c826e9cd549f1dd233615cd0a485d92c90a392543f06f301c42b00c86883211f`;
qualification remains none.

Run `49968692472` on 2C head
`8ef3f9f62d9ecfea5deeab449cf44978468f1f1d` passed Core/QEMU and Windows,
including 229 Windows tests (5 ignored) and SCM validation for 41 cases / 61
stages (`failure=null`, `cleanup=passed`, `qualification=none`; report SHA-256
`f961f2da97c0fa1d08cc13c6d8debb1632fba6c11c8dbcbbb825a87cbad2244b`). The
workflow was marked failed only because macOS SDK job `154021595154` was
cancelled for runner capacity. The earlier shared-ledger path failure on
`af1b581f28dc14bb4166d95b81b3218515299dc2` was corrected to
`core/ozmad/src/model/resource_graph_lease.rs`; follow-up `49965177625` on
`4aa3f6f94b1f49f8f13bd0ece04d666d7741a53c` passed.

The integrated working candidate is O1 branch `codex/o1-statusread-fixture`,
with local commits `d5c6030` and focused Windows capacity-reopen regression
`4855250`. `scripts/preflight.sh` passed before candidate publication. The
branch still requires hosted integrated verification. 2C remains in progress:
other editions, full provider/concurrency/retention matrix, physical power-loss
durability, and production qualification are open. O1 lifecycle effects and
joined P2 remain deny-by-default pending trusted membership/revocation,
serialized ownership across dispatch/workload/lease/backend/receipt/worker
authorities, backend adoption, and controller P2 lifecycle evidence. No release
or main merge is authorized by this checkpoint.
