# Windows restricted workload startup: 0xC0000142 guidance

## Symptom

A native Windows host service creates a workload with
`CreateProcessAsUserW` under a restricted primary token. The service, pipe,
settings, OzmaFS, and most boundary checks pass, but the workload exits
immediately:

- production workload: `0xC0000022` (`STATUS_ACCESS_DENIED`);
- combined `BUILTIN\Users + NT AUTHORITY\RESTRICTED + private service SID`
  candidate: `0xC0000142` (`STATUS_DLL_INIT_FAILED`);
- even a custom-entry, no-CRT fixture importing only `ntdll.dll` still exits
  `0xC0000142`.

The service remains running; `workload_get` reports `Stopped / ProcessExited`.
File, KnownDll, launch-image, window-station/desktop, pipe, state, and SCM
AccessChecks pass under the candidate. The failure is before the entry point.

## Strongest hypothesis: console ownership

A confined child can **inherit** a console, but under a restricted token it
cannot **create** one during early loader/console initialization. A Windows
service in session 0 normally owns no console. A console-subsystem child created
with `CreateProcessAsUserW` and a restricted token therefore has no console to
inherit, tries to allocate one, and fails with `0xC0000142` before user code.

This mechanism is reported independently in several Windows sandbox projects:

- [Astral-Dream: the creator must own a console](https://github.com/Astral-Dream/dsh-windows-sandbox-0xC0000142-workaround/issues/1):
  `CreateRestrictedToken` + `CreateProcessAsUserW`; a console-subsystem creator
  works, a GUI-subsystem creator without a console fails; `AllocConsole()`
  before the spawn flips the result to success; `CREATE_NO_WINDOW` and
  `CREATE_NEW_CONSOLE` are hard death conditions.
- [OpenAI Codex session-0 sandbox issue](https://github.com/openai/codex/issues/46412):
  session 0 / window-station and desktop attachment failures produce the same
  `0xC0000142`; `USER32`-importing children are the visible discriminator.
- [FinSafe restricted-token self-confine issue](https://github.com/finogeeks/finsafe/issues/17):
  `CreateProcessAsUserW` plus a restricted token failed at DLL init; a
  Live ConPTY / console-owning spawn path fixed it.
- [DeepSeek harness discussion](https://github.com/deepseek-ai/deepseek-harness/discussions/7292):
  the same token works when the child gets a console; the failing paths are
  those where no process in the chain owns one.

The key invariant: **some process in the creation chain must own a console and
the restricted child must inherit it.** Creating a new console or a detached
process under the restricted token is not equivalent.

## Decisive test, in order

Do these before more ACL/token/loader probes.

1. **Console ownership test.** In the service, before `CreateProcessAsUserW`:
   - call `GetConsoleWindow()` or `GetConsoleProcessList()` to detect whether
     the service owns a console;
   - if not, call `AllocConsole()` and hide the window
     (`ShowWindow(GetConsoleWindow(), SW_HIDE)`), or run the spawn through a
     small console-subsystem helper process;
   - keep `CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT`; do not add
     `CREATE_NO_WINDOW`, `DETACHED_PROCESS`, or `CREATE_NEW_CONSOLE`;
   - retry the production workload and the combined candidate.

   Expected if the hypothesis is right: the production workload reaches
   `Running`; the no-CRT fixture starts; the existing boundary checks still
   deny pipe/SCM/state access. This is the cheapest decisive experiment.

2. **GUI-subsystem control.** Build a GUI-subsystem workload fixture that does
   not need a console. If it starts while the console-subsystem fixture does
   not, console ownership is confirmed. If both fail, the loader dependency is
   broader and loader snaps are justified.

3. **Console-owning host or ConPTY.** If `AllocConsole` in the service is
   undesirable, use a dedicated console-owning launcher process or
   `CreatePseudoConsole`/ConPTY and pass its handles to the restricted child.
   ConPTY is the robust long-term path for headless workloads that need stdio.

4. **Creation API comparison.** Compare `CreateProcessWithTokenW` (requires
   `SeImpersonatePrivilege`, which the service trace already shows) with
   `CreateProcessAsUserW` under the same console-owning conditions. This
   isolates API-specific console handling from token policy.

5. **Window station/desktop check.** The code already uses the actual
   `GetProcessWindowStation`/`GetThreadDesktop` names rather than a hardcoded
   `WinSta0`. Keep that. Session 0 uses `Service-0x0-<luid>$`, and its desktops
   may not be attachable from a different session. If the console test passes,
   do not chase window-station ACLs further.

6. **Loader snaps only if 1–5 fail.** Enable image-specific loader snaps for the
   exact child and capture the first failing initializer. Restore the IFEO value
   afterward. This is the fallback, not the first step.

## Secondary hypotheses

- **Window-station/desktop mismatch:** real, but the current code binds the
  inherited station/desktop and passes the measured AccessChecks. The Codex
  issue shows this is a separate class; use the actual station name and do not
  hardcode `WinSta0`.
- **Token default DACL / restricted SIDs:** possible, but the child is created
  and fails at DLL init, not process creation. Fixing the console first avoids
  chasing ACLs that may not matter.
- **Loader dependency (registry, CSRSS, KnownDlls):** the no-CRT ntdll-only
  fixture still failing is suspicious, but a console-subsystem image still runs
  console initialization even with only ntdll imports. The GUI-subsystem
  control separates these.

## Recommendation

Run the console-ownership test first and record the exact result in the failure
log. If it works, make console ownership an explicit 2C requirement and add a
test that proves the service has a console or a ConPTY before spawning. Do not
change production token policy or add more restricting SIDs until that test is
done.

If the console test does not work, the GUI-subsystem control tells you whether
to proceed to loader snaps or to revisit the token/station design.
