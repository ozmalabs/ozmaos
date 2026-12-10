# Process, workload, and runtime management

## Why this is a separate contract

The mesh schedules **workloads**, while operating systems supervise processes,
services, containers, VMs, and device actions differently. A stable OzmaOS
process contract must preserve intent and observable semantics while adapters
map that contract onto the local OS/runtime. It must not pretend that every OS
can enforce identical isolation, resource limits, restart guarantees, or
privilege separation.

Relevant precedents have distinct scopes:

- OCI Runtime Specification defines a portable container lifecycle and state
  model (create/start/kill/delete); it is not a general native-process or
  distributed scheduler API.
- Kubernetes CRI separates node orchestration from interchangeable container
  runtimes; it is useful as a plugin-boundary precedent, but OzmaOS should not
  require Kubernetes or inherit its cluster-specific object model.
- systemd, launchd, Windows Service Control Manager, and other native service
  managers provide host-specific activation, recovery, shutdown, identity and
  status mechanisms. Their details should remain in OS adapters.
- Windows Job Objects and Linux cgroups show why process-tree ownership and
  resource control need explicit backend capability reporting; process IDs and
  parent-child relationships alone are not reliable workload boundaries.

On OzmaOS hosts the Supervisor is `ozmad`, the native service manager under a
minimal `ozma-init` PID 1; there is no systemd and no service-manager adapter
([ozmad](ozmad.md)). The adapters below apply to Ozma on other operating
systems.

On capable OzmaOS Core hosts, the active Core image is immutable and workload
artifacts/lifecycles are separate. No workload lifecycle operation may write
into the active Core image. Core update and boot-generation transitions are
owned by `ozma-init` and `ozmad`, not by an ordinary workload runtime. Constrained appliance
profiles may run only `ozmad` ([embedded profile](ozmad.md#embedded-profile-ozmad-only)).

## Terminology and object model

- **Workload**: user/developer intent, artifact identity, configuration,
  requirements, security and lifecycle policy. It can have multiple runtime
  instances over time.
- **Instance**: one concrete execution attempt, with immutable instance ID,
  generation, host node, backend, lease, timestamps, and terminal result.
- **Task/process**: an OS execution entity owned by an instance; may include
  multiple processes/threads or be absent for VM/device-native backends.
- **Runtime**: a backend adapter such as native process, OCI container,
  microVM/VM, WASM, OS service, or a typed device-action provider.
- **Supervisor**: local component that persists desired state, starts/stops and
  monitors instances, reconciles after restart, and enforces the local lease.
- **Lease**: scoped authorization and reservation. It is not the same thing as
  desired running state, an OS process handle, or a durable workload record.

Stable IDs are not PIDs, service names, container IDs, or VM IDs. Backend
handles are scoped and persisted only as opaque implementation references.

## Backend-neutral lifecycle

Define an explicit state machine. A starting proposal:

```text
Declared → Admitted → Preparing → ReadyToStart → Starting → Running
                                          ↘              ↘
                                      FailedSetup      Degraded
Running → StopRequested → Stopping → Stopped → Cleaning → Completed
   │                          │          │
   ├→ Failed                  ├→ TimedOut
   ├→ LeaseExpired            └→ KillEscalated
   ├→ Revoked
   └→ Lost (backend/host state cannot be established)
```

The contract should standardize meanings, not force a particular internal
transition sequence. Every observed transition carries instance generation,
timestamp, reason, backend evidence, and whether it is desired, observed, or
confirmed. `Unknown`/`Lost` is distinct from `Stopped`: lack of heartbeat does
not prove termination.

Lifecycle operations:

- `validate`: check artifact, configuration, policy and backend capability
  before reserving or mutating host state; return missing/unsupported features.
- `admit`: local resource admission and lease acquisition; idempotent by
  request ID; no process starts yet.
- `prepare`: stage immutable config/artifact, secrets by handle, storage and
  network grants, isolation boundary and resource controls. Roll back partial
  preparation on failure.
- `start`: launch one instance generation and return accepted/pending, not
  falsely `Running`. Readiness is a separate observable transition.
- `inspect` / `watch`: return a versioned snapshot and resumable event stream;
  report gaps and require resync after event retention is exceeded.
- `stop`: graceful request with deadline and reason; wait for confirmed exit,
  then apply declared escalation (signal/force-stop) within policy.
- `restart`: explicit new generation with retry policy, rate limits and
  backoff; preserve or recreate storage/network grants per workload policy.
- `delete` / `cleanup`: release ephemeral resources and remove backend objects;
  do not imply deletion of persistent volume data or workload definition.
- `suspend` / `resume`: optional capabilities only; checkpoint semantics and
  resource release behavior are backend-specific and must be reported.
- `exec` / attach: not part of baseline SDK. If later added, it is separately
  authorized, audited, scoped and disabled by default; no generic remote shell.

Commands are idempotent or use idempotency keys. Results distinguish operation
accepted, operation completed, and final observed state. Concurrent conflicting
operations use instance-generation compare-and-set or typed conflict errors.
Where an operation implements the SDK's draft
[generation-management contract](https://github.com/ozmalabs/ozma-sdk/blob/main/spec/contracts/generation-management-draft-1.json),
pin the exact SDK commit and contract digest in the implementation evidence and
preserve its receipt rules: mutation IDs are scoped to the authenticated caller
and binding; identical retries return the recorded disposition before checking
the current generation; conflicting reuse fails; a new mutation requires the
current expected generation. After a lost reply, inspect the original mutation
ID (or replay the identical operation where permitted). Missing receipt history
is `uncertain`, not proof of `not-found`. A `prepared` receipt is not authority
to run a second owner, and `release` is not evidence that outstanding I/O has
settled. Do not report cutover or safe reassignment until workload state and the
backend fence/drain conditions are independently established. This service
contract remains draft; provider conformance and backend qualification are
separate gates.

## Workload specification

The versioned workload declaration includes:

- immutable artifact/image digest, signature/provenance requirements, platform
  and architecture constraints, entrypoint/args as structured values (never a
  shell command string), working directory and explicit environment/secret
  references;
- user/group identity, privilege/capability set, filesystem mounts, storage
  contract, network endpoints/policy, device grants and IPC surfaces;
- CPU, memory, process/thread count, GPU/accelerator, storage/I/O, network,
  power and thermal requests/limits, including which are hard, soft, or merely
  observed on each backend;
- startup/readiness/liveness/shutdown contracts and timeouts; health probes must
  be bounded and must not execute arbitrary shell commands supplied by a
  remote controller;
- restart policy (`never`, bounded on-failure, or supervisor-managed desired
  state), retry window/budget, backoff, jitter, and crash-loop behavior;
- desired replicas/instances, placement constraints, disruption and
  preemption class, update strategy, rollout/rollback policy and compatibility;
- lease requirements, offline behavior, expiry action, and whether persistent
  data remains available after process stop;
- logs/metrics/traces policy, retention/size caps, redaction classification,
  and diagnostic disclosure permissions;
- owner/tenant, consent boundary for interactive sessions, data classification,
  and audit requirements.

No field silently defaults to a weaker security or persistence mode. Defaults
are versioned, locally inspectable, and included in the resolved instance
configuration digest.

## Readiness, health, and failure reporting

Keep separate conditions for `accepted`, `prepared`, `started`, `ready`,
`healthy`, `degraded`, `stopping`, and `terminated`. A backend reporting a PID
or service-manager “active” state does not prove application readiness.

Each condition includes status (`true`, `false`, `unknown`), reason, bounded
message, transition time, observation time and source. Report exit code or
signal, backend/runtime error, OOM/resource-limit event, lease/revocation reason,
restart count, last successful readiness, and whether termination is confirmed.
Do not put secrets, full environment, command credentials, or unbounded logs in
status events.

Health probes have timeouts, interval, failure threshold, concurrency limits,
and an explicit effect (diagnostic only, restart, remove from service, or
failover). A failed probe is not automatically authorization to kill an
interactive session or safety-critical operation.

## Process-tree ownership and enforcement

Every instance must have a backend-owned boundary that can enumerate and stop
all work it started, including descendants. PID files and process-name matching
alone are insufficient. Backend capability reports state whether it can:

- contain descendants and prevent/observe escape or breakaway;
- enforce CPU, memory, process count, I/O, network and wall-clock budgets;
- account usage per instance and detect OOM/resource exhaustion;
- apply UID/token, namespaces/sandbox, filesystem, syscall, MAC and network
  isolation;
- guarantee cleanup after supervisor crash/reboot and recover the owned set.

Each capability has enforcement strength (`hard`, `best_effort`, `observe_only`,
`unsupported`), scope, units, caveats and evidence. Admission rejects a request
whose mandatory security or resource constraints exceed backend capabilities.
It must not silently downgrade a hard limit to a measurement.

The Linux development adapter in `core/ozmad/src/linux_resource_observer.rs`
can read a finite CPU, memory, and process ceiling from an explicitly selected
cgroup v2 workload root. It reports `hard` only when that controller is
available, enabled for the subtree, and the corresponding root limit is
finite. A root-owned, mode `0600` JSON budget may set `cpu_quota_us`,
`cpu_period_us`, `memory_max_bytes`, and `pids_max`; the adapter verifies the
cgroup v2 filesystem, private root and controller delegation, applies the
values, then requires matching readback before reporting capacity. Any invalid
config, partial write, unavailable controller, or readback mismatch returns
unknown capacity and unsupported enforcement for all dimensions. A partial
write may already have changed one cgroup limit, so operators must inspect or
reapply the complete budget before enabling admission. These configured limits
are a local policy ceiling; they do not measure hardware headroom. The
default development image has no budget configured, so its listener remains
deny-only. When the strict native-backend and root-owned budget configs both
validate, the Supervisor conditionally wires this observer into the admitted
workload handler.

On Unix-like systems adapters may use service managers, process groups,
cgroups, sandboxing and OS security modules. Windows adapters may use SCM,
Job Objects, tokens and AppContainer where applicable. macOS adapters may use
launchd and available sandbox/resource mechanisms. Embedded RTOS/device-native
adapters may expose only a bounded typed action interface. These are examples,
not cross-platform promises.

## Restart, shutdown, and reconciliation

- The supervisor durably stores desired workload generation, accepted lease,
  backend handle, resolved config digest, scoped operation receipt and last
  known state before/around external side effects using a recoverable operation
  journal. The receipt and effect must have a documented recovery relationship;
  a local journal entry alone does not prove what an external backend applied.
- On restart, enumerate/reconcile backend-owned instances before starting more.
  Avoid duplicate launch when a previous start succeeded but its response was
  lost. If identity cannot be proven, mark `Lost` and require policy-controlled
  recovery rather than matching by process name.
- Recover unresolved generation mutations by inspecting/replaying their original
  scoped request IDs. Preserve `uncertain` when the backend cannot establish
  receipt coverage or effect state; do not invent a new request ID, assume a
  missing receipt means no effect, or start a replacement owner while exclusive
  ownership is unresolved.
- Restart budgets prevent crash loops. Backoff is bounded with jitter; stable
  readiness resets retry accounting according to explicit policy. Distinguish
  application failure, host reboot, runtime failure, lease expiry, policy
  revocation, and operator stop.
- Shutdown is ordered and deadline-bounded: stop accepting new work, renew or
  relinquish leases per policy, notify workloads, drain, stop, confirm exit,
  release ephemeral resources, persist terminal status, then stop the agent.
  Safety-critical work and interactive users require explicit shutdown policy.
- A host reboot may stop native processes, preserve a container/VM definition,
  or resume a platform-specific service. Desired restart-on-boot is opt-in and
  is revalidated against current policy, lease, image trust, and local admission.
- Orphan cleanup is scoped to Ozma-owned backend objects with verifiable
  ownership metadata. Never kill unrelated processes or delete unknown storage.

## Updates and configuration changes

Configuration and artifacts are immutable per instance generation. Changes
create a new desired generation and use a declared strategy: stop/start,
rolling replacement, canary, blue/green, in-place reload, or unsupported. The
backend reports which strategies it actually supports. Update gates include
signature/provenance, API compatibility, storage migration, lease validity,
health, disruption budgets, and rollback capacity. Rollback restores the prior
known-good artifact/config, but persistent data rollback requires an explicit
compatible snapshot/backup contract.

## Cross-OS implementation contract

The SDK speaks to a stable local/remote workload broker API. It does not expose
SCM, launchd, systemd, cgroups, Job Objects, OCI RPC, or VM monitor calls
directly. Broker API operations include validate, submit, get, watch, stop,
restart, release, and optional suspend/resume; authorization and lease metadata
are explicit. Transport may be local IPC or authenticated mesh RPC while
preserving request IDs, identity, cancellation, timeouts, event sequence and
typed errors.

Backend registration is versioned and capability-negotiated. A backend declares
supported workload kinds, lifecycle features, isolation and enforcement
strength, persistence semantics, resource metrics, and limitations. The
conformance suite tests common semantics and labels backend-specific tests;
passing the common suite does not imply equal isolation strength.

## SDK process API

Native apps should receive a least-privilege API for their own workload and
authorized child components:

- submit/validate workload intent and get a stable instance handle;
- inspect current generation and conditions, await readiness, and subscribe to
  lifecycle events with cancellation/resume;
- request graceful stop or declared restart; release allocations;
- retrieve bounded structured logs/diagnostics under policy;
- discover own granted storage/device/network capabilities and their expiry;
- receive lease expiry, revocation, resource-pressure, shutdown and update
  notices.

Baseline apps do not receive arbitrary process enumeration, host PIDs for other
tenants, raw backend handles, privileged exec/attach, or authority to extend a
lease beyond policy. Errors distinguish unsupported backend feature, denied,
invalid intent, resource exhausted, lease expired/revoked, conflict/stale
generation, backend unavailable, timeout, and uncertain/lost state.

## Delivery and tests

1. Implement pure lifecycle state machine and typed schema with deterministic
   fake clock, fake process tree, and fault-injected backend.
2. Test start-response loss, duplicate commands, concurrent stop/start,
   supervisor crash at every transition, orphan detection, PID reuse, event gap,
   crash loop, bounded shutdown, lease expiry, and stale generation fencing.
3. Add Linux native-process backend in an unprivileged disposable environment;
   separately test delegated cgroup/sandbox limits and honest fallback reports.
4. Add OCI backend and conformance tests without making OCI mandatory for all
   images.
5. Add Windows/macOS adapter prototypes using native facilities; explicitly
   mark unsupported limits and test shutdown/recovery semantics on each OS.
6. Add VM/device-native adapters only against the same workload lifecycle
   contract, with backend-specific qualification for suspend, migration and
   device safety.
7. Exercise cross-OS SDK conformance fixtures and wire-contract compatibility
   in CI; never infer one OS's guarantees from another OS's successful tests.

## Current local broker slice

`ozmad` has typed owner-scoped Submit/Get/Stop handlers over
`LocalWorkloadStore`. Submit derives owner and policy requirements from the
authenticated context, adds immutable artifact-verification and process-tree
floors, and persists desired state with a bounded receipt. Exact retries replay
the prior outcome; changed reuse conflicts; CAS conflicts are receipted. Stop
commits desired state with replay and CAS. The admitted handler joins durable
admission and workload journals. When given a backend, it reconciles only the
mutated workload after the durable mutation and reports execution state. It
releases capacity only after the exact stopped desired revision is durably
observed; backend errors keep the reservation held.

The runtime defaults all app workload operations to deny. The Supervisor only
constructs the admitted handler when a strict root-owned native backend config
and resource-budget config both validate. `CgroupV2ResourceObserver` applies a
bounded root-owned policy ceiling to the workload cgroup and reports capacity
only after controller validation and readback; the ceiling is not measured
host headroom. The development image has no such config, so its listener stays
deny-only. Positive and missing-config negative signed-app Submit/Get/Stop
smokes pass in provisional QEMU.

A separate development-only `QemuVmWorkloadBackend` implements the same lifecycle trait through `QemuGuestManager`. A strict root-owned `/etc/ozma/qemu-vm-backend.json` can select it in `qemu-smoke` development builds for startup reconciliation of system-owned workload records. Its local registry pins QEMU, kernel, initramfs, command line, and guest resource settings by digest; recovery uncertainty maps to `Lost`, and only trusted-artifact verification is declared. Native and QEMU backend configs cannot both be enabled. The QEMU selection does not enable app admission: the Supervisor continues to require the native cgroup-backed backend and its resource budget before constructing the admitted app handler. A local QEMU TCG smoke ran the actual standalone `ozmad` Supervisor three times: it started a system-owned VM, survived a Supervisor SIGKILL and was adopted by the next Supervisor process with the same QEMU PID, then the next Supervisor reconciled a durable Stopped request. Report `/tmp/ozmaos-supervisor-vm-live-2026-12-10/report.json` (SHA-256 `eb0618b2cd27ba2da5c9a4a1869014ec5e064be22441a462e40ed2864d2631cd`). This is standalone process evidence, not PID 1 image evidence. The adapter claims no guest isolation, CPU or memory enforcement, guest capability discovery, or device leasing.

The QEMU config uses format 1 with `enabled` and a nonempty `artifacts` list. Each artifact supplies absolute `qemu`, `kernel`, and `initramfs` paths, `kernel_cmdline`, `memory_mib`, and `vcpus`. Inputs must be locally owned immutable files; the Supervisor computes their bundle digests. The private state journal and guest state live under `/var/lib/ozma/qemu-vm-workloads`. This configuration is a development integration path, not a production hypervisor or VM admission policy.
When wired, the broker socket is mode `0666` inside an owned mode `0711`
directory: apps can traverse the known socket path without listing or
modifying runtime entries. After accept, the listener checks `SO_PEERCRED` and
preflights the durable PID/UID/process-lifetime binding before reading request
bytes. It rechecks the binding and operation grant after parsing. Unknown peers
are closed before they can occupy the serial request path. This is bounded
development transport; it does not
provide filesystem, network, syscall, or device isolation.

## Reference sources

- [OCI Runtime Specification: runtime and lifecycle](https://specs.opencontainers.org/runtime-spec/runtime/)
- [Kubernetes Container Runtime Interface](https://kubernetes.io/docs/concepts/containers/cri/)
- [Apple: Creating Launch Daemons and Agents](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)
- [Microsoft: Service Control Manager](https://learn.microsoft.com/en-us/windows/win32/services/service-control-manager)
- [Microsoft: Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
