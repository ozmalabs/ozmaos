# Native host adapter contract (development draft)

## Boundary

An SDK host adapter is the process-local bridge between an application and a
host-owned broker. The adapter transports typed SDK operations. The broker
authenticates the operating-system peer, binds that process to a current app
session, checks manifest and local policy, and performs the operation. An
application supplied app ID, owner, grant, path, or credential is never proof
of authority.

Transport availability does not imply that an SDK capability is available.
Each host must publish a capability inventory whose entries name the adapter,
backend, enforcement mode, persistence boundary, and evidence level. Required
capabilities fail launch when unavailable; optional capabilities are omitted
with an explicit reason. Unknown backend state must remain unknown.

## Host adapter invariants

1. **Identity:** derive process identity from OS provided peer credentials or
   an equivalent authenticated launch handle. Bind the app/session server side.
2. **Authority:** derive owner and grants from the broker session. Do not accept
   authority fields from SDK request JSON.
3. **Bounded transport:** reject malformed/duplicate-key JSON, unsupported
   operations, oversized frames, and work that exceeds one absolute deadline.
   Preserve typed denial, conflict, unavailable, and uncertain outcomes.
4. **Retry:** side effects carry stable request IDs. Exact retries return the
   original receipt; changed-body reuse conflicts. A lost response is not
   evidence that the operation failed.
5. **Capability truth:** report transport, provider, and enforcement separately.
   Best-effort process separation must not be advertised as hard isolation;
   credentials do not imply sandboxing; an observed limit is not an enforced
   limit.
6. **Lifecycle:** revoke session-bound handles when the process/session ends.
   Persistent providers document which crash boundary their receipts survive.

## Conformance sequence

Run the following against the same broker vectors on every host adapter:

1. Negotiate the same-major ABI and reject a newer unsupported minor.
2. Complete a health request and a successful settings read/write using a
   broker-created app session.
3. Deny a missing required grant and report an absent optional grant without
   inventing ephemeral success.
4. Preserve typed denial, conflict, not-found, unavailable, and uncertain
   statuses. Reject a mismatched response request ID and protocol version.
5. Bound frames and total open/read/write time by the configured deadline.
6. Commit once, discard the reply, then exact-retry and recover the original
   receipt; changed request content must not replay that receipt. The shared
   Windows pipe protocol fixture also verifies that object-key order preserves
   the request ID while changed settings content or operation changes it.
7. End the app session and prove session-bound handles are unusable.
8. For each platform backend, restart the host process and verify only the
   durability guarantee that backend explicitly claims.

Transport-only fixtures may cover steps 1, 4, and framing parts of 5. They do
not pass identity, grant, persistence, process containment, or backend steps.

## Current implementation inventory

| Host | Transport adapter | Present evidence | Not established |
|---|---|---|---|
| Linux | Unix socket C ABI provider | Native fake-broker C smoke, deadline and retry tests | Production peer/session authorization or non-Linux capability backends |
| macOS | Unix socket C ABI provider; Core broker peer-credential helper | Native CI C fake-broker smoke is configured; a focused kernel-credential test now checks PID/UID/GID collection using macOS `getpeereid` and `LOCAL_PEERPID`, but no hosted result is retained | Full Core listener execution, app-session authorization, native settings/keychain, process, network, or device provider qualification |
| Windows | Named Pipe C ABI provider | Hosted run `48681172159` passed the development broker smoke and report validator. Report artifact SHA-256 `c9d6e4401dc522ec8c177a356d2393bd7c4c7ebe119162ac9cfc65172b08e545` covers child PID/SID binding, host-side capability negotiation, settings lost-reply retry/reopen, bounded logs, typed denial, post-exit reconnect denial from a distinct process, and server-owned read-only `workload_get`. Evidence is `native-host-tested`, not `host-qualified`. | Production app-session authority; `host-qualified` Windows 11 settings persistence; workload mutation, process-tree containment, storage beyond the private settings fixture, broker-restart/power-loss recovery, compact transport, network, and device providers |

The Windows development broker's `workload_get` increment is scoped to the
existing C ABI operation 3 and `org.ozma.workload.get` capability. It recognizes
only the broker-owned ID `dashboard-self`, maps it to the exact child process
handle it launched, and reports `running` only while that handle is live. The
response carries the launched executable digest and the SDK workload snapshot
shape. It accepts no PID, executable path, command, caller-selected ID, submit,
or stop request. Its enforcement is `observed_only`; it does not establish
process-tree ownership or resource containment. A separate child-exit case
waits until the launched process handle is signaled, then confirms a distinct
same-user process cannot reconnect through that session-bound pipe and receives
`unavailable` with no payload. Hosted run `48681172159` passed these cases;
they remain development evidence and do not qualify a production broker or
process/storage adapter.

The C ABI providers are client transports. They do not implement storage,
process, network, or device backends. Core workload/storage code remains
Linux-oriented; capability discovery must keep unsupported host operations
unavailable until a host-specific backend passes the relevant sequence.

## Evidence labels

- `model-tested`: shared contract/vector behavior without native OS effects.
- `native-host-tested`: executed on the named OS against a local broker fixture.
- `host-qualified`: app identity, policy, backend semantics, and declared crash
  boundary have independent evidence for a named OS release and backend.

Cross-compilation is not native execution. A local fake broker is not an
authenticated production broker. Passing transport tests cannot qualify a
storage, process, network, or device capability.
