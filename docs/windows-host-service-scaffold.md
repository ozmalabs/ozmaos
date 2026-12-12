# Windows host service boundary scaffold

The [Windows acceptance plan](portable-core-delivery.md#windows-acceptance)
separates the Dashboard exercise from service qualification and specifies
workload concurrency, retention and recovery tests for the process manager.

## Requirement and scope

`platform/windows-host` is a Windows-target-only identity boundary for a
connected Named Pipe handle. It obtains the client PID from the pipe, reads the
client user SID while impersonating that pipe peer, reverts to the service
token before continuing, and captures process creation time and the OS-reported
image path. It also compares the process token SID with the impersonated pipe
token SID and rechecks that the pipe PID and process handle are still live.

`VerifiedCatalogSessionAuthority` is the only route from those OS facts to an
`AppSessionContext`, capabilities, and operation grants. The authority must
correlate PID plus process creation time with a trusted launch record and
verify the app catalog and policy. `UnavailableCatalogSessionAuthority`
rejects every request; the crate has no positive default, synthetic catalog,
production catalog lifecycle, app launcher, or settings backend. An opt-in
signed-catalog verifier exists for development. It provides a one-shot local
named-pipe create/connect/authorize
primitive using the service-selected security descriptor.

The peer token query is scoped so `RevertToSelf` runs before authority dispatch.
If reversion fails, the service process aborts because returning to caller code
under the peer's impersonation would be unsafe.

Windows requires the server to consume client I/O before
`ImpersonateNamedPipeClient` can establish the peer context. The accept path
therefore reads exactly the first byte of the big-endian length prefix before
impersonation. The 64 KiB frame bound requires this byte to be zero. The server
retains it, then reads the remaining prefix and body only after PID, process
token, impersonation token, and catalog/session authorization checks pass. This
one-byte framing step is not an authorization step and does not replace any
peer or trusted-launch-record checks.

An authorized connection also exposes a bounded one-frame codec and dispatch
callback. It checks the 4-byte big-endian length prefix, protocol version,
request ID digest, duplicate JSON keys, known operation mapping, and the
operation grant before invoking the callback. It serializes the matching
response envelope and preserves the original request ID for retries. The
one-shot exchange reads the prefix and body only after authorization, bounds
the frame to 64 KiB, and uses overlapped reads and writes under one
caller-supplied deadline. Response serialization is also capped at 64 KiB.
Timed-out operations are canceled and drained before their buffers are
released. The accept helper uses a 30-second default deadline and has an
explicit timeout variant. The in-process authority and dispatch callback are
synchronous and cannot be preempted; both are checked against the same deadline
after they return. The exchange does not write a response after expiry. The
crate does not yet connect this callback to Core's broker runtime.

`serve_authorized_listener_until` adds a bounded sequential listener scaffold:
it polls for local clients in short overlapped accept windows, reuses the same
authority, serves one request per authorized connection, and closes that
connection before accepting the next. A caller-supplied shutdown callback is
checked between polls and the outer deadline bounds the loop. Connection-level
denials and timeouts are discarded so they cannot stop later clients; creation,
configuration, and framing remain explicit failures. It is not a persistent
service loop or native provider qualification.

`serve_core_runtime_listener_until` now composes this listener with a
`CanonicalRuntimeBridge` directly. Every request passes the authorized session,
original request ID, operation, payload, and absolute deadline through context
construction and dispatch. The bridge dispatch helper is shared with the
one-connection host path and has a focused context/request forwarding test. This
provides a bounded serving entry point for `CoreServicesRuntimeBridge`; it does
not install or supervise a Windows Service Control Manager service, define
restart recovery, or qualify durable OzmaFS storage.

`CoreServicesRuntimeBridge::open_sqlite_with_native_workloads` now opens the
settings database and workload journal as separate service-owned stores,
attaches `WindowsWorkloadProcessManager`, and rejects a registry without a
validated `TrustedLaunchRoot`. It also rejects identical database paths. A
focused Windows host test covers valid composition and both configuration
denials. This connects the durable workload manager to the live Core bridge;
the signed session authority and pipe security policy remain explicit caller
inputs. Restart recovery, native service installation, and full provider
composition are still open.

`CanonicalRuntimeBridge` is the explicit Core integration seam. A host adapter
binds its associated types to Core's `RuntimeContext` and `BrokerRequest`,
constructs the canonical request from the authorized session, original request
ID, operation, payload, and deadline, then dispatches it. The
`SettingsAwareRuntimeBridge` composes this seam with private settings: settings
operations are dispatched using the authorized session and injected backend;
all other operations are constructed and dispatched through the supplied Core
adapter. `open_sqlite` supplies the SQLite provider for this composition. The
`UnavailableCanonicalRuntimeBridge` still denies all non-settings requests,
and no Core-specific concrete adapter is installed by default.

The first target-neutral bridge prerequisite is now shared in
`ozmaos-broker-contracts`: Core's `broker` module re-exports its
`Operation`, `BrokerRequest`, `StrictJson`, `BrokerFault`, peer credentials,
and handler/authorizer traits without changing their existing Core paths. The
Windows host depends on the same crate. `PipeRequestFrame::canonical_request`
maps the Windows ABI operation number to the shared enum and checks the
authorized session's operation grant and settings capability before returning
the request. Operations 35–37 now map to the shared entry lookup/feed/snapshot
operations and also require `org.ozma.fs.read`. Their payloads, including the
owner-bound feed cursor, pass unchanged to the supplied Core adapter. A live
Named Pipe fixture exercises this authorized forwarding with a fake Core
bridge. This shares the request contract; it does not install a concrete
Windows `ozmad` runtime handler.

The optional target-neutral Core services composition now also exposes a
typed WorkloadGet route. `CoreServicesRuntimeBridge` leaves it unavailable by
default and accepts an explicit host provider factory. The pipe boundary keeps
the captured PID, process creation time, token SID, and image path private in
the authorized session after the injected authority accepts that peer; the
development self-observation provider reopens and checks those facts before
returning its bounded `dashboard-self` observation. WorkloadGet requests
cannot select a PID, executable path, or command, and the route requires the
`org.ozma.workload.get` capability and operation grant. This is a development
fixture, not a production process manager or workload store. A public
constructor creates an unbound session candidate for external authority
implementations; process observation fails closed until the pipe attaches its
validated peer binding.

The remaining composition is blocked by the platform-specific Core runtime.
`broker_runtime::RuntimeContext::App` can carry the same target-neutral
`AppSessionContext`, but the `ozmad` library still unconditionally builds
Unix-only transport, session-registry, storage, launcher, and runtime modules.
The reproducible check `cargo check -p ozmad --target
x86_64-pc-windows-gnu --lib` fails with 426 errors, starting with
`std::os::unix`/`std::os::fd` imports in `admission.rs`, `app_session.rs`,
`broker.rs`, `broker_listener.rs`, and `broker_runtime.rs`, followed by Unix
`libc` APIs such as `flock` and `prctl`. In addition, `BrokerServices` stores a
concrete Linux `PrivateSettingsStore`; its settings route has no injectable
provider trait implemented by the Windows SQLite backend.

There is also an authority-context mismatch: `AuthorizedWindowsSession` carries
capability and operation grants, while Core's `RuntimeContext::App` carries
only `AppSessionContext`. Core's normal `RequestAuthorizer` derives that
context from the Unix `SessionAuthority` and peer credentials. A Windows
adapter that drops those grants or fabricates a Core context would bypass the
authority boundary. The shared bridge context must preserve the authorized
grants and provide a typed conversion path used by the settings handler.

Executable next step: factor settings storage behind a Core provider trait and
add a small target-neutral settings route that accepts a shared authorized
context containing `AppSessionContext` plus validated host grants. Then adapt
Windows SQLite to that provider interface and run a signed Windows pipe
settings roundtrip through the Core handler. Keep the Linux Unix
listener/session-registry modules behind Linux cfgs. This avoids treating the
current host-local JSON dispatcher as proof of Core integration.

The private-settings dispatch seam accepts an `AuthorizedWindowsSession`, the
settings operation number, the verified request ID, payload, and an injected
`PrivateSettingsBackend`. It derives app ID, namespace, app-instance ID, value
and total limits, and continuity authorization from the session's trusted
settings scope. It requires both the `org.ozma.app.settings.private`
capability and the operation grant. Get/put payload structs reject unknown
fields, including caller-supplied app, namespace, owner, or instance scope.
Put values are size checked before receipt lookup or mutation. Values returned
by get are checked against the session's value bound before serialization. Put
checks the receipt ledger before mutation and only returns an exact receipt for
the same app instance when trusted continuity policy permits it. The backend
trait defines get, put, and receipt lookup with typed errors. The SQLite
development provider implements atomic revision and receipt transactions,
scope isolation, replay checks and fail-closed schema/integrity validation.
Eighteen Windows-target tests passed under Wine, including bridge composition,
database reopen, lost-reply replay and cross-instance denial. These results do
not qualify native Windows behavior or power-loss durability. The configured
database path remains trusted service input. The SQLite constructor
now performs a fail-closed Windows path preflight: it requires an absolute path,
rejects reparse points in existing ancestors, the database, and WAL/SHM
sidecars, accepts only trusted owners (service identity, SYSTEM,
Administrators, or TrustedInstaller), and rejects write-capable DACL entries
for untrusted principals. On existing directory ancestors, an untrusted ACE
whose only write-capable right is `FILE_ADD_SUBDIRECTORY` is allowed: it can
create a new child directory but cannot add database files or delete and
replace an existing path component. `FILE_ADD_FILE`, `FILE_DELETE_CHILD`,
`DELETE`, attribute/EA writes, ACL/owner changes, generic write rights, and
file `FILE_APPEND_DATA` remain denied. The validator checks the object type
when interpreting mask `0x4`, since that bit means `FILE_ADD_SUBDIRECTORY` on
a directory and `FILE_APPEND_DATA` on a file. It checks the database again
after SQLite opens it to detect unsafe inherited ACLs. The checks use
path-based Win32 metadata and
security queries before SQLite reopens the name; they do not prevent a
concurrent path replacement between validation and SQLite open. Race-free
handle-relative opening still requires a compatible SQLite VFS or an external
service-owned directory/handle lifecycle.

The GNU Windows-target test executable passed 18/18 under Wine. Safe-path,
owner-policy, and untrusted-write-DACL checks executed. Wine did not materialize
the three requested symbolic-link cases as reparse entries, so those test
bodies reported a skip; hosted native Windows CI must exercise the database,
ancestor, and WAL-sidecar reparse assertions. This remains development-only
evidence, not provider qualification or power-loss evidence. Deterministic
fake-backend tests also cover scope derivation, grant denial, bounds, lost-reply
replay, payload scope rejection and cross-instance continuity denial.

`SignedCatalogSessionAuthority` provides a bounded development verifier for a
host-selected Ed25519-signed catalog. The caller must protect the catalog path
and verifying key. The signature covers the canonical
catalog payload, and an entry must match process ID, process creation time,
token SID, and executable path before its session context and grants are
returned. It is opt-in and does not establish production key provisioning,
catalog rotation, revocation, or settings persistence.

This is a contract and identity-collection scaffold, not a Windows broker or
production provider. PID/path/SID evidence alone does not prove an app identity.
The one-shot factory validates a present, non-null DACL, creates the first local
pipe instance, rejects remote clients, handles the already-connected race, and
returns the authorized connection only after the injected authority succeeds.
It does not provide a concrete production Core runtime adapter or catalog
lifecycle. The codec maps the frozen C ABI
operation names to their numeric grants, but does not yet invoke Core's
canonical `Operation` enum or runtime. A future host must keep session
revocation synchronized with process lifetime. Core's runtime registry and
settings storage remain Unix-specific. This development scaffold is not native
Windows provider qualification.

The workflow runs `cargo test -p ozmaos-windows-host` on `windows-latest` for
changes to the host crate and session contract, so the target-gated fake-backend
tests execute natively. A GNU cross-target `cargo check --tests` verifies
compilation only and cannot replace the native test run; neither check qualifies
a settings persistence backend.
