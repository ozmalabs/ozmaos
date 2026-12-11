# Windows host service boundary scaffold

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

`CanonicalRuntimeBridge` is the explicit Core integration seam. A host adapter
binds its associated types to Core's `RuntimeContext` and `BrokerRequest`,
constructs the canonical request from the authorized session, original request
ID, operation, payload, and deadline, then dispatches it. The supplied
`UnavailableCanonicalRuntimeBridge` denies every request; no runtime bridge is
installed by default.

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
It does not provide a production Core runtime bridge, catalog lifecycle or
settings backend. The codec maps the frozen C ABI
operation names to their numeric grants, but does not yet invoke Core's
canonical `Operation` enum or runtime. A future host must keep session
revocation synchronized with process lifetime. Core's runtime registry and
settings storage remain Unix-specific. This development scaffold is not native
Windows provider qualification.
