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
listener, frame parser, app launcher, or settings backend.

The peer token query is scoped so `RevertToSelf` runs before authority dispatch.
If reversion fails, the service process aborts because returning to caller code
under the peer's impersonation would be unsafe.

This is a contract and identity-collection scaffold, not a Windows broker or
production provider. PID/path/SID evidence alone does not prove an app identity.
The caller must create the pipe with a service-selected ACL, preserve the
connected handle, call authorization before reading request bytes, map the
returned operation numbers through Core's canonical operation enum, and keep
session revocation synchronized with process lifetime. Core's runtime registry
and settings storage remain Unix-specific. The crate compiles independently of
`ozmad` and depends only on the target-neutral session contract types.
