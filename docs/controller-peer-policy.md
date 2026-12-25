# O1 controller peer policy

The O1 runtime owner reads `/etc/ozma/o1-runtime.json`. Its
`controller_peer_policy` selects an absolute allowlist path, for example
`/etc/ozma/controller-peers.json`. The file below is an example of that
allowlist, **not** a complete runtime configuration. The root reader requires
a root-owned parent without group or world write access and a bounded,
root-owned regular file. It rejects symlink and hard-link substitution.
See [the loader](../core/ozmad/src/o1_runtime_authority.rs) and
[broker wiring](../core/ozmad/src/broker_runtime.rs): failed loading leaves
control denied. Loading policy alone cannot enable workload lifecycle effects.

```json
{
  "format": 1,
  "bindings": [
    {
      "uid": 41001,
      "gid": 41001,
      "controller_id": "controller-east",
      "operations": ["prepare", "start", "observe", "stop", "reconcile", "revoke"]
    }
  ]
}
```

Each `(uid, gid)` pair and controller ID appears once. Use a dedicated local
Unix identity for each controller. Kernel PID is intentionally not a stable
controller identity. This mapping authorizes only the listed controller and
operations. The peer check
binds a local identity to an operation. `ControllerPeerPolicy::authorize_dispatch`
also checks the controller and requested dispatch against the persisted record.
That comparison alone establishes neither a current lifecycle state nor
permission to perform a provider effect.

## Independent versions

- [Peer policy](../core/ozmad/src/controller_peer_policy.rs) format 1 is the
  local file above. Omitted operations are not granted.
- [O1 control](../core/ozmad/src/capability_control_protocol.rs) request
  schema 3 carries `context.ozmad_control_authorization` with a version and
  `grants` entries pairing a qualified provider with an opaque token. Claims
  and lease authority come from trusted state. Do not send the old schema 2
  `context.provider_grant` or substitute an A4 domain-provider credential.
- [Dispatch](../core/ozmad/src/capability_dispatch.rs) record schema 6 binds
  the controller, qualified principal/session, SDK lease, workload, Ozma
  resource lease and fencing epoch. The enclosing store format is 7. Earlier
  envelopes are rejected; this unpublished profile has no fallback parser.
- [Worker launch](../core/ozmad/src/capability_worker_channel.rs) uses
  handshake version 7. The capability wire has its own version. After
  validating the one-use launch handle and peer credentials, Ozmad sends
  the verified dispatch binding. Readiness must match it, including
  generation, workload, full SDK lease ID, scope kind and qualified
  `{mesh,id}` scope, distinct resource lease ID and fencing epoch.

Within one launch registry, a higher worker generation is rejected unless its
resource fencing epoch is strictly greater than the last issued generation's
epoch. The scope and lease data are claims delivered to the already
peer-authorized worker; they do not grant controller authority.
