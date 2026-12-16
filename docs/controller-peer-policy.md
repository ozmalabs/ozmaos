# O1 controller peer policy

Ozmad's first production O1 trust boundary uses a root-owned JSON allowlist at
`/etc/ozma/controller-peers.json`. Missing or invalid policy means the O1
endpoint is unavailable. The reader requires the service to run as root, a
root-owned non-writable parent, and a bounded root-owned regular file with no
symlink or hard-link substitution.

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
operations. Dispatch record schema 3 stores that controller ID alongside the
qualified principal/session, SDK lease, workload, Ozma resource lease, and
fencing epoch. O1 request schema 2 carries the opaque token under
`context.provider_grant`; it does not carry signed claims or lease authority.
`ControllerPeerPolicy::authorize_dispatch` checks the policy identity and
requested dispatch against the persisted record. It does not yet check current
lifecycle, generation, artifact, or verify the grant at each effect. The policy
loader is not yet installed into the runtime listener.

This is an unpublished greenfield contract. Historical SDK pins do not require
fallback formats or compatibility parsing.
