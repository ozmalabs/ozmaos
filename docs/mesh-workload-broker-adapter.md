# Local mesh workload broker adapter

`core/ozmad/src/mesh_workload_broker.rs` adapts the local mesh workload saga to
the Core typed broker `RequestHandler` interface. It joins existing membership
verification, node-local lease reservation, durable desired workload state,
and local backend start/fence operations behind `WorkloadSubmit`, `WorkloadGet`,
and `WorkloadStop` routes.

## Authority boundary

The client payload contains only workload intent:

- submit: workload ID, expected store revision, backend, and artifact digest;
- get: workload ID;
- stop: workload ID and expected workload revision.

Payload structs reject unknown fields. Owner, node identity, membership
credential, placement target, resource claim, policy digest, permitted
operations, and lease lifetime are supplied through
`MeshWorkloadBrokerPolicy<C>`, whose `C` must be an already-authorized broker
context. The handler additionally checks that request ID, owner, identity,
artifact digest, and approved backend agree before it calls the workload saga.
Placement is constrained again by `MeshLocalAdmission` to the trusted local
node; this adapter does not forward remote work.

The policy implementation is the authority seam: it must derive its result
from the authenticated session and current local policy, and must check that
the requested backend and artifact are allowed for that principal. A policy
that manufactures its response from untrusted request fields does not satisfy
the contract.

## Mutation ordering

Submit persists the lease reservation and replay receipt before desired
workload mutation. It commits desired Running state and the reservation link,
persists an uncertain observation before the backend effect, then records
Running only after the backend reports success. Exact replay reuses durable
receipts and does not start a second owner. Stop commits desired Stopped before
fencing; the lease remains held until the backend acknowledges the required
fence and drain and the matching stopped observation is committed. Uncertain
backend results map to the typed `uncertain` broker fault.

Revoked-node cleanup is a separate local control-plane path, not a
`WorkloadStop` app request. `MeshWorkloadService::stop_revoked` derives owner,
workload digest and lease from persisted state, requires the current signed
snapshot to revoke the exact node/key identity, commits Stopped intent, then
rechecks the binding before the local backend effect. Pending fence/drain keeps
the reservation held and observed state Lost; capacity is released only after
the exact stopped revision is acknowledged. This permits cleanup without
accepting a revoked membership credential, but it is not a live revocation
feed or distributed fencing service.

## Executable evidence

Two focused Core tests exercise the adapter with a signed test membership
credential, a durable local lease/workload store, and a fake backend:

- `mesh_workload_broker_composes_submit_get_stop` sends all three typed broker
  operations and checks that capacity is released only after the fake backend
  acknowledges fence/drain.
- `mesh_workload_broker_rejects_client_supplied_owner_and_placement` injects
  owner and selected-node fields, which strict payload parsing rejects before
  workload mutation or backend start.

Run them with:

```sh
cargo test -p ozmad mesh_workload_broker
```

This closes a local API composition seam only. The test authority and backend
are synthetic. The adapter is not wired into the production listener or a
remote placement controller; it does not provide mesh transport, production
membership authority, distributed lease coordination/fencing, cross-backend
conformance, or qualified workload isolation.
