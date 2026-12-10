# Local mesh workload broker adapter

`core/ozmad/src/mesh_workload_broker.rs` adapts the local mesh workload saga to
the Core typed broker `RequestHandler` interface. It joins existing membership
verification, node-local lease reservation, durable desired workload state,
and local backend start/fence operations behind `MeshWorkloadSubmit`,
`MeshWorkloadGet`, and `MeshWorkloadStop`. These have separate
`org.ozma.mesh.workload.*` capabilities. Existing `WorkloadSubmit/Get/Stop`
operations retain their local admitted-workload behavior.

`RuntimeListenerServices.mesh_workloads` is an explicit opt-in handler slot.
Mesh operations are denied when it is absent; when present, only the three
mesh operations are sent to it. The supervisor currently supplies `None`,
because it does not yet construct a mesh lease coordinator or trusted mesh
observation source. A caller with those dependencies can use
`RootPinnedMeshRuntime::load` and `into_mesh_service`, then compose the returned
service with `MeshWorkloadBrokerService` and pass it as the optional handler.

## Local development trust boundary

`mesh_runtime_policy.rs` provides a root-pinned development config loader. It
requires a bounded regular file owned by the expected UID, in a trusted parent,
with no symlink, writable-by-group/other, or multiply-linked config path. The
strict format pins membership and revocation verifier keys, carries a signed
membership credential and an initial signed revocation snapshot, and binds the
credential identity to `NodeIdentityStore.identity()`. It checks the credential
against the current durable revocation journal before returning. If the journal
is empty, the initial signed snapshot is durably accepted; once a head exists,
the config cannot roll it back. `into_mesh_service` moves that same verifier and
journal into `MeshLocalAdmission`, which rechecks membership before operations
and again around start effects. This development config currently permits only
`native_process`, matching the existing `NativeProcessLeaseBackend` mapping.

The pins are trusted because the local root-owned file supplies them. This
does not establish how those keys were authorized, fetch updated credentials
or revocation snapshots, or establish a production authority. Stale or missing
revocation state fails closed. No remote placement or dispatch is enabled.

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
`MeshWorkloadStop` app request. `MeshWorkloadService::stop_revoked` derives owner,
workload digest and lease from persisted state, requires the current signed
snapshot to revoke the exact node/key identity, commits Stopped intent, then
rechecks the binding before the local backend effect. Pending fence/drain keeps
the reservation held and observed state Lost; capacity is released only after
the exact stopped revision is acknowledged. This permits cleanup without
accepting a revoked membership credential, but it is not a live revocation
feed or distributed fencing service.

## Executable evidence

Focused Core tests exercise the adapter with a signed test membership
credential, a durable local lease/workload store, and a fake backend:

- `mesh_workload_broker_composes_submit_get_stop` sends all three typed broker
  operations and checks that capacity is released only after the fake backend
  acknowledges fence/drain.
- `mesh_workload_broker_rejects_client_supplied_owner_and_placement` injects
  owner and selected-node fields, which strict payload parsing rejects before
  workload mutation or backend start.
- `mesh_runtime_route_is_opt_in_and_separate_from_legacy_workloads` checks
  absent-handler denial and confirms an injected mesh handler does not replace
  the legacy workload handler.
- `mesh_runtime_policy::tests` validates local identity and owner binding, and
  rejects unsafe config paths/modes, malformed schema/key, invalid signatures,
  identity mismatch, expiry, revocation, missing bootstrap revocation state,
  and oversize input.

Run them with:

```sh
cargo test -p ozmad mesh_workload_broker
```

This closes an injectable local API composition seam only. The test authority
and backend are synthetic. Production startup still leaves the route disabled;
the supervisor lacks mesh lease coordination and trusted observation inputs.
The development pins do not prove production membership authority. There is no
mesh transport, remote dispatch, distributed lease coordination/fencing,
cross-backend conformance, or qualified workload isolation.
