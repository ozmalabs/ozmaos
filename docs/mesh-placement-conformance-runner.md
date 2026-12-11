# Mesh placement model conformance runner

[`scripts/run-mesh-placement-conformance.py`](../scripts/run-mesh-placement-conformance.py)
executes focused selectors for deterministic placement ranking, resource
observation validation, lease idempotency and restart, fence acknowledgement,
workload ownership, fake-backend lifecycle convergence, and ranked-target
handoff into local admission. The dispatch selectors reject a remote top-ranked
target before local backend effects and verify that a selected local target
rechecks current membership and durable capacity before start. It fails on a
nonzero Cargo exit, failed test, or selector that matches zero tests. The
optional JSON report records the commands, tool versions, source digests, and
scope limits.

The runner also exercises the typed mesh workload broker adapter: Submit/Get/
Stop compose with the local saga, and unknown client-supplied owner or
placement fields fail before mutation. See
[`mesh-workload-broker-adapter.md`](mesh-workload-broker-adapter.md) for the
policy boundary and operation ordering.

It also exercises the shared local observation/admission path. A signed node
capacity observation is verified against the membership and revocation inputs,
committed by the same `LocalLeaseCoordinator` graph that serves workload
Submit, and survives reopen. The selector checks publish-scope denial,
insufficient-capacity denial before backend start, updated capacity, exact
Submit replay, and Stop release. This is a local fixture source with a fake
backend, not a supervisor-wired observation feed.

The selected modules remain local models with fake backends. This runner does
not implement remote target dispatch, an authenticated coordinator or
transport, a distributed lease issuer, backend-enforced distributed fencing,
or production workload isolation. `main.rs` still does not construct this
observation/admission composition for the mesh runtime route. A local pass does
not establish federated placement or multi-node safety.
