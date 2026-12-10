# Local mesh and lease conformance runner

[`scripts/run-mesh-lease-conformance.py`](../scripts/run-mesh-lease-conformance.py)
executes named Rust selectors from the local mesh identity and resource lease
models. Run both families with:

```sh
python3 scripts/run-mesh-lease-conformance.py --report /tmp/ozmaos-mesh-lease-conformance.json
```

Use `--suite mesh` or `--suite leases` to run a family separately. Every
selector must match at least one test; the runner records commands, selected
test counts, tool versions, and source digests in its optional JSON report.
`scripts/test_run_mesh_lease_conformance.py` checks selector count parsing and
the zero-match condition.

The mesh selectors exercise offline enrollment negotiation/replay, simulated
authority request binding, local revocation sequence persistence, and signed
resource observation freshness. Lease selectors exercise deterministic grant
allocation, expiry/revocation, restart recovery, replay, and local fence/drain
preconditions.

All results are development model evidence. The mesh fixtures do not establish
live authority provenance, authenticated network transport, or protocol
interoperability. The lease fixtures use local journals and fake backends; they
do not establish distributed fencing, a production resource observer, or a
qualified backend drain acknowledgment.
