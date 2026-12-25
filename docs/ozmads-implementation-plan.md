# OzmaDS — OzmaOS implementation and qualification plan

**Status:** host integration proposal, 14 December 2026. The existing
[OzmaFS service](ozmafs.md), [local storage checks](storage-conformance-runner.md)
and [status fixture](status-read-local-broker-qemu.md) are inputs to this work.
They do not establish a general OzmaDS provider. Before counting a D gate,
name the admitted operation, lease, underlying revision and recovery result.
Record the SDK validator and provider pins independently.

**Design authority:** [SDK draft 1](https://github.com/ozmalabs/ozma-sdk/blob/cb78be1/spec/prose/profiles/ozmads.md). IDs below are work packages, not claims of completion. Each package ends in a reviewable change with reproducible evidence. Team names indicate accountable repository roles; assign maintainers at D0.

## Host architecture

Ozma Data Services (OzmaDS) is the proposed common interface to stored, live
and computed data. OzmaFS remains the file-facing service. A legacy file open
and a new data relationship can reach the same authoritative revision without
copying data. The SDK owns the meaning of the operations; `ozmad` binds them
to callers, providers and leases on this host.

For a local request, resolve the scoped target under the caller's grant, select
a qualified provider, reserve bounded resources and return the effective
relationship. Recheck authority and evidence as they expire. Delegate a remote
step only within that scope. Return source points and coverage with results;
for example, a disconnected sensor cannot silently count as a zero reading.
On cancellation release local resources and reconcile outstanding writes at
the original authority. Keep physical placement and quotas in the existing
[storage manager plan](storage-and-data-plan.md), and file behaviour in the
[OzmaFS plan](ozmafs.md).

## Target and release cuts

Ship a consumer that can use a local file view, SQLite, PostgreSQL, a non-SQL key/value store and live Ozma telemetry through the same admission and result contract. Demonstrate a useful answer, a correct refusal and a recovery path. Qualify only the advertised operation subsets. A new provider must be addable without modifying core dispatch.

| Cut | Required work | Demonstration | Promotion boundary |
|---|---|---|---|
| Contract preview | D0–D2 | Two independent readers agree on declarations, rejection and vectors | Experimental SDK only |
| Local alpha | D3–D5 | Existing file and item clients coexist with an ODS consumer; local CAS survives restart | Opt-in local operations |
| Federated beta | D6–D10 | One client consumes independent SQL, KV and live sources through local and remote bindings | Selected test deployments; no transparent writable failover |
| Core v1 | D11–D13 plus all preceding gates | Repeatable end-to-end demo, safe downgrade, independent interoperability and fault evidence | Stable core and explicitly listed profile subsets |
| Extension releases | E1–E8 | Each extension passes its own qualification matrix | Separate versioned claims; do not gate core on every backend |

Core v1 includes item read/CAS, read-only FS projection, typed relational scan, KV get and conditional put, series interval/mean, snapshot plus changes on qualified bindings, a computed aggregate, bounded two-source composition and remote operation. Native language execution, distributed transactions, general SQL federation, disconnected mutation, automatic relocation and arbitrary writable projections require separate qualification. The v1 demo uses a fixed composition template, not a general-purpose optimiser.

## Repository and migration map

* **`ozmalabs/ozma-sdk`** owns normative prose, Contract IR, schemas, generated bindings and independent conformance. Start from `292e4c2`; inspect intervening changes before selecting the integration commit. Put new profile prose under `spec/prose/profiles/`, declarations in `spec/contracts/`, schemas alongside existing SDK schemas and shared vectors/suites in `conformance/`. Update downstream pins explicitly; never patch a vendored SDK copy as the authority.
* **`ozmalabs/ozmaos`** owns reference hosting, admission, local providers, filesystem projections, resource accounting and host qualification. Baseline `607bdc7`: [OzmaFS gates](ozmafs.md), [SQLite reference](fs8-sqlite-reference.md), [storage allocation](storage-and-data-plan.md). Keep physical allocation separate from logical access.
* **`ozmalabs/ozma`** owns the Rust telemetry adapter, transport integration and an example consumer. Reuse existing hardware, transport and session interfaces; keep provider-independent contracts in the SDK. Use workspace dependencies, platform feature gates and bounded asynchronous tasks. Keep device capture independent of query execution.

| Existing OzmaOS work | Disposition | ODS gate |
|---|---|---|
| FS0, FS1 | Retain pinned fixtures, native local authority, receipt identity, old routes and limits. Wrap the same operations | D0, D4 |
| FS2 | Preserve Git objects, refs, raw names and history boundaries | E1 |
| FS3, FS5 | Reuse snapshot pages, committed changes and scoped log scaffolds only to demonstrated coverage | D5, D8 |
| FS4 | Retain independent restore test; report receipt continuity separately | D12, E5 |
| FS6, FS7, FS7a | Keep filesystem leases, concurrent open rules, collaboration and editor semantics with OzmaFS. Reuse generic relationship lifecycle | D3–D5, E6 |
| FS8 | Extend shared Rust/SQLite vectors to PostgreSQL and a manifest-pinned Parquet view. Preserve distinct receipt policies | D4, D6, E2 |
| FS9, FS10 | Maintain separate HTTP variants, delegated search and workspace grants | E1 |
| FS11, FS12 | Retain Document and Media IR as specialised projections; pinned anchors and provenance | E3, E6 |
| FS13 | Require live handle, receipt, session, writer-fence and feed continuity together | E7 |

Passing an ODS subset does not close an FS gate. Record remaining FS cases in their original checklist. No data migration for the initial bridge: both interfaces call the same authority. Do not dual-write.

## Work packages

### D0 — Freeze the baseline (SDK + OS; first)

1. Record full SDK, OS and runtime commits, dependency pins, supported hosts, existing wire IDs, versions, routes, limits, receipt rules and active compatibility promises. Verify SDK submodule alignment. Capture current failures before changes.
2. Run SDK `test_ozmafs.py` and `test_storage_query.py` with the repository runner. In OzmaOS run `python3 scripts/validate-fs0-storage-contract.py` and the [storage conformance runner](storage-conformance-runner.md) for shared Rust/SQLite vectors and recovery checks. Archive stdout, seed and fixture digests.
3. Assign owners, approve the release subset, choose reference hosts, document data sensitivity and set numerical release budgets **before** measurement. Include embedded memory, cancellation latency, idle leases, sustained stream load and regression tolerance relative to native calls.

**Exit:** signed-off compatibility ledger and reproducible baseline. Existing FS0 1 MiB item and 128-entry page limits stay fixture-specific. Python SQLite is an independent bounded item reference, not proof of general SQL access or durable failed-CAS receipts.

### D1–D2 — Import the SDK contract preview (OS integration; D0)

The [SDK roadmap](https://github.com/ozmalabs/ozma-sdk/blob/cb78be1/docs/ozmads-roadmap.md) defines the contract and independent test runner work. Pin the reviewed SDK implementation commit before enabling the bridge.

1. Review the SDK crosswalk against existing scope, revision, open, CAS, conflict receipt and observation behaviour. Record every unsupported mapping. Retain the FS0 pin for the legacy gate.
2. Add a separate ODS pin and digest-checked fixture import using the FS0 validation pattern. Bind Rust host types to the pinned declarations. Run the independent reader and provider runner against the same traces, including negative and unknown-constructor cases. Keep OS policy and resource limits out of portable schemas.
3. Make SDK version drift, skipped mandatory vectors and incompatible translations fail CI. Record which results require actual providers, physical hosts or faults rather than a synthetic trace.

**Exit:** two readers agree on the preview, legacy tests still pass and the OS integration commit records the SDK revision and fixture digests. There is no new public endpoint at this gate.

### D3 — Admission and relationship runtime (OS + SDK; D2)

1. Implement a provider-facing interface around declaration, open, execute, stream, status, cancel and close. Build a bounded in-process registry keyed by scoped identity, revision and generation. Allow direct peer references. Keep discovery policy-filtered.
2. Integrate `ozmad` authentication and Fabric policy. Check each plan dependency and intermediate disclosure; bind reports to exact generations and expiry. Start with identity and explicitly registered adapter mappings. Implement handle states with per-subject quotas, cancellation propagation, expiry and idempotent close.
3. Exercise the same client against an in-process test provider and brokered binding. Test restart, clock advance, revoked authority, stale report and resource reclamation. Capture bounded diagnostic events with private detail restricted to authorised operators.

**Exit:** no grant from description or handle possession alone; changing policy between plan and open rejects; expired work releases resources. Unsupported assurances are refused, even when an adapter advertises them.

### D4 — OzmaFS compatibility bridge (OS; D3)

1. Bind pinned read, range, item CAS, receipt lookup and read-only entry resolution to the existing local authority. Keep legacy revision and retry equality. Map native errors without widening discovery. Translate legacy flags only where equivalence is demonstrated.
2. Extend the Rust/Python shared reopen vector: legacy commit → ODS read → ODS CAS → legacy pinned and head reads. Compare payload, revision, conflict and receipt behaviour. Run failure cuts before blob publication, before catalog commit and after commit before reply.
3. Gate new advertisement independently from the old API. Verify a client with no ODS support sees identical legacy behaviour and can reopen after the bridge is disabled.

**Exit:** no duplicate mutation, dangling acknowledged payload or lost old revision. A stale write never succeeds; differing conflict receipt retention is declared, not hidden.

### D5 — Bounded data access (SDK + OS; D3, D4 for alpha)

1. Define typed scan, ordered page, simple predicates and projection for SQLite. Build the relational binding separately from the item-store fixture. Use typed bound parameters and an allowlisted schema mapping. Compare nulls, binary keys, tie breaks and time boundaries against native results.
2. Implement bounded page and batch delivery, cancellation, demand credits, point-pinned cursors and terminal disposition. Attach result descriptors and provenance once per stream. Bind cache keys to policy scope and point; default to no shared cache.
3. Publish a local example showing one item through file and record views and a paged scan. Test concurrent writer, renamed entry, quota pressure, scope change and empty-but-incomplete page.

**Exit:** alpha demo passes, cursor reuse across grants fails, strict callers never accept a truncated result. Measure idle and active resource use against D0 budgets.

### D6 — Independent SQL and NoSQL bindings (provider team; D5)

1. Add a PostgreSQL test deployment with pinned version, least-privilege fixtures and deterministic reset. Map scan semantics and one transactional CAS + receipt operation. Document transaction snapshot lifetime and effects of native writers.
2. Add one non-SQL KV reference using a pinned etcd test cluster or a documented equivalent selected at D0. Implement byte-key get and conditional put with native revision comparison. Qualify receipt coupling separately; disable automatic retries if unproven.
3. Run common and provider-specific vectors, including missing vs stored null, partition scope, stale version, restart and unavailable authority. Compare against native clients, not another ODS implementation alone.

**Exit:** one consumer selects an eligible binding by capability, refuses a false transaction guarantee and can install a new provider without editing core. Record backend versions, modes and limitations.

### D7 — Telemetry and scientific semantics (runtime + SDK; D2, D3)

1. Implement a deterministic replay source and optional real `ozma-hardware` adapter. Map device/sensor identity, quantity, unit, quality, calibration, clock, sequence and epoch. Distinguish unsupported hardware from a zero measurement.
2. Add interval scans and per-sample mean over a bounded history; support one time-series-native binding (TimescaleDB extension or equivalent pinned at D0) and one local reference. Publish exact duplicate, late arrival, missing value and window closure rules.
3. Compare results against the independent evaluator on unequal partitions, empty series, clock discontinuities, Celsius/Kelvin conversion and incompatible physical quantities. Ensure query pressure cannot stall the sampling loop.

**Exit:** `[10:00,11:00)` excludes the endpoint; 40/42/44 returns 42 under the stated conditions; dropping required coverage fails a strict request and labels an explicitly partial one. No closed-window claim from silence.

### D8 — Snapshot and observation (OS + runtime; D5, D7)

1. Couple a local snapshot to its committed feed. Add stream IDs, partition epochs, resume checkpoints, duplicates, retractions, progress and gap handling. Advertise weaker log tail semantics separately.
2. Maintain one computed result incrementally. Compare every completed cut against full recomputation. Specify cache invalidation on schema, membership or grant changes. Bound queues and retained history; stop or signal a gap on overflow.
3. Race writes against snapshot open, disconnect before/after acknowledgement, rotate logs, replay duplicates, stall a partition, restart and revoke. Distinguish feed progress from event-time closure.

**Exit:** every relevant change appears at least once or an explicit discontinuity terminates the claim. A resumed consumer converges with authoritative state, or requests a new snapshot. No false exactly-once claim.

### D9 — Remote and peer fulfilment (runtime + OS; D3, D5; integrate D8)

1. Bind SDK operations to an existing authenticated Fabric session over the supported Ozma transport. Negotiate revisions, limits, framing and cancellation. Avoid a second routing or credential protocol. Preserve native/direct transfer only for explicitly admitted bindings.
2. Connect two independent peers without a controller. Scope each intermediate result and transfer to the admitted destination. Exercise slow consumer, connection loss, stale generation, unknown reply, expiry in transit and per-peer resource isolation.
3. Run the same traces locally and remotely. Compare effective semantics rather than carrier bytes. Add a mixed-version compatibility job with legacy FS access still active.

**Exit:** transport changes do not silently change authority or coverage. Interrupted mutations report disposition and reconcile via original authority. Cancellation frees provider and peer resources within budget.

### D10 — Bounded federation (SDK + runtime; D6–D9)

1. Build one plan template: resolve a device population at an inventory point, select sensor identities by explicit edges, aggregate per device at eligible sources, join authorised results to inventory, return a live view. Expose source point vector, coverage and membership policy.
2. Compare native pushdown with permitted local evaluation under exact typed semantics. Cap fan-out, intermediate bytes, memory and elapsed time. Reject raw fallback for aggregate-only callers. Use approved outputs and restrict repeated or small-group queries when policy demands it.
3. Test mixed units, duplicate device labels, stale index, incomparable snapshots, one offline provider, denied metadata and mid-plan grant loss. Verify result and refusal against an independently calculated oracle.

**Exit:** beta demonstrates complete, partial, unknown and refused outcomes under distinct intents. No implicit global snapshot, hidden participant count or unauthorised raw transfer.

### D11 — Developer and operator interfaces (SDK + runtime; D10)

1. Ship a Rust client example and independent non-Rust consumer using the same declarations. Include direct and brokered providers, one new profile registration example, cancellation, recovery after reply loss and handling of partial results.
2. Provide authorised inspection of effective profiles, plan losses, generation, evidence expiry, coverage and remaining budget. Surface provisional, stale and gap states in the telemetry demo. Instrument counts of admissions/refusals, active leases, blocked delivery, gaps, expired evidence, unresolved writes and per-stage latency without payloads or unbounded identity labels.
3. Write provider authoring, deployment, support matrix, migration, backup, restore, revocation and incident runbooks. Document native-client interaction and where observation cannot cover out-of-band writes.

**Exit:** an independent implementer adds a read-only provider from published contracts and passes its declared suite without private broker code.

### D12 — Qualification and rehearsal (release engineering; D10, D11)

1. Run the matrix below on pinned reference hosts with real storage, dependency versions and peer topology recorded. Run normal workspace check, tests and clippy for changed Rust workspaces; validate SDK fixtures and all affected OzmaOS gates. Keep live-service integration separate from deterministic CI.
2. Compare native, local ODS and remote runs on identical data: scalar read, paged scan, sustained feed, concurrent observers, slow receiver and cancellation under load. Report latency percentiles, peak memory, bytes moved, CPU, queue bounds and recovery lag against D0 budgets. Investigate regressions before promotion.
3. Rehearse backup and restore with original authority offline, version skew, bridge disable and return to legacy operation. Verify generation change invalidates stale handles. Test operational alerts and document every unsupported guarantee.

**Exit:** reproducible evidence bundle with commit IDs, fixture digests, policy revision, host/build configuration, raw measurements, trace results, scope and residual risks. Block a claim when required evidence is absent, stale or contradicted.

### D13 — Publish and roll out (release engineering + maintainers; D12)

1. Freeze SDK core and qualified profile revisions; publish compatibility matrix, deprecation policy, changelog, examples and vectors. Update downstream pins in review order: SDK → OS/runtime → consumers. Keep preview revisions distinct from stable IDs.
2. Deploy read-only to a small opt-in cohort, then observation, then scoped writes after receipt reconciliation is verified. Observe one full retention/reconnect cycle per cohort. Expand only when budgets and authority/continuity checks pass. No automatic retirement of OzmaFS.
3. On authority violation, data divergence, false completeness, lost acknowledgement or budget breach: stop affected admissions, suspend delivery, drain and reconcile writes at the original authority, retain evidence, disable the binding, resume legacy service only where equivalent. Never replay unknown writes or restore an old snapshot over newer acknowledged state. Use forward recovery if downgrade cannot read the current state.

**Exit:** release owner records supported tuples and rollback drill evidence, updates implementation status, SDK/OS roadmaps and affected Ozma parity and plan-execution entries. Retain the prior compatible reader for the published support window.

## Qualification matrix

| ID | Test or fault | Required observation | Gate |
|---|---|---|---|
| Q01 | Unknown dialect, missing import, changed required semantics | Reject or preserve opaque for forwarding only | D2 |
| Q02 | Same name, different identity; policy change between plan/open | No conflation or stale admission | D3 |
| Q03 | Hidden target, predicate, plan or count | Authorised transcript reveals no restricted detail | D3, D10 |
| Q04 | Power cut around local CAS; exact and altered retry | Durable acknowledged bytes; no duplicated effect or key reuse | D4 |
| Q05 | Concurrent page mutation, tied sort, expired or foreign cursor | Stable point or explicit refusal, never silent gaps | D5 |
| Q06 | Native SQL/KV differential checks, lost mutation reply | Native semantics match; uncertain disposition preserved | D6, D9 |
| Q07 | Missing or duplicate samples, incompatible units, late data | Correct population, arithmetic and closure | D7 |
| Q08 | Snapshot race, disconnect, retention overflow, correction | Replay or explicit gap; recomputation agrees | D8 |
| Q09 | Partition, clock advance, peer restart, revoked lease | Stop disclosure, bounded cleanup, no stale continuation | D9 |
| Q10 | Aggregate-only request with unsupported pushdown | Refuse rather than move raw rows | D10 |
| Q11 | Offline member inside/outside target, unknown membership | Coverage reflects the predicate; strict negative claims require proof | D10 |
| Q12 | Fresh client/provider, no broker internals | Interoperable from public contract alone | D11 |
| Q13 | Stress, restore, downgrade, mixed old/new clients | D0 budgets, no lost committed writes, valid rollback path | D12–D13 |

## Extension backlog and dependencies

After core stabilises, each track repeats D1–D2 and D11–D13 for its own claims. Profile experiments may proceed earlier behind draft revisions. Promote capability by capability.

| ID / owner | Deliverable and dependencies | Independent release gate |
|---|---|---|
| E1 / OS | Object, Git, HTTP, search and workspace bridges on D5/D9 | Native identity and history, redirect/variant handling, stale search, revoked shares, separate payload grants; run FS2/9/10 per binding |
| E2 / SDK + analytics | Arrow batches, manifest-pinned Parquet, Substrait subset and DataFusion evaluation on D10. Compare engine and transfer cost before adopting | Differential plans preserve predicates, decimals and nulls; reject lossy lowering; manifest swap cannot mix snapshots; FS8 evidence |
| E3 / SDK + domain providers | Document, graph, array, spatial and vector profiles on D7/D10. Add one native reference and independent oracle per profile | Distinguish absent fields, bound cycles, preserve coordinates and slice rank, report approximate neighbours; test native round trips and media anchors |
| E4 / SDK + OS | Qualified transformations and writable projections on D4/D10. Start with keyed fields and version preconditions | Property-test both lens laws, preservation of hidden fields, stale and ambiguous updates; refuse unsupported inverses |
| E5 / OS | Desired-state obligations on D9/D12: storage leases, verified replicas, retention, repair budget and independent restore | Lose a failure domain and expire evidence; detect degradation, repair within grant or report unmet; restore with origin offline; FS4 |
| E6 / OS + UI | Live documents, media, collaboration and scoped offline operations on D8/E3/E4 | Distinguish accepted edit from durable publication; prove merge invariants or require coordination; FS6/7/7a/11/12 |
| E7 / OS + providers | Writable relocation with generation fencing on E5/E6 | Exercise FS13 before/during/after cutover with old writer, delayed I/O, restored issuer and pinned reader. No split authority or receipt discontinuity |
| E8 / Fabric + SDK | Generalised planner, vetted native language bindings and cross-domain service negotiation on D10/E2 | Cost only admitted plans, bound search effort, preserve disclosure and effect classification, reject opaque unsafe fallback; compare to fixed template |
