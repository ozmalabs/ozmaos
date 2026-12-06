# Reference-build readiness ledger

Snapshot checked 2026-12-06. This is a prerequisite ledger, not an execution
report. No implementation task has passed.

| Task | Status | Evidence / next owner action |
|---|---|---|
| 0A — portable SDK contract | **Blocked: schema-owner decision** | Independent SDK checkout exists at `/applications/data/projects/ozma-sdk`, fast-forwarded to `c9d29a2`; parent submodule remains at its older gitlink. Read-only review found existing session/capability/display contracts but no portable-app context, required/optional negotiation, private settings commit/revision recovery, bounded logging or typed denial contract. Existing `application-graph/1` is a window/display graph, not app packaging. Assign the canonical schema owner to decide new schema vs extension and review semantics, then open an SDK PR. |
| 1A — compact codec/profile | **Blocked: 0A** | Worker could not locate an approved canonical SDK contract and made no edits. Do not invent canonical bytes or digest vectors before 0A. |
| 0B — kernel/image feasibility | **Blocked: implementation inputs absent** | Read-only transport inspection found `KernelQuicBackend` explicitly stubbed (`ready=false`, bind/connect `NotImplemented`), no QUIC module source, no matching UAPI/TLS helper or QUIC config, no pinned linux-next commit, and no module-signing/image path. Existing Alpine 6.12.74 kernel script targets USB gadget modules. Existing userspace pinning is not implemented by the kernel path. Assign kernel/transport/image owners to supply source, trust profile and reproducible signed image pipeline before 2A/2B. No kernel build/load/session test ran. |
| 1C — exclusive-volume model | **Vectors prepared; not executable / not passed** | `test-vectors/1c-exclusive-volume-model.md` defines aliases, durable backend epoch vs issuer snapshot, open-writer fencing/drain, lost acknowledgement, partition, stale restore, and 20/60 GiB capacity results. Needs an owning implementation workspace and deterministic unit harness. |
| 1D — unlock protocol model | **Vectors prepared; not executable / not passed** | `test-vectors/unlock-protocol-model.md` defines protected/developer/unknown profiles, verifier challenge bindings and denial cases. No cryptographic serialization/API was invented. Needs approved protocol and executable fake harness; hardware attestation remains a separate gate. |

The Ozma monorepo checkout has unrelated dirty changes; no implementation
inspection or edits in that checkout may overwrite or absorb them. Source review
and edits in the OzmaOS repository were limited to published architecture and
task-plan documents, readiness evidence, and model vectors.
