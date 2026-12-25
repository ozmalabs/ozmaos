# Mesh Vault release qualification

![Release prerequisites](release.drawio.png)

[Editable source](release.drawio) · [Executor](release.py) · [Prototype setup](../../mesh-vault/README.md)

[Recorded execution](release-result.json): R0–R8 passed with three workers on
Linux. The release check exited 2: R9 requires independent evidence and R10
is blocked. The report identifies the tested source commits before publication
of this record.

The graph is a second, release-focused view of V0–V7. The executor reads the
draw.io vertices and edges, validates every prerequisite, and runs independent
nodes concurrently within each wave. A failed node blocks its descendants;
unrelated checks still run. The executor runs no production deployment commands.

## Execute

Use the Linux dependencies and locked Cargo caches from the prototype setup.
Use a full SDK checkout pinned at `a397fc56b2155cba12318827a370391642e1b87d`.
From the OzmaOS repository:

```sh
python3 -B docs/mesh-vault/release.py --plan-only
python3 -B docs/mesh-vault/test_release.py
python3 -B docs/mesh-vault/release.py --sdk /path/to/ozma-sdk --controller /path/to/ozma \
  --jobs 3 --report /tmp/mesh-vault-result.json --require-release
```

The report includes source revisions, node outcomes, implementation gaps and
independent evidence requirements. Every checkout must be clean at entry and
exit, and its revision must stay unchanged. Write reports outside the checkouts.
The default two workers can be
reduced to one on memory-constrained hosts. Exit 1 means a local check failed.
After all local checks pass, `--require-release` returns 2 while independent
approval is outstanding. Omitting that flag checks local work only (exit 0).
The runner cannot issue release approval, including via command-line overrides.

## Scope and acceptance criteria

| Node | Requires | What the runner verifies | Remaining production evidence |
|---|---|---|---|
| R0 | — | Original graph, SDK decisions, policy model, wire/schema conformance and release graph tests | Versioned contract sign-off |
| R1 | R0 | Signed launch trial, service dispatch with a live in-process session registry, grant invalidation, bounded audit and replay | Live Supervisor login, attested application identity and revocation subscription |
| R2 | R0 | Storage, rotation, snapshot handling and [complete inventory](../../mesh-vault/INVENTORY.md), including tombstones | Independent unlock custody, current inventory authority, backup retirement and power-loss tests |
| R3 | R0 | Enrollment, delegation, signed checkpoint and policy restart | External signing authority and protected monotonic generation |
| R4 | R1, R2 | [Staged service](../../mesh-vault/service/README.md), command-specific administrative admission, CLI lock and restart, [signed package rollback trial](../../mesh-vault/deployment/README.md) | Bind installed service to Supervisor grants and independently controlled release keys |
| R5 | R2 | Provider selection, expiry, exact revision guarantees and isolated Linux Secret Service probe | Certify each production adapter; no fallback for missing guarantees |
| R6 | R2, R3 | Signed recovery across processes, downtime revocation, ordered delivery and deletion receipts | Independently operated witness, reconciliation and physical recovery drill |
| R7 | R4, R5 | GTK consent, WebKit HTTPS, separate and shared browser profiles, CLI restrictions and cancellation | Trusted input/display, user-managed records and reviewed recipient-bound browser, desktop and workload delivery |
| R8 | R5, R6 | Mutual TLS, independent receiver, guarded restore, inventory and cross-repository authorization | Independently enrolled devices, real mesh transport and key distribution |
| R9 | R7, R8 | External gate | Resolve all evidence above. Independent security reviewer must approve custody, identity, delivery and recovery for the exact candidate. Record device and rollback drill evidence. |
| R10 | R9 | Blocked until approval | Release authority signs the package and manifest, verifies rollback in staging and authorizes deployment. No automatic production promotion. |

The fixture executable pins are set from local build outputs. The credentials
are public synthetic markers. The signed launch, controller and local service
experiments have distinct trust roots. Neither a passing local result nor
hosted CI establishes trusted platform admission. No real credentials are
permitted in these fixtures.
