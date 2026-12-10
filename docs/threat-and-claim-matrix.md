# OzmaOS threat and claim matrix

This matrix is the working index for security boundaries and evidence. It is a
scoping aid, not a complete threat model, a security review, or evidence that a
boundary is enabled. The selected profile, provider, authority and threat
assumptions must accompany each release claim.

## Adversaries and limits

| Actor or condition | In-scope capability | Required control or honest limit |
|---|---|---|
| Malicious or compromised app | Sends malformed, replayed, oversized and cross-owner broker requests; exits or is replaced during launch | Authenticate peer credentials; bind grants to verified executable and process lifetime; bound framing; scope every route; revoke on exit. UID/cgroup separation alone does not isolate filesystem or network access. |
| Untrusted local user | Reads or alters paths they can access; races file publication; supplies configuration | Private directories, no-follow validation, atomic publication, owner checks and strict config parsing. A root-level attacker can alter ordinary local state. |
| Stale or partitioned peer | Replays old requests, keeps handles open, or writes after a generation change | Durable request receipts and explicit expiry; backend-enforced fencing before writable relocation. Local model checks do not establish distributed fencing. |
| Storage provider failure | Returns corrupt, stale, missing, partial or delayed data; stops between writes | Verify content and receipts; expose gaps and uncertain outcomes; inject failures around persistence boundaries. Process restart tests do not establish power-loss behavior. |
| Compromised or unavailable authority | Issues, withholds or revokes credentials; has stale membership state | Pin authority identity and policy; bind grants to node/key/scope/expiry; define freshness and partition behavior. Local enrollment models do not establish a live authority transport. |
| Malicious or mutable boot inputs | Supplies a different kernel, initramfs, firmware or helper than the tested profile | Pin hashes, build provenance and trust profile for the selected target. Provisional inputs support transitive development only. |
| Physical attacker | Can access media, reset or replace hardware, or interrupt power | Requires hardware-specific secure boot, key protection, measured boot and physical fault evidence. QEMU and software models cannot establish these properties. |

## Claim-to-evidence map

| Claim | Minimum useful evidence | Current development boundary |
|---|---|---|
| Request authorization and owner isolation | Negative tests through the real broker listener, with wrong UID, owner, grant, token and replay | Unit and provisional QEMU coverage exists for selected routes; production signer policy and full isolation remain unqualified. |
| Process-crash recovery | Durable store, acknowledged receipt, process termination, reopen and exact state/receipt comparison | Several local journals and stores have focused reopen tests; each names its own assumptions. |
| Power-loss durability | Fault injection at write, flush, rename and directory-flush boundaries on the target filesystem, followed by recovery | Not established by process restart, QEMU guest reboot, or a different mounted filesystem on one host. |
| Writable provider relocation | Two providers, generation fencing enforced by the backend, open-handle late-write injection, receipt continuity | No qualified remote provider or writable relocation is established. |
| Workload admission and containment | Authenticated authority, measured resource observation, enforced process tree and filesystem/network policy, restart and uncertain-stop tests | Local durable admission and opt-in cgroup adapters are development integrations; cgroup and UID do not imply filesystem/network isolation. |
| Mesh identity and revocation | Live authenticated transport, credential freshness, revoke delivery and partition/reconnect tests | Enrollment and revocation are local models/journals; live transport and distributed fencing remain absent. |
| Boot or hardware security | Named firmware/device, production trust enrollment, reproducible provenance and independent hardware tests | Provisional QEMU kernel/image and development keys do not qualify production boot or hardware claims. |

## Versioned contract index

[`contracts/threat-contracts.json`](contracts/threat-contracts.json) assigns
local `draft-1` identifiers and SHA-256 pins to the broker identity, capability
grant, persistence receipt, provider fencing, workload containment, enrollment
and boot-evidence contract sources. CI checks each pinned document digest and
path, then runs every nonempty Rust test selector with `cargo test -p ozmad
--lib <selector>` and fails when a selector runs zero tests. Passing those local
tests checks only their named model or adapter behavior. A changed normative
document requires deliberate digest review. The catalogue remains draft
development evidence and does not qualify production authority, runtime
integration, or security claims.

The Phase 0 mesh reuse and authority assignments are separately indexed in
[`mesh-phase0-contract-map.json`](mesh-phase0-contract-map.json). Its validator
pins the mesh plan text and verifies local implementation/test references;
external protocol compatibility and live authority remain open.

## Evidence vocabulary

Use the narrowest label that matches the artifact: `model-tested`, `host-tested`,
`guest-tested`, `cross-target-compiled`, `hardware-tested`, or `qualified`.
A passing lower-level test does not imply a higher-level property. Record the
profile, inputs and digests, command, report digest, and known limitations with
each guest or hardware result. Mark a capability simulated, observed-only,
best-effort or hard-enforced separately from the test label.

## Completion work

Before claiming the baseline threat contracts are complete, pin the normative
contract revisions for broker identity, capability grants, persistence receipts,
provider fencing, workload containment, enrollment/revocation freshness, and
boot evidence. Map each implemented boundary to an executable negative test and
name the enabled runtime path. The CI runner executes linked test selectors but
does not review normative contract adequacy or qualify the enabled runtime
path. Update this matrix when an assumption or claim changes; do not use this
index as a substitute for the contract documents.
