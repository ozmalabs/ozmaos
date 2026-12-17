# OzmaOS project completion roadmap

This roadmap turns the architecture plans into an executable sequence for the
first OzmaOS reference implementation. It complements the narrow
[reference build plan](reference-build-tasks.md); it does not treat that one
vertical slice as completion of the whole project. The reference target is a
working, recoverable Core with honest capability reporting. Desktop, embedded,
mesh federation, and additional host SDKs are independent build or provider
tracks sequenced by the current delivery priorities below.

The [threat and claim matrix](threat-and-claim-matrix.md) indexes adversaries,
security boundaries, evidence levels and the current development limits. It is
scoping documentation, not a completed threat model or qualification result.

## First reference profile

Use `core-qemu-x86_64-dev` as the first integration target:

- QEMU `q35` with OVMF, a virtual disk, serial console, and an explicit test
  Secure Boot trust profile when testing signed boots.
- A provisional Linux kernel and image/initramfs inputs are acceptable for
  transitive development. They do not block unrelated slices. Record their
  versions and digests, label their capabilities provisional, and do not infer
  kernel QUIC, production boot trust, hardware, or image qualification from
  them.
- A statically linked musl `ozmad` as the initial init/Supervisor process,
  with bounded provisioning input, durable local state, and explicit simulated
  adapters where real services are not yet available.
- A persistent virtual state disk for restart and crash-model exercises. This
  is a profile choice, not a Core requirement: a diskless profile declares
  TPM/NVRAM, remote or explicitly ephemeral state instead. Keep process
  interruption, VM restart, simulated power loss, and physical power loss as
  distinct evidence levels.

The profile is a development target, not a production SKU. Its signed manifest
must label each capability `supported`, `supported_with_limits`, `unsupported`,
or `unknown`, and state whether it is hard-enforced, best-effort, observed-only,
or simulated. Never advertise a simulated adapter as a real authority or
security boundary.

## Current execution plan (2026-12-12)

This checkpoint supersedes older "next" statements below; their detailed
reports remain historical evidence. The objective is full OzmaOS project
completion, not closure of the bounded dashboard reference slice alone.
Continue using provisional kernel and image inputs for transitive development.
Do not let a missing production kernel, image, or authority block unrelated
work, and keep each development result distinct from qualification.

## Delivery sequence from the December 12 review

Use the [portable Core delivery plan](portable-core-delivery.md) for 2C
acceptance, runtime architecture, performance experiments and later expansion.
The [engineering backlog](engineering-process.md#development-efficiency-backlog)
covers validation and planning improvements. These are proposed work items
within the existing priority rules. No ledger status or qualification changes
follow from this review.

## Delivery priority and scope freeze (2026-12-12)

The full OzmaOS completion objective remains active. Keep **2C native Windows
Core services** as the primary implementation lane. The December 16 controller
handoff also reactivates the bounded O1/P2 cross-tree integration lane; it is
separate development work and does not displace 2C or qualify the runtime. The
hosted guest-tested 2B development gate passed in run `48875592364`; its
production trust and kernel-path qualification remain open. Provisional kernel
and image inputs remain acceptable for transitive development gates. Run
`scripts/preflight.sh` before each push and the full `scripts/check.sh` before
declaring a gate passed. The ledger is authoritative for queued and explicitly
reactivated work.

### PQC alignment steering (2026-12-15)

Ozmad is being aligned with the ML-DSA-65 signatures and hybrid TLS profile
used by `../ozma`, as a bounded second workstream alongside 2C. The first
increment adds versioned ML-DSA-65 generation descriptors and explicit
algorithm-tagged trust for the A/B metadata journal. A second increment adds
opt-in hybrid TLS for OzmaFS HTTPS. Neither closes or pauses 2C, changes
production qualification, or claims that all Ozmad trust paths are PQC. Track
scope, compatibility requirements, and the next migration steps in
[`pqc-alignment.md`](pqc-alignment.md). Keep the remaining Ozmad feature gates
ready until the plan and ledger are updated with evidence for each slice.
The 3A development bootcount QEMU runner now accepts explicit Ed25519 v1 or
ML-DSA-65 v1 generation trust; local four-phase runs and report file-closure
validation passed for both with provisional kernel inputs. Clean workflow
`49531188401` on `38533f2` passed both guest runs and report validation:
Ed25519 report SHA-256 `c784a63bd3dae0336033875fe15bbef185918794e15adf6d4f16a8a764f184e4`,
ML-DSA report SHA-256 `bd98ec5d5c0a9b62e2c75a03f05fae56a3c7a4436f753353947d353f5cdcb7c1`.
The Core/QEMU job also passed. The first two native Windows SCM attempts failed
in the file-entry authorization area with service-control errors. Added
diagnostics now retain raw Win32 codes and tag the relevant start/stop stages.
Hosted run `49539085828` passed the native SCM lifecycle and report validator,
but `49539859921` later hit a 30-second stop timeout at
`settings_receipt_capacity_stop_and_seed`, before that matrix. The service and
CLI currently use the same timeout even though the runtime deadline begins
after SCM dispatch, so a boundary race is plausible; post-timeout SCM state is
being captured for confirmation. Run `49542242947` then returned raw Win32
1056 (`ERROR_SERVICE_ALREADY_RUNNING`) from `StartServiceW`; that run lacked
restart-stage attribution. Run `49543362162` passed the Windows SCM lifecycle
and strict report validation across 58 stages, including the authorization
matrix; report SHA-256 is
`826e0c305ddc4a617f74b748861f560c1e2b474209a7880ba9dd81b063b1da09`, with
`failure=null`, `cleanup=passed`, and `qualification=none`. The follow-up
harness tags the receipt-capacity restart and captures SCM state after a
failed start. Hosted run `49546967002` on `83e4599` then completed successfully
across all six workflow jobs: Core QEMU, native Windows SCM lifecycle/report
validation, and the SDK build/test jobs. It predates the latest report-binding
and readiness-protocol commits; hosted runs `49551943713` and `49552195870`
remain in progress. This advances development evidence only;
a strict root-owned generation-trust parser now exists, but production boot
selection has no caller for it and remains open.

The full local `scripts/check.sh` gate passed on `b9fd397`: selector and
contract conformance, the full Rust unit suite, workspace Clippy, release and
musl builds, SQLite provider checks, and feature-gated QEMU helper builds.
Those helper builds were not guest executions. Hosted run `49552195870`
(`b9fd397`) has now completed successfully across all six jobs. Hosted run
`49551943713` (`26395ac`) also completed successfully across all six jobs;
its passed native SCM result is recorded below. Run `49554120123` (`7fced96`)
completed with Core/QEMU and all non-Windows jobs passing, but its native
Windows job failed in the SCM lifecycle. The stop/wait fix is now pushed in
`748f999`; hosted run `49560599886` passed all six jobs, including native
Windows SCM lifecycle/report validation and Core/QEMU. The Windows report
records 38 cases/58 stages, `failure=null`, `cleanup=passed`, and
`qualification=none`; SHA-256
`7eaf27707cdf41016a03197d2e954ca4844ae06dbca8782e30095ac01b69ed02`.
The previously failing authorization matrix passed. These hosted results do
not qualify 2C.

Run `49554120123`'s uploaded schema-v2 SCM report was inspected: SHA-256
`788e75062675b92968e2e39863753a87978c214cc2aa53c1a9985caa68e13c18`.
The failure is localized to `file_entry_cursor_authorization_matrix`: after
the test requests service stop, it edits the catalog and starts immediately;
SCM returned Win32 1056 (`ERROR_SERVICE_ALREADY_RUNNING`). Cleanup passed and
qualification remains none. The report validator's missing-case failure is a
consequence of that early stop. Bounded `wait_stopped` checks now separate
each stop from the catalog edit/restart in `748f999`; native SCM validation
passed in run `49560599886`.

The native Windows SCM job from run `49551943713` (`26395ac`) has now
completed. Its schema-v2 report validates at
`/tmp/ozmaos-495519-scm/ozmaos-windows-service-scm.json`, SHA-256
`52a7d6e777b27ab13f6d82bf0501231c0214aa33c348e863491c58ee76113d49`; it
records 38 cases, 58 stages, `failure=null`, `cleanup=passed`, and
`qualification=none` on Windows Server 2025 Datacenter build 26100. The
complete workflow passed all six jobs, including Core/QEMU; this remains
development evidence only and does not qualify 2C.

### Controller A6 publisher-signing reconciliation (2026-12-15)

OzmaOS portable-app publishers now have an ML-DSA-65 v3 envelope with a
dedicated signed domain/profile, explicit algorithm and key ID, signer
fingerprint, executable digest, and canonical manifest. The root-owned runtime
catalog selects ML-DSA-65; the unpublished catalog rejects Ed25519 v1/v2, and
the development signer now exposes only ML-DSA-65 commands. Vectors exercise
wrong key, downgrade, tampering, catalog selection,
and rejection of a consumed host challenge after replay-journal reopen. A
focused ML-DSA regression also proves the same signed envelope accepts a fresh
host challenge after journal reopen, then rejects replay of that challenge.
This is the OzmaOS side of A6, reviewed jointly for domain and algorithm
alignment; shared signed-byte interoperability fixtures remain open. Component releases, device-update contracts,
generation descriptors, portable-app publishers, trial outcomes, and
controller capabilities retain separate domains and trust policies.
The A6 component-release/distribution domain has no OzmaOS signer, release
envelope parser, distributor verifier, or runtime trust callsite in this
revision. The component signer located in the Rust controller is the only
implementation found; OzmaOS does not execute or consume that profile, so no
cross-consumer signed-byte claim is made. Portable-app publisher trust remains
separate.
Controller A6 at `controller-migration/a5-shared-crates` (`92d81b1`) reports
six domains: component releases, device updates, portable-app publishers,
core generations, trial outcomes, and controller capabilities. This records
controller SDK coverage; it does not establish a corresponding OzmaOS device
update profile or transfer its trust. Development key generation is not
production publisher enrollment or key custody; see the A6 ledger row and
[`pqc-alignment.md`](pqc-alignment.md).

Joint review confirms alignment for the portable-app publisher, core-generation,
and trial-outcome domains: OzmaOS has dedicated domain-separated messages and
its `ml-dsa-65-v1` alias maps to SDK suite ID `ml-dsa-65`, byte `2`. The SDK
branch reviewed at `92d81b1` has later descendant `3ea013d`; neither is a
released pin. SDK tests cover KATs, wrong-domain/key, downgrade and tampering,
while OzmaOS publisher tests cover fresh host challenges and durable replay
rejection after journal reopen. There is still no shared SDK/OzmaOS publisher
fixture proving positive and negative interoperability. In particular, the
controller-capability domain is not trusted by the portable-app catalog, and
portable-app challenge replay is distinct from controller request-ID receipt
replay. Keep enrollment, membership, revocation, status and peer-wire formats
out of this review.

The controller migration plan reports its SDK A6 crypto-agility work passed
(`ce14ae4`…`92d81b1`), including internal known-answer, downgrade, and
six-domain tests. Its A4.3 acceptance still requires agreement between A4 and
A6 vectors. Code review confirms that OzmaOS and the controller both map
`ml-dsa-65-v1` to suite byte `2` (`core/ozmad/src/generation.rs`,
`core/ozmad/src/portable_app.rs`, and `ozma-component/src/signing.rs`). This
suite-byte mapping does not make the signed messages interchangeable. It is
also declared in the A4.3 SDK candidate `87ddfe8`:
`spec/crypto/algorithms-v1.json` maps alias `ml-dsa-65-v1` to registry ID
`ml-dsa-65`, code `2`, and declares distinct `portable-app-publisher`,
`core-generation`, `trial-outcome`, and `controller-capability` domains. That
candidate is not either preserved SDK pin, and no two-consumer run demonstrates
vector interoperability. The formats intentionally frame their signed
messages differently: OzmaOS generation, trial-outcome, and portable-app
profiles each have distinct domains and fields. The controller
`suite-byte-v2` helper is the component/release profile; the candidate's
controller-capability profile instead uses `algorithm-id-v1` framing. The
candidate's crypto-policy fixture uses deterministic placeholder signature
bytes to test policy and framing;
the ML-DSA known-answer vectors are separate. These do not replace positive
and negative per-domain vectors using real ML-DSA signatures. Joint acceptance
should run the algorithm KAT and alias checks, then separate signer/verifier
vectors for each signing domain, including wrong-domain rejection. The ML-DSA
v3 publisher signature is reusable across fresh host challenges; the durable
journal consumes challenge nonces, binds them to the signer fingerprint, and
re-verifies accepted envelopes after reopen. Existing negative evidence rejects
reuse of a consumed challenge. The focused
`ml_dsa_reusable_signature_accepts_fresh_challenge_after_reopen` test passes,
proving fresh-challenge acceptance after reopen and rejection of that
challenge's replay. These challenge-proof replay cases are separate from
controller request-ID receipt replay and do not demonstrate a controller
publisher replay journal. OzmaOS's
`portable-app-manifest-v3` is a separate profile; controller capabilities use
SDK algorithm IDs and verifier policy. Reconcile identifiers and fixture
inputs according to each profile without forcing identical signed bytes or
reusing portable-app catalog trust for controller capability manifests.
Preserve separate signing domains and trust records.

### Controller A4 dispatch-to-workload pilot (2026-12-15)

Current OzmaOS coverage is a backend slice, not the controller's public A4
dispatch record. The local broker envelope carries protocol version, request
ID, operation, and payload; authenticated peer/session identity and grants are
verified out-of-band. Workload payloads carry workload ID, expected store
revision, backend, and artifact digest. The signed-app QEMU path covers
configured Submit → Running observation → Stop → Stopped observation, plus
missing-config and conflicting-storage denial. Exact retry and saga recovery
are covered by model/process-restart tests. Duplicate-key, oversized-frame,
and generic denial checks are broker unit tests. These layers provide useful
coverage, but they do not yet implement the A4 mapping from capability manifest
to dispatch template, instance, lease, and observed controller state.

The authenticated RuntimeHandler dispatch test now simulates a lost reply after
the Submit handler commits: the first response is reported unavailable, and an
exact retry through the same authenticated handler returns the original
reservation receipt with `replayed=true` and no second Running backend apply.
It also verifies changed workload content under that request ID returns
Conflict without another desired or backend record. A follow-on revocation
check removes the peer binding before a new Submit authorization; the request
is denied and the full desired snapshot and backend apply counters remain
unchanged. This proves revocation before authorization, not revocation of a
context already minted or atomicity across the authorization-to-handler race.
This remains model-level dispatch evidence; actual Unix-socket/QEMU
commit-then-timeout recovery is still open. Provider-unavailable observation
and stale-context fencing remain open. The joined 3B settings/generation
path is separate and does not prove workload dispatch. No native-host A4
dispatch result or qualification is claimed; see the A4 row in
[`work-ledger.json`](work-ledger.json).

| A4 path element | OzmaOS evidence | Remaining controller integration |
|---|---|---|
| Caller and grants | The QEMU O1 framed-transport probe binds kernel PID/UID/GID to a fixture-only allowlist and fixed test context. Existing local broker paths bind peer credentials and app/session context. | Production controller identity and authenticated provider grant are not composed. Verify both controller scope and provider grant at every effect boundary, including revocation/in-flight-effect behavior. |
| Manifest to instance and lease | `CapabilityDispatchRecord` durably joins qualified controller/principal/instance/session identities, manifest/template, SDK lease ID/scope, workload ID, `ResourceLease` ID and OS fencing epoch. The shared P2 fixture supplies trusted manifest/admission decisions synthetically. | No production controller capability-manifest/dispatch-template resolver or authenticated admission mapping. The A44 QREF/provider-grant proposal remains a candidate, not an agreed/promoted consumer contract. |
| Lease delivery and launch | QEMU/native P2 gives a one-use launch secret to the exact authenticated child. `register_worker_leases` validates a complete SDK lease vector against a typed resolver and can deliver a development ABI 1.1 registration frame. `SdkServiceDispatchLease.epoch` is durable and is bound through launch and readiness; the worker handshake candidate is version 7. `ResourceLease` and fence records reserve and drain OS resources. | No production trusted manifest/grant resolver or provider enforcement of SDK epochs on every effect. A one-use launch secret is not a service lease, and the OS fencing epoch cannot substitute for an SDK lease epoch. Hot-swap handoff has a durable model but is not connected to route withdrawal, O1 lifecycle, successor reservation, or effects. |
| Dispatch to mutation | O1 framed `UnixStream::pair` exercises Capabilities, Prepare, Start/exact retry, Observe, Reconcile, Revoke, Stop and Cancel against the development lifecycle handler. Prepare receives a trusted fixture-resolved `CapabilityPrepareRequest` out of band, commits the desired revision/resource lease with no spawn, and persists through the QEMU receipt wrapper. A dropped Start reply replays the exact terminal response after journal reopen with one inner start effect and one owner. Reconcile reports recovery without readmission/replacement; Revoke uses signed revocation and fence/drain. The fixture-only authorizer and grant are synthetic. | Production manifest/admission and provider-grant resolution, receipt policy/durability, production endpoint installation, actual Ozmad Supervisor restart adoption, and Kiro's `WorkloadBackend` adapter remain separate gates. |
| Mutation to observed state and cleanup | Authenticated worker readiness is bound to exact child/dispatch/generation/lease and replayed after journal reopen. Revoke, fence/drain, late-readiness denial and cgroup cleanup are covered; same-owner readmission returns `RecoveryRequired` without replacement. | No controller event/state correlation through the Kiro adapter, no Ozmad Supervisor restart adoption, and no proof of stale-handle rejection across the joined production boundary. Hard containment is proven only in the opt-in cgroup guest. |

These layers establish OS backend behavior, not end-to-end A4. Keep
challenge-nonce consumption for portable-app publisher proofs separate from
controller request-ID receipt replay; neither vector family substitutes for
the other. The live controller A4.3/A4.4 material still marks qualified
identity and provider grants for joint review. Keep the SDK pins below as
historical evidence of the lease-identity divergence. They do not impose a
deployed-wire compatibility requirement because the capability contract is
unpublished. Select one canonical candidate contract and run each consumer
against it before promotion; see the 2026-12-16 Kiro handoff review below.

### Controller P1 result and O1/P2 ownership (2026-12-15)

#### Kiro handoff review (2026-12-15)

**O1 ownership and call surface:** OzmaOS owns O1's provider API and the P2
provider-side lifecycle; Kiro owns the controller `OzmadWorkloadBackend`
adapter behind `ozma-capability::workload::WorkloadBackend` and the controller
adapter run. The adapter should call a new versioned, authenticated
`CapabilityWorkerControl` surface implemented by OzmaOS. That surface composes
the existing `CapabilityWorkerControl` coordinator with
`MeshWorkloadBrokerService`, `MeshWorkloadService`, and `LocalLeaseCoordinator`
for trusted dispatch resolution, admission, spawn, readiness, fencing, and
drain. It must not call `NativeProcessBackend` directly or treat the existing
mesh broker Submit/Get/Stop operations as the O1 contract. On OzmaOS, Ozmad
owns spawn, restart, containment, adoption, and launch delivery; the controller
retains observation plus its host `fence_generation` and `readmit` hooks.
The endpoint is not yet installed in production composition, and no joined P2
result exists.

**A4 field-map review:** SDK worktree
`/applications/data/projects/ozma-wt/sdk-a44` at
`3a38e61f5967b5671a7fe7a5151eb6781922d480` labels A44-QREF and
A44-PROVIDER-GRANT as non-normative proposals, absent from schemas and 1.1
frames. QREF is directionally sound for qualified `{mesh,id}` principal and
session references. Resolve whether `mesh` means mesh ID or key fingerprint
and define cross-mesh node principals. Since the contract is unpublished,
make qualified identity canonical in the candidate ABI minor and reject peers
that do not negotiate it; do not add a legacy text fallback. The provider grant should be
checked at the provider effect boundary in addition to controller scope. The
draft still needs agreement on canonical field spelling (`provider_grant` vs
`providerGrant`), trusted issuer/integrity, principal/instance/generation/
request binding, object syntax, expiry, and in-flight revocation. Unsigned
grant metadata copied into worker context is insufficient; specify an opaque
or authenticated provider-issued capability bound to dispatch, provider,
principal/session, operations/objects, audience, expiry and request, with
provider-side effect-boundary verification. Both remain draft; keep pins
`549db9b` and `cb78be1` unchanged pending reviewed fixtures and two-consumer
results.

**A6 signing review:** SDK candidate `92d81b1` aligns the explicit
`ml-dsa-65-v1` spelling with registry `ml-dsa-65` suite byte 2. Preserve six
separate domains and trust policies: component releases, device updates,
portable-app publishers, core generations, trial outcomes, and controller
capabilities. No publisher trust transfers to controller capabilities.
Shared positive/negative SDK-to-OzmaOS vectors and two-consumer evidence are
not yet present, so this is suite alignment, not interoperability or
promotion. OzmaOS's portable-app publisher regression accepts the same signed
envelope with a fresh host challenge after journal reopen and rejects replay
of the consumed challenge. That nonce-replay proof is distinct from controller
request-ID receipt replay; the two must keep separate fixtures and no receipt
or trust record should cross domains. Enrollment, membership, revocation,
status, and peer-wire formats remain out of scope.

**A4.4 lease overlap:** OzmaOS has reusable `ResourceLease`,
`LocalLeaseCoordinator`, `FenceCommand`, and `FenceAcknowledgement` semantics,
plus staged fence/drain patterns. The O1 dispatch record preserves the SDK
service-dispatch lease identity/scope separately from the Ozma workload and
resource lease IDs and the resource fencing epoch. These are reusable local
records and enforcement semantics, not interchangeable SDK lease wire
records: `ResourceLease` lacks controller principal/instance/session scope,
and admission reservation IDs are not worker fencing epochs. There is no
generic exclusive hot-swap lease handoff record. A4.4 should map the separate
identities and require old-owner fence plus drained acknowledgement before
replacement authority is delivered.

Kiro's P1 joined-slice gate passed on `controller-migration/p1-grid` at
`733d4ab04` (results recorded from the release run at `4859c9dbf`). The same
Rust edge served the grid through legacy Python, a Python worker, and a Rust
worker: all 42 fixture steps matched; denied access and node-registration
compatibility passed. The rollback rehearsal sent 4,813 requests, kept all
1,288 committed claims, sampled one live owner throughout, and observed
1.3–1.7 seconds of grid unavailability per switch. See the retained
[`controller-p1-pilot-evidence.md`](controller-p1-pilot-evidence.md), which
pins the source worktree report revision and SHA-256.
This validates the controller host cutover and rollback; it does not test an
Ozmad workload backend. Its authenticated split-worker path used a core-local
legacy JWT shim and `legacy:<sub>` principal, so it does not establish
qualified mesh principal/session identity or production peer authority.
The conventional-host B1 supervisor's source revision and implementation
summary are retained in
[`controller-b1-workload-supervisor-evidence.md`](controller-b1-workload-supervisor-evidence.md)
so the cross-repo ledger does not depend on a machine-local worktree path.

Ownership for the next step: Kiro owns the controller-side O1 adapter behind
`ozma-capability::workload::WorkloadBackend`; OzmaOS owns the provider surface
and the joined P2 acceptance run. Kiro's controller adapter should call a
versioned authenticated `CapabilityWorkerControl` surface. It must not call
`NativeProcessBackend` or treat the existing mesh broker operations as the
complete O1 protocol. The new surface should persist a versioned dispatch
record linking capability manifest and template, qualified instance/session,
SDK lease identity, internal workload ID, and Ozma resource lease without
flattening those identities.

The control surface should provide typed prepare, commit/start, observe
readiness, stop/cancel, readmit-or-fence, and trusted revoke stages. `prepare`
resolves the signed dispatch to a locally registered artifact and validates
the principal, grants and backend requirements, and returns a truthful
`BackendCapabilities` report; commit persists intent and lease/fence state
before execution; launch handles are minted and delivered by Ozmad, never
passed as raw request JSON. `observe` distinguishes process state from
application readiness. Restart either adopts the exact same owned worker with
a renewed host readmit or records uncertainty and fences/drains before any
replacement. Revocation persists before effects and releases capacity only
after exact drain acknowledgement.

Compose this surface over
[`MeshWorkloadBrokerService`](../core/ozmad/src/mesh_workload_broker.rs),
[`MeshWorkloadService`](../core/ozmad/src/mesh_local_admission.rs), and
[`LocalLeaseCoordinator`](../core/ozmad/src/local_lease_coordinator.rs) for
membership, local admission, desired state, fencing and drain. Those are
node-local executor/admission components. The mesh broker is a development
composition seam today; production `main` does not install it. Existing
`WorkloadObserved::Running` is not application readiness and the native
process backend conservatively reopens prior running work as `Lost`, not
readmitted. Controller `CapabilityHost::fence_generation` and `readmit` remain
host lifecycle hooks; Ozmad owns spawn, restart, containment, adoption, and
launch delivery.

P2 will use the shared lifecycle fixture through both the conventional-host
supervisor and the Ozmad development backend: admit once, start, observe
readiness, interrupt a reply, restart, reconcile, revoke, stop, and verify
cleanup. Acceptance requires one live owner, one committed effect, no
privilege expansion, and no stale handles; unsupported paths are recorded.
QEMU process/restart evidence stays development-only. The OzmaOS broker's
current app-owned Submit/Get/Stop path and the model-level lost-reply test do
not close this controller-to-provider slice. The existing mesh restart,
fence/drain, and revocation tests are foundations, not O1 acceptance: they do
not establish application readiness, launch handoff, manifest-to-capability
mapping, successful readmission, or revocation of an already issued worker
handle end to end. Focused OzmaOS tests pass for durable desired-before-start
and exact-replay behavior, lost-start reopen without relaunch, revoked-workload
stop retry through fence/drain, native-process restart to `Lost`, and held
capacity through restart until drain acknowledgement (5/5). These are local
model tests, not a joined P2 result.

The current development increment adds `capability_worker_channel.rs`: a
versioned accepted-Unix-stream hello consumes a one-use launch handle, checks
kernel peer credentials through an injected host policy, returns generic
denial, and creates a revocable session tied to the stream peer. Sensitive
frame input is zeroized. Session helpers allow the handler to recheck liveness
and serialize an effect against registry revoke. Focused hello tests (2),
launch-registry tests (4), and `cargo check -p ozmad --features qemu-smoke`
pass. A development-only `BrokerListener::run_capability_workers` now serves
accepted worker channels with a hard active-task bound, closes the session on
every task exit, interrupts streams and joins tasks on shutdown. Its focused
listener integration test passes and confirms disconnect cleanup. The listener
is still gated to tests/QEMU and is not installed in production `main`; the O1
control protocol is not composed with it. `NativeProcessWorkerPeerPolicy` now
checks the kernel peer PID against the exact live direct child retained by
`NativeProcessBackend`, rejecting same-UID siblings and a PID after the child
has been reaped. The shared-registry hello path runs that backend check between
registry locks and rechecks the binding when consuming the handle, avoiding a
backend/registry lock-order race. This policy is development plumbing: no
production composition binds a trusted dispatch resolver to the launched
backend, and no cgroup identity check is wired. The shared P2 fixture still
uses a fake backend and does not prove a controller-to-Ozmad round trip,
readiness, same-owner re-adoption, or authenticated handle delivery. The
concrete O1 ownership remains Kiro for the `WorkloadBackend` adapter and
OzmaOS for this provider API and joined P2 run.

A focused native-process integration test now exercises the lower launch path:
a same-UID sibling submits the valid handle and receives generic denial without
consuming it; the actual child started by `NativeProcessBackend` receives the
one-shot environment handle, authenticates through the bounded listener as the
exact live direct child, sends readiness on that session, and is then stopped
and cleaned up. The handler records readiness only after checking the session
and binding the effect to the authenticated workload. This is stronger local
launch-channel evidence, but the test constructs its dispatch binding directly;
it does not run `CapabilityWorkerControl`, `MeshWorkloadService`, provider
grant resolution, lost-reply recovery, or the shared P2 lifecycle fixture.

### Joint A4/A6 review response (2026-12-15)

OzmaOS accepts the direction of the SDK `sdk-a44` A44-QREF and
A44-PROVIDER-GRANT proposals for joint review, with the following contract
conditions before either is frozen:

- Qualified principal and session references must preserve `{mesh,id}` all
  the way through capability context. Define whether `mesh` is a stable mesh
  ID or key fingerprint, and define qualified cross-mesh node principals.
  Negotiate the new wire minor explicitly; reject ambiguous legacy text before
  effects. This does not change the pinned `service-dispatch/1` lease identity
  semantics at `549db9b`, which already permit qualified scopes.
- Provider grants must be verified authority, not caller claims. Bind each
  grant to issuer, principal, capability instance/generation, request,
  permitted operations/objects, and expiry. Decide per-request versus
  per-session evaluation and define revocation for in-flight effects and
  canonical object naming. Align the prose `context.provider_grant` spelling
  with the draft JSON `providerGrant` before publishing a wire schema. An
  effect requires both controller scope and provider grant.
- Keep three lease identities and one fencing epoch distinct in the dispatch
  record: SDK service lease, Ozma resource reservation, worker-delivered lease authority, and the
  Ozma fencing epoch. `ResourceLease`, `FenceCommand`, and
  `FenceAcknowledgement` are reusable OzmaOS persistence/fencing records;
  they are not replacements for SDK lease records. The development
  coordinator preserves this mapping and holds capacity until a matching
  newer-token drain acknowledgement. It does not yet deliver worker grants,
  establish external enforcement, or perform an A4.4 hot-swap handoff.
- The A6 review accepts common algorithm IDs and explicit mapping of
  `ml-dsa-65-v1` to suite byte `2`, while retaining six independent signing
  domains and trust policies: component releases, device updates,
  portable-app publishers, core generations, trial outcomes, and controller
  capabilities. Enrollment, membership, revocation, status, and peer-wire
  formats remain outside this review. Shared suite identifiers do not imply
  shared signed bytes, keys, or trust. Require real per-domain signer/verifier
  vectors, including wrong-domain rejection, before claiming interoperability.

The O1 ownership decision is unchanged: OzmaOS builds the provider surface;
Kiro builds the controller adapter and owns the controller side of P2. The
adapter calls a new versioned, authenticated `CapabilityWorkerControl` API
implemented by OzmaOS over the existing in-process coordinator,
`MeshWorkloadBrokerService`, `MeshWorkloadService`, and
`LocalLeaseCoordinator`. Those current components are development seams, not
the authenticated provider API. Preserve pins `549db9b` and `cb78be1` as
historical evidence; their lease identity difference is not a deployed-wire
compatibility requirement. Promote the selected candidate after both
consumers pass its reviewed conformance vectors.

**Field-map follow-up:** the SDK draft's lease-delivery row is not yet
represented by an interoperable A4 record. OzmaOS currently persists the SDK
lease ID/scope, resource lease ID, and resource fencing epoch; the launch
binding carries those identifiers but does not itself deliver usable lease
authority to the worker. O1 must deliver any worker lease authority over the
authenticated launch channel, bound to dispatch, generation, SDK lease,
resource lease, and epoch, and the provider must enforce the epoch at each
protected effect. Reusing `ResourceLease`, `FenceCommand`, and
`FenceAcknowledgement` covers OzmaOS reservation and fence/drain semantics,
not the SDK lease wire record or worker grant. No generic exclusive hot-swap
handoff record exists: A4.4 must require the old owner to be fenced and drained
before the replacement receives authority.

The O1 provider-side scaffold is in
[`capability_dispatch.rs`](../core/ozmad/src/capability_dispatch.rs). Its
bounded schema-v2 store atomically persists prepared dispatch mappings,
scoped replay receipts, and lifecycle intent/evidence, with a private
single-writer lock on Unix. The schema-v2 identity record preserves qualified
principal, instance and session, SDK lease identity and scope, Ozma workload
ID, resource lease ID, and that exact lease's fencing epoch separately.
Lifecycle state distinguishes
start intent, process observation, application readiness, uncertain recovery,
stop/revocation intent, fencing, and drained terminal states. Reopened
nonterminal work requires inspection or fencing; exact newer fence epoch and
drained effects are required before stop/revoke completion. Start intent must
match the fencing epoch in the persisted resource lease. Fourteen focused
tests cover those transitions, replay, identity scope, and unsafe/corrupt
storage. This remains a persisted-model scaffold: there is no production
broker operation, verified manifest/grant resolution, authenticated worker
handshake, actual readmission, or joined P2 lifecycle. The local workload
backend now has a fail-closed `prepare_launch` hook and native-process adapter:
it keeps a one-shot socket path and generation handle in memory, passes them
to the child as the B1 `OZMA_CAPABILITY_SOCKET` and
`OZMA_CAPABILITY_LAUNCH_HANDLE` environment values, and excludes them from
desired state and journals. The owned handle string is zeroized when dropped;
the handle remains present in the launched worker as required for its
handshake. A development-only `capability_launch` registry now mints random
one-use handles from the persisted dispatch mapping, binds them to generation,
workload, SDK lease, resource lease and fence epoch, stores only a digest, and
invalidates pending handles on fence or dispatch revoke. `LaunchSecret` can
only be constructed inside the Ozmad crate. Registry drop invalidates pending
handles on restart. This is issuance/consumption plumbing only: no worker socket
handshake authenticates the peer or binds a persistent channel, and no stale
established-session revocation is implemented. The P2 fixture mints through
the registry but still uses a fake backend and correctly records authenticated
launch delivery as unsupported.

`MeshWorkloadService` now separates `prepare` from `start_prepared`: prepare
commits desired workload and resource reservation without touching the
backend, and start requires the exact committed revision and revalidates the
reserved lease before execution. The compatibility `submit` API composes both
steps. Focused tests cover preparation without effects, revision mismatch,
idempotent start retry, and uncertain interrupted-start recovery without
relaunch. This is a useful Ozmad adapter seam for O1. The authenticated
`CapabilityWorkerControl` endpoint and worker handle handshake remain open;
P2 remains open.

### O1 runtime integration audit (2026-12-16)

The dedicated transport itself is reusable in production builds:
`BrokerListener::run_capability_control` serves the bounded O1 protocol from
`capability_control_protocol.rs`. The effectful `CapabilityLifecycleHandler`,
`CapabilityWorkerControl`, launch registry, and outer receipt journal remain
test/QEMU-only. The development handler now implements read-only Reconcile
(reporting recovery without adoption or replacement) and signed-revocation
Revoke through fence/drain; O1 Prepare remains unsupported. `main` opens the
ordinary workload store/backend but its runtime
listener is composed with `mesh_workloads: None`; it does not construct the
O1 authorizer, service, or dispatch resolver.

The normal broker listener is currently the sole mutable owner of the
workload store/backend. Installing a second listener with independently
mutable copies would violate one-owner and receipt ordering guarantees. O1
must either be served by the existing runtime actor or use an explicit
serialized command channel to it. Production composition also lacks a
controller peer-to-principal binding and provider-grant verifier. The
`SessionAuthority` app-session registry is not that controller identity
source, and mesh membership/workload-owner checks do not prove an A4 provider
grant. Keep effectful O1 requests fail-closed until those inputs are resolved.

The next provider slice is an O1 command path through the existing single-owner
runtime, first for an already admitted dispatch and with a trusted peer/grant
resolver plus production-scoped receipts. Admission needs an agreed, trusted
intent record; restart reconciliation needs an exact host readmit proof; the
new signed-revocation handler still needs production authorization and
composition. These remain open gates; synthetic QEMU authority and the
`UnixStream::pair` receipt probe do not satisfy them. The latest development
Reconcile/Revoke result is recorded in
[`p2-lifecycle-development-evidence.md`](p2-lifecycle-development-evidence.md).

The O1 preparation seam now also supports `prepare_with_reserved_lease`,
which reuses the exact caller-authorized `ResourceLease` and validates its
owner, request, workload and policy digests, claim, operation set, target,
current authorization, and fencing token before linking desired state. This
avoids taking a second reservation for one dispatch. The dispatch store also
exposes a bounded deterministic recovery snapshot over all persisted dispatches
with lifecycle state and a `recovery_required` marker; this is enumeration for
reconciliation, not permission to restart or adopt. These primitives do not
solve the remaining cross-store crash saga. `LocalLeaseCoordinator` exposes its
fence protocol in three durable/effect phases: `begin_fence` persists and
returns the exact command, `fence_and_drain` performs the backend effect
without releasing capacity, and `confirm_fence` releases capacity only after
the exact drained acknowledgement. Its existing `stop` composes those phases.
`CapabilityWorkerControl` persists the matching dispatch fence intent between
`begin_fence` and `fence_and_drain`, then records the exact drained
acknowledgement before capacity release.

The development-only `CapabilityWorkerControl` composition now consumes these
stages in process. Its read-only `observe` method joins the dispatch mapping,
local desired/process observation, resource lease/fencing epoch, lifecycle
readiness, and recovery-required bit without treating process-running as app
readiness. Its caller must authorize the selected dispatch; this method is not
yet wired to the O1 endpoint. It prepares the dispatch against the exact reserved lease,
records start intent before `start_prepared`, binds process observation to the
recorded lease/revision/generation, and journals stop or revoke intent and the
matching drained fence acknowledgement before capacity release. Three focused
coordinator tests and one fixture-driven P2 test observe the dispatch journal
inside backend callbacks: prepare has no start effect, an exact retry starts once,
readiness is recorded, stop and revoke fence intents precede backend effects,
and terminal stopped/revoked records survive dispatch-journal reopen. An
interrupted start persists `Uncertain` and blocks a second start after
reopen. Recovery can now proceed by an authorized stop: if fence/drain is
pending, both dispatch and resource journals reopen held, and only the exact
original stop request can resume the same fence command; capacity is released
after its exact drain acknowledgement. This establishes a fail-closed stop
reconciliation path, not adoption/readmission. A terminal dispatch also rejects
old readiness evidence. The native backend now accepts one-shot launch
authority through `prepare_launch` and passes the socket path and handle to
the initial child environment without journaling them. The QEMU development
path now exercises handle delivery, authenticated worker readiness, O1 framed
Start/Observe/Reconcile/Revoke/Stop/Cancel and receipt replay under a synthetic
peer policy. Production controller identity, provider-grant and artifact
resolution, actual Ozmad restart readmission, cross-restart stale-handle
rejection, and execution by Kiro's host adapter still need evidence. The current
OzmaOS-only fixture result is recorded in
[`p2-lifecycle-development-evidence.md`](p2-lifecycle-development-evidence.md).
The development P2 sequence is captured in
[`capability-worker-lifecycle-v1.json`](test-vectors/capability-worker-lifecycle-v1.json).
The current candidate adds SDK lease epoch 1; SHA-256 is
`8066c71575d29bd5cde9b0040b8db06d18dd27379175cdd0df7e0ff9feeece73`.
Earlier QEMU evidence used fixture digest
`e9af0784cba805531ccea53c3698aeec421bf5f740bcbc8d76edcc8903033b69`. This is
a candidate shared fixture for Kiro's host adapter and Ozmad, not an SDK wire
contract; it uses synthetic test grants and calls out the A44 identity proposal
as pending. Joint review of the fixture and evidence format is still needed.
The host-side B1 adapter on `controller-migration/b1-capability` (worktree
HEAD `ab753a4e5`) expects synchronous `capabilities`, `inspect`, `apply`, and
`prepare_launch`. Ozmad's internal [`WorkloadBackend`](../core/ozmad/src/workload.rs)
now exposes those methods, with `prepare_launch` failing closed by default and
the native process backend implementing one-shot local environment delivery.
The O1 lifecycle handler remains development-only, not a production
authenticated RPC or trait adapter. QEMU now exercises Start/Observe,
read-only Reconcile, signed-revocation Revoke, Stop, and Cancel through the
framed O1 handler with receipts. Reconcile reports recovery without asserting
readmission or starting a replacement; same-owner adoption remains
unsupported. Kiro's adapter has not run the candidate fixture; the trait
shape alignment is not provider conformance evidence.
The lifecycle modules remain behind `cfg(test|qemu-smoke)` and production
`main` does not install them; keep broker composition fail-closed. Kiro owns the controller
`WorkloadBackend` adapter, while OzmaOS owns this versioned authenticated
provider boundary. The existing Ozmad lease/fence records are reusable for
OS-side resource reservation and monotonic fencing through an explicit
versioned mapping; they do not replace or flatten the SDK service-dispatch
lease.

The P2 readiness audit found no controller `OzmadWorkloadBackend` adapter or
joined runner in P1 (`ozma-p1`, `controller-migration/p1-grid`, `733d4ab04`)
or B1 (`ozma-b1`, `controller-migration/b1-capability`, `ab753a4e5`). A
separate controller candidate branch `codex/controller-o1-backend` now
parameterizes `Supervisor` over `SupervisorBackend` (`8a9fda505`), tests that
injected seam (`43deeab5d`), and adds a transport-backed `OzmadWorkloadBackend`
client (`f56cd9afd`). It sends O1 schema-v3 requests over a peer-checked Unix
socket, keeps `ozc1_` lifecycle authorization separate from A4 `pg1_` grants,
uses deterministic effect request IDs and exact credential replay, omits the
controller launch secret, reports unsupported enforcement until authenticated
capabilities are returned, and requires fence/drain release before Stop
succeeds. Its 30 package tests and focused 8-test O1 selector pass with
warnings-denied Clippy. Those tests use a local protocol fixture, not the
OzmaOS endpoint. The candidate remains separate from `Supervisor`: B1's
`SupervisorBackend` still requires native PID/signal/termination operations,
and the production O1 listener, trusted credential issuer and joined fixture
are absent. The injected-backend test alone does not prove controller-to-O1
execution. The candidate branch is pushed to
`origin/codex/controller-o1-backend` at `7ab4d8b74` for review; it is not merged
to controller `main`. B1 still supplies the conventional-host supervisor. The selector
`p2_shared_fixture_runs_through_recovery_revoke_stop_and_cleanup` in
`mesh_local_admission.rs` remains a fake-backend coordinator check. Its native
process companion and the QEMU probe cover the worker channel and development
O1 handler; they do not call Kiro's local adapter. Readmission after an actual
Ozmad process restart remains unsupported. Do not report the joined P2 gate as
passed until the adapter invokes O1 and the fixture's acceptance assertions
run end to end.

Transport integration is a separate gate: `contracts/broker` has a closed
operation enum on global protocol v1, and production `main` currently passes
`mesh_workloads: None`. A separate `capability_control_protocol` scaffold now
defines schema version 1, a closed O1 operation enum, bounded request IDs and
64 KiB envelopes, strict duplicate-key/envelope parsing, a closed dispatch
selector payload, and response binding to the request ID. The selector is
only a lookup key: Ozmad must resolve identities, lease state, grants, and
artifacts from trusted records. The accepted-stream path reads kernel peer
credentials and runs an O1-specific preflight and authorization interface,
then dispatches only after authorization;
`BrokerListener::run_capability_control` can host it on a separate socket
path without using broker-v1 request types. The QEMU development probe composes
this transport with the worker channel, lifecycle handler and receipt journal.
Production still lacks trusted controller binding, a verified artifact/grant
resolver, composition inside the single-owner runtime, a dedicated production
socket, and a joined P2 result. The request payload remains a dispatch selector;
the provider must resolve all authority from trusted state.
The control operation enum no longer accepts `readiness`: only the separate
authenticated worker channel can submit readiness evidence, so the controller
cannot assert that its workload became ready. A negative protocol test checks
that such a controller request is rejected. The other O1 protocol gaps remain.
Handlers must reject untrusted claims and resolve authority out of band. Keep
production fail-closed and do not silently bump the global frame version. The
pending provider-grant draft is not yet sufficient effect authority because
issuer integrity and binding to principal, instance/generation, and request
are unresolved.

### A4 field-map review: identity, provider grants, and leases (2026-12-15)

The `sdk-a44` `Pending joint review` section proposes qualified
`{mesh,id}` principal/session references (A44-QREF) and `context.provider_grant`
(A44-PROVIDER-GRANT). The direction is sound: reject ambiguous identity text
before effects and require both controller scope and the provider's own grant
at the provider effect boundary. These remain non-normative proposals outside
the pinned schemas. Because the candidate is unpublished, select one direct
versioned contract and reject unsupported versions before effects; no old-frame
negotiation or backward-compatibility matrix is required.
Before accepting them, specify whether `mesh` is a stable mesh ID or a key
fingerprint, qualify cross-mesh node principals, and test equal local IDs on
different meshes. Provider grants need integrity and issuer binding, principal,
instance/generation, operation/object scope, expiry and request binding; define
per-request versus per-session authorization and how revocation affects an
in-flight effect. The draft also needs one wire spelling: its prose says
`context.provider_grant`, while the JSON sketch uses `providerGrant` and
`expires_at`. An absent grant must never mean allow for a provider-backed
operation.

OzmaOS review recommendation: `mesh` should identify the stable mesh namespace,
not a signing-key fingerprint; key rotation belongs to trust and membership
records and must not rename principals. A cross-mesh node principal should be
qualified by the mesh authority that authenticated it. Provider grants should
be issued for each request (or be an equivalently narrow, request-bound
capability), and the provider must validate them at the effect boundary. The
provider must serialize revocation with irreversible effects or return an
uncertain result when it cannot establish whether the effect committed.

The controller plan's A4 field-map table predates A4.4 and needs a joint
update before it is treated as the complete mapping. Its statement that the
exclusive SDK lease scope is the instance ID must be separated from shared
session/principal scopes, the worker-delivered SDK lease ID, Ozma's resource
reservation ID, and the resource fencing epoch. Qualified identity is already
permitted by the pinned SDK's lease-scope schema; the pending A44-QREF change
is specifically about capability-wire principal/session context and must not
rewrite pinned semantics. The P1 fixture principal `legacy:<sub>` should be an
explicit rejection vector in addition to the ambiguous text forms already
listed in the draft. These are coordination findings, not edits to the
controller plan or SDK candidate.

Follow-up review of the current A44 draft confirms that lease delivery is an
ABI 1.1 contract change: `register.leases` carries kind-specific lease data
and epochs, and `overlap: forbid` requires a drain/release/epoch/grant
hand-off. The OzmaOS mapping must keep that worker-delivered SDK lease ID and
scope distinct from the internal `ResourceLease.lease_id`, workload ID, and
the exact resource fencing epoch. `WorkloadObserved::Running` remains process
state, not application readiness. The controller plan's field map should add
these rows before it is used as the complete A4 mapping.

The draft now explicitly rejects `legacy:<sub>` as an ambiguous legacy
principal, matching the P1 fixture's shim identity; retain it as a negative
vector alongside equal local IDs on two meshes. The `mesh` meaning and
cross-mesh node principal remain open in the draft. Provider grants still
need authenticated issuer/integrity and explicit binding to provider,
dispatch, principal/session, instance/generation, request, audience,
operation/object and expiry; the field map should call these unresolved
requirements, not existing draft fields. The current proposal's casing is
also inconsistent (`context.provider_grant` in prose and `providerGrant` in
JSON). Keep pins `549db9b` and `cb78be1` as historical evidence only. Settle
the candidate with versioned fixtures and conformance runs by both consumers;
no deployed-wire compatibility gate applies.

OzmaOS already has reusable lease and fencing machinery, but not a directly
reusable `service-dispatch/1` record. [`ResourceLease`](../core/ozmad/src/model/resource_graph_lease.rs)
binds a request, owner, workload and policy digests, issuer/node, resource
claim, permitted operations, expiry, fencing token and phase. The local lease
coordinator persists reservation before start and releases only after a
matching newer-token fence acknowledgement with effect drain; the mesh workload
service rechecks membership before reservation and start. These are local
resource-lease semantics and development evidence, not worker-delivered lease
bindings or distributed authority. `LocalAdmissionController` reservation IDs
are capacity holds, not service lease tokens. Reuse the monotonic fencing and
hold-until-drained rules through a versioned mapping; do not serialize either
OzmaOS record as the SDK lease. Lease delivery, controller instance/session
scope, generic exclusive-lease hand-off, and worker-side epoch enforcement
remain open. No replacement owner may start until the old epoch is fenced and
drained. The reusable OS records are `ResourceLease`, `FenceCommand`, and
`FenceAcknowledgement`, already mapped separately from the SDK lease in the
capability dispatch record. They do not deliver a bounded lease grant/epoch to
the worker or enforce it at the effect boundary. Ozmad has no capability lease
handoff record or operation; the exclusive-volume handoff model is synthetic
and not wired to this path. For A4.4 `overlap: forbid`, keep the new owner
blocked until the exact old-owner fence and drain acknowledgement. The updated
P2 development fixture delivers a one-use launch secret to a child over the
authenticated test worker socket and checks readiness against the exact child
PID and dispatch bindings. The reopen fixture also attempts exact same-owner
re-adoption and confirms `RecoveryRequired`, one committed start and one live
owner; dispatch/workload persistence cannot restore the volatile worker
session. Same-owner re-adoption therefore remains unsupported pending a trusted
host readmit proof bound to owner, dispatch, generation and both lease IDs.
Production stale-handle rejection, controller adapter execution,
provider-grant resolution, and a joined lost-reply/restart transport run remain
open. The existing launch-registry tests do verify that dispatch revocation
invalidates consumed sessions and pending handles.

The NativeProcessBackend variant now also passes the shared lifecycle fixture
with `NativeProcessWorkerPeerPolicy` and the authenticated worker channel. It
binds readiness to the exact live direct child, performs one start effect,
rejects a competing resource lease, replays readiness after journal reopen,
and completes revoke, fence/drain, idempotent stop and cleanup. Its test-only
uncontained launch keeps process-tree containment explicitly unsupported; the
reopen retains Ozmad's child handle and does not prove Supervisor restart
adoption. Provider-grant enforcement and the Kiro controller adapter remain
open, so joined P2 is still not passed. Details and selector are in
[`p2-lifecycle-development-evidence.md`](p2-lifecycle-development-evidence.md).

The A6 review also confirms that the SDK registry's canonical algorithm ID is
`ml-dsa-65`, while `ml-dsa-65-v1` is the historical envelope alias mapped to
suite byte `2`. Preserve existing signed bytes and profile-specific framing;
the six signing domains remain separate. Shared SDK/OzmaOS positive and
negative publisher vectors are still needed for interoperability.

Keep both SDK evidence pins for provenance while documenting the schema
divergence:
Ozma's `sdk/` gitlink is `549db9beb5949d2d99e502ddca838de88d7c43fd` and
standalone SDK `origin/main` evidence is `cb78be13565a06178239a2aeb1fd95b9e2354758`
(`git rev-list --left-right --count 549db9b...cb78be1` is `4 / 79`). The
former uses qualified `{mesh,id}` session/principal lease scopes and rejects
ambiguous unqualified text; the latter's service-dispatch draft uses text
domain scope and adds `hostMesh`. Neither pin is the deployed wire contract.
Choose candidate lease semantics directly, specify them in versioned
fixtures, and validate both consumers before promotion.

The new [OzmaDS integration and rollout plan](ozmads-implementation-plan.md)
is planned work and does not supersede this 2C scope freeze. Its D0–D13 order
is internal to that track; D0 remains inactive until 2C closes or roadmap
steering explicitly pauses 2C and updates the ledger. When activated, follow
D0's compatibility inventory, independent baseline runs, approved subset,
owners, reference hosts, and numerical budgets before contract implementation.

Hosted run `48875592364` on `3735c3d` completed successfully. Its forced-kernel
runtime, signed-app positive and denial cases through mapping READY-to-StatusRead,
settings/OzmaFS route, admitted-workload step, and evidence uploads all passed.
This closes 2B as a guest-tested development gate; production trust and
kernel-path qualification remain open. Hosted run `48883812145` completed
successfully, including native Windows host boundaries, target-neutral Core
runtime-services tests, live Named Pipe and Dashboard pipe smoke, the Core QEMU
image/guest sequence, and evidence uploads. Hosted run `48890849836` separately
passed the native Windows host-test suite containing the new file-entry
operations 35–37 tests; its overall Core QEMU job remains in progress. These
are development results, not production qualification. The provisional kernel
and image remain suitable for transitive development; 0B production provenance
stays open. Full 3B remains blocked until 2C closes.

Hosted run `48959127957` on `87c5d43` passed the native standard-user Windows
host-boundary suite, target-neutral Core runtime-services tests, live Named
Pipe smoke, Dashboard pipe smoke, and authenticated report validation. Earlier
run `48957660615` showed `AccessCheck` rejecting the self-relative descriptor;
run `48958521954` showed that the absolute descriptor also needed the group SID.
The provider now requests and validates owner, group, and DACL, converts the
descriptor for `AccessCheck`, and the previously failing native workload tests
pass. The overall Core/QEMU job is still running. This is native development
evidence; composed service lifecycle, durable OzmaFS, workload recovery, and
full 2C closure remain open.

Hosted run `48970987235` narrowed the remaining SCM start timeout to rejection
of the elevated virtual-service token at the strict workload launch-token
boundary. Keep that boundary closed and use a separate restricted workload
token. The current local fix removes all child privileges except
`SeChangeNotifyPrivilege`, restricts access checks with BUILTIN\Users, and
limits the fixture Users ACE to launch read/execute objects. Service pipe
descriptor validation rejects BUILTIN\Users allow ACEs and complex ACE forms. Hosted runs `48972993914` and `48973673874` found `CreateRestrictedToken`
returning Win32 87. The current revision follows the API contract: restricting
SID attributes are zero, flags are zero so the explicit deletion list is used,
and only `SeChangeNotifyPrivilege` remains. Native SCM validation remains
pending; 2C stays `in_progress`.

Hosted run `48974101593` confirmed restricted-token creation and the general
Windows host suite pass; SCM start reached Running, then the first pipe response
closed with Win32 233. The report omitted service state and runtime trace at the
first failure. Run `48974840480` traced the first failure to peer identity rejection while
the SCM service stayed Running and the pipe security descriptor validated. Run
`48975183288` identified `PeerProcessUnavailable`: the virtual service account
tried to query the runner process before impersonating it. The current fix moves
PID/process/SID/image checks under pipe-client impersonation and reverts before
catalog authorization; native validation remains pending, so 2C stays
`in_progress`.

Hosted run `48975591072` on `4247a2d` passed the native Windows host-boundary
suite, service configuration checks, service install/start, and initial Settings
and OzmaFS writes. WorkloadSubmit returned the intentionally masked
`not_found` denial; restart and workload lifecycle cases were deferred, while
cleanup passed. The retained report has no provider-stage detail. The current
diagnostic increment records authorized-session digest scoping, launch-registry
lookup, image verification, process creation, and journal commit in a private
debug trace and includes that trace plus SCM status if WorkloadSubmit fails.
Windows GNU all-target compilation, formatting, and `scripts/preflight.sh`
pass; native rerun is required to identify and resolve the denial. 2C remains
`in_progress`.

Hosted run `48976572004` on `47fdbd1` repeated those passes and added provider
trace evidence: the authorized session had one allowed digest, the launch
registry matched it, and image verification returned `Denied` before process
creation. The service remained Running and cleanup passed. The new local
diagnostic increment records the image containment, trusted-root policy,
directory ACL, image-open, metadata/final-path, image ACL, and hash stages so
the next native report can isolate the failing check. Diagnosis and lifecycle
acceptance remain open; 2C stays `in_progress`.

Hosted run `48976984471` on `bd820a9` narrowed that denial to
`TrustedLaunchRoot::validate_for_launch`: it unconditionally checked the
service process token before selecting the configured restricted workload
token. The service identity is intentionally privileged for SCM and pipe work;
the child must be validated against the restricted token it actually inherits.
The unconditional service-token check is removed when an explicit workload
token exists, while the no-token path retains the inherited-token policy. The
native SCM rerun remains required; 2C stays `in_progress`.

Hosted run `48977297568` on `6a64a56` passed trusted-root validation, launch
directory checks, image open, ACL validation, and digest verification. Submit
then failed with `Denied` in `create_contained_suspended`; the service remained
Running. The current increment records job creation and resource-limit setup,
`CreateProcessWithTokenW`, and job assignment separately. Native SCM rerun is
required to identify the process-creation failure and continue lifecycle
acceptance; 2C remains `in_progress`.

Hosted run `48977759084` on `1ea605a` showed job creation and resource-limit
readback pass, then `CreateProcessWithTokenW` returned Win32 5
(`ERROR_ACCESS_DENIED`); job assignment was not reached. The native report does
not yet establish which token or API access check caused the denial. Run
`48978262796` on `5efa354` then confirmed the caller has enabled
`SeImpersonatePrivilege`, and the target is a restricted primary token in
session 0. Microsoft documents that `CreateRestrictedToken` gives its output
handle the same access mask as its input; the source handle had only
`TOKEN_QUERY | TOKEN_DUPLICATE`, while `CreateProcessWithTokenW` also requires
`TOKEN_ASSIGN_PRIMARY`. The current fix duplicates the restricted token with
exactly the required launch rights and keeps the same restricted token policy.
Hosted run `48978663793` on `d14abca` still returned Win32 5 with those rights
present; the caller's `SeImpersonatePrivilege` was enabled and the target token
was primary, session 0, and restricted. Microsoft documents that a NULL
`STARTUPINFO.lpDesktop` causes `CreateProcessWithTokenW` to add user permission
to the inherited window station and desktop, a possible remaining access
boundary. The current diagnostics check target-token image read/execute and
directory traversal and record caller `SeIncreaseQuotaPrivilege`; do not grant
BUILTIN Users broad access to shared window-station objects. 2C remains
`in_progress`.

Hosted run `48979894855` on `5e92896` confirmed target-token image read/execute
and launch-directory checks pass, while `CreateProcessWithTokenW` still returns
Win32 5. The service caller has `SeImpersonatePrivilege` enabled but lacks
`SeIncreaseQuotaPrivilege`, so `CreateProcessAsUserW` is not an available
fallback under current authority. The current diagnostic performs read-only
AccessCheck against the inherited window station and desktop: target-token
`GENERIC_ALL` and caller `WRITE_DAC`. Hosted run `48980354984` on
`1b208f62313076612343a5f7baace9a7d93724e2` confirmed `GENERIC_ALL` access is
false for the restricted target on both inherited objects, while the service
caller has `WRITE_DAC` on both; `CreateProcessWithTokenW` still returns Win32 5.
The current local increment uses a distinct, deterministic service-specific
Ozma workload SID as the restricted SID. It grants traversal and
read-attributes on the configured root, read/execute on launch objects, and the
required inherited station/desktop access. The token retains and enables
`SeChangeNotifyPrivilege` to traverse ancestors without modifying shared system
directory ACLs; every ancestor remains checked for reparse points and workload
mutation access. The pipe ACL rejects this SID namespace; service state and
control ACLs exclude it. Workloads belonging to the same service share this
SID, so this does not establish isolation between workloads of that service.
The SCM fixture provisions filesystem ACLs for its temporary launch tree; at
this checkpoint, a general installer/provisioner for arbitrary trusted launch
roots was still absent. A local install-time provisioner has since been added;
hosted native lifecycle validation remains required. Keep 2C `in_progress`.
Hosted run `48983302032` on `539f3b6` failed
one native host-boundary test because it sampled Job Object active-process
count immediately after the fixture process signaled exit; service configuration
and SCM lifecycle steps were skipped. The local test now polls the bounded
Job-empty helper before asserting the final count. A rerun is required.
Hosted run `48983926160` on `017e900` then passed the native host-boundary
suite but failed SCM fixture setup because Windows PowerShell 5 rejected a
trailing comma in its ACL script; no SCM lifecycle cases ran. The comma is
removed locally, and another hosted run is required.
Hosted run `48986895757` on `028a3cf` passed native Windows host-boundary and
service-configuration tests, then timed out in the initial fixture ACL helper
after 90 seconds. Fixture destruction retried the ACL helper for another 90
seconds; the incomplete report did not capture that cleanup attempt, and the
workflow's following validator test masked the report-validator failure. The
current increment writes per-operation ACL markers, places the partial fixture
in the report/cleanup path before ACL setup, caps cleanup helper time, and makes
the workflow stop on report-validation failure. Native SCM lifecycle acceptance
remains open; 2C stays `in_progress`.
Hosted run `48988041816` on `b7c622d` passed native host-boundary and service
configuration tests. The ACL trace shows the fixture and fixture-root ACEs
complete, then stalls while handling `C:\Program Files`; cleanup also fails
there, and the now fail-fast report validator rejects the run. Hosted run
`48988712284` on `75cd5e1` then proved `Get-Acl` succeeds and PowerShell
`Set-Acl` blocks on the shared `C:\Program Files` directory for both grant and
cleanup. Hosted run `48989659637` on `115fc04` confirmed direct
`SetNamedSecurityInfoW` also fails on that shared directory. The current
increment no longer changes shared ancestor ACLs: it explicitly enables the
already-allowlisted `SeChangeNotifyPrivilege`, requires the restricting SID's
traverse/read-attributes grant on the configured root and launch directories,
and retains denied-write, owner, and reparse checks for every ancestor. Hosted
Windows validation must prove root admission and workload launch; 2C stays
`in_progress`.
Hosted run `48990798229` on `81bd1f7` passed the native host-boundary suite and
service configuration, then completed fixture setup, service install/start,
and Settings/OzmaFS writes. WorkloadSubmit still failed with masked `not_found`;
the trace shows the preflight required target `GENERIC_ALL` on inherited window
objects before `CreateProcessWithTokenW` had applied its documented user ACE.
The current fix requires the per-service restricting-SID ACE and caller
`WRITE_DAC` before process creation, then checks target access after the API
returns. Run `48991567362` on `17de5d3` confirmed both restricting-SID ACEs
read back successfully, but `CreateProcessWithTokenW` still returned Win32 5.
Run `48992385967` on `e9c6e55` then confirmed the effective thread has no
impersonation token and enabled `SeImpersonatePrivilege`; target access remained
false with only the restricting-SID ACE. The current change grants and verifies
both the virtual-service user SID and restricting SID and checks restricted
target access before creation. Native confirmation and later
restart/recovery/removal cases remain open; 2C stays `in_progress`. Run
`48992956337` on `5f21d40` failed that preflight despite both exact SID ACEs
being present. Review found the window-station `GENERIC_ALL` mapping omitted
`WINSTA_WRITEATTRIBUTES` and `WINSTA_READSCREEN`; the current diagnostic uses
the SDK full-access mask and records missing rights plus deny ACEs. Run
`48993793685` on `6eaf3e4` still failed the combined check even though every
individual access bit passed and no deny ACEs were present. The latest
run `48994389699` on `94dab5b` proved the explicit full station and desktop
masks pass, but `CreateProcessWithTokenW` still returns Win32 5. Its generic
AccessCheck error (1360) was a diagnostic defect: `AccessCheck` requires the
desired generic mask to be mapped first. The current change maps those rights
and supplies the exact inherited `station\desktop` through `lpDesktop` after
granting the target user and restricting SIDs, to isolate the API's automatic
ACL update. Run `48995492341` on `9cf9cf6` did not reach workload submission:
SettingsPut succeeded, then the initial OzmaFsPut pipe response closed with
Win32 233. The harness now captures operation context, service status, and its
runtime trace on that path. Run `48996100996` on `bc5d0e0` then passed
Settings/OzmaFS and reached WorkloadSubmit; explicit station/desktop binding
did not change Win32 5 even though restricted-token AccessCheck passed for both
full masks. The current debug probe records NTSTATUS and compares a suspended
launch with the source service token, terminated in the same job. Run
`48996753593` on `bbfc8f2` showed both restricted and source-service-token
`CreateProcessWithTokenW` calls failing with Win32 5 and reported NTSTATUS
`0xC0000023`; neither control created a child. The next diagnostic also tries
inherited-token `CreateProcessW` with the same launch input, desktop, and job.
Hosted run `48997380258` on `94ed91e` (Windows Server 2025 build 26100;
SCM artifact SHA-256 `eac0ce20edcc973cddc7193ba951160d149b09a456422624d2928666249e12d7`)
confirmed both `CreateProcessWithTokenW` calls still fail with Win32 5, while
the inherited-token `CreateProcessW` control creates a suspended child,
assigns it to the same job, terminates it, and waits successfully. Full
window-station and desktop access checks pass. The native SCM workload case
and all following recovery/removal cases remain deferred; setup, install/start,
Settings/OzmaFS, and cleanup passed. Hosted run `49002755631` on `a6e60f3`
tested the documented null-environment difference and falsified that
hypothesis: both token cases still return Win32 5 / NTSTATUS `0xC0000023` with
explicit Unicode service environments, while inherited-token `CreateProcessW`
succeeds as a suspended, job-assigned child and is terminated and waited.
Native host-boundary and service-configuration suites passed; WorkloadSubmit
and later lifecycle cases remain open. Treat NTSTATUS as secondary evidence
because `RtlGetLastNtStatus` reports the thread's last status and may not be
the direct cause. Next, compare documented `CreateProcessAsUserW` using the
same restricted token and suspended job containment; do not grant the absent
`SeIncreaseQuotaPrivilege` for this diagnostic. Keep production launch denied
until a documented API succeeds with the restricted token. Run `49003679275`
on `4146fb1` did not reach that comparison: the SCM test pipe helper treated
`INVALID_HANDLE_VALUE` from `CreateFileW` as a valid handle, then reported the
subsequent `WriteFile` error as invalid handle during OzmaFS. The helper now
checks the Win32 failure sentinel; native rerun must establish whether an
underlying pipe-open error remains and continue to WorkloadSubmit. Run
`49004101653` on `e65a354` confirmed the helper fix: Settings/OzmaFS passed and
WorkloadSubmit reached process creation. The restricted-token
`CreateProcessAsUserW` control created a suspended child, assigned it to the
same job, terminated it and waited successfully even though the service token
lacks `SeIncreaseQuotaPrivilege`. Production now uses that documented API with
the same restricted token and a minimal explicit `SystemRoot` environment;
run `49005084549` on `1d14534` returned the WorkloadSubmit receipt but could
not observe the workload as Running. The SCM test discarded every WorkloadGet
error and omitted service status/submit trace; diagnostics now retain those
facts on timeout. Actual Submit/Get/Stop and recovery remain unproven, so 2C
remains `in_progress`. Run `49005757809` on `630f30a` showed repeated
WorkloadGet response-header failures with Win32 233 while the SCM service
remained Running. Run `49006792770` on `b6b16fc` added dispatch tracing and
proved each Get reached the Core dispatch and returned `Unavailable`. The
provider trace was not included in the timeout report due to a harness wiring
error; its report path is fixed and pushed. Run `49007598503` on `94f72e0`
failed earlier at SettingsPut, with dispatch returning `Unavailable` and the
client seeing Win32 233 while SCM remained Running. Review found the service
passed its 500 ms listener polling deadline through as the exchange deadline,
so the response could expire during synchronous provider work; the hosted
report contains no elapsed-time measurement, so this remains a code-supported
diagnosis. The service now uses a separate 30-second request timeout while
polling accepts for shutdown every 250 ms. A delayed-dispatch regression passes
under Wine. Run `49008887279` on `24ef2a7` confirmed Settings/OzmaFS and
returned a Submit receipt after child creation, job assignment, and journal
commit. The repaired Get trace found the record and observed
`Stopped / ProcessExited`: the SCM test copied `ping.exe` but invoked it with
the unsupported `--ozmaos-workload-fixture` option. The fixture now uses a
dedicated native wait-loop executable. Run `49009633073` on `53ac98c` showed
that first fixture build still exited before Get observed Running. The local
trace in run `49010676530` on `ee07fd3` captured exit code `0xc0000022`
(`STATUS_ACCESS_DENIED`). The local harness now compiles a minimal C executable
with `/MT`; its only operation is `Sleep(INFINITE)`, avoiding Rust runtime
initialization in the restricted workload process. Native verification is
pending. Actual Running, Stop, restart/replay, and recovery remain unproven,
so 2C stays `in_progress`.


Hosted run `49011615103` on `de871fb` ran on Windows Server 2025 build 26100.
Native host-boundary/service-configuration suites, SCM install/start, Settings/OzmaFS,
and Submit creation/job assignment/journal commit passed. Get found the workload
but observed `Stopped / ProcessExited` with exit code `0xc0000022`
(`STATUS_ACCESS_DENIED`). The static `/MT` C fixture still exits, so Rust runtime
initialization was not the sole cause. The report trace shows `CreateProcessAsUserW`
succeeded and the child entered its Job Object before exit. Leading hypothesis: the
service-specific restricting SID blocks system DLL or other process initialization
access; this needs a native AccessCheck/loader diagnostic before changing token policy.
The report SHA-256 is `d9e8847752a79d37c22e9e2566d423843495c13e81f924182875bf46d050f98b`;
artifact SHA-256 is `9d7f6c70903c044ebcaa4f3f9bb2aa78aae6c7c80327afe945cb28f913c1159c`.
Workload Running/Stop, replay/restart/recovery, service restart/removal, and window
station/desktop ACE lifetime remain unproven; 2C remains `in_progress`.

Hosted run `49012832664` on `2ab4cac` repeated the same post-create failure on
Windows Server 2025 build 26100. Host-boundary/configuration, service
install/start, Settings/OzmaFS, and Submit creation, Job assignment, and journal
commit passed. Get observed `Stopped / ProcessExited` with `0xc0000022`; full
station/desktop AccessCheck still passed. Report SHA-256
`3923a4eaa0ef8116cbab1dfd95c40fa753417663c8c3d53803d777e1258875e1`; artifact ZIP
SHA-256 `6b2ee56c6ce8fef08b43a26030e0189764b5e74c3902a03d0caab548ebf79a02`. A
debug-only probe now compares the restricted and service tokens' access to the
three Windows runtime DLLs before changing any token policy. Lifecycle acceptance
remains open; 2C stays `in_progress`.

Hosted run `49013608252` on `b93bda1` then directly checked the actual System32
DLL file ACLs. The restricted token failed read/execute AccessCheck for
`ntdll.dll`, `kernelbase.dll`, and `kernel32.dll`; the service token passed all
three. Process creation, Job assignment, resume, and station/desktop full-access
checks passed, but the child again exited `0xc0000022`. Report SHA-256
`62e76e317b83fcde10e27ef2f3f0157eca3b08a010d98331a42b3f78995ca562`; artifact ZIP
SHA-256 `a2fcc69e644137f9723fa07da7b032bcc2119f99a4f63835743f409a3ca9bba2`. This
confirms a core-DLL access gap consistent with loader failure. A debug-only native
probe now compares candidate restricting SIDs against those same DLL descriptors;
no production token policy changes until the least permissive working candidate
and service pipe isolation are established. 2C remains `in_progress`.

Hosted run `49014598035` on `6f103a1` screened candidate restrictions using the
service token. BUILTIN Users passed read/execute AccessCheck on all three System32
DLLs; App Packages CreateRestrictedToken controls returned Win32 87. The production
restricted workload token was unchanged and still exited `0xc0000022`, so this is
not a fix or accepted workload evidence. Report SHA-256
`0ada6b0c97fb37d7e0a644351c3d4fa16b208de54ee1a3bac444366450146cdf`; artifact ZIP
SHA-256 `79bbb68c31ec79be0e17cd2e5d0d9d9216d9ec2adbb67f8e9084c260eaa80fa7`. The
next probe preserves the real token's private SID and privileges while testing each
candidate. Review the wider reach of Users ACEs before adopting that candidate.
2C stays `in_progress`.

Hosted run `49014884412` on `225644c` found that Windows rejects a second
`CreateRestrictedToken` call on the already-restricted workload token (Win32 87),
so its candidate tests never ran. The actual token still fails read/execute checks
for the three system DLLs. Report SHA-256
`304898363e41d3528f4aa335698ebe1e730a98a1c30ab7a7e073462a3cee8337`; artifact ZIP
SHA-256 `ed88add61507758814542268d8b2d260848cef0cbf828379bca62eb19b7edae1`. The
next diagnostic creates a single token from the service token with both private and
candidate SIDs and the production privilege removals. No token policy change is
accepted until this probe runs natively and pipe reach is reviewed.

Hosted run `49015411497` on `0fbda54` did not complete the candidate checks.
Windows accepted a combined private-plus-Users restriction token, but the probe's
validation returned a generic error before AccessCheck; App Packages candidates
returned Win32 87. The original workload token still lacked DLL read/execute access
and exited `0xc0000022`. Report SHA-256
`d424d05f87f5db8067d100841a156e9a34f7d34e1d79b76d149b9520a5a9412c`; artifact ZIP
SHA-256 `eaf643f313ae3fad932077197055f2ae2131b89e91233a32bc05ccf19960ffb8`. Local
diagnostics now distinguish private-SID retention from candidate-SID insertion.
No production token change is accepted without a valid candidate AccessCheck and
pipe isolation. 2C remains `in_progress`.

Hosted run `49015936790` on `e35457a` confirmed that the private service SID was
retained but BUILTIN Users was omitted from the candidate token's restricted SID
list. App Packages candidate creation still returned Win32 87, so no candidate
AccessCheck ran and the workload continues to fail on the three core DLLs. Report
SHA-256 `8813a11439d146c702869f50191dafcbb2e652da4bd0d001418cd3327d262e87`; artifact ZIP
SHA-256 `0cc5269791f6f3e3f0279351dbda4f7f0565f29724273f9722c917569fb67fe4`. The pipe
validator now rejects BUILTIN Users allow ACEs. The next probe tests the standard
S-1-5-12 Restricted SID with the actual private SID and privilege removals.
2C remains `in_progress`.

Hosted run `49016546885` on `3e990f5` again did not reach candidate AccessCheck.
The local probe was still calling `CreateRestrictedToken` on the existing restricted
token, which omits the added Users and S-1-5-12 SIDs; App Packages returned Win32 87.
This does not prove candidate SIDs are unusable. Report SHA-256
`93ea4440eed73adc6ca417498ee9a71203c07aee890ea4dd750ad8935c835f24`; artifact ZIP
SHA-256 `ae510adabdb8f1e8132f4374ddc89c5546aaf4e4ddc8a211fa4907d8085773eb`. The local
call site now builds candidates from the original service token with both the
private SID and production privilege deletions, and records the resulting SID list.
2C remains `in_progress`.

Hosted run `49017763124` on `d7b66c3` reached the corrected candidate probe on
Windows Server 2025 build 26100. The Users candidate retained both SIDs and passed
read/execute AccessCheck on the three System32 DLLs; S-1-5-12 was present but denied
all three, and App Packages probes failed with Win32 87. The production token is
unchanged. Settings/OzmaFS and Submit receipt passed, but the child still exited
with `0xc0000022` before WorkloadGet observed Running, and later lifecycle cases
were deferred. Report SHA-256
`552286c9249611b854ab4def5cbe8cc14f1350928463dd86b948a04680ab81be`; SCM artifact
digest `sha256:4cc700afca75e989c0bca7fd3e1520c50ac13844b1e4d2e9a9baf61f326d383f`.
The current debug-only probe checks the Users candidate against the opened launch
image and directory, workload journal file and parent, configured pipe DACL, and
SCM service control opens. It records paths, file identities, expected allow/deny
results, and requires control/configuration access to be denied. Native evidence
and report validation for these checks are pending. No production token policy
change is supported yet; 2C remains `in_progress`.

Hosted run `49021849467` on `72383b1` exercised the exact Users candidate against
Windows Server 2025 launch and state ACLs. Launch read/execute was allowed, launch
writes/deletes were denied, and workload-journal/state access was denied. The SCM
manager connection itself was denied with Win32 5, so individual service rights
were not opened. Pipe AccessCheck did not run because the SDDL descriptor had no
owner/group and the current absolute-descriptor helper rejected it. The workload
still exits `0xc0000022`; the production token remains unchanged. Report SHA-256
`0588e106d89eb668afa70ac4c5fdb20780ec395f0017a88df72eeb7115eb7f9b`; SCM artifact
digest `sha256:6e197445b42983de3772d646e9026c9f200085a8526632126ea6a4ee5a56f4ea`.
Fix owner/group-free descriptor conversion and record manager-connect denial,
then rerun native service lifecycle. 2C stays `in_progress`.

Hosted run `49023367487` on `41b7bb7` confirmed that conversion alone is
insufficient: candidate pipe read/write `AccessCheck` both failed with Win32 1338
because the configured D:P descriptor has no owner/group. Candidate SCM
`CONNECT` denial and blocked control rights were correctly recorded. WorkloadGet
still saw exit `0xc0000022`, so lifecycle acceptance and report validation remain
failed. Report SHA-256
`8e48c47487013d1bc596847dc4c819102bf12322e9ac3643e646b5f9e57da65d`; SCM artifact
digest `sha256:825cf5594a60e06c3e8b3cb799616ce655b39ed0291f55bb8358812b89a374ed`.
The diagnostic now supplies missing descriptor owner/group from the creating
service token while preserving explicitly configured fields and the DACL. Its
focused Wine AccessCheck passes; native confirmation and workload-loader diagnosis
remain open. 2C stays `in_progress`.

Hosted run `49024783341` on `e372e21` confirmed the pipe fix on Windows Server
2025 build 26100. Under the exact BUILTIN Users candidate, pipe read and write
AccessChecks both completed and denied access; launch image/directory and
journal/state results met policy, while SCM `CONNECT` returned Win32 5 and all
six control rights were recorded blocked by that denial. The production private
SID child still exited `0xc0000022`, and WorkloadGet observed the pipe close;
later lifecycle cases were deferred. Report SHA-256
`56b1cfe781c1c830a55bd267ee81aaeebd66c21d7e8f3221bd1595770dae2ecb`; artifact
digest `sha256:7bb7e8cd53046e3b1cfe95f6037b2e69209a5525c7ca3e9f648edf487b76cb98`.
The next diagnostic screens Authenticated Users, checks candidate window-station
and desktop access, and tests candidate-token fixture launch. Shared station and
desktop ACE lifetime remains open; do not change production token policy yet.
2C remains `in_progress`.

Hosted run `49025386347` on `bb352db` did not reach workload submission. The
service reported Running, but Settings Put saw its pipe peer close with error 233
after runtime startup; report SHA-256
`e91fc5c4553be4ce623ff6940907aa8a04b5f48f862f6a7ad233b8697ef65e95`; artifact
digest `sha256:65b3d81c19c474536a473916872e359dd28c5ca2275b36a6727184fc8a3ddf3e`.
This run provides no candidate evidence. The debug probe now also screens
Authenticated Users and records each candidate's inherited window-station and
desktop AccessCheck, to determine whether these objects explain the token's
startup failure. Native rerun required; 2C remains `in_progress`.

Hosted run `49026098031` on `7a8eaf0` produced the candidate matrix. BUILTIN
Users passed DLL read/execute, launch and state ACLs, window-station/desktop
AccessChecks, pipe read/write denial, and SCM manager-connect denial. The narrower
Authenticated Users SID passed station/desktop access but failed all three
System32 DLL read/execute checks. WorkloadGet still observed exit `0xc0000022`;
report SHA-256
`d17916e4fc42b7f557344c817793397b585bc47376a8048a97bbee0fc6562fc2`; artifact
digest `sha256:aacef01b80cd3fe0ab6dc12bc33f874d991efbd5dca59030c10ab778ac3d1867`.
The debug probe now launches the static fixture under the Users candidate in the
existing constrained job, waits two seconds, then terminates and reaps that exact
process before production launch. Production token policy remains unchanged until
this proves the candidate starts. 2C remains `in_progress`.

Hosted run `49026939817` on `3509d2c` exercised that launch path. All candidate
boundary checks passed, but `CreateProcessAsUserW` returned Win32 5 before job
assignment because the candidate token inherited the source service token's
limited access mask. Report SHA-256
`7a065c75d7bb0504ace1bbc8c57d118aaafdae7f4162f5773190def0d5ae0875`; artifact
digest `sha256:16f68489bf3e5c651e8e911449c5f42dfb111a3fb4aaca80dfb45bf108ab28a2`.
The diagnostic now duplicates the candidate token with the explicit launch access
rights used by the production token. Repeat native launch before changing
production policy. 2C stays `in_progress`.

Hosted run `49027419914` on `26ef4bd` confirmed native host-boundary and service
configuration tests, install/start, and Settings/OzmaFS writes. WorkloadSubmit
created and resumed the production child in its constrained job, but WorkloadGet
observed exit `0xc0000022`; lifecycle cases were deferred. The BUILTIN Users
candidate retained the private and Users restricting SIDs and passed the tested
DLL file, launch image/directory, window-station/desktop, journal/state, pipe, and
SCM manager-connect checks. Its diagnostic child now launches with explicit token
rights and is assigned/resumed in the same job, but also exits `0xc0000022` before
the two-second wait and is reaped. Authenticated Users fails the three core DLL
file checks. Report SHA-256
`613db284a9ab61ee8dee6ff9714c003f8f1a58178dd0b7e61ea66e38e03df807`; artifact
digest `sha256:bd4ad39e3d0a062a34c2454db2d0a8f0935430c6f9636e5325f4d9cd41e9a8e1`.
The exact-token candidate still does not start, so no restriction policy is
accepted. The next debug-only diagnostic opens `\\KnownDlls` and its ntdll,
kernelbase, and kernel32 section objects under that token and records NTSTATUS;
native results are pending, and production token policy remains unchanged. Restart/recovery/removal and shared
station/desktop ACE lifetime remain open; 2C stays `in_progress`.

Hosted run `49028654046` on `ad64809` supplied the missing object-manager
evidence. Under the exact BUILTIN Users candidate, opening `\\KnownDlls` and its
ntdll, kernelbase, and kernel32 section objects returned `STATUS_ACCESS_DENIED`
for all four objects. The NT AUTHORITY\RESTRICTED-only candidate opened all four
objects, but the same candidate failed read/execute AccessCheck for the three
System32 DLL files. The Users candidate fixture still exited `0xc0000022`, and
Get repeatedly observed the production workload in `Stopped / ProcessExited`;
restart, recovery, stop, and removal were deferred. Report SHA-256
`4d06e0f365fa9b149f658033e649bcde50b965d90622e79edb5cd345dcf45471`; artifact
digest `sha256:a7866b03087e2210415c3a1fcaefd5333010e69a0fadb826ea0d56b7d0ee5223`.
The debug matrix now adds a diagnostic token with both candidate SIDs alongside
the private service SID, then repeats the same boundary checks and bounded launch.
This is a test candidate only; production token policy remains unchanged. 2C
stays `in_progress`.

Hosted run `49029331570` on `eeb5c7b` passed native host/configuration and service
setup, but Get still observed the production process exit with `0xc0000022`.
The combined Users+NT AUTHORITY\RESTRICTED candidate passed the checked DLL-file
AccessChecks, KnownDll directory and section opens, launch and state ACLs,
station/desktop, pipe, and SCM checks. Its fixture was created, job-assigned,
resumed, and reaped, but exited `0xc0000142` (`STATUS_DLL_INIT_FAILED`) before the
bounded wait. Report SHA-256
`6a16fefbff5a24676a4df3c3053de748f3d753735b20d4fe211eca91cb38f64c`; artifact
digest `sha256:2d1503dc67adea0d6327c3fcc1f03e3a19876fd4365153c9aa037da543b4ba59`.
The next diagnostic uses a custom-entry no-CRT executable with only an ntdll.dll
import to separate its launch path from Kernel32 and CRT startup. It retains the
same combined candidate and all measured boundary checks; production token
policy remains unchanged. 2C stays `in_progress`.

Hosted run `49030114471` on `2a90cd0` confirmed the custom-entry fixture has only
an `ntdll.dll` import, but the combined candidate still exited
`0xc0000142` (`STATUS_DLL_INIT_FAILED`). The production workload still exited
`0xc0000022`; the SCM report validator rejected the deferred lifecycle cases.
Report SHA-256
`e99034e2e1acc219e52a5c987b04faea12e8ce1c5c846986bf0e355088afebe0`; artifact
digest `sha256:5d69e5d02fa8db626266fbe0af5812517722b637573c1699b66e090643622447`.
Because removing CRT startup and explicit Kernel32 imports did not change the
candidate exit, test console ownership before collecting loader diagnostics.
The fixture is a console-subsystem image, and the service normally owns no
console. The next debug-only run checks for an existing console, allocates and
hides one if absent, and keeps it attached through both the candidate control
and production child creation. It retains suspended creation, same-job
containment, and all current boundary checks. If this fails, build a
GUI-subsystem control; loader snaps are the later fallback. Production token
policy remains unchanged and 2C remains `in_progress`.

The local console ownership experiment is debug-only and limited to the native
SCM boundary-probe run. It records whether the service already has a console,
allocates and hides one only when needed, and releases only a console it owns.
Hosted run `49032475004` on `d1ddd00` confirmed that the service began without a
console, `AllocConsole` succeeded, the window was hidden, and the combined
candidate kept the no-CRT console fixture alive until the two-second bound; the
child was terminated and reaped from its job. The production launch still
exited `0xc0000022` because it used the existing private-SID-only token. Report
SHA-256 `78b0ac4b16500863857711dba5d7ad0ad4a9347be0c3118f6de7725f58915c6b`; SCM
artifact digest `sha256:4d9364fadbcbc261e609f640f5b1f10c460f742f47b0fc2623d201577ffbaad2`.

Hosted run `49033388042` on `12e8c58` used the combined candidate for the
diagnostic workload itself. The console-subsystem fixture reached Running and
the initial WorkloadGet passed. During restart and durable replay, a later
WorkloadGet returned `Unavailable`, leaving recovery, Stop, service removal,
and station/desktop ACE cleanup incomplete. Report SHA-256
`8f41cbbef075000e572d0bab4a740241558b5b496f6cbfcdb1b1425b6b16c3d7`; SCM
artifact digest `sha256:41e5aea0eb579964446cc00d871f5567c5e090bdfc1d9a14395693df2f7dd4ec`.

Hosted run `49034030428` on `5d4f67c` retained those traces and isolated the
failure. After restart, the provider returned `Lost` with `failure=None` and
completed `get:ready`; Core rejected the response as `Unavailable` because its
typed WorkloadGet contract requires a failure code for `Lost`. Report SHA-256
`0d92028ecba51dbdb4f5fe128249adb3e0908ed9989baca5763e4bc91128c48a`; SCM
artifact digest `sha256:c47645f49315484e3f853685ea47bde8cf6eb93685e209fdd7c2285de40cb1ed`.

The local provider now maps persisted `Lost` to `ProcessExited` and includes a
regression test plus a SQLite-reopen assertion. Native confirmation is pending.
Hosted run `49034542658` on `0ba26fd` confirmed Submit/Get Running, restart,
Settings/OzmaFS durable replay, Lost recovery, replay idempotency, Stop, and
stopped Get. Crash recovery then failed in the harness after it terminated the
service process: its process handle lacked `SYNCHRONIZE`, so
`WaitForSingleObject` could not verify termination. Report SHA-256
`1320c59dc30c8bc977755f0eee02e47161e699e16c18c5260e2371f21c012e85`; SCM
artifact digest `sha256:b06047780b788a69a2aff9524fda400aaf40e6ba310354c5ce6b9ce4fa8f52a2`.

The local harness now requests `SYNCHRONIZE` and reports failed waits separately
from timeouts. Hosted run `49035026124` on `d57e1ea` passed crash recovery,
including termination of PID 6948 and restart as PID 8292; service stop,
removal, and fixture cleanup also passed. Restart/durable replay and Lost
workload recovery remained green. The Windows job failed only because the
report validator expected a top-level provider trace prefix and a Users-only
launch, while the report records Submit-nested traces and the successful
Users+RESTRICTED launch. The retained report SHA-256 is
`c30227e4d5e7a5fefc15ca9c9d1cfd366ad0f18e9c4ae38391e721adf622de5b`; native
report validation and its 25 focused tests now pass locally after normalizing
the trace prefix and selecting the combined candidate when present. This
validates existing run evidence but does not replace a green hosted rerun.

Service lifecycle acceptance has now exercised stop/removal and process crash
recovery. The per-service full-access ACEs added to the inherited window
station and desktop remain persistent, and the SCM cleanup field does not
measure their removal. Add a safe ACE lifetime/recovery policy and native
evidence before closing 2C. Keep normal production token construction unchanged
and 2C `in_progress`.

The SCM fixture cleanup path now checks service and fixture removal on every
call, so `Drop` can retry after an explicit cleanup error instead of being
disabled by a one-shot flag. Windows GNU harness compilation and preflight
pass; hosted native validation is pending.

Hosted run `49035854717` on `ff86626` then passed the full native SCM lifecycle
and report validation, including the previously failing post-crash recovery
check. Its report SHA-256 is
`bcd0cf0f0d16c95924c52777cc343132745fcc8742f4e396609f7b5f739e65a5`. A later
run `49036300729` on `8c0fbd0` passed service install/start and fixture cleanup
but the first Settings pipe read closed with Win32 233 while SCM still reported
Running and exit code 0; no workload/ACE evidence was reached. Its report
SHA-256 is `f8f82926bdd0fa1e8cbf846fe55a52d25de9917db7b9414579df980b5bac0d97`.
The failure log now tracks this separately from the cleanup implementation.

The shared station/desktop ACE approach cannot safely recover after a service
crash with unnamed Job Objects: startup cannot prove all descendants drained
from a recorded PID alone. A debug-only private WindowStation/Desktop experiment
is now wired into the SCM fixture. It creates per-workload objects with explicit
service/restricting-SID DACLs, binds them through `STARTUPINFOW.lpDesktop`, and
retains the handles in the process group. The experiment is opt-in through the
debug service config, holds a process-station serialization guard across launch,
and leaves release builds on the existing path. Windows GNU debug/release
harnesses and service binaries cross-compile. Hosted session-0 creation,
console startup, handle lifetime, and object cleanup remain unproven; do not
promote this diagnostic path or close 2C until native results establish them.

Latest-main research in `docs/windows-restricted-workload-startup.md` confirms
that console ownership is the first startup discriminator. The native run on
`d1ddd00` already showed `AllocConsole` succeeding and the combined candidate
reaching the bounded Running state; `12e8c58` then reached Running with the
combined token on the actual workload path. Treat private station/desktop work
as ACE-lifetime cleanup only, not as a renewed startup diagnosis. First rerun
the native SCM lifecycle after the separate Settings pipe disconnect on
`8c0fbd0`, retaining service dispatch/peer failure traces. The SCM fixture now
uses shared station/desktop objects by default; private objects remain opt-in
with `OZMA_DIAGNOSTIC_PRIVATE_WINDOW_OBJECTS=1` so cleanup experiments do not
block the baseline lifecycle. Run the shared-station lifecycle after the
private station creation experiment failed with Win32 5 in `49040193829`.
That run's trace confirms Settings Put, OzmaFS Put, and Submit were authorized
and dispatched; Submit stopped at `CreateWindowStationW`, before child
creation. The service records the first and every tenth consecutive accept
timeout and normalizes listener event prefixes. Do not add GUI-subsystem or
loader-snaps probes unless a shared-station run again fails during child
initialization.

Hosted run `49041029214` on `a77bdf9` passed the native Windows host-boundary,
service configuration, shared-station SCM lifecycle, and report-validation
steps. Settings/OzmaFS, combined-candidate Submit/Get/Stop, stopping one of two
overlapping workloads, restart/replay, crash recovery, service removal, and
fixture cleanup all passed. Report SHA-256
`c9777e109d39a84112cfdf280baf32c372ce505ec3cf49a7e655e853e4d605f2`; artifact
digest `sha256:9f09882f24b74ddac8d732f9cf1de4ac820893071ce5cdcd03a109a8328bd308`.
The opt-in private-station experiment was separately rejected by
`CreateWindowStationW` with Win32 5 on `47edcda`; keep it out of the baseline.
2C remains open because full-access ACEs on the inherited shared station and
desktop still need a crash-safe lifetime and cleanup policy with native
evidence.

The
per-service full-access ACEs added to the inherited window station and desktop
are currently persistent; define and verify their lifetime/cleanup policy
before closing 2C.

The local 2C increment adds workload journal schema v2 with transactional v1
migration and records each newly added exact station/desktop allow ACE as
`pending` before the DACL write, then verifies readback and marks it
`installed`. It preserves existing ACE bytes and order and checks the current
DACL against the saved baseline plus recorded ACEs before another edit. The
Wine suite passed 116 library tests, 2 service-binary tests, and the SCM
lifecycle test, with 5 child fixtures ignored; explicit Wine skips cover the
unsupported Job Object enforcement and restricted-token APIs. Windows GNU
debug/release checks and `scripts/preflight.sh` pass. A follow-up local change
reconciles pending rows before the next grant: it promotes a uniquely present
ACE or deletes an absent row only when the normalized DACL matches the baseline
plus installed ACEs. Mismatches and duplicate ACEs fail closed; focused crash
cut tests cover these cases. Native crash/restart evidence is still required.
The code does not yet drain named jobs or remove owned ACEs. The journal
identifies objects by name, owner/group SIDs, and a baseline DACL fingerprint;
a replacement matching all those values cannot be distinguished by this
record. A v1 database migrates with no ACE ownership rows, so ACEs left by older
code are intentionally unclaimed and are not eligible for automatic removal.
Hosted run `49045311454` on commit `7f44d6a` passed the native Windows host
boundary, service configuration, shared-station SCM lifecycle, and report
validation. The service report SHA-256 is
`8759d800cef68773002a3cec82ce2361e30a352ee42357850c7846a88627ea11`; artifact
digest is `sha256:70124bc0fe03734713cb30a5e9b20e251085023373fd6afeaf668e53b8c8688c`.
Its workload trace confirms the station and desktop ACE rows reached `installed`
and readback passed; overlapping workload stop/survival also passed. The
separate private-station diagnostic failed at `CreateWindowStationW` with
Win32 5 before child creation, and its partial report did not pass the full
SCM report validator. Native crash recovery of pending ACE rows, named-job
drain, and owned-ACE cleanup remain open; 2C remains open.

The current local increment adds debug-only SCM fault cuts at the two durable
ACE journal boundaries: after writing a `pending` row and after the DACL write
has been read back but before the row is promoted to `installed`. Two isolated
native SCM scenarios stop at those cuts, clear the diagnostic setting, restart
the service, and require the next Submit to reconcile the pending row as absent
or installed before continuing through Get and Stop. The SCM report validator
now requires both restart outcomes and their reconciliation markers. Windows
GNU debug compilation, the Windows GNU release service check, 30 report
validator tests, the focused Wine pending-row recovery tests, and
`scripts/preflight.sh` and `scripts/check.sh` pass locally. Native execution of
these new fault cuts is pending; this only covers reconciliation on the next grant and does not add
startup-wide reconciliation, named-job draining, or ACE removal. Keep 2C
`in_progress`.

Current local follow-up adds workload journal schema v4 with a random opaque
named Job Object identity committed transactionally before the suspended root
is resumed. Job handles are non-inheritable; the job DACL grants SYSTEM and the
service identity, and the exact restricted workload token must fail both an
`AccessCheck` and a real impersonated `OpenJobObjectW` attempt. Startup validates
the journal, drains every recorded job to zero processes, reconciles running
records to Lost, and only then prunes stale WindowStation ACE rows or admits the
pipe listener. Duplicate or malformed identities, inaccessible objects, and
legacy active records without an identity fail closed. The SCM fixture is now
configured to launch a direct descendant in the same job. Its acceptance
sequence requires both processes to remain live after abrupt service
termination, startup to observe at least two active processes and terminate the
named job before ACE reconciliation or listener admission, and both handles to
signal afterward. It also checks durable identity before resume and idempotent
Lost/replay behavior.
Windows GNU harness compilation and the Wine-supported workload suite pass;
Wine skips the restricted-token runtime probes and does not establish native
job DACL behavior. The expanded report validator passes 39 local tests. Native
SCM execution and report validation for this change
are pending. Keep 2C `in_progress`.

Hosted run `49068930028` exposed a native-only launch failure before the SCM
crash case: `CreateJobObjectW` returned Win32 1307 because the new descriptor
requested SYSTEM ownership while the service runs as `NT AUTHORITY\\LocalService`.
The descriptor now uses the running service account as owner, keeps the DACL
limited to SYSTEM and that account, and recovery verifies the current service
account as owner. Windows GNU test compilation passes after this correction;
the Wine-supported host suite passes 128 tests with 5 ignored. Native Windows
rerun is pending. Keep 2C `in_progress`.

Hosted run `49069385026` then exposed a host-test fixture compatibility issue:
the standard-user unit suite uses a trusted root without a restricted token,
and the new production guard rejected that test-only inherited-token path. The
tokenless descriptor path is now enabled only in test builds; release service
builds still require the restricted token. The Wine host suite again passes
128 tests with 5 ignored. Native host and baseline SCM rerun are pending. The
run's explicitly non-gating private WindowStation diagnostic continues to hit
its already documented CreateWindowStationW denial.

Hosted run `49069938666` passed native host-boundary and service-configuration
tests and exercised the baseline SCM crash-recovery path through Lost/replay.
Its harness ordering check failed because the long Submit trace contains resume
markers for earlier workloads; it collected every matching resume instead of
correlating the crash Submit's job identity, denial, and final resume. The
harness now checks the trace positions for the exact crash-job markers and
serializes only those three values. Cross-compilation and 39 report-validator
tests pass; native SCM rerun is pending. Keep 2C `in_progress`.

Hosted run `49070306642` passed native host-boundary and service-configuration
tests. Its baseline SCM scenario reached the new crash case but the fixture did
not spawn a child: the C flag matcher rejected the closing quote around
`--spawn-descendant`, which the Rust command builder quotes. The matcher now
accepts a closing quote as an argument delimiter. Cross-build and native rerun
are pending; the separate private WindowStation diagnostic remains non-gating.

Hosted run `49070918714` still did not observe a live child after the matcher
change. The fixture now creates one direct child for every workload root (the
child mode does not recurse) and encodes a `CreateProcessW` failure code in the
root exit status. Native rerun is pending; 2C remains `in_progress`.

Hosted run `49073227284` passed native host-boundary and service-configuration
tests but again deferred crash recovery/removal: process enumeration saw only
the workload root, whose parent was the SCM service. This rules out the
previously suspected child `OpenProcess` access denial. The fixture now uses a
dedicated sorted Unicode environment block to mark child mode and emits
distinct root exit codes for environment setup and `CreateProcessW` failures.
The regression and cross-build pass locally; native SCM rerun is pending.
Hosted run `49074269827` stopped before SCM setup because the optimized MSVC
fixture referenced CRT `memcpy` despite `/NODEFAULTLIB`. The environment-block
copy loop now uses volatile writes; optimized MinGW linking confirms only
KERNEL32 and ntdll imports. A native rerun is pending.
Run `49074680085` then compiled the fixture and started the service, but the
initial SettingsPut read failed with Win32 233 before workload cases. Listener
timeouts now identify connect, prefix, authorization, or exchange stages, and
the harness retries transport failures for the exact initial SettingsPut and
OzmaFsPut requests while reporting attempt counts. Generic pipe I/O retains
strict deadlines; only the short ConnectNamedPipe poll accepts a completion
that wins cancellation. Native SCM rerun remains pending.

Run `49076158723` passed its then-current SCM lifecycle and report validator,
but its startup trace recorded `active_processes_before=0:terminated=false`.
`KILL_ON_JOB_CLOSE` had already terminated the workload when the service
process was killed, so the run did not prove startup drain of live processes.
The local change removes that flag while retaining Job Object resource limits,
adds best-effort termination on normal Rust drop paths, and changes the SCM
acceptance sequence to require two live processes before startup drains their
named job to zero ahead of ACE reconciliation and listener admission. Graceful
shutdown retains explicit workload draining. Exhausted SCM recovery can leave
workloads running within their constrained jobs until restart succeeds. Native
SCM validation of the revised sequence remains required; keep 2C `in_progress`.

The 2C.6 SQLite OzmaFS interrupted-write audit adds process-termination cuts
during item and file-entry writes and checks that reopen recovers atomic state.
The focused `sqlite_private_settings_tests::interrupted_` selectors pass 2/2 under Wine,
Windows GNU test compilation passes, and the provider formatting and whitespace checks pass. This covers process termination,
not physical power loss or the full provider matrix.

Hosted run `49078162140` passed native host-boundary and service-configuration
tests, then failed before the hard-crash scenario because the workload root
remained active but the harness found no direct fixture child. The report shows
PID 836 parented to service PID 6344, with no process parented to PID 836; crash
recovery, service stop, and removal were deferred. The cause is not established.
The fixture now uses an explicit `--child` argument parsed independently from
environment state and records an early child exit code. Native SCM rerun is
required; 2C remains `in_progress`.

Hosted run `49079994525` passed native host-boundary and service-configuration
tests, install/start, and Settings/OzmaFS writes. Submit initially returned
Running, but WorkloadGet then returned `Unavailable`; the fixture's new
startup check reported child exit `0xC0000142` (`STATUS_DLL_INIT_FAILED`),
encoded as root exit `0xE4000142`. The fixture had launched its direct child
with `CREATE_NO_WINDOW`, which the restricted-workload startup investigation
identifies as a hard failure condition for console-subsystem children that
need to inherit a console. The local follow-up retains its explicit `--child`
argument and copied Unicode environment while omitting that flag. Its focused
source regression passes; native SCM must confirm the console inheritance
hypothesis. Keep 2C `in_progress`.

Hosted run `49081908501` then passed the other native workload lifecycle and
restart/replay cases but failed the hard-crash setup. The candidate-token
diagnostic used the fixture's normal mode and left its descendant alive after
terminating its root. That process occupied one of the Job Object's two active
process slots; the crash-test root then failed to create its own child with
Win32 1816 (`ERROR_NOT_ENOUGH_QUOTA`). The candidate diagnostic now uses
explicit `--child` mode, leaving the production process limit unchanged. A
focused command regression passes; rerun native SCM and verify both an empty
probe job and a live direct child before startup-drain assertions. Keep 2C
`in_progress`.

Hosted run `49082661051` passed the host-boundary/configuration, Settings/OzmaFS,
workload lifecycle and restart/replay cases. It terminated the service and
observed the workload descendant remain alive, but the harness then queried its
exit code through a `SYNCHRONIZE`-only handle and received Access Denied. A
zero-time wait returning `WAIT_TIMEOUT` already proves liveness; the local
harness now relies on that result and does not request additional process
rights. Startup job drain and ACE reconciliation remain pending native
validation. Keep 2C `in_progress`.

The Windows 2C.4 development increment adds an authenticated bridge route for
log operations 20–22 (append, tail, export), with an injectable provider and an
explicit `Unavailable` result when no provider is installed. Its bounded
in-memory backend scopes by authenticated owner and app instance, hashes the
caller-selected stream under that scope, supports exact append replay, enforces
an 8 KiB record cap plus host-configured per-minute byte and record limits,
retains bounded tails, exports digest-bound NDJSON, and reports dropped record
and byte counts in tail/export responses. NDJSON is encoded as a UTF-8 JSON
string so one maximum-sized record remains readable inside the pipe's 64 KiB
response envelope. The provider caps app scopes and streams at 256 each,
receipts at 4,096, retention at 256 records per stream, and retained payloads
at 16 MiB. Eight focused log tests pass under Wine; Windows GNU
`cargo check --tests` passes. This is volatile development scaffolding; native
Windows execution, durable storage, service configuration, and effective quota
evidence remain open. Negotiated `SessionLogLimits` flow through
`AppSessionContext` into append enforcement and are intersected with host
ceilings. The strict service does not install a log backend, so signed-catalog
authorization strips optional log capabilities, operations, and limits while
preserving unrelated grants. Mismatched capability/operation pairs fail
closed. The bridge still returns typed `Unavailable` when an injected valid
log request is dispatched without a backend. The authority's backend
availability switch is a future wiring seam only; native service log routing
remains open.
The focused log tests pass 8/8 under Wine. A full Wine Windows-host run had
118 passed, 18 failed, and 5 ignored; failed workload probes include
restricted-token and Job Object operations that Wine does not implement. This
does not establish native Windows workload behavior; the hosted native rerun
remains authoritative.
Keep 2C `in_progress`.

After 2C closes, resume the complete roadmap in priority order. Do not
declare the project complete from this bounded scope checkpoint.

Hosted run `48865080583` on `faceb5b` completed with failure at the mapping-ready
report check. The guest reached READY, delivered StatusRead, emitted the
expected mapping markers, and produced the report; the validator still required
an obsolete generic success marker. The validator and fixtures now require
the mapping-specific marker, and its focused suite passes 11/11. Runs
`48872104787` (`edde6b1`) and `48873176862` (`098aea4`) also failed their Core
local-check step, respectively on stale SDK/OzmaFS threat-contract digests and
a mesh selector that matched no test. Both defects are corrected locally.

At baseline commit `3735c3d`, the full `scripts/check.sh` passed, including
workspace tests and Clippy, release and provisional musl builds, threat and
mesh contract selectors, storage conformance (31 checks), and feature-gated
QEMU helpers. At this historical checkpoint, hosted run `48875592364` was still
in progress. It later completed successfully; see the current 2B checkpoint
above. The Dashboard, family-SDK, native Windows SDK, and native macOS SDK
jobs passed, and the Core job completed joined 3B settings/fallback appraisal
in QEMU. ABI 1.14 C/C++ file-entry helpers and authorized Windows Named Pipe
forwarding; injected revocation-anchor checks at enrollment, resource
observation, and lease effects; a cross-process exclusive-storage recovery
regression; a profile-checked ELF architecture gate; ABI wire-version
validation; and shared Unix peer credentials are included in that baseline.
The macOS helper cross-compiles and its native CI test passed on this run; full
Core macOS runtime integration remains open.

Commit `0350694` adds owner-scoped paged file-entry snapshots to both Rust and
SQLite stores, a draft federated placement dispatcher, and a target-neutral
Core settings/health router composed with the Windows Named Pipe-to-SQLite
path. Its combined `scripts/check.sh` passed workspace tests/Clippy, release
and musl builds, optional SQLite tests/Clippy, all 32 storage checks, and
feature-gated guest helper builds. Follow-up work now exposes the snapshot
through broker operation 37 and ABI 1.15 with session-derived owner scope,
provider-version gating, and typed C/C++ cursor helpers. The expanded
`scripts/check.sh` passes, including workspace tests/Clippy, release and musl
builds, optional SQLite tests/Clippy, storage conformance, and guest helper
builds. Focused Windows GNU bridge tests pass under Wine. Hosted CI for
operation 37 remains pending. The dispatcher rejects expired and future-issued
remote leases, but delegates opaque proof checks to its adapter and is not
connected to live authority, transport, or local admission.

These increments remain development evidence. File anchors are rollbackable,
the Windows settings/health composition and optional file-entry route are
development paths, and broader cross-platform provider behavior remains open.
The workflow includes a native Windows run for the composed Core runtime
services. Keep provider authority and rollback-resistant revocation, complete
Core service composition, storage broker/SDK integration and external
providers, live mesh authority/transport/fencing, and qualified build-family
and recovery paths in `ready` while the 2C gate is active. The 2B development
pass remains a reference-path milestone, not project completion.

The 2026-12-12 2C increment extracts reusable target-neutral StatusRead and
file-entry handlers and adds an optional typed WorkloadGet handler. The Windows
Core bridge has an explicitly injected, in-memory SQLite provider for
file-entry lookup/feed/snapshot operations 35–37; its settings database
remains separate, and the default provider remains fail-closed. Signed-catalog
Named Pipe fixtures exercise owner binding, pagination, and denial before
provider access. WorkloadGet operation 3 is available only with an explicit
factory; the development self-observation provider is bound to the authorized
session and its captured PID, creation time, SID, and image path, which it
revalidates before returning. Windows GNU compilation and 40/40 Windows-host
tests under Wine pass; target-neutral runtime-services tests pass 22/22. The
in-memory file-entry provider makes no durability claim, and the workload
fixture is not a production store or process manager. Hosted runs
`48890849836` (`3b990c2`), `48890983585` (`f4b9bc9`), `48891073052`
(`536b1d4`), and `48892024917` (`aa105fe`) all completed successfully. The
first run passed the native Windows host tests for operations 35–37,
target-neutral runtime-services tests, live Named Pipe and Dashboard pipe
smokes, and report validation; the later runs also passed their Core QEMU
sequences and evidence uploads. Hosted run `48900785076` on `ebc9db2` includes
WorkloadGet: native Windows host tests passed 40/40, target-neutral runtime
services passed 22/22, and the live Named Pipe smoke passed. Its Core job failed
at the independent kernel/QUIC peer QEMU step. Retained guest logs show the Go
peer completed its exchange while the kernel client got `EAGAIN` on its sole
datagram receive. The peer fixture now retries PING/PONG/ACK and confirms
completion over a reliable stream; three local two-guest QEMU reruns passed.
Hosted run `48910304566` on `0c0719b` completed successfully, including the
repaired peer step and the full Core workflow. These are bounded development
results, not full 2C qualification or production authority.

The current 2C WorkloadSubmit/Stop slice adds target-neutral provider handlers
and a Windows host-owned process manager. Its separate launch registry maps
artifact digests to fixed invocations, verifies image bytes while denying
write/delete sharing, starts processes suspended, assigns them to a kill-on-
close Job Object, and resumes only after successful assignment. Requests do
not select a path, command, or PID. The bridge checks operation and capability
grants and validates strict request bodies before constructing a provider;
routes remain unavailable by default. The manager binds records to owner,
app-instance, and session, uses revision CAS and request replay receipts, and
masks foreign IDs. Focused local validation passed 27/27 target-neutral runtime
service tests, Windows GNU compilation, and 54/54 executed Windows-host tests
under Wine (two child-fixture tests are intentionally ignored). Signed
Named-Pipe tests cover submit/get/stop, denial before effects, strict rejection
of caller-selected process fields, unknown and mismatched launch records,
natural exit observation, and process-tree termination. Native Windows CI on
the exact code commit remains required; Wine does not qualify native behavior.
Hosted run `48918541603` on initial commit `3babd31` failed only the native
natural-exit case: the fixture child exited, but waiting on the Job Object
handle did not yield the expected observation. The provider now queries the
job's active-process count for observation and bounded stop completion; its
focused natural-exit regression passes under Wine. Hosted run `48919010263`
on `8b84dea` passed the native Windows host suite, target-neutral Core runtime
tests, live Named Pipe and Dashboard smokes, report validation, the full Core
`scripts/check.sh`, all QEMU guest cases, and evidence uploads. That run
predates the SQLite journal increment below; native hosted validation of the
persistent version remains pending.
The image path can still be replaced between verification and `CreateProcessW`,
which accepts a path rather than the verified handle. A separate
service-owned SQLite journal now persists desired records, revisions, and
replay receipts; it uses the existing Windows path/ACL checks, bounded size and
row counts, schema/integrity validation, WAL and FULL sync. Reopening fails
closed on invalid state, marks prior Running records Lost, and never relaunches
them; Stop can commit a Lost record without claiming an OS process effect. A
single-manager lock prevents concurrent reopen from marking live jobs Lost.
Receipt and record capacity are each bounded at 4096 and are not pruned, so a
full journal fails closed. Windows GNU/Wine tests cover reopen, no-relaunch
replay, revision/CAS, exclusive open, malformed and unknown schemas, commit
before resume, and retry after injected Submit/Stop journal failures. These are
development-state and Wine results only; WAL/FULL does not qualify physical
power loss. Persistent process recovery/adoption and native production
authority remain open 2C requirements.

The following local 2C.5 increment moves Windows image hashing and process-tree
termination outside the shared workload-state and SQLite connection locks. It
adds visible `Starting`/`Stopping` observations, bounded waits, uncertain
Submit reconciliation to a durable receipt without relaunch, an in-memory
revision CAS, and exact-replay revision stability across concurrent Stop. The
Windows GNU/Wine host suite passes 59 tests with two child-fixture tests
ignored; target-neutral runtime services pass 27 tests, and preflight passes.
Responsiveness tests block inside image hashing and Stop and require unrelated
Gets to finish within two seconds. Wine skips the native Job Object natural-exit
assertion; hosted native Windows CI is pending. Resource-limit enforcement
is being added as host-owned per-artifact policy: 50% CPU hard cap, 512 MiB
aggregate Job commit, and 16 active processes by default. The provider applies
and reads the Job Object configuration before child creation; native tests now
exercise readback, descendant denial, memory pressure, and a CPU cap against an
uncapped control. Local Windows GNU compilation and test-binary compilation
pass, and Wine-safe bounds/invalid-policy tests pass; Wine lacks CPU Job Object
support, so it fails closed and cannot qualify enforcement. Hosted native tests
for this increment are pending. Job memory is commit charge rather than RSS;
production launch authority remains open. This does not complete 2C.5 or change
the gate status.

The next 2C.5 increment adds an explicit `TrustedLaunchRoot`; registries without
one deny workload launch before image verification. Root construction requires
an unprivileged inherited token containing only the ordinary Windows user
privileges `SeUndock` (21), `SeChangeNotify` (23), `SeIncreaseWorkingSet` (33),
and `SeTimeZone` (34). These do not bypass the launch-root ACL or grant token,
backup, restore, or process-control authority. `SeShutdown` is excluded because
it permits host shutdown. Removed privileges are absent and accepted; unknown
present privileges are rejected regardless of enabled state. The root must have a
SYSTEM- or TrustedInstaller-owned protected DACL, no effective mutation rights
for the service identity, and no untrusted write-capable ACEs. DACL validation
decodes only standard allow/deny ACEs and rejects object, callback, audit,
mandatory-label and unknown ACE forms. It opens and validates each local drive path component,
rejects reparse points, checks final paths with Win32 ordinal UTF-16 comparison,
and retains ancestor, image-parent, working-directory, and image handles
through `CreateProcessW`. Tests cover missing roots, untrusted and unsafe roots,
outside-root images, reparse roots, Unicode and component-boundary checks, and
image/parent replacement while handles remain open. The Windows GNU test
harness compiles, focused privilege-policy and DACL-form tests pass under Wine,
and the full local `scripts/check.sh` passes. Wine permits
the parent-directory rename and cannot exercise the hosted ACL/reparse fixture;
hosted run `48959127957` on `87c5d43` passed the native standard-user host
boundary suite, including the previously failing trusted-root workload tests.
The bridge now has a bounded listener entry point and a composition constructor
that opens separate SQLite settings/workload stores and requires a configured
trusted root. Hosted run `48961002729` on `0ae3ef5` passed the native Windows
host boundary, target-neutral runtime-services, live Named Pipe, Dashboard
Named Pipe, and authenticated report-validation steps for this composition.
Its overall Core/QEMU job is still running. Workload recovery, durable OzmaFS,
SCM install/restart/removal, and full 2C acceptance remain open. These are
development results and do not change 2C status.

Hosted run `48954032290` on `bcdff93` exposed two native standard-user test
assumptions, now corrected locally: elevation is queried on the primary process
token before creating an impersonation token for `AccessCheck`, and the
inherit-only ACL fixture creates its child before removing the parent's narrow
file-create permission. Run `48955072075` on `34e79b0` still failed at token
validation and child creation, so the next increment adds API-stage/error and
ACL diagnostics. The next native rerun is pending; see the failure log.

Run `48956075872` on `948d884` then identified both concrete errors: the token
query passed an 8-byte padded capacity for a 4-byte elevation record, and SDDL
`WD` granted `WRITE_DAC` rather than `FILE_ADD_FILE`. The current fix passes
the exact required token-information length and uses the exact directory
add-file mask; focused Wine checks pass, with native rerun pending.

Run `48956690522` on `f918d02` verified the standard-user token policy,
elevation query, duplication, settings ACL fixture, and explicit unsafe,
untrusted, and reparse denials. Safe trusted-root construction still returns
Denied and causes 22 workload tests to fail. The current diagnostic increment
logs each component, DACL/ACE, path comparison, and AccessCheck right for the
next native rerun; see the failure log.

1. **Finish and record current pipeline runs.** Local `scripts/check.sh` passes
   with the target-neutral broker and settings crates, mesh
   observation-to-admission path and enrollment-to-membership bridge, bounded
   ODT/DOCX import adapter, closed QUIC library-alias checks, signed-UKI link
   report tests, and fixture storage suite included. The storage report is
   `/tmp/ozmaos-storage-discovery-2026-12-12.json` (SHA-256
   `a69e7ab33bcdf4e7735409cdd56eb8de0500b89536bab5952b142f1581d96e70`); the
   mesh report is `/tmp/ozmaos-mesh-placement-conformance-2026-12-12.json`
   (SHA-256 `ae3b5485d3d8f7f0dc91b1a8b201993ec380eaba8615b5e7cf00463bbfcb2984`);
   and the provisional QUIC-to-UKI report is
   `/tmp/ozmaos-0b-quic-uki-payload-2026-12-12-rerun/kernel-quic-uki-link-report.json`
   (SHA-256 `e2fda14422bc52e5883e6d02a5e84f053990d96407d8e886282c3f3dcfba9077`).
   The full local check, including workspace tests/Clippy, feature-gated
   provisional builds, and all focused conformance steps, passed.

   Hosted run `48806760174` on `a82e75d` completed with failure. Its family SDK,
   Windows dashboard DLL/client build, QEMU lifecycle/recovery, provisional 2K,
   and earlier signed-app denial steps passed. The feature-gated 2B test failed
   at link time because `-lquic` could not resolve the candidate library's
   SONAME-only file; this predates the local unversioned `libquic.so` alias fix.
   The two subsequent signed-app guest cases also failed: the no-common-profile
   app did not observe `NO_COMMON_PROFILE` before READY, while the positive app
   emitted READY and StatusRead delivery markers but the smoke step still
   exited 1. Preserve these as two distinct runtime/reporting failures and
   inspect their complete guest logs/reports before changing expectations. The
   native Windows host-boundary job independently failed 8 SQLite path/backend
   cases with `Denied` (10 passed); determine why Windows path preflight rejects
   the test database and fixtures, then rerun natively. Run `48815393976` on
   `a45f4fb` has completed with failure. Its provisional QUIC module and QEMU
   peer traffic reached the candidate-report stage, then report generation
   failed because the script deleted `root/libquic` before hashing its retained
   helper aliases. That cleanup is fixed locally by retaining the staged guest
   root. The mapping guest steps in this run were skipped because the candidate
   report was missing, so it provides no hosted evidence for the mapping fixes.
   The run's native Windows job also failed on the pre-fix ACL behavior. The candidate builder
   now creates and validates an unversioned `libquic.so` symlink, and the
   candidate report records both aliases. Focused selectors pass locally with
   that alias. Run `48810390086` on `bd45edd` has completed with failure: it
   still reports the pre-alias `-lquic` linker error, native Windows SQLite
   failures, and the two mapping guest-report failures. Run `48810564361` on
   `9a54b11` remains active and also predates the latest candidate report fix.
   Hosted run `48820373688` on `3adbc43` completed with failure. It exercised the repaired
   workflow. Core checks, initramfs/appliance/edge boots, lifecycle, synthetic
   guest paths, durable-state restarts, signed-trial fallback/recovery, and
   joined 3B settings/fallback appraisal, provisional QUIC candidate peer,
   Secure Boot UKI linkage/packaging, feature-gated 2B mapping authorization,
   independent QUIC peers, and forced-kernel runtime StatusRead passed; signed-
   app forced-kernel StatusRead was in progress at the latest check.
   The Windows dashboard build and family
   SDK job passed, macOS SDK tests passed, and native Windows SDK tests failed
   at `Run native Windows host boundary tests`; inspect that job's retained
   output after the run completes. Signed-app positive StatusRead, wrong-pin,
   mismatched-identity, revoked-pin, stale-policy, and unauthorized-profile
   guest steps passed; unauthorized-subscription denial and unavailable-kernel
   passed. Retained artifacts now corroborate the no-common-profile denial.
   The positive mapping case completed READY, then received `backend_unavailable`
   from StatusRead before emitting its guest report. The source returned this
   fault from `DevelopmentKernelQuicStatusSource::snapshot_for` while making
   the QUIC request. The peer log records a handshake, validated request, and
   response at request index 1, then exits nonzero because its smoke expects
   request index 3. The QUIC receive path treated a zero-length stream-FIN event
   as `BackendUnavailable`; it now accepts orderly FIN after response data and
   continues to reject empty nonterminal reads, wrong streams, and datagrams.
   The mapping-ready caller is the only app with that session-bound READY grant,
   so its peer budget is one; ordinary positive mode still requires three. Two
   focused receive-event tests, formatting, shell syntax, and diff checks pass.
   Hosted run `48834673865` on `0926048` is queued to exercise the runtime fix;
   it predates the pending native Windows fixture correction below. This is
   a runtime source/peer integration failure, not a reporting-only defect.
   Run `48826577062` on `09610fe` remains in progress and may provide another
   observation of these signed-app paths. It predates the current Windows
   fixture and mesh-plan digest fixes, so it cannot verify the updated full
   pipeline. Run `48829611408` did not reach these guest gates. Continue this
   2B diagnosis independently of the full-pipeline rerun.
   The reviewed broker/importer changes were pushed as `09610fe` and hosted run
   `48826577062` was launched against that commit, including the native
   Windows host tests. Its native Windows job failed 9 of 23 SQLite host tests;
   the failed calls all opened `TestDatabase` fixtures under the general temp
   directory and received `Denied` during path preflight. The same fixture
   issue broke the Named Pipe test before its server started. The current
   worktree creates a protected per-test DACL beneath `USERPROFILE` and prints
   each ancestor's metadata, owner SID, and ACE details if path validation
   fails. All 23 Windows GNU tests pass under Wine. Hosted run `48833027133` on
   `23dd2f1` predates this ACL setup and still failed natively: 14 passed, 9
   failed, beginning at the fixture path-acceptance assertion; dependent SQLite
   and Named Pipe tests then receive `Denied`. Run `48835781525` on `abe7c59`
   added the diagnostics and confirmed the rejected ancestor was `C:\`: its
   Authenticated Users ACE mask `0x4` grants subdirectory creation, which the
   preflight correctly treats as write access. Run `48836743256` on `ec1c075`
   tested `RUNNER_TEMP` and still had 14 passed / 9 failed: its fixture leaf
   passed, but `D:\a\_temp` and `D:\a` have BUILTIN Users
   add-subdirectory ACEs, and `D:\` is owned by Network Service. The validator
   now allows only an exact `FILE_ADD_SUBDIRECTORY` grant on an existing
   directory ancestor; it continues to reject file creation, DELETE_CHILD,
   ACL/owner writes, and all additional write rights. Fixtures use
   `USERPROFILE`, whose C drive root is owned by TrustedInstaller. The focused
   GNU/Wine suite passes 25/25. Hosted run `48839466998` on `6c9dc81` verifies
   the native path and SQLite cases: 24 tests passed, including database
   open/reopen and symlink cases. Its Named Pipe settings roundtrip failed
   because peer impersonation returned `ImpersonationUnavailable` and the
   client saw pipe error 233. The accept path first waited for client I/O via
   a deadline-bounded `PeekNamedPipe` without consuming request bytes. Hosted
   run `48840677533` on `afae87e` then completed its native Windows host job
   with 24/25 tests passing: `ImpersonateNamedPipeClient` returned Win32 error
   1368 (`ERROR_CANNOT_IMPERSONATE`), followed by client pipe error 233. Thus,
   the peek did not resolve this OS behavior. The bounded follow-up consumes
   and checks only the first byte of the big-endian frame length before
   impersonation; because frames are capped at 64 KiB, that byte must be zero.
   It retains that byte in the authorized connection and leaves the other
   three prefix bytes and payload unread until PID/token and session
   authorization pass. Focused tests cover nonzero-byte denial, deferred
   remaining-frame reads, timeout, and EOF. The expanded Windows GNU/Wine
   suite passes 28/28, formatting and diff checks pass. In hosted run
   `48843674070` on `c6047b7`, the Native SDK Windows job passed the native host
   boundary tests, live Named Pipe client/server smoke, Core Dashboard Named
   Pipe smoke, and report validation; the overall run is still in progress.
   This verifies the impersonation regression on native Windows. The
   Windows-to-Core-to-SQLite development route is now composed and covered by
   focused tests (broker contracts 4/4, Core broker-service 14/14, settings
   handler 1/1, Windows GNU/Wine 30/30); run `48843674070` predates that full
   composition, while `48849740590` includes it; its Windows host boundary,
   live Named Pipe smoke and Windows SDK jobs passed. The development route is
   complete; production catalog authority, general provider conformance, and
   qualification remain open. Product ACL checks remain fail-closed. Runs
   `48834673865`,
   `48835781525`, `48836743256`, and `48836999404` predate the final directory-
   right classifier and `USERPROFILE` selection. The earlier Windows
   failure on `3adbc43` cannot verify this change either.
   Follow-up run `48829611408` on `58e24f8` completed with failure. Dashboard and
   family SDK jobs passed; the native Windows host-boundary step failed again
   with the same 9 SQLite fixture denials, confirmed through the Jobs API. Core
   had reached candidate-peer evidence
   checks but then failed at `Run local checks, including optional SQLite host
   validation`, before later QEMU gates. The Core log was retrieved through
   the Jobs API: its check failure was a stale normative SHA-256 pin for
   `docs/mesh-platform-plan.md` after adding the enrollment bridge. Both
   affected threat-contract pins were reviewed and refreshed to the current
   source digest; the validator and all eight contract selectors pass locally,
   and a full `scripts/check.sh` rerun passed. The Windows test fixtures were
   moved under protected `USERPROFILE` directories and their Windows GNU test
   suite passes 25/25 under Wine. Do not count candidate peer evidence from
   this run. Run `48826577062` on `09610fe` remains in progress, so its final
   Core and Windows results remain pending; it predates the current fixture
   root change. Run `48834673865` includes the mapping fix but not that fixture
   root change; `48835781525` includes the ACL diagnostics but still used
   `USERPROFILE`. A subsequent run is required to verify native Windows and
   the full pipeline with both current fixes. The latest run, `48849740590` on
   `f8a2402`, includes the reviewed Windows/Core composition; Windows jobs
   passed, Core remains in progress, and macOS is queued. Keep this pipeline
   evidence task separate from the 2B positive READY-to-StatusRead gate, which
   is the next critical reference-path integration item. Hosted run
   `48834673865` shows the positive guest completed READY, StatusRead delivery,
   and one QUIC peer response with peer exit 0, but its step failed because the
   runner expected a generic denial marker while the guest emitted
   `status denial` for this positive case. The guest now emits an explicit
   mapping READY/StatusRead success marker. The report validator also now
   requires one peer response for mapping-ready and three for the ordinary
   positive signed-app case. Run `48851146044` on `aea05cc` stopped at Core
   checks because the `enrollment-revocation-freshness` contract digest was
   stale; the mapping guest step was skipped because its candidate bundle was
   unavailable. It provides no evidence for the positive path or these fixes.
   The digest has been refreshed and passes the contract validator locally. A
   hosted rerun with an available candidate bundle is required before
   retaining a closed positive report. Run `48860132603` on `48748d0` also
   stopped at Core local checks because the `capability-grants` contract digest
   for the SDK plan was stale; the reviewed digest is refreshed locally. It
   provides no evidence for guest gates. The subsequent local check also found
   stale `persistence-receipts` and `provider-fencing` digests for the updated
   OzmaFS plan; both were reviewed and refreshed, and `scripts/check.sh` now
   passes. The current-schema unavailable-kernel
   denial report is valid local development evidence, but hosted confirmation
   and the positive guest report remain open. Continue
   independent mesh and filesystem work while those gates run; provisional
   kernel and image inputs are allowed for transitive work.
2. **Complete signed-app 2B mapping and status integration.** Existing signed-
   app valid status, pin/revocation/staleness denials, unauthorized profile and
   subscription denials, forced-kernel-unavailable mode, and cross-app/service
   binding checks cover distinct development cases. A composed-source regression
   proves app A's lease and token reject app B and a changed service ID before
   any peer request. The runtime now composes operation 31 with operation 30
   behind one session-bound READY registry. Host manifest capability readiness
   exposes `org.ozma.mapping.bootstrap` only when this handler is installed;
   `RuntimeAuthorizer` and `SessionRegistry` enforce the per-app operation grant
   before handler dispatch. Unit cases cover full mapping READY, no-common
   profile without activation, disabled/enabled host mapping capability, and a
   session granted MappingBootstrap but denied StatusRead. Hosted run
   `48806760174` did not validate the new mapping guest paths. Its
   `mapping-no-common-profile` case failed because the signed app did not emit
   the expected detailed NO_COMMON_PROFILE marker. Its retained guest log does
   show a typed denial with no payload, and the peer log shows no connection;
   the app did not emit its expected descriptor digest and peer-response
   evidence. Both reporting defects are now fixed locally: the guest init emits
   the app's detailed no-common-profile evidence, and READY evidence is
   rewritten after validated StatusRead with `status_read=delivered`. Formatting,
   shell syntax, and the feature-gated binary check pass. Run `48815393976`
   predates these changes and cannot validate them.
   A separate local QEMU attempt could not complete its network readiness check
   (`network_ping_readiness=not_observed`, QEMU exit 124); its development report
   is rejected and is not guest evidence. Hosted evidence corroborates
   no-common-profile denial; the positive guest remains open pending a
   successful StatusRead response. These paths exercise a synthetic responder
   through the real broker session and do not
   claim carrier negotiation. A positive signed-app QEMU path is now wired to complete
   OFFER/SELECT/CONFIRM/READY and then read status through the same session;
   its report validator requires the SDK descriptor digest, peer delivery, and
   explicit synthetic responder/no-carrier-negotiation limits. The positive
   signed-app StatusRead report remains pending; prior denial cases have the
   retained evidence listed below. Hosted run
   `48820373688` passed the
   feature-gated mapping/READY authorization step, independent QUIC peer path,
   and forced-kernel runtime StatusRead. The signed-app positive mapping case
   completed READY, then failed at the StatusRead exchange with
   `backend_unavailable`; its guest report was never emitted. The fault occurs
   in `DevelopmentKernelQuicStatusSource::snapshot_for` during the QUIC request
   path after binding and lease checks. The peer log records a handshake,
   validated request, and response at index 1; its nonzero exit came from the
   mapping-ready harness incorrectly waiting for three authorized callers.
   The local fix handles a valid zero-length QUIC stream-FIN after response
   data, adds two fail-closed receive-event regressions, and expects one peer
   response only for mapping-ready (the ordinary positive scenario still
   expects three). Targeted tests, formatting, shell syntax, and diff checks
   pass. Keep this gate open until the hosted guest confirms READY-to-StatusRead
   delivery and emits the report. Hosted run `48834673865` provides that guest
   trace: it recorded mapping READY, delivered StatusRead, and a peer response
   at index 1 with peer exit 0. The step stopped at its guest marker assertion
   because it expected a denial marker while the guest mislabeled the positive
   mapping-ready case as `status denial`; the guest and runner now use an
   explicit READY/StatusRead success marker. The report validator also still
   expected peer response index 3 for mapping-ready, so it now enforces index 1
   for mapping-ready and index 3 for the ordinary positive path; focused
   validator tests cover both counts and reject mismatches (11 passed). The
   report for `48834673865` was therefore not emitted. Run `48851146044` on
   `aea05cc` stopped at Core checks because the
   `enrollment-revocation-freshness` contract digest was stale; its mapping
   guest step was skipped because the candidate bundle was unavailable. The
   digest has since been refreshed and passes the contract validator locally.
   Hosted runs `48853435756` and `48854340258` reached the mapping gate; each
   guest completed READY and StatusRead, emitted `status_read=delivered`, and
   the peer succeeded, but the smoke step rejected the guest log because its
   required marker still said `status_read=pending`. The smoke marker and
   closed-report validator now require `delivered`; the validator regression
   accepts `delivered` and rejects `pending`. Keep the gate open until a hosted
   rerun on these corrections validates the retained READY-to-StatusRead
   report.
   Signed-app wrong-pin, mismatched-identity, revoked-pin, stale-policy, and
   unauthorized-profile, unauthorized-subscription, and unavailable-kernel
   cases passed. The no-common-profile case is corroborated by its retained
   guest and peer logs, including denial before source access. The older local
   `unavailable-kernel` report was rejected by the current
   validator. A current-schema local QEMU report now passes validation:
   `/tmp/ozmaos-2b-unavailable-stub/runtime-app-broker-e2e-report.json`
   (SHA-256 `d0a11e2de72e94f81625db06918e2481eba3d5a99cf557dd0dcf7b7dae89f148`).
   It used the matching provisional 6.8.0-151 kernel/module tuple (kernel SHA-256
   `fc6f2a37b8dafff46ac1ff66361503b1f6eeab0e2df680447299235b7d6453be`) after
   validating the closed candidate report. A link-only helper ABI stub is
   digest-bound, explicitly marked unused, and sets `candidate_transport_used=false`;
   the signed app received typed `backend_unavailable`, with zero payload,
   no userspace fallback, and no peer connection. This is development evidence
   only, `qualification=none`. Do not combine modules built for a different
   provisional kernel. Existing mapping sentinels and
   test-carrier relay remain supporting evidence only. Diagnose wrong-identity
   denial only after an authenticated handshake; earlier attempts failed
   before handshake and are inconclusive. Keep `qualification=none` until
   production trust/revocation authority, authenticated app launch, ordinary
   image helper integration, and enforcing transport provenance exist.
   Hosted run `49106934019` later failed nine signed-app runtime StatusRead
   cases at manifest loading with `invalid portable-app manifest:
   InvalidLogLimit`. The generated host-app fixture requested log capabilities
   but omitted the now-required `log_limits`; this is manifest fixture drift,
   not provisional kernel/image behavior. The smoke fixture now supplies
   explicit record, rate, and total-byte limits. Local shell syntax and the
   manifest limit-intersection selector pass; hosted rerun on this correction
   remains pending. The earlier 2B guest-tested result is not extended by the
   failed run; production qualification remains open.
3. **Advance 2C from dispatch boundary to a host-integrated provider.** The
   reusable session-scoped private-settings dispatch boundary checks trusted
   capability and operation grants, derives namespace and limits from the
   authorized context, rejects request-selected scope, and delegates through a
   typed backend trait. Its SQLite backend implements scoped get, compare-and-
   swap put, unique receipts, exact replay checks, and fail-closed schema and
   integrity validation. `SettingsAwareRuntimeBridge` routes settings through
   the authorized pipe session/backend and delegates other operations to the
   supplied Core bridge trait; its SQLite constructor provides a persistent
   backend. Eighteen Windows-target tests passed under Wine. Hosted native run
   `48806760174` then failed 8 of 18 SQLite host tests (10 passed); database
   open returned `Denied` for normal service-owned fixtures and symlink cases,
   so Wine results do not establish native Windows SQLite behavior. Run
   `48815393976` on `a45f4fb` has also failed the Windows host job; it predates
   the fix. Native Windows preflight now ignores `INHERIT_ONLY_ACE` entries on
   the current object and validates inherited permissions on each child. A
   regression checks an inherited CREATOR OWNER write ACE while retaining
   denial for direct Everyone write access. All 22 Windows-host tests pass
   under Wine; native Windows verification is pending. A target-neutral
   `AuthorizedRequestContext` now carries full operation/capability grants
   bound to one exact request and full grant set. Core adds
   `CoreSettingsHandler<P>`
   over a `PrivateSettingsProvider` implemented by `PrivateSettingsStore`; it
   derives scope from the authenticated `AppSessionContext` and applies the
   stricter app/host value and total limits. Contract tests (4) and focused
   Core settings tests pass. SQLite performs
   fail-closed path preflight checks for absolute
   paths, reparse points, trusted owners, and write-capable DACLs on existing
   ancestors, the database, and WAL/SHM sidecars, then rechecks created objects.
   Three symlink cases skipped under Wine because it did not create reparse
   entries, so native Windows execution remains required. SQLite still reopens
   by path, leaving a replacement race between validation and open; a
   handle-relative VFS or stronger service-owned path lifecycle remains open.
   The earlier contract-only checkpoint converted Windows pipe frames to
   canonical requests but stopped before Core handler dispatch. The current
   worktree adds a target-neutral Core settings provider/route and routes the
   Windows pipe session through its authorized request context. Unix
   `BrokerServices` now delegates settings requests to the same target-neutral
   request helper, preserving its outer session authorizer and `HostBinding`
   capability check. Focused Core tests pass (14 BrokerServices, 1 settings
   handler). The focused Windows-host suite passes 23/23 under Wine, including
   a real Named Pipe to shared handler to SQLite put, provider reopen/get, and
   non-settings Core dispatch.
   The full `ozmad` Windows build remains blocked by 426 Unix-platform runtime
   errors. The server keeps the one-shot connection open until
   the client consumes the response and closes. This proves the development
   roundtrip under Wine, not
   native Windows behavior. Hosted runs `48826577062` and `48829611408` failed
   native SQLite tests because their fixtures used the general temp directory,
   which the security preflight correctly rejects. Fixtures now use unique
   per-user directories; all 23 Windows GNU tests pass under Wine. Native
   provider verification remains pending.
   Trusted catalog/service configuration lifecycle,
   process/storage adapters, and physical power-loss qualification also remain
   open. WAL and Wine tests do not establish power-loss durability.
4. **Progress 0B/2K as transitive development work.** Local QEMU now links the
   experimental candidate QUIC module's runtime evidence to its exact kernel
   and module bytes packaged in Secure Boot A/B/recovery UKIs. The closed report
   verifies each child bundle and records payload presence, signature rejection,
   and Core startup while explicitly keeping `qualification=none`. Focused
   report-link tests also pass, and CI is wired to repeat and upload the linked
   bundle; hosted run `48820373688` passed the candidate peer, report linkage,
   and Secure Boot UKI packaging steps. The module is not loaded in the signed
   image guests, and the runtime peer remains a same-guest PSK fixture. Continue
   with reproducible provisional inputs; do not wait for a production kernel
   tuple or treat module load as transport qualification.
5. **Queue independent project tracks.** Under the current scope freeze, these
   tracks remain ready and do not run concurrently with the active 2C gate.
   The Linux storage slice
   now runs 16 fixture selectors, including two-sample device-rate derivation;
   it inspects no host storage and does not claim quota or production observer
   behavior. A redacted local capability summary now reports fresh
   diagnostic capacity observations only for a complete fresh set; stale,
   missing, partial, invalid, or duplicate inputs clear all capacity. Consumers
   must not use these values for admission or claim enforcement. The summary
   omits mount/device identities, adds no broker/SDK route, and remains
   ObserveOnly.
   Mesh workload observation ingest now verifies signed capacity and
   commits through the same durable graph used by Submit. The development-only
   enrollment-to-membership bridge verifies the separate offline enrollment
   artifact, maps capabilities only through an explicit allowlist, and issues
   a bounded membership credential under a distinct signer after checking the
   durable revocation snapshot. Six focused tests cover scope mapping, signer
   separation, expiry, revocation, missing/stale snapshots, and journal reopen;
   this does not imply certificate interoperability or production authority.
   A 15-selector reopen
   report covers scope denial, low-capacity denial before backend effects,
   capacity update, exact replay, and Stop release. This uses test credentials
   and a fake local backend; main still leaves mesh runtime admission disabled.
   FS11 has a deterministic restricted ODT encode/decode codec, a bounded
   external ODT subset importer, and a typed read-only adapter from an already
   authorized exact-revision item value to source-bound Document IR. The
   importer rejects unsupported package parts and XML constructs; the adapter
   verifies revision and digest before dispatching ODT or DOCX imports. Four
   ODT tests and two adapter integration tests pass. `NativeEditorOpen` now
   exposes an in-process read-only projection for its exact persisted revision,
   follows clean revisions, and rejects dirty buffers; six focused editor-open
   tests and two adapter integration tests pass. The editor now builds a
   revision-bound outline whose heading IDs, levels, and text are pinned to the
   canonical IR digest; two focused outline tests cover source binding, order,
   lookup, and revision separation. The adapter does not add a broker
   operation or change the SDK-owned `OzmaFsGet` contract, so runtime
   clients still cannot request the projection through a broker route. A
   broker projection route, persistent/cross-document indexing, and arbitrary
   third-party ODT preservation remain open.
   Queue SDK/provider adapters, multi-node mesh, workload backends, and other
   unblocked project tracks with explicit local/simulated limits.
6. **Promote only with named qualification evidence.** After development
   integration, close production boot/update authority, provider semantics,
   transport trust/revocation, platform adapters, and physical-profile gates
   for each advertised family/capability. Keep unsupported and simulated
   capabilities explicit; do not treat passing development CI as project
   completion.

## Earlier delivery priorities (resume after the 2C scope freeze)

The list below records the broader delivery sequence from before the current
2C freeze. Resume it after 2C closes; do not interpret its parallel-work
instructions as current execution priorities. A
blocker applies to the dependent gate and its claims. Use provisional
kernel/image inputs where needed, and keep development evidence separate from
qualification. Maintenance, correctness fixes, and evidence repairs for the
active gates remain in scope.

1. **Keep the pipeline green.** The last fully recorded green baseline is hosted
   run `48681172159` on `414a8e8`. Newer run `48699955566` on `1720c3e` passed.
   Run `48702220931` on `166229e` passed. Run `48704925423` on `e8e9185`
   failed on the stale Windows/macOS ABI expectation and normative digests;
   those were fixed and committed in `2dbce6b`. Run `48706310757` on
   `2dbce6b` passed the Windows/macOS SDK jobs and family builds but failed in
   Core because the wire-vector validator still expected only operations
   30–32. The validator now recognizes canonical ABI 1.11 operations 32–34
   and regenerates their header projections; direct validation passes.
   Run `48707610986` on `2c9c928` failed in Core local checks because the
   checked-in Core Edge provenance pinned an old family-matrix digest; the
   digest was regenerated. Run `48708833272` on `7968cd2` reached local checks
   but failed because `docs/contracts/threat-contracts.json` still pinned the
   previous `docs/ozmafs.md` digest. The reviewed source digest is refreshed
   and the threat-contract validator passes. Neither run reached Core Edge
   QEMU or the new QUIC QEMU interop step, so hosted evidence from those paths
   remains pending. Run `48709281901` on `3e6fc59` then failed the formatting
   gate on `kernel_quic_lease.rs`, `lib.rs`, and `private_settings.rs`; those
   files are formatted and `cargo fmt --all -- --check` passes at `65a30cf`.
   Run `48709832923` on `65a30cf` then reached Clippy and rejected the
   intentionally uncomposed QUIC lease scaffold's dead code and fixed-size
   `chunks_exact` decode. The scaffold now documents narrow dead-code allowances
   until runtime composition and decodes fixed-width pin pairs without that
   lint; formatting and workspace Clippy pass locally.
   Runs `48711005119` on `698668b` and `48711760446` on `ff8d350` both failed
   in the independent-peer QUIC QEMU step: the runner assumed
   `inputs/runtime-libraries/lib` existed, while the candidate package may
   place the loader closure under `lib64`. Their Windows/macOS SDK and family
   jobs passed. The runner now copies either layout and rejects a package with
   neither. Hosted run `48714747023` on `4209d34` failed in Core local checks
   because three existing assertions still referenced the provider field
   before it was wrapped by the compatibility source. Run `48715045855` on
   `c4dda18` confirmed the same failure; those references were fixed. Default
   Clippy exposed dead code in feature-gated lease helpers; narrow documented
   allowances now cover them. The QEMU helper compile then found one more
   wrapped-provider assertion in the smoke fixture; the fixture now observes
   its call counter independently. Default and feature-gated Clippy/compile
   checks pass locally. Hosted run `48741027851` on `8f404ef` passed the
   candidate and independent-peer QUIC lanes but exposed inter-guest clock skew
   in the new runtime `StatusRead` probe. The development peer now reports a
   sample timestamp five seconds before its wall clock while the source keeps
   future-time rejection active. Hosted run `48746446651` on `4952ab9` then
   passed the full workflow, including Core Edge, both QUIC peer lanes, and the
   corrected runtime `StatusRead` step. Its runtime report SHA-256 is
   `2414a5a947d5c5627341f7193e90ffd1e745cbbe0f1c44dd5bacae26526a9bdf`;
   it remains `qualification=none`. Hosted run `48762177232` on
   `7ae593e034fc87c89a87bf52d0a13f5a6ef31baa` passed the full workflow,
   including Core Edge, candidate QUIC, bidirectional independent quic-go
   peers, direct forced-kernel runtime `StatusRead`, signed app-session
   `StatusRead`, runtime app catalog, settings/OzmaFS, workload, and cgroup
   steps. Its signed app-session report SHA-256 is
   `a9c9eb4454a0c93f5232c6a8abf4e1bb131d888d45a9478176ed95fa4c962f02`; the
   report records full candidate bundle validation but remains
   `qualification=none`, `passed_gate=false`. The pipeline is green on
   `7ae593e`.
2. **Bounded 2N passed.** The pinned QEMU/EDK2 matrix is complete at
   `guest-tested`, `qualification=none`; do not add firmware variants in this
   phase.
3. **The bounded 3A/3B development slice passed.** Hosted run `48681172159`
   on `414a8e8` validated the six-boot signed trial, fallback, recovery,
   settings receipt, joined app path, and runtime-emitted
   `simulated-development` status provider. Its report SHA-256 is
   `a362d4e46c529a6be631059ada079ad8116c194a3a1d0dbf9331ff275c646b83`; it
   retains `transport=none` and `qualification=none`. Keep production authority
   and forced-kernel transport separate.
4. **Advance 0B and 2C through executable integration gates.** Use arbitrary
   provisional kernel/image inputs for transitive scaffolding; exact production
   kernel/QUIC inputs do not block this work. The 0B provider seam and bounded
   2C Windows broker slice now have executable development evidence and
   retained reports. The Windows fixture exercises same-instance continuity
   with explicit authorization and cross-instance receipt denial; native
   execution of the expanded fixture is pending run `48791617376`. Production
   provider qualification and broader contract cases stay open.
5. **Advance 2B forced-kernel session integration next.** Continue through the
   existing QEMU/CI path using any reproducible provisional kernel/image inputs.
   Exercise the pinned development QUIC candidate and real peer cases where
   possible; where no enforcing backend is selected, require typed
   `backend_unavailable`, zero status payload, and no userspace fallback.
   Production kernel provenance, pin and revocation authorities, and enforced
   trust policy remain qualification requirements, not prerequisites for
   development integration. A local QEMU loopback run passes the candidate
   handshake and stream/datagram suite. Two separate QEMU guests also passed
   Ethernet reachability and the candidate `func_test` in both client/server
   role assignments. Both ends used the provisional candidate module; both
   clients and servers exited 0. Logs and exit statuses are retained under
   `/tmp/ozmaos-quic-two-guest-adjusted-20261211/`. This is development-only,
   `qualification=none`. The kernel client has also completed handshake,
   stream and datagram checks against an independent quic-go v0.48.2 server,
   using the diagnostic test certificate as a local trust anchor. The reverse
   quic-go-client to kernel-server direction also passed handshake,
   bidirectional stream and datagram checks with both processes exiting 0.
   Both directions remain development-only: logs are under
   `/tmp/ozmaos-quic-user-peer/socket-peer/`, and the test trust anchor does
   not establish production peer trust. The pinned-candidate GnuTLS helper returns
   peer SPKI and exporter evidence after chain, hostname, TLS 1.3, ALPN and
   root-supplied pin checks; the PSK QEMU lane builds but does not exercise the
   API. `KernelQuicConnectionLease` binds trusted app/status scope to a Linux
   socket cookie with a one-second lease and fail-closed revocation freshness.
   The optional Linux `kernel-quic-helper` FFI connector translates helper
   output, and its default revocation authority denies issuance. The committed
   development source opens a candidate socket, authenticates and leases that
   same socket, and reads a bounded `StatusRead` response through it under an
   explicit root-owned development policy with a test revocation fixture.
   Runtime adapters now bridge app-session policy/source to `RuntimeContext`
   and deny Health access. `main` now reads a root-owned
   `/etc/ozma/forced-kernel-status.json` selector; `kernel` selection disables
   the ordinary userspace provider and fails closed until the authenticated
   source is composed, while a missing file remains unavailable. A standalone
   static-musl development probe now links a binary referencing
   `kernel-quic-helper` successfully; the resulting static PIE contains the
   authenticated-handshake, send, and receive symbols. This proves toolchain
   linkage only: it is not runtime image integration or hosted `StatusRead`
   execution, and the helper is not yet wired into the Core image. A root-owned
   `forced-kernel-status.json` selector can now validate a development policy
   path when the helper feature is present; selection still disables the normal
   userspace status provider and does not install the source. A typed development
   policy/source component factory now binds the root-owned policy to the
   authenticated app session and caps revocation freshness; it remains an
   installed only when the helper feature and policy/source validation both
   succeed; otherwise the route remains unavailable. This is development-only
   runtime composition and does not establish production authority or hosted
   qualification. The source uses one IPv4
   endpoint and client role only. A final pre-delivery hook now rechecks the
   socket lease and fixture revocation with a refreshed Unix clock, rejecting
   clock rollback. The candidate UAPI confirms the stream/datagram flags. A
   a typed root-owned revocation permit is now checked before final delivery;
   the development fixture's permit is still not a live authority lock. Live
   revocation authority, authenticated server-role handling, robust authority
   synchronization, helper linkage in the ordinary Core image, and authenticated
   app launch remain open; keep the default broker fail-closed. A local,
   two-guest development probe now exercises one positive `StatusRead` through
   `ForcedKernelStatusBrokerService`, `RuntimeContext::App`, and the candidate
   source. Its report `/tmp/ozmaos-2b-runtime-status-clockfix/2b-runtime-status-report.json`
   has SHA-256 `d5d4b61152288280f23d8c2188fdfba8f4d116b4525d34dda2d29a1b6cfaacd0`.
   It uses a synthetic session authority and local composite candidate inputs;
   the peer sample timestamp is set five seconds before peer wall clock to tolerate
   inter-guest scheduling skew, while source future-time rejection stays active.
   It is `guest-tested`, development-only, and `qualification=none`. The report
   records provisional kernel hash `fc6f2a37b8dafff46ac1ff66361503b1f6eeab0e2df680447299235b7d6453be`,
   module hash `760776abefa305843bfd35f86cfcfcb74bcaf35037c61d569534c4029d1d0b8c`,
   and helper hash `3e80d654c755303034c026622c4863ec708180db8e924f522e8ba659919be851`.
   The CI step now validates its candidate bundle and uploads this separate
   evidence. Hosted run `48741027851` passed the candidate QUIC and bidirectional
   independent-peer lanes but failed this new positive runtime step because the
   synthetic peer timestamp was ahead of the client's post-response clock under
   inter-guest TCG skew. The development peer now logs both times and reports a
   sample timestamp five seconds before its wall clock; local QEMU run
   `2b-runtime-status-clockfix` and hosted run `48746446651` pass with
   future-time rejection intact. The hosted runtime report SHA-256 is
   `2414a5a947d5c5627341f7193e90ffd1e745cbbe0f1c44dd5bacae26526a9bdf`.
   Hosted run `48695794265` on commit
   `70f50c0` passed the Core lane and uploaded the closed candidate report
   (SHA-256 `640c8096f956478abba03670d496346199ad536eb0451787c4bcfa69b153b06c`,
   `qualification=none`). Keep peer trust, production provenance, and
   qualification open while advancing with provisional inputs. A repeatable
   two-QEMU, two-way quic-go interop lane is wired into Core CI. Hosted runs
   `48711005119` and `48711760446` failed before peer execution because the
   runner assumed runtime libraries were under `lib`; the runner now handles
   both `lib` and `lib64`. Run `48715398548` failed earlier in the QEMU smoke
   feature compile on a stale provider assertion, now fixed. Run `48717450167`
   on `26cce27` is in progress through Core QEMU input setup and Windows jobs.
   A review also fixed the Windows callback to receive the validated request ID
   so a runtime bridge can preserve retry identity; this correction is not in
   that run. The later full hosted rerun passed; the QUIC lane uses a generated
   diagnostic trust anchor and remains development-only.
   Hosted run `48751714630` on `bf03e35` passed the candidate lane, both
   independent peer roles, and the forced-kernel runtime `StatusRead` step;
   each remains development-only (`qualification=none`). A local combined
   QEMU smoke now launches the signed root-catalog app through the real broker
   session and verifies that the app itself received candidate status
   generation 7, sequence 19. The app broker path also served the Dashboard
   and C ABI status clients across three bounded peer connections. Report
   `/tmp/ozmaos-2b-real-app-runtime-status/runtime-app-broker-e2e-report.json`
   SHA-256 `8f77e004e5d869f7c146488f8694fae02975b5e4aa1c5a1149604cc1466870bd`
   is development-only, `qualification=none`, and `passed_gate=false`; it uses
   provisional kernel/module inputs, a test peer identity and synthetic
   revocation policy. Hosted run `48762177232` on `7ae593e` passed the combined
   Core step; its report records full candidate bundle validation and remains
   `qualification=none`, `passed_gate=false`. A signed-app negative QEMU mode
   now covers wrong pin, revoked pin, stale policy, and unauthorized profile;
   CI runs each mode and uploads separate evidence. Hosted run `48776040280`
   on `a634767` passed the full workflow and all four negative app-session
   steps. The closed reports validate with zero payload and no fallback:
   wrong pin `fb2e9f89ca4b1729de69a722bdacb15f85b64b55d8b2854e62ddc3848ca88025`,
   revoked pin `b63b1333e338eb461b7fd1e431f2a043a05db401b6b81a128a3d861b23d25095`,
   stale policy `bcdc5131957cf5c0e87c8613af5f469fcc96a14a40381c53c2b725473984be11`,
   and unauthorized profile `4c0df5928d8ce8347ade02384cc8e8ce50dfe2c250035c713d902d0569f10824`.
   A development mapping sentinel now rejects mutation before socket use, but
   no SDK descriptor negotiation is exercised. The independent
   unauthorized-subscription case and composed service/caller binding
   regression have since been locally validated. A signed-app unavailable-kernel mode is now wired to CI; its guest report is
   pending. Continue with negotiated mapping/profile mismatch. Production
   authority, live revocation, ordinary image integration, production
   provenance, and 2B qualification remain open.
6. **Continue independent project tracks in parallel.** FS, family, mesh, storage,
   and adapter work may proceed with provisional or simulated dependencies. Keep
   their own evidence and qualification boundaries explicit; only work that
   depends on a specific reference gate waits for that gate.

### 2N closure boundary

In scope for the QEMU/EDK2 development profile:

- signed A, B, and recovery UKIs fetched over HTTP and HTTPS with no local
  disk, Secure Boot enabled, and the selected slot observed in the guest;
- unsigned, wrong-signer, and post-sign-tampered images rejected before guest
  init;
- wrong-CA, hostname, and redirect behavior recorded as a bounded firmware
  observation, or explicitly marked unsupported where the firmware gives no
  policy reason;
- server-unavailable behavior declared and observed fail-closed;
- malformed, truncated, and oversized image handling;
- a signed network-install writer that verifies and boots the installed A/B
  image on an empty disk;
- explicit declarations for anti-rollback and offline fallback. If no trusted
  monotonic counter or durable cache exists, mark those claims unsupported.

Out of scope and deferred to separate gates: public CA policy, production
firmware, physical board behavior, production slot selection/update/rollback,
production install policy, durable diskless state, and hardware power loss.
The bounded 2N gate passed as `guest-tested` with `qualification=none`; this
does not claim production boot trust.

### 3A/3B closure boundary

The bounded 3A pass is the signed selector trial/interruption/fallback/recovery
path with settings receipt recovery, a synthetic health rejection, and the
declared process-restart and simulated-cut boundaries. Test keys, a provisional
kernel, and a synthetic health authority are allowed but must be labeled. Full
power-loss durability and production authority remain separate.

`UpdateTransaction` now also has subprocess crash-cut coverage after temp-file
write, temp-file sync, journal rename, and parent-directory sync. Reopen selects
the prior revision before rename and the published revision after rename; the
test records orphan temp files left by abrupt pre-rename process death. This is
process-crash development evidence only and does not qualify physical power loss
or the complete persistence matrix.

The bounded 3B pass is the local joined app/status/settings/generation path with
fallback recovery and a test-signed boot claim, in one repeatable run. Full 3B
remains blocked until 2B forced-kernel transport and 2C native Windows provider
pass; do not claim the full gate from the local sub-slice.

### 2C closure boundary

The bounded 2C pass is the installed Windows native service on the named
Windows Server 2025 Datacenter CI runner, using the same portable app manifest
and authenticated app-session boundary. In scope:

- SCM install/start/stop/removal and service restart;
- connected-pipe peer identity (PID, creation time, SID) and a fail-closed
  default authority;
- signed-catalog authorization and app-scoped settings, bounded logs,
  file-entry lookup/feed/snapshot, and workload Submit/Get/Stop;
- durable receipts, exact replay, service restart, hard-crash named-job drain,
  shutdown drain, and removal;
- SQLite path pinning, supported schema migrations, and the exercised capacity
  and integrity checks;
- native host-boundary, service-configuration, SCM lifecycle and report
  validator green on the recorded runner.

Deferred to separate gates: Windows 11 client and other editions/builds, the
full cross-provider matrix, broader workload concurrency/retention limits,
physical power-loss durability, production signing/authority, general
storage/process capability qualification, compact transport, and hardware
qualification. The bounded pass is `native-host-tested` with
`qualification=none`.

3B may use the bounded 2C result as development evidence, but its Windows 11
and deferred cases must remain explicit. Full 2C remains open until those are
covered.

The bounded file-entry provider increment also shares a change-feed vector
across Core `LocalItemStore`, Core `SqliteItemStore`, and the Windows
`SqliteFileEntryReadProvider`. It checks owner-local change projections, paging
and reopen, foreign cursor denial, and staleness after a graph mutation. These
provider selectors improve 2C.6 semantic parity but do not exercise signed SCM
feed calls or close the deferred full provider matrix.

The next local provider increment adds `private-settings-provider-v1.json`
across the Core file-backed provider/`CoreSettingsHandler` and the Windows
SQLite settings backend. It checks commit/get, exact replay after reopen,
changed-body and stale-CAS conflicts, app/namespace isolation, and changed
instance denial. Same-ID changed-body conflict is checked at provider level;
the SCM frame requires request IDs derived from operation and payload. The
signed SCM lifecycle checks exact same-ID replay after restart, then a
distinct-ID stale-CAS conflict and unchanged stored value; native validation
passed in run `49171365041` on `40f861d` on Windows Server 2025 Datacenter build
26100. The report validates with SHA-256
`445d5fbd6fcd451aee08acde3bdc59013b36021d9a3b0ca83d20948162331341`, failure
null, and qualification `none`. These provider checks do not close the remaining
2C matrix, the WAL/SHM sidecar race, or physical durability.

The authorized SCM file-entry case now has a local follow-on for content
revision invalidation. Through the signed pipe, it updates an item already
referenced by a file entry, checks the old snapshot cursor is rejected without
changing entry or change-feed rows or the path mapping, and checks a new
snapshot reports the updated revision with an advanced content sequence. The
SCM report validator requires this evidence. Hosted run `49166819560` on
`9e6ee3b` passed the native host-boundary, service-configuration, SCM lifecycle,
and report-validation jobs on Windows Server 2025 Datacenter build 26100. The
SCM report SHA-256 is
`cec323ad3e11690dc24309c5faef41aa532368b6dab1530c5250e285135d3a74`; failure is
null and qualification is `none`. The workflow's Core job remains in progress.
The same SCM case passed again in native run `49168084258` on `044f24b`; its
downloaded report validates locally with SHA-256
`b420cfac41a336141b2f2c02a42d942a77901e220410744522c2c3d1c9f4bfaf`, failure
null, qualification `none`. That workflow's Core job remains in progress. The
full 2C provider matrix and other deferred qualifications remain open.

A local Windows SQLite lease experiment now opens or creates the database's
WAL and SHM sidecars before SQLite and retains handles that omit delete sharing
for the database lifetime. Its focused rename/replacement test passes under
Wine, as do focused corrupt-database and workload-schema open tests. The
malformed-journal workload test reaches its SQLite writes, then fails in Wine
at the Job Object resource-limit step; native Windows run `49177692996` passed
that selector and all 198 Windows host tests.
The guard blocks path replacement only after acquisition. It does not prevent
in-place writes or close the pre-acquisition identity race. The new selector
passes in native Windows run `49176628059`; that host job also had an unrelated
pipe-listener drain timeout and SCM lifecycle `CreateWindowStationW` denial.
The subsequent run `49177692996` on `93fa486` passed the native host-boundary,
service-configuration, SCM lifecycle and report-validation steps, as well as
the optional WindowStation diagnostic capture/report-validation steps and both
Named Pipe smokes. Its SCM report
validates locally with SHA-256
`7afde1b9026d0f6f94e3ac6c5990b75aa51af558614c6b7686898932f016cef9`,
`failure=null`, and `qualification=none`; its Core workflow remains in progress.
A failed open can leave sidecars created during acquisition. Do not remove
them by pathname: WAL may contain committed data needed for recovery; safe
rollback needs identity-bound deletion while the SQLite handle is still held.
SQLite checkpoint/close behavior with the retained handles needs broader native
validation. Keep the WAL/SHM sidecar race open and qualification `none`.

The installed-service Windows log schema migration and durable receipt replay
after hard service termination passed in native Windows run `49183692862` on
`c679683`. The Windows Server 2025 Datacenter build 26100 run passed native
host-boundary tests, service configuration, the complete SCM lifecycle, and
the strict report validator. The retained SCM report SHA-256 is
`267d1f68e52c0406f1e307e879dbb203cf603b93cf67dbd9e36ab422c75cb70c`; it records
`failure=null` and `qualification=none`. The service migrated a seeded v1 log
database to v2 and replayed its original signed-pipe append receipt with its
sequence, digest, and head intact. After hard service termination, Settings and
OzmaFS returned the original request IDs and revisions and preserved their
values; the log append returned an exact replay with the original sequence and
digest while preserving head 5 and drop counters 4/16. Recovery changed the
service PID and drained both live workload processes before window-object ACL
cleanup. The report is retained as the
`ozmaos-windows-service-scm-lifecycle` artifact on hosted run `49183692862`.

Earlier attempts explain the current assertions: run `49180318440` timed out
in the listener-drain host test before SCM; run `49181942145` reached SCM but
exposed that Settings/OzmaFS receipts have no replay boolean and that the log
snapshot follows the receipt-cap case. Those fixes are recorded in the failure
log. This result advances the 2C service-recovery slice; the wider 2C matrix,
trusted-writer WAL/SHM pre-acquisition identity race, other Windows editions,
and physical power-loss durability remain open. Keep 2C `in_progress` and
qualification `none`.

The local sidecar identity-race regression now runs a concurrent renamer
while SQLite opens the database, requires both held WAL/SHM objects to remain
unreplaceable, compares the resolved sidecar file IDs with the lease handles,
then checkpoints, closes, reopens, and checks database integrity and committed
value. It passes under Wine in four focused runs. Native run `49186365858` on
`dacd401` also passed the native standard-user Windows host-boundary suite
containing this test, service configuration, the full SCM lifecycle, and its
report validator on Windows Server 2025 Datacenter build 26100. The retained
SCM report SHA-256 is
`38cf22af7cb1c90d49bc0b79e28aaace8f0ec90f80488fb4f4ecb291dce85f3c`; it records
`failure=null` and `qualification=none` and is retained in the
`ozmaos-windows-service-scm-lifecycle` artifact. The test covers replacement
after sidecar handles are acquired and before SQLite's name-based opens;
replacement before the service acquires any identity remains outside this
guarantee. The full 2C matrix and physical power-loss durability remain open.
Continue the active 2C gate against the remaining provider and SCM acceptance
cases in the [portable Core delivery plan](portable-core-delivery.md); do not
infer that one Windows Server result closes the full matrix. Keep qualification
`none`.

The local follow-up adds a persistent `.ozmaos-state.lock` in each distinct
database parent used by the three-store Core composition. It opens the lock
with no sharing before any SQLite store is initialized and holds the handles
for the bridge lifetime. A second composed provider fails closed with
`StateRootLocked`; the focused Windows composition test then drops the first
bridge and verifies a new open succeeds. GNU Windows test compilation and the
focused Wine test pass. This serializes cooperating Core compositions and
prevents replacement of the lock file while held. It does not stop an
administrator or another process with the service identity from directly
changing database or sidecar files while ignoring the lock. Direct maintenance
must run with the service stopped. Hosted run `49207581958` on `b1eb233`
passed the native Windows host-boundary suite containing the lock contention
and reopen test, complete SCM lifecycle, and strict report validation on
Windows Server 2025 Datacenter build 26100. SCM report SHA-256 is
`3a758e3e4aed3d1fe4e3133a50d33171b40ce92d79b9176fe29cb2da7dbdfdb4`; it
validates with `failure=null` and `qualification=none`. The overall Core/QEMU
job remains in progress. The pre-acquisition race with a privileged process
that ignores the lock is outside this guarantee; the full 2C matrix remains
open.

The next 2C.6 increment adds a deterministic failure cut after the WAL handle
is acquired but before SHM acquisition. The regression checks that failed
acquisition preserves the WAL bytes and both sidecar identities, then reopens
the database and verifies integrity and the committed value. Windows GNU test
compilation and the focused Wine selector pass. In hosted run `49189049390`,
the new selector passed in the native standard-user host suite, but the suite
failed overall (199 passed, one failed): an existing authorized Named Pipe
test could not connect because its pipe was absent. Service configuration and
SCM steps were skipped. Inspection found the existing pipe test started its
client before the server finished opening SQLite; the test now signals
readiness after bridge setup and the client waits on that barrier. Formatting,
Windows GNU test compilation, and its focused Wine selector pass. Hosted run
`49190784913` on commit `25c289f` then passed the complete native standard-user
host-boundary suite, service configuration, SCM lifecycle, and report
validation on Windows Server 2025 Datacenter build 26100. The injected sidecar
failure and settings receipt-cap selectors passed within the native host suite;
qualification remains `none`. The injection exercises the failure return path
but does not simulate an OS sharing denial or establish physical power-loss
durability.

The next sidecar regression uses an actual incompatible Windows sharing mode
on `-shm` after a valid WAL is prepared. It requires provider startup to fail
closed, preserves WAL bytes and object identity, releases only the test-owned
blocker, then reopens and checks integrity and the committed value. Windows
GNU compilation and the focused Wine selector pass. Hosted run `49192079074` on
commit `21bd4b9` passed the native standard-user Windows host-boundary suite,
service configuration, SCM lifecycle, and report validation on Windows Server
2025 Datacenter build 26100, including this real sharing-denial test. The SCM
report SHA-256 is
`6852823edb60f564bd4547fd9ea9034aa5211d765715cfeb2397657396c54512`; artifact
digest is `sha256:08bdfd4e3902967477c75fd3fa5b80993a20cc16afacbaa87d5265fcd5531f1c`.
The report validates with `failure=null` and `qualification=none`. The broader
2C matrix and physical power-loss durability remain open.

The next 2C.7 increment extends the receipt-cap case through the installed
signed SCM pipe. While the service is stopped, it preserves the original
SettingsPut receipt and seeds the database to 4,096 rows; after restart, it
requires exact replay, typed `ResourceExhausted` for a new request, unchanged
setting and receipt state, and a live service PID. Windows GNU compilation, 69
report-validator tests, formatting, and `scripts/preflight.sh` pass. Hosted run
`49194565384` on commit `4af8339` passed the native standard-user Windows host
suite, service configuration, SCM lifecycle, and report validation on Windows
Server 2025 Datacenter build 26100. The report records 3 receipts seeded to
4,096, exact original replay at revision 1, `ResourceExhausted` for the new
request, unchanged setting `blue` at revision 1, and service PID change from
2816 to 2228. Its SHA-256 is
`45fbc4f91a50b5c94fe3470689dec07df3591bb3094949a8decc2c592f42a96a`; artifact
digest is `sha256:7a24e2963228ee58b040c7d1dedd839e71730976eed464875727847abf03e41b`.
The report validates with `failure=null` and `qualification=none`. The hosted
Core check is still in progress; keep full 2C and physical power-loss claims
open.

The local Core provider matrix now consumes a shared OzmaFS receipt-capacity
vector alongside the Windows SQLite provider. It checks exact replay at 4,096
receipts; an unseen Put returns `ResourceExhausted` without a receipt and leaves
provider state unchanged through reopen; after one fixture receipt is reclaimed,
the same request ID commits. A Core broker selector confirms unreceipted SQLite
quota exhaustion remains typed `ResourceExhausted`. The 38-check local storage
runner passed with one Windows-native selector skipped, and the Windows provider
selector passed under Wine. Report `/tmp/ozmaos-receipt-capacity.json` SHA-256
`0e422efe75087a23fd531af9ec548207809d915315038dd6ec0f1872594ad777`. This is
local development evidence; it does not replace the Windows SCM route or close
the full 2C provider matrix. Keep 2C `in_progress` and qualification `none`.

### 0B and 2C execution checkpoint (2026-12-12)

The status broker now has static, simulated-development, and unavailable
snapshot providers. QEMU development evidence must select and report the
simulated provider explicitly; this seam supplies no kernel transport or
authenticated peer. The Windows native smoke now uses a development broker
that launches the dashboard and binds requests to the child PID and token SID.
Its development contract slice now includes host-side required/optional
capability intersection (including missing-required denial before launch),
file-backed settings commit/reopen and exact lost-reply receipt retry, a
bounded log/drop report, and typed denial. Hosted run `48681172159` on
`414a8e8` passed the expanded native Windows fixture and report validator. Its
report artifact SHA-256 is
`c9d6e4401dc522ec8c177a356d2393bd7c4c7ebe119162ac9cfc65172b08e545`. It adds
denial of a distinct-process reconnect after child exit and a server-owned,
read-only `workload_get` observation for the launched dashboard. The report
sets `native_windows_qualification=false`. The expanded fixture also exercises
same-instance receipt replay after a broker process restart when its explicit
host-written continuity binding is present, and typed denial when a different
fixture instance reuses the receipt ID. This is shared-file fixture behavior,
not a qualified native settings provider or host authority. General continuity
policy, power-loss durability, process mutation/tree containment, general
storage, compact transport, and production authority remain open. These are
integration artifacts, not 0B or full 2C closure. Continue on the CI-backed
open cases while advancing the next critical 2B integration gate; do not create
detached model-only variants.

The Windows host crate now provides a bounded sequential authorized listener
and one-shot exchange: overlapped
accept/read/write, a 30-second default accept bound, a caller-supplied exchange
deadline, a 64 KiB frame and response cap, duplicate-key and request-ID checks,
grant-checked dispatch, and cancellation/drain before releasing timed-out I/O
buffers. Dispatch receives the request ID and deadline; synchronous authority
and dispatch callbacks cannot be preempted, and the exchange sends no late
response. The listener polls accepts until shutdown or a caller deadline,
reuses the injected authority, and continues after connection-level denials or
timeouts. Windows GNU/MSVC compile checks and GNU Clippy pass locally.
`ozmaos-broker-contracts` owns target-neutral operation, canonical request,
strict JSON, fault, credential, authorizer, handler, and authorized request
context contracts; Core re-exports them. `core/settings-broker` provides
`CoreSettingsHandler` over the `SettingsProvider` interface. The Windows
adapter derives the context from the authorized session, maps its recognized
operation and capability grants, derives settings scope from that session, and
routes settings operations through `WindowsSettingsProvider` to SQLite. A
native Named Pipe test drives put, get, and a non-settings request through the
real Core handler/bridge and SQLite; lost-reply replay, cross-instance denial,
missing capability, missing operation grant before backend effects, and full
recognized-grant propagation also have focused tests. The Windows GNU/Wine
suite passes 30/30, with broker-contract tests 4/4, Core broker-service tests
14/14, and Core settings-handler tests 1/1. Hosted run `48843674070` passed
the native Windows host-boundary tests, live Named Pipe smoke, Core Dashboard
Named Pipe smoke, and report validation; the full workflow remains in progress.
This closes the planned development Windows-to-Core-to-SQLite route, not 2C
qualification. The full `ozmad` Windows target still encounters Unix-platform
compile errors, and production catalog authority/lifecycle, general host
provider conformance, and physical durability remain open. Keep host app
identity and grant checks fail-closed; do not treat this narrow provider path
as production authority.

## Current project status (2026-12-11)

The first profile and evidence vocabulary are defined. A machine-validated work
ledger and deferred-decision register track the roadmap stages, each bounded
0A–3B gate, FS0–FS13, normative mesh phases, SDK delivery steps, conformance
suites, and named build families. CI checks formatting,
workspace tests, Clippy, release builds, the profile JSON, and the static musl
Core and development helper, plus a machine-readable dev capability report.
The CI workflow also configures provisional-kernel QEMU boot, signed runtime
app-catalog autostart and broker settings smokes, an admitted workload
Submit/Get/Stop smoke, and a non-blocking cgroup v2 probe, uploading development
evidence for each. CI also runs a two-boot persistent-state smoke that checks
the Supervisor generation advances across a QEMU restart and uploads its JSON
report, initramfs, disk, and boot logs. Hosted-run evidence is pending.
The `family-core-edge` development wrapper now reuses the generic Core
appliance boot with arbitrary provisional kernel/Core/BusyBox inputs and emits
a separate closed report. The local report proves only the Core appliance
base boot; OCI is unsupported and accelerator/storage backends remain unknown.
CI now runs and uploads this base-only Edge bundle; hosted evidence is pending.
Hosted run `48707610986` failed before the QEMU Edge step because the checked-in
declaration provenance retained an old family-matrix digest after the matrix
changed. The provenance file has been regenerated from the current profile,
capability manifest, and matrix; static renderer check passes, and hosted rerun
is pending.
The `family-core-hypervisor` probe now launches a generic Linux guest directly
under QEMU/KVM, observes boot/pause/resume/quit, and reopens a local lifecycle
journal while checking the guest process identity. Its closed report binds the
development profile and family matrix. This exercises external QEMU only; the
`ozmad` VM backend remains unsupported, other host/guest capabilities remain
unknown, and no hypervisor-family or hardware qualification is claimed. CI is
configured to run and upload the probe; hosted evidence is pending.
The Core package also exports a reusable Rust library surface for the models
and adapters, so conformance tools can exercise the same contracts without
copying implementation code; library export does not enable an adapter in the
Supervisor.
QEMU guest scripts exercise PID 1 restart and persistent state across VM boots,
Secure Boot test artifacts, boot-count rollback, and a synthetic settings
trial-write. The durable desired/observed workload store and one-pass backend
reconciler exist with fake-backend tests, and `ozmad` now validates and loads
the persisted workload catalogue on Supervisor startup. The Supervisor now
makes one reconciliation pass through an explicit unavailable backend: desired
running work is preserved, observed as a hard capability denial, and never
launched until an enforcing backend is configured. The Linux broker
module has bounded length-prefixed JSON framing, recursive duplicate-key
rejection, safe credential-gated socket lifecycle, and an `SO_PEERCRED` authorizer
boundary. `ozmad` exposes an owner-UID health endpoint and app-scoped private
settings routes through the credential-gated broker. The optional development
catalog populates durable process-lifetime app sessions after signed-manifest
and executable verification. A signed QEMU app completed health and private
settings write/read/write through that listener using development signer
material; production identity and settings authority are not qualified. A
reusable typed workload service models owner-scoped Submit/Get/Stop and durable mutation
receipts with CAS; Stop commits desired state and reports execution pending
while reconciliation remains asynchronous. A test wires the service composition
to the Unix listener with a manually bound session. Runtime `ozmad` opens the
durable session registry and composes health, settings, and workload handlers
on one socket. The catalog launcher supplies app sessions and settings scopes.
The listener selects admitted workload routes only with valid backend and
resource-budget configuration; the default development image remains deny-only,
and configured positive and missing-config negative QEMU paths pass.
Supervisor now keeps an explicit disabled `RuntimeAppHost` beside the listener
and passes it the same durable session authority. In disabled mode it revokes
existing bindings, refuses launch, and leaves the owner-UID health route usable.
The optional development catalog now pins a signer, validates signed manifests
and executable digests, persists challenge replay state, and configures the
guarded trusted launcher. A signed BusyBox app autostarted through the runtime
catalog in QEMU after the launcher switched to `execveat(AT_EMPTY_PATH)` on its
verified file descriptor. The smoke used kernel SHA-256
`83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`, static
musl `ozmad` SHA-256
`7fda36e23157272bdad14a219b67279fc6a3e1293c98e81e543fd777fda45807`, QEMU
8.2.2, and guest-log SHA-256
`9b8a2306e8e8707b09e8aa2f26063f6a079f78270941914d299331699174b3e4`.
Retained report:
`/tmp/ozmaos-runtime-app-catalog-final-2026-12-09/runtime-app-catalog-report.json`.
This is a development-only guest launch result. The Supervisor now selects
the admitted app workload handler only when strict backend and root-owned
resource-budget configs are valid; positive and missing-config negative
Submit/Get/Stop smokes are recorded below. The default image remains deny-only.
Cgroups plus UID separation do not provide filesystem or network isolation.
Production signer provenance and policy are not established.
The registry binds trusted caller context to peer UID/PID lifetime and supports
revocation with atomic single-writer persistence. `TrustedAppLauncher` and
`RuntimeAuthorizer` now accept the same cloneable authority handle: the launcher
persists the binding before releasing the child exec barrier, and any revoke
I/O failure disables app authorization through all clones. Runtime main opens
the authority but does not construct a launcher or supply trusted app policy,
so it creates no app bindings yet. A pinned-key enrollment grant verifier checks signed
request/node/key binding and expiry, and a single-writer replay journal persists
consumed request/token markers against the verifier-key fingerprint.
`NodeIdentityStore` persists a node-bound Ed25519 key and creates
request-bound proof-of-possession messages. `EnrollmentRequest` carries that
proof, and `PinnedGrantVerifier` rejects absent or mismatched proofs before the
durable replay journal records a grant. `EnrollmentRuntime` starts from a valid
proof and advances to `Authorized` only after grant verification and replay
marker commit.
Grant delivery, authority-key provisioning, certificate issuance, and live
mesh identity/transport remain external. Bounded revocation snapshots can be
signature-verified and accepted into a single-writer durable local journal;
this is not a revocation feed or live credential enforcement. The persistent key is protected by
owner-only filesystem permissions; it has no hardware-backed key protection.
A development broker-service composition joins session authorization,
private settings, and owner-scoped workload routes. Host integration tests send
settings and denied workload requests through a real Unix listener and
`SO_PEERCRED` authorizer using a manually bound fixture session. Runtime
`ozmad` opens the durable session registry and composes these handlers behind
the private listener. Its optional development catalog launcher populates the
registry with verified process-lifetime bindings and manifest-scoped settings
grants; the signed app broker QEMU smoke exercises that route. Production signer
provenance and policy remain absent.
A cgroup v2 adapter validates controller roots, limits and subtree cleanup.
PID1 now mounts cgroup2 as an optional workload capability, moves into
`ozma-system`, enables controllers and prepares `ozma-workloads`; per-workload
UID/GID allocation, leaf creation and launch are implemented in an opt-in
`NativeProcessBackend` mode. A QEMU guest probe exercised that backend's
verified `/proc/self/fd` launch, privilege drop, cgroup placement, stop,
natural-exit cleanup, and persistent identity allocation. Supervisor can
select this backend under a strict root-owned local config for system-owned
desired records only; app-owned records remain denied until authenticated
admission is integrated.
A single-writer local
OzmaFS store provides CAS revisions and process-crash receipts, reclaims orphan
and interrupted blob publications on reopen, and rejects unsafe blob entries;
it has no leases or distributed fencing. Portable-app negotiation verifies a
model-only, caller-pinned Ed25519 manifest envelope bound to executable digest.
Reusable v2 signatures pair with fresh host presentation challenges; the verifier
checks the proof nonce against a separately supplied host-held expected nonce
before consuming it in the durable replay journal. The default replay guard is
process-local, with an optional single-writer durable journal that rechecks
signed records on reopen.
File rollback by its owner is not prevented without an external monotonic
anchor. Verification does not grant access. A separate typed launch-policy
join intersects negotiated capabilities with explicit local operation grants
and host-issued context before the catalog runtime persists a session binding;
the separate typed `VerifiedLaunchPolicy` model remains covered by fake-broker
tests. Negotiated private-settings namespace and limits travel in the durable
per-session binding, and the signed app QEMU smoke exercises per-session
settings. Workload admission remains a separate policy join and is enabled in
the listener only under the strict local backend and budget configuration. A
development update metadata journal
verifies signed active/trial/recovery descriptors, a development selector
rechecks them and writes a systemd-boot `loader.conf`, and the model includes a
pinned-key-signed trial outcome receipt; neither writes slots or establishes
trusted health appraisal. The
bootcount harness now invokes the selector and passed four Secure Boot QEMU
phases on one provisional kernel, including B trial selection, fallback to A,
and manual recovery UKI boot. `UpdateTransaction` now also has a model-only,
pinned-key-signed trial outcome receipt bound to trial generation/digest,
journal revision, and boot-attempt ID; apply durably commits or rejects and
prevents stale receipt replay. A later recovery-phase guest helper records and
reopens a synthetic rejection after boot-count fallback; it does not establish
trusted health appraisal. The signed slot artifact path remains stable after
boot-count filename renaming; the separately copied counted entry is checked
against its digest. No production boot authority is established. A deterministic
one-node resource admission model has a bounded atomic journal and restart
recovery. A standalone `AdmittedWorkloadCoordinator` now links committed
reservations to durable workload desired state across separate journals and
releases only after the matching stopped revision is observed. A crash between
the journals intentionally leaves a held reservation. The coordinator is not
connected to broker/runtime admission, authenticated policy, or an enforcing
backend.

The local OzmaFS item store now reclaims orphan content-addressed blobs and
interrupted `.blob-*` publications on reopen while holding its single-writer
lock, and rejects unsafe/unexpected blob-directory entries. A regression test
covers interruption before catalog commit. The broker runtime also has a host
composition test for session-authorized workload Submit/Get/Stop through the
runtime authorizer and handler. Mesh enrollment now includes an offline
pinned-key verifier for bounded signed revocation snapshots with canonical
ordering, expiry, sequence rollback checks, and node/key matching. These
increments improve local recovery and model coverage; they do not qualify
power-loss behavior, runtime app launching, persistent revocation sequence
state, or live mesh transport. An opt-in revocation-anchor seam now requires an
external monotonic store keyed to the pinned signer and exact canonical signed
snapshot digest. An owner-private, single-writer file-backed development
adapter now persists signer-scoped heads with atomic replacement and directory
flush. Reopen tests reject lower sequences and conflicting equal-sequence
digests, and recover a journal commit after the anchor advanced before restart.
The anchor remains in the filesystem rollback domain, so filesystem rollback
resistance, live revocation delivery, and production revocation authority
remain open.
`EnrollmentRuntime` now takes the injected anchor on snapshot acceptance, grant
consumption, and enrollment completion. It anchors the exact signed current
journal head before grant replay or Enrolled-state mutation; rollback denial
leaves those local states unchanged. This keeps the wire schema unchanged and
does not install a rollback-resistant provider in runtime `main`.

These are foundations, not a completed reference Core. The development runtime
catalog can populate the durable process-lifetime session registry and has
guest evidence for signed app autostart and private-settings roundtrips using
development keys, but production signer provenance and policy are not
established. Settings namespace and limits are carried in the session binding.
The listener conditionally composes the admitted broker adapter and one-pass
backend reconciliation only when a strict native-backend config and a validated
root-owned resource budget are both available. The default development image
has no such configs, so app workload routes remain deny-only there. Positive
and missing-config negative signed app Submit/Get/Stop paths pass in provisional
QEMU. The budget is a policy ceiling rather than host-headroom measurement; no
continuous reconciliation loop or production isolation boundary is qualified. The two-journal coordinator remains local and has no remote authority. A provider-independent resource-graph lease model reserves observed node budgets, scopes operations to a lease, and retains reservations through fencing until effect drain is acknowledged. A single-writer local journal persists that model across restart with a corruption checksum; tests reopen after receipt/reservation and fence transitions and reject truncated or semantically incomplete snapshots. This is local crash-model coverage only: the journal is not owner-authenticated and cannot enforce fencing on real backends. There is no production-ready root filesystem/package
image or signed update/recovery pipeline. A reproducible development initramfs
builder and deterministic development capability-report renderer exist, but
there is no integrated production authority, live mesh identity/control
integration, or production trust and recovery path. Development catalog
bindings, model backends and provisional kernel/image inputs cannot satisfy
those gates. Stages 0–7 are in progress; independent storage and host SDK
tracks continue as separate work. The CI workflow now
includes a QEMU development boot job using a distro-provided provisional
kernel; its first hosted run is still pending.

Since the status above was drafted, the bounded provider and SDK scaffolds have
advanced: the local Git graph persists metadata, refs, and CAS receipts; the
separate object helpers verify and store SHA-1/SHA-256 loose objects, parse
bounded v2/v3 packs with OFS_DELTA and REF_DELTA, and ingest validated packs to
loose storage without claiming a ref transaction. The resource-graph lease
model has a single-writer durable local snapshot and a coordinator that holds
reservations through cgroup-backed process stop and observed drain. Signed
membership-bound observations have durable per-node sequence checks. These
remain local adapters with no remote authority or distributed fencing. OzmaFS
now has session-authorized get/put, lease lifecycle/observation, snapshot/feed,
and rebuildable prefix-index broker routes. A separate-filesystem checkpoint
target tracks local watermarks and verifies/restores immutable snapshots without
claiming an independent physical failure domain. A signed QEMU app exercises
the storage routes, exact observation replay, CAS replay, and denied workload
access with provisional inputs. The C ABI SDK v1.11 maps operations 7–34
through Linux/macOS Unix-socket and Windows Named Pipe protocols, including
residency operations 17–19 and renewal 32, local log operations 20–22,
collaboration lifecycle operations 23–28, separately granted collaboration
payload observation at operation 29, status read operation 30 (ABI 1.7), and
mapping bootstrap operation 31 (ABI 1.8), and public HTTP item/search operations 33–34 (ABI 1.11). The status
handler is only an explicit composition seam and is not enabled in the default
Supervisor. C/C++ examples and bounded framing/deadlines cover transport
contracts. Hosted run `48586321326` passed the macOS Unix-provider C
fake-broker smoke, Windows live Named Pipe client/server fixture, Core Dashboard
Windows smoke, and family SDK build conformance. These fixtures do not create
server authority or qualify settings/storage backends. The server still must
bind peer credentials to app/session policy. Pack ingestion is not joined
to graph refs, and live mesh transport, production authority, and
distributed/backend fencing remain open.
The work ledger records their evidence and remaining gates.

### 2N closure checkpoint (2026-12-11)

The pinned development firmware profile is EDK2 stable202611 RELEASE with
HTTP Boot, TLS and Secure Boot enabled, PXE disabled, and the recorded
SnakeOil VARS template. CODE SHA-256 is
`95ab184fe27114b2032e0477d63762cfccbd9a6b5f8a6a5782ba5d9299a605e0`; VARS
SHA-256 is `e25af2aa8aa3e36e387875eda74249a553bdeb8e18e360b8528f1e029b375f6b`.
All six signed A/B/recovery HTTP/HTTPS slot boots now pass with the current
runner against this pinned profile. Reports are under
`/tmp/ozmaos-2n-signed-current-working-tree/`; the A/HTTP, B/HTTP,
recovery/HTTP, A/HTTPS, B/HTTPS and recovery/HTTPS report hashes are respectively
`f54a92ef3942a44d38c639804d1b908f19b8c7ea6bc395b0d14a03be9bea9a70`,
`b586bac74e4d02aad0b269f57010dd6b1cbbcdea57337a283af0aab83bc04d22`,
`fdece2c59f4c53890d5a99a6f3865d6be92b49e02f8d193dc571e94877537321`,
`fa21ce37fd802645527fc644fcb38c08e91e7da088cd8390e2fd2e1966021429`,
`c8431e15b726ac97b155293eba109464e9b3df20fb4113579db1710073da1b24`, and
`8423e1da4fcb43a19c591ebcd545204c13f858428a9fa6329016aeea83a57b27`.
They bind runner SHA-256 `214f9c5b1d55fa1d7e60802be063eac10f04faceb7724307effb7ed1d35c5613`
and validator SHA-256 `e5b402fce55bbc1e20598b777191f315b60eb783dfddc24a09c8fc417913d0fd`.

Unsigned-image rejection now passes over HTTP and HTTPS with no guest markers.
Reports: HTTP `/tmp/ozmaos-2n-unsigned-http/httpboot-report.json` (SHA-256
`88d72c35c33536a120d4eefcfa3a43d97730c8f500f3d085b4fc2c2af14f581c`) and HTTPS
`/tmp/ozmaos-2n-unsigned-https/httpboot-report.json` (SHA-256
`c7a36109f2c3e43fdc5377053c51df87ffc92b3b92e84390b5572148e3231ac1`). Both
bind the pinned firmware hashes and current unsigned-case runner/validator.
The server-unavailable case has now passed against the pinned profile and
current runner: `/tmp/ozmaos-2n-current-behavior/server-unavailable-final/httpboot-report.json`
(SHA-256 `06256e7159000af661b851cf047ff16bab0fa868ce5347a76861d6a12035429b`).
It is an HTTP-only firmware fail-closed observation, with no guest offline
policy or cache claim. The signed network-install writer now also passes with the pinned profile:
`/tmp/ozmaos-2n-current-install/network-install-report.json` (SHA-256
`7e814de8282f0452edac38e5c2012c6012739f1ea6ee6effd2b3a890b7efbf08`). It
verified the empty target image and booted installed A; B is present and hash
verified but was not separately booted. Wrong-signer and post-sign-tamper rejection now also pass over HTTP and HTTPS
with the current runner and pinned profile; all four reports are under
`/tmp/ozmaos-2n-final-signature/`. Wrong-signer HTTP/HTTPS report hashes are
`2295362c1566ac9f2051c98f238c686942f7e8454d956fb48a1e67e09ce7c1fa` and
`5370e3b4e3d2d358525da5d85ddf909f22e3e345a7ab6e27e66adb62a1b6eadd`; tampered
HTTP/HTTPS hashes are
`158e07b251862c0bc2ba89f37cdc3f7ecb474875a58ba86036bd5d96128f6fa2` and
`13729eab09578f3ac26640586f6d2e2e87e31e91defbbfc0159af28444dff1e0`.
Wrong-CA, hostname and cross-host redirect observations now also pass with the
pinned profile and current runner. Reports are under
`/tmp/ozmaos-2n-final-tls/`: wrong-CA SHA-256
`d8dc7dc04274e995024921a00aff4c698181e312bd20450b8b100435861a317a`, hostname
`4ff4412ac42e567a483a37b2114acc856dc101b02d6ddd97e3ff4d095cc9bd27`, and
redirect `834cdceabf8c60072dcc96a3af37a353aa7b8b653911b3fdfd8cfedefd345bdb`.
They record zero guest markers and the observed request/redirect behavior, with
no specific TLS policy claim because OVMF emitted no policy reason. Malformed, truncated and oversized HTTP observations now also pass against the
selected profile and current runner. Reports under
`/tmp/ozmaos-2n-current-behavior/` have SHA-256 values: malformed
`5b0a4b09ff32c940480159da8a1b87391f9ab3c16dc178c0ac9cac087f88527e`, truncated
`29efa7592ff9169d862d67a5fc78cfcc3c68f10b59a82513a8e82b79d073e890`, oversized
`954ddb79444bf34e02c28dfbba1992e9b2b8473944575eedd52926704676cce5`. The
bounded 2N QEMU/EDK2 development matrix is complete at `guest-tested`, with
`qualification=none`. Anti-rollback is unsupported without a trusted monotonic
counter; offline fallback is unsupported without a durable trusted cache.
Public CA policy, production firmware and install/update/rollback policy,
durable diskless state, physical hardware, and power-loss qualification remain
out of scope. Hosted run `48644500002` completed successfully on baseline
`a2bf683`, including core QEMU and platform SDK jobs. It predates these runner
changes, so refresh CI after committing them before starting the next execution
stage.

### Bounded 3A/3B joined slice checkpoint (2026-12-11)

The six-boot joined runner passed in hosted CI run `48681172159` on commit
`414a8e8`. Its report SHA-256 is
`a362d4e46c529a6be631059ada079ad8116c194a3a1d0dbf9331ff275c646b83`; the
validator accepted all artifacts, including the runtime-emitted
`simulated-development` status-provider marker. The invocation covers signed
trial B, interruption, fallback to A, settings value and exact receipt recovery,
the local app status/generation path, and recovery boot with a test-signed
claim. It records `transport=none` and `qualification=none`. The bounded
3A/3B development slice therefore passes as `guest-tested`. Full 3B remains
blocked on the 2B forced-kernel session and full 2C native Windows provider;
synthetic appraisal/authority and physical durability remain unqualified.

### Historical development evidence (2026-12-10)

- The 2N boot-source probe now has passing signed HTTP and HTTPS cases using
  locally built EDK2 stable202502 OVMF. Both fetched the 27,026,744-byte UKI
  with no disk attached and emitted Secure Boot and slot A guest markers. The
  current HTTP report is `/tmp/ozmaos-httpboot-wrong-signer-http-positive-2026-12-10/httpboot-report.json`
  (SHA-256 `fcf836bbb1eeb49f36b39b5f3a450eb14cee5101d51357bd2fe4b82c949f3b00`);
  HTTPS report is `/tmp/ozmaos-httpboot-wrong-signer-https-positive-2026-12-10/httpboot-report.json`
  (SHA-256 `09847b982dc1f3b437734f0c0d9e07e9c76261f7a7f265d12a0880984adc393e`).
  Post-sign mutation at byte 4096 was fetched fully over HTTP and HTTPS,
  rejected by firmware with `Access Denied`, and produced no guest markers.
  Reports: HTTP `/tmp/ozmaos-httpboot-wrong-signer-http-tamper-2026-12-10/httpboot-report.json`
  (SHA-256 `2eaae94560fb0c4e11ec56d6f35bf41cc27458fb6c2f2a4a4a8756c08018da93`)
  and HTTPS `/tmp/ozmaos-httpboot-wrong-signer-https-tamper-2026-12-10/httpboot-report.json`
  (SHA-256 `148a02a03d3ac91f0c8dc4338062e8e5548a5235cd4addbe343022465bee3236`).
  A wrong-signer UKI signed with a fresh untrusted test certificate was fully
  fetched over HTTP and rejected before guest init; report
  `/tmp/ozmaos-httpboot-wrong-signer-verified-2026-12-10/httpboot-report.json`
  (SHA-256 `68587125abd02d2ad9556d52f5536dc2ea18667417dd2a64dc1be04a09cdf16e`).
  These remain development cases with a local test CA and provisional kernel.
  Wrong-CA/hostname/redirect HTTPS cases, installation, anti-rollback, offline
  fallback and physical firmware remain open.
- Filesystem checkpoint targets now reclaim private `.staging-*` directories
  left by interrupted exports when reopening under the exclusive target lock,
  then sync the target directory. The new regression and all seven focused
  checkpoint-target tests pass. This improves process-crash recovery and does
  not qualify power-loss behavior or an independent failure domain.
- The local update stager now skips stale exclusive-create temporary names
  left by interrupted attempts without truncating or reusing them. A focused
  fake-cgroup workload test also proves a new contained revision reclaims its
  deterministic stale leaf before setting limits and launching. Both are
  host/model development evidence, not boot-media or real-cgroup qualification.
- The restricted DOCX importer now rejects unsupported attributes and unused
  namespace declarations rather than silently dropping them; the supported
  `xml:space="preserve"` case remains accepted. This stays within the narrow
  document IR subset and makes no general Word compatibility claim.
- Four live Windows Named Pipe fixture tests, including a stalled-response
  deadline case, passed under Wine. The report is
  `/tmp/ozmaos-windows-pipe-deadline-report.json` and explicitly records
  `wine-simulated`; native Windows qualification still depends on the hosted
  Windows job.
- The Core Dashboard C client now selects the existing Unix or Windows Named
  Pipe transport and uses only `status_read` (30) and `settings_get` (5). Its
  Windows GNU build and app/fake-pipe exchange pass under Wine; the MSVC native
  smoke and report upload are configured for `windows-latest`, with hosted
  execution pending. Transport success does not establish broker authority.

- The latest combined `CI=true OZMA_CHECK_MUSL=1 scripts/check.sh` run passes,
  including the workspace test suites, strict Clippy, release and musl builds,
  evidence-report checks, and profile/ledger/threat-contract validation. The
  C ABI Windows GNU, Windows MSVC, and Apple Silicon targets compile; the local
  Apple Silicon all-target check also passed. The workflow configures native
  macOS Unix-provider and Windows Named Pipe tests; hosted run evidence remains
  pending.

- The FS7a native editor adapter opens a following OzmaFS lease, polls bounded
  observations, preserves dirty bytes on remote changes, and retains CAS
  conflicts for caller resolution. Three focused tests cover open/follow,
  dirty-buffer conflict, and session revocation. This is not a UI, filesystem
  watcher, reconnect policy, or distributed fencing implementation.
- The FS8 portability track now has an independent Python SQLite item-store
  reference with bounded CAS, immutable revisions, digest checks, and exact
  request replay after reopen. Four SQLite tests run in the integrated check.
  A shared Rust/SQLite vector now covers absent item, CAS, digest, replay and
  stale-write effects; it preserves the difference in conflict-receipt
  behavior. This remains a single case and is not integrated into `ozmad` or
  power-loss evidence.
- Test-only bounded retries now handle exact local journal-lock-busy results
  at fork/reopen fixture assertions. Production lock acquisition remains
  fail-fast. The Core suite passed 30 consecutive runs at 32 test threads and
  25 consecutive runs at 16 threads (319 tests per run); the integrated serial
  suite now passes 343 Core library tests after the FS7a, FS9, FS11, FS12 and
  FS13 model tests were added; FS10 and SDK admission also have separate
  integration test binaries.
- FS9 now has a bounded, transport-injected HTTP/S read and delegated-search
  boundary. It verifies optional SHA-256 pins, rejects redirects, bounds pages,
  and requires separate caller context for credentialed HTTPS requests. Five
  focused tests pass. No concrete TLS, credential, network, broker grant, or
  shared-provider implementation is present.
- FS10 now has a provider-neutral workspace graph model that binds tenant,
  library, item, and revision identity while keeping each share link's grant
  separate. Native edit and export-copy rights are distinct; search hits remain
  locators and cannot create read authority. Four vector-backed integration
  tests pass. Google Workspace, Microsoft 365, and ownCloud connectors and
  their revocation/delta semantics remain open.
- The workload lifecycle conformance helper now exercises the common backend
  contract against the fake backend and a test-only uncontained native-process
  fixture. Two harness tests pass. They do not qualify production containment,
  continuous reconciliation, or OCI/VM/WASM/cross-platform providers.
- Schema/wire conformance now has a shared ABI-version and broker-envelope
  golden vector. Rust and C consumers check the digest and exact request and
  response bytes; a Python validator checks vector semantics and the generated
  C header projection. This is one case, not broad schema or authorization
  conformance.
- SDK discovery/admission now intersects provider capability, local operation
  grants, and manifest grants, then reserves through the local admission
  controller. Caller/owner identity and claim/TTL ceilings come from trusted
  policy. Four integration tests cover denied-before-mutation, exact replay,
  unknown capacity, and release gated on a trusted stopped-workload signal.
  Broker/C ABI routes, remote authority, and production policy integration
  remain open.
- FS11 now has a bounded Document IR v1 with source revision/digest provenance,
  stable heading, paragraph and rectangular-table blocks, canonical JSON, and
  a shared digest vector. Restricted Markdown, HTML, ODT and DOCX codecs plus
  bounded external import adapters are implemented. `NativeEditorOpen` can
  project the exact persisted revision captured by its authorized lease,
  follows clean revisions, and rejects dirty buffers. Broker projection
  access, workspace sources, revision-scoped indexing, broader Office
  preservation, and round-trip fidelity remain open.
- FS12 now has a bounded Media IR v1 for typed assets, tracks, time regions,
  source/derivative digests, and explicit privacy metadata. Five focused tests
  cover canonical form, source binding, and non-weakening labels. The labels
  are descriptive; media providers, derivative generation, privacy enforcement
  and certification remain open.
- The development initramfs builder now emits an SPDX 2.3 sidecar from its
  provenance manifest. It rehashes referenced inputs, tools and archives, and
  normalizes the SPDX timestamp. A build with a synthetic provisional kernel
  produced a 24-package inventory with the same SHA-256 across repeated
  builds: `0933209f2866633621c3930fca65f0c58cd567acfd1fb934763a2d0afd155653`.
  The kernel was not booted; this unsigned inventory is not a complete
  production SBOM or qualification result.
- FS13 now persists the relationship-continuity transaction in a bounded,
  checksummed single-writer journal with owner/mode, symlink, hard-link, and
  concurrent-open checks. Reopen preserves the observation pin, exact
  destination revision/digest, and source-bound fence/drain acknowledgements.
  Twelve tests cover reopen, missing/mismatched acknowledgements, corrupt state,
  links, and concurrent opens. A parent-sync error after rename is surfaced as
  `CommitOutcomeUnknown`. Acknowledgements remain model inputs; there
  is no provider integration, actual fencing/effect draining, cross-provider
  rollback, or live relationship continuity.
- The signed-app provisional QEMU broker smoke now covers residency
  warm/renew/read with deadline advancement, short-TTL expiry denial with
  source preservation, and revision, bytes and digest verification. It also
  covers denied residency release when its operation grant is absent,
  and opt-in local log append replay,
  changed-body conflict, tail and NDJSON export digest. Log-enabled report:
  `/tmp/ozmaos-app-broker-log-e2e-2026-12-09-rerun/runtime-app-broker-e2e-report.json`,
  SHA-256 `21deee25e5a0bbe7156a20dc1db858ea236786726c865b4ae12229a1bac156d9`;
  guest-log SHA-256
  `44fee49b328ee89e8f246054b219503c6ab0edd5d8f59b8c3809d57dee473759`.
  Qualification is `none`; host-listener tests cover denied log grants and
  cross-app stream isolation.
- FS7 has a volatile collaboration model with six lifecycle routes and a
  separate payload-observe route. Operation 26 and proposal receipts remain
  payload-free; C ABI operation 29 (introduced in 1.6) requires its own manifest capability
  and local grant; operation 30 is the typed status profile read and remains
  unavailable unless a provider is explicitly attached. Payload reads are bounded and restricted to participants whose
  join watermark predates the event. Unix-listener tests cover bounds, owner/
  grant denial, nonpublication and revocation. A signed-app provisional QEMU
  run covers the full lifecycle and exact payload observation while the item
  revision remains unchanged. Report SHA-256
  `cf48aca4607a6b976e0dde97ab60b325685d84742d860f1eabff8c53ea4ba4a6`; guest-log
  SHA-256 `9232ff865ba942269cc9d3d5668d55268efbb3de38db7cefbf25d70398f71463`,
  qualification `none`. Network coordination, durable reconnect, merge and
  publication remain open.
- The mesh authority simulator binds node proofs to signed grants and durable
  replay/revocation journals. Three tests cover proof tampering, expiry,
  request replay after reopen and revocation sequence rollback after reopen.
  The fake signing authority is test/dev-feature gated; no network transport,
  production key provenance or live revocation delivery is qualified.
- The threat-contract validator pins seven draft source documents by SHA-256
  and checks implementation/test references. The CI runner executes every
  nonempty named selector and fails on zero matches; this still covers only
  draft model/adapter behavior and does not qualify security claims.
- The integrated `OZMA_CHECK_MUSL=1 scripts/check.sh` run also passed the static
  musl Core and development guest helpers. It validated the shared C ABI fault
  vector and 11 build-family declarations. This is host build/test evidence;
  the guest helpers were compiled but not run in this check.
- The 1A local status subscription model now joins status-read authorization,
  channel-binding equality, exact profile selection, mapping-bootstrap READY, and
  snapshot generation/sequence rules. Five focused tests cover deny-before-OFFER,
  pre-READY zero payload, profile mismatch and revocation clearing. The binding and
  grant are model inputs; this does not qualify a carrier, runtime authorization,
  or the forced-kernel 2B gate.
- The update journal now returns an explicit uncertain-commit result if rename
  succeeds but parent-directory sync fails, retaining the proposed revision so
  callers inspect or reopen before retry. Three pre-rename injection cuts verify
  rollback after reopen, temp cleanup, and exact retry; a post-rename sync-failure
  test confirms the published revision is visible after reopen. This is not a
  power-loss test.
- Mesh enrollment and membership checks share `RevocationJournal::snapshot_at`
  and fail closed on missing, future-dated, or expired snapshots. Nineteen focused
  tests passed; time remains caller-supplied and there is no live feed or
  external rollback anchor.
- OzmaFS has a transport-neutral, read-only origin boundary that caps each object
  at 16 MiB and verifies its requested SHA-256 before returning bytes. It has no
  HTTP/object-store transport, credentials, retries, write authority, or fencing.
- FS7 catalog negotiation exposes collaboration and payload-read capabilities
  only when the item store and collaboration coordinator initialize and the
  revocation hook attaches. Required/optional behavior has focused tests.
  Payloads remain volatile; no merge or durable item publication is implemented.
- SDK conformance now has a versioned eight-fault C/Unix/Windows mapping vector
  checked by CI, and mapping bootstrap has a canonical domain-separated key over
  bounded attachment, service, and caller identifiers. Neither check proves an
  authenticated transport or server-side authority.

- Image-recovery conformance now verifies the self-contained 3A bundle with
  its file closure and the closed 2K provisional manifest, including staged
  module/helper hashes. Refreshed report
  `/tmp/ozmaos-image-recovery-conformance-refreshed-2026-12-10.json` (SHA-256
  `d483802eef3281c1af43cd9b6f0c3e2e01df8944830ea6e5d1d4a538a519ce9b`)
  passed seven model selectors and six focused runner tests. It remains
  development-only with `qualification=none`; the 2K module is not loaded and
  ABI, transport, production trust, and physical recovery remain unqualified.
- A fresh 2026-12-11 boot-count run replaced the incomplete supplemental 3A
  evidence directory. The closed report
  `/tmp/ozmaos-bootcount-next-2026-12-11-60s/bootcount-trial-report.json`
  (SHA-256 `bfbe2c19bac4a05ca6617a16be4566c1a46dd43789ae5949231d23122c079909`)
  verifies seed A, interrupted B, A fallback with receipt recovery, and manual
  recovery with reopened synthetic rejection. The evidence fixture now checks
  one-shot consumption in the B guest log. Its runner passes nine model
  selectors and verifies 2A, 3A and provisional 2K artifacts. The 3A synthetic
  write model also matches local settings bounds for receipt count, value size,
  and identifiers. These results remain unqualified development evidence.
- The provisional QEMU 0D/0E/2B probe now sends a `StatusRead` request through
  a forced-mode broker `RequestHandler`. With no enforcing kernel token, it
  returns the wire fault `backend_unavailable`, with no status result, no
  session effects, no provider/fallback call, and no userspace route. This
  crosses `serve_one` framing and composed `BrokerServices` dispatch over a
  Unix socket pair; the authorizer and channel inputs remain synthetic. The
  same probe now exercises the `RuntimeContext` forced-handler adapter and
  verifies it fails before provider access. The closed report source bundle
  includes `broker_runtime.rs` and `kernel_quic_status_source.rs`; this is
  adapter evidence only and does not establish an authenticated listener. The
  local QEMU run used `/boot/vmlinuz-6.8.0-155-generic` provisionally; its
  closed report is `/tmp/ozmaos-0d-0e-2b-forced-service-2026-12-11/0d-0e-2b-guest-report.json`
  (SHA-256 `4df5db16879bcd191ad5d9ef266fc4e7d3b645dc7f14955e59a7591010bde940`).
  Four report-validator tests, broker-fault contract validation, Rust checks,
  and shell syntax validation pass. The C ABI maps this typed Rust fault to its
  existing `UNAVAILABLE` status. This is synthetic wire/dispatch evidence,
  not an authenticated listener or transport run, and does not pass 2B;
  the existing production input, peer trust, revocation, role-swap, runtime
  connection-correlation, and stream/datagram requirements remain open.
- The 2K development image runner stages a provisional kernel, the exact
  unsigned matching module from the loader probe, and a helper into signed
  Secure Boot UKIs, checks A/B/recovery payload
  presence, and rejects wrong-signer and tampered images. Its closed manifest
  binds the inputs, runner, UKIs, and QEMU logs. The latest report is
  `/tmp/ozmaos-2k-closed-evidence-2026-12-10/kernel-enabled-image-manifest.json`
  (SHA-256 `40f25aaf36a6d3faaea76fb2c6aed74d95e248db4952610b5b5db15b3058ef58`).
  The unsigned module is loaded only in the separate direct-QEMU probe; signed
  UKI guests only verify the exact module bytes are present. A new link report
  binds both closed reports and checks kernel/module SHA-256 equality plus
  module-build provenance. Hosted execution of this linked workflow remains
  pending; ABI, module signer policy, kernel transport, and production trust
  remain unqualified.
- A separate bounded QEMU module probe now loads and unloads the harmless
  unsigned `ozmaos_probe` module against provisional Linux 6.8.0-155, then
  confirms that a module built against 6.8.0-50 headers is rejected because its
  `module_layout` CRC differs (0x6d75d3d7 vs 0x59659c48). Closed report
  `/tmp/ozmaos-module-probe-qemu-final-2026-12-10/kernel-module-probe-report.json`
  (SHA-256 `cacec12c2834e578a06d96c35150507f6bf39077d6c4cf6e7275c7ab19bad0a4`)
  validates after bundle relocation. Focused report tests and `git diff
  --check` pass. `scripts/check.sh` validates the report contract. CI now pins
  and provisions matching headers plus a different installed kernel-flavor
  header tree with a distinct release and `module_layout` CRC, then runs the
  closed probe in QEMU; hosted execution evidence is
  pending. This is development-only with `qualification=none`:
  it establishes this loader's
  module-layout ABI rejection only, and makes no QUIC, UAPI, transport, Secure
  Boot signer-policy, or production-trust claim.
- Stage 7 now joins deterministic placement and signed local membership to a
  local workload lifecycle saga. The service persists the lease and desired
  Running state before start; exact replay does not relaunch, and uncertain start
  remains Lost with capacity held across reopen. Stop writes desired Stopped
  first and releases only after fence/drain acknowledgement and matching observed
  revision. Nine focused tests pass. This remains fake/backend-neutral local
  evidence; remote dispatch, production execution, cross-backend behavior, and
  distributed fencing remain open.
- The local mesh workload saga now has a typed broker `RequestHandler` adapter
  for Submit/Get/Stop. A policy over already-authorized broker context supplies
  owner, identity, credential, placement, and backend approval; request JSON
  cannot inject owner or selected node. All 14 local placement selectors pass,
  including the two adapter composition tests. This is fake-backend local
  evidence; it is not wired to the production listener and does not qualify
  remote membership/transport, distributed fencing, or workload isolation.
- The adapter now has separate `MeshWorkload*` operations and manifest
  capabilities, plus an opt-in runtime listener slot that denies when no mesh
  handler is injected. A root-pinned development config loader binds the signed
  credential to the local `NodeIdentityStore` identity and authenticated app
  owner/artifact, and carries its verifier and durable revocation journal into
  `MeshLocalAdmission` for use-time checks. Host tests cover route isolation,
  config safety, signature/identity/expiry/revocation failures, and the existing
  submit/get/stop saga. Production `main` still supplies no mesh handler because
  it lacks a root-owned mesh observation source. `MeshWorkloadService` can now
  verify signed resource capacity and persist its sequence through the same
  `LocalLeaseCoordinator` graph used by Submit, eliminating the separate-writer
  seam. A focused reopen path covers publish-scope denial, insufficient
  capacity before backend effects, updated capacity, exact Submit replay, and
  Stop release. The 15-selector local report is
  `/tmp/ozmaos-mesh-placement-conformance-2026-12-12.json` (SHA-256
  `ae3b5485d3d8f7f0dc91b1a8b201993ec380eaba8615b5e7cf00463bbfcb2984`). It
  uses test credentials and a fake backend. Production `main` still supplies no
  mesh handler or observation source; local pins do not establish authority
  provenance, revocation-feed delivery, remote coordination, distributed
  fencing, or workload isolation.
- The 3B settings-continuity QEMU slice now runs a signed app through status
  read, seeded private settings, a trial-B write whose reply is left unread,
  fallback-A read and exact receipt replay, and a recovery read. Continuity
  requires both the root-owned Core policy and the per-app catalog grant. Its
  validated report is `/tmp/ozmaos-3b-continuity-policy-2026-12-10/3b-joined-settings-report.json`
  (SHA-256 `1b1f97e9a0b9854a908986ceb90c4bf80e0c028b11b18ace036ceddd39f03ebf`).
  The four phase markers passed in the retained run; a later repeat timed out.
  A later four-phase runner now adds a test-signed/model-appraised boot claim
  to that same fallback app run. The claim names active A, covers the synthetic
  evidence, and preserves synthetic A-to-B activation plus verified B-to-A
  rollback reason/receipt. Report
  `/tmp/ozmaos-3b-joined-resume-2026-12-10/3b-joined-settings-report.json`
  (SHA-256 `9acb8c50a0be2d3865f0b7094394ba5ebf81094cf207025636f309fbf6fb9b05`)
  validates the claim and all four guest phases. The appraisal and transition
  inputs are test-signed/caller supplied; this is not independent boot
  appraisal, production authority, or physical durability. The same runner
  initializes the Core `UpdateTransaction` trial journal and counted B loader
  entry during seed, then reopens that journal to record a synthetic rejection
  during recovery; the strengthened report validator checks both exact markers.
  systemd-boot performs counted selection/fallback, and the test outcome signer
  is synthetic. This remains development metadata/app evidence, not the full
  authenticated update/recovery gate.
- The 3B evidence join validates the self-contained 3A rollback/recovery guest,
  the separate 3B signed-app status/settings/generation guest, and the fresh
  3B update/rollback/appraisal model trace. Report
  `/tmp/ozmaos-3b-joined-evidence-bundle/3b-evidence-join-report.json`
  (SHA-256 `f6ffee2215cccd395cc2577f4bc17831285a1713bfb640c8940bdf8f9421c649`)
  explicitly labels the evidence as separate runs; it does not claim one
  joined boot/session or satisfy 2B transport and production trust gates.
- Task 1C now joins the exact GenerationManager Cutover receipt to the local
  exclusive-volume transfer model. The receipt is necessary but insufficient:
  independent durable epoch advancement, stale-handle rejection, and effect
  drain remain required. Ten focused tests cover lost-reply recovery and deny
  Prepared, Released, and receipt-only transfer. This is model composition;
  runtime storage and real backend fencing remain unqualified.

- The updated signed-app QEMU broker run exercises owner-scoped OzmaFS
  snapshot/feed and prefix-index views, cross-owner cursor denial, index-page
  continuation and stale-cursor rejection after a same-owner commit, observation
  exact replay after a later commit, changed-limit conflict, following-read
  position and new-ID advancement, lease lifecycle/expiry, item put/get and CAS
  replay, and denial of an ungranted workload operation. Report:
  `/tmp/ozmaos-app-broker-ozmafs-observe-e2e-2026-12-09-rerun/runtime-app-broker-e2e-report.json`,
  SHA-256 `1efd6552c7d6667fac54ae0b6af446f49a63ef0ac637258165cc4e33437b23b1`;
  guest-log SHA-256
  `f3d391941d4216ca7ee90d2b290bd3ea99dcb3ee1951b260bd9f7b8e01da5ada`.
  This remains development-only with a provisional kernel and test signer.


- Configured admitted-workload QEMU smoke passed a positive boot where a
  signed app submitted a workload bound to its verified executable digest, read
  the observed running revision, stopped it, and released capacity after stop
  observation. A second boot omitted backend and budget configs and confirmed
  the optional workload operation was denied. Report:
  `/tmp/ozmaos-admitted-workload-e2e-final-2026-12-09/runtime-admitted-workload-e2e-report.json`,
  SHA-256 `855986521964bdeb4c0e2a87dc41b459bd8284facce1759775f0ba5328e74ae4`;
  positive guest-log SHA-256
  `1b6218a5e40911046f80ecfff58b7dfec8a8fb9afe2dbf5b62c99606f6077721`;
  negative guest-log SHA-256
  `6f146780f0197547dad60333fc0faaaf901c6df66c42130c8cd7ca1f40950e93`.
  This is development-only evidence with a provisional kernel and test signer.

- The signed runtime-app broker smoke now exercises health and private
  settings plus session-authorized OzmaFS put/get, same-request CAS receipt
  replay, and denial of an ungranted workload operation as app UID 61000.
  Development-only QEMU run with provisional kernel and development signer:
  report `/tmp/ozmaos-app-broker-ozmafs-e2e-2026-12-09/runtime-app-broker-e2e-report.json`,
  SHA-256 `36046bc619b04545bee00fab11c9a1c71eadc6ff0d82963faaff030058750c76`;
  guest-log SHA-256
  `508f0b02b7606ed0da6c5e37421f88df6f001c2b9235342b19b57004e8d97092`.
  The run exposed and fixed missing OzmaFS host capability negotiation. It
  does not qualify production signer provenance, app isolation, or workload
  admission.

- The selector-integrated Secure Boot bootcount harness passed all four phases
  with OZMA_QEMU_BOOT_SECONDS=50 and provisional kernel SHA-256
  83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd.
  Seed selected signed trial ozma-B+1-0.efi; the next boot ran B, then
  systemd-boot fell back to A, and the recovery UKI verified the synthetic
  settings receipt. Run artifacts are in
  /tmp/ozmaos-bootcount-selector-integration-verified-2026-12-09.
  Guest-log SHA-256 values: seed
  e1905834dbd9f154457c561468f437a36481ecdac3f8aa65ce89cd151172a1ba, trial1
  9721fa083434e72580b7c5a69228146475e8a4ea6037cadb29c0039a50d81a14,
  rollback d92f60cc55286a9123c2cebb7bde3d40b107545ae8ea0edd1407e87577c5c517,
  recovery 4d15cd6b224df4311b6c370da1bb1b075877f76d23fb77dc862f11c44565a6c3.
  The initramfs uses cp437 for the ESP because the provisional kernel's
  iso8859-1 default converter is a module absent from the image. Supervisor
  state uses the persistent /state disk with private directory permissions.
  This earlier run predates the separate recovery-phase outcome helper. The
  later run records a test-signed rejection after fallback; it is not trusted
  health appraisal.

- After adding the enrollment replay journal, 82-entry plan ledger, and
  feature-gated cgroup guest probe, `OZMA_CHECK_MUSL=1 scripts/check.sh`
  passed: 114 library tests, 49 Supervisor tests, 2 signer tests, formatting,
  Clippy, release and static-musl Core/helper/probe builds, capability and
  required-gate ledger validation, and shell syntax checks. Retained output
  `/tmp/ozmaos-project-check-cgroup-2026-12-09.log`, SHA-256
  `3761ec56aee8834a2b2ab2d0ac68bfd390881e42dca7bb3a4990dc47c264d393`.
- After removing the development initramfs' cgroup pre-mount, reran
  `OZMA_CHECK_MUSL=1 scripts/check.sh`: 114 library tests, 49 Supervisor tests,
  2 signer tests, Clippy, formatting, static-musl builds for Core and both
  helpers, and profile/82-entry ledger validation passed. Log
  `/tmp/ozmaos-project-check-pid1-cgroup-mount-2026-12-09.log`, SHA-256
  `913390b4d9bbd2602359094362718ebef5e6939480b645b0d1bd4527d39589c8`.
- The current development initramfs then booted without pre-mounting cgroup2;
  PID1 logged `cgroup v2 workload capability mounted` and all four Core boot
  markers passed. Kernel `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`,
  static Core `0568c89b5e8d08cdc6eec646b920351fd84f10bcd60c058ddcba8e0ff12f90a3`,
  initramfs `76b58ea2f88c91b9e2d2b7dcfc7ae9a554ee4d421635a51eeaff475d451f5823`,
  provenance `497cd1f9b6cfe2fb0c012cce86e76c64ea56341604b08ce44db8e3f5b26703be`,
  guest log `d1502456773be9c1ec4b648fd1cefdf2dd9a1ed9597c4025b990608c374d3bff`,
  report `0a4a7d1a9f067883396b8d663c466124998899f5d4cffd1e5d40faa2c6ff83c8`.
  This proves only the optional mount on that provisional QEMU kernel.
- Wired the tested cgroup hierarchy bootstrap into PID1 and reran the full
  check: 114 library tests, 49 Supervisor tests, 2 signer tests, Clippy,
  formatting, static-musl Core and helper builds, and all 82 ledger gates
  validated. Retained log
  `/tmp/ozmaos-project-check-pid1-cgroup-bootstrap-2026-12-09.log`, SHA-256
  `6f5a2c4665b3b06dfc176360937dad8acc7b5484f87b204c79b9c7c3ca81b24e`.
  A fresh QEMU boot then logged
  `cgroup v2 workload hierarchy prepared at /sys/fs/cgroup/ozma-workloads`,
  followed by Supervisor generation 1 reconciliation and health socket
  readiness. Kernel `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`,
  static Core `e83a31081d650e8494d974fd294614e8a5143790bef8904c23ad77d769ad7766`,
  initramfs `0515cc22b9f89d0c697f8af7d9a86d08907d5371e85de6b43b01bfbffee5c0e6`,
  provenance `a914034a8e6325a33ea8b74741f16f647ae77c430c340b8b88562bc33623109b`,
  guest log `3befbc2d12a3f7c61c8a5bf7993d33e841db387d523deb0ee79fb16c708e5281`,
  and report `6ecceb53c15feb66af9c7646a0f002aea17bdf89c3bd03f8149eb8fde6f85f87`.
  Workload launch remains unsupported; this proves only one provisional
  kernel's boot-time hierarchy setup.
- After the local OzmaFS store, portable-app negotiation, signed update
  transaction metadata, cgroup adapter hardening, app/session binding, broker
  service composition, and fail-closed workload reconciliation landed,
  `OZMA_CHECK_MUSL=1 scripts/check.sh` passed: 110 library tests, 49 Supervisor
  tests, 2 signer tests, formatting, Clippy, release and static-musl builds,
  capability/ledger validation, and shell syntax. Retained log
  `/tmp/ozmaos-project-check-merged-2026-12-09.log`, SHA-256
  `7de4fe09b5f1eb3239e231af38451da329c141393928f61b08bc8ac4516f0940`.
- `OZMA_CHECK_MUSL=1 scripts/check.sh` passed after the broker and workload
  module integration: profile validation, formatting, **126 `ozmad` tests + 2
  signing CLI tests**, Clippy, release build, static musl Core and the
  feature-gated development guest helper, shell syntax checks, and capability
  report validation. Retained output:
  `/tmp/ozmaos-project-check-4-2026-12-09.log`, SHA-256
  `960918bf0d60accc3063936b031e4a039399097174ca39318829675c41c532d5`.
- After adding the crate-level reusable Core library, hard workload capability
  gate, and durable admission journal, the full check passed again: 75 library
  tests, 60 Supervisor tests, 2 signing CLI tests, formatting, Clippy, release
  and musl builds, profile/capability validation, and shell syntax checks.
  Retained output `/tmp/ozmaos-project-check-current-2026-12-09.log`, SHA-256
  `afbc5d257940a12846dc0395fbe701605691db681d2dcc348630c46d0d7f8274`.
- After adding owner-scoped workload Submit/Get with durable receipts, local
  policy requirements, and the non-optional native process-containment floor,
  `OZMA_CHECK_MUSL=1 scripts/check.sh` passed: 81 library tests, 60 Supervisor
  tests, 2 signing CLI tests, formatting, Clippy, release/musl builds, profile
  validation, and shell syntax. Retained output
  `/tmp/ozmaos-project-check-final-2026-12-09.log`, SHA-256
  `a4d702a0304e87eb1129e0a87c21a75f3c740ed86ef00435765f7fb909e24739`.
- QEMU persistence command:
  `OZMA_QEMU_KERNEL=/tmp/opencode/linux-image-extract/boot/vmlinuz-6.18.1-061801-generic OZMA_QEMU_BOOT_SECONDS=10 OZMA_QEMU_OUT=/tmp/ozmaos-project-runtime-persistence-2026-12-09 scripts/qemu-core-persistence-smoke.sh`.
  Host Linux `6.8.0-151-generic`, QEMU `8.2.2`, Rust/Cargo `1.100.1`; kernel
  SHA-256 `1dae1dd9ae8a0ede1b31467e7667d69256bc63e007848c4e51a2cf848b1bac8a`.
  Expected persistent Supervisor generation 2 then 3 across two QEMU starts;
  actual both starts passed and loaded `desired_workloads=0` with
  `workload_backend=unconfigured`. The retained boot logs are
  `boot1.log` (`071e95ca502ad1de46224ff0d9fe036fc3f41f4afb8d3792e8d86302f26cbe48`)
  and `boot2.log` (`855a5524e1bb3ca6907f193f7e5f16d64893157ed19acad97475bff8e30392ec`)
  under `/tmp/ozmaos-project-runtime-persistence-2026-12-09`.
- These results are development CI and guest-restart evidence. They do not
  demonstrate workload execution/reconciliation, a production image, or
  power-loss, mesh, lease, or security qualification.
- After adding stable signed slot artifacts with digest-checked counted boot
  aliases, `OZMA_CHECK_MUSL=1 scripts/check.sh` passed: 150 library tests, 51
  Supervisor tests, 2 signer tests, Clippy, formatting, release and static-musl
  builds, shell syntax, build-family, capability, and 82-entry ledger validation.
  Retained log `/tmp/ozmaos-project-check-stable-selector-2026-12-09.log`, SHA-256
  `bd9a51851e4e858a639ef8bbebad972d25f06be6bcb85504b881f79f0915e747`. Runtime
  still does not instantiate the trusted launcher. The QEMU recovery outcome
  helper was added after this check. Production authority and power-loss
  durability remain unqualified.
- After adding recovery-phase persistence and reopen of a synthetic signed
  rejection receipt for the interrupted B trial, plus the development-only
  portable manifest envelope, `OZMA_CHECK_MUSL=1 scripts/check.sh` passed:
  152 library tests, 51 Supervisor tests, 2 signer tests, Clippy, formatting,
  release and static-musl builds, profile/capability/build-family validation,
  and 82-entry ledger validation. The normal check now also builds the signed
  update-selector QEMU helper. Retained output
  `/tmp/ozmaos-project-check-outcome-qemu-unlock-2026-12-09.log`, SHA-256
  `5ee82ccf1533e7a4e1a5af64643fb7437fc6120a02ef1fb703a45b1619b1548e`.
  This synthetic receipt is metadata persistence only, not trusted health
  appraisal; development signing keys and provisional kernel/image inputs do
  not qualify production trust, update, or recovery.
- Delegated stage increments added an interrupted-publication recovery case
  to the local OzmaFS store, a session-authorized runtime workload
  Submit/Get/Stop composition test, and an offline signed mesh revocation
  snapshot verifier. `OZMA_CHECK_MUSL=1 scripts/check.sh` passed with 157
  library tests, 51 Supervisor tests, 2 signer tests, Clippy, formatting,
  release/static-musl builds, and profile/build-family/82-entry ledger checks.
  Retained output `/tmp/ozmaos-project-check-agent-increments-2026-12-09.log`,
  SHA-256 `f6a9b2821334746e50d5c647b39ce1cba06befdeeb77747338df1dd1ffc36580`.
  One immediately preceding check run had a transient admission journal lock
  collision in the restart test; the isolated test and full rerun passed.
  Evidence remains process/model-level: there is no power-loss qualification,
  trusted launcher policy in runtime or live revocation transport.
- A follow-on increment added a durable revocation snapshot journal that checks
  canonical signatures again when reopening persisted state, preserves signer
  continuity, and rejects tampering, replay, concurrent writers, and corrupt
  state. An unprivileged Linux fake-broker suite now exercises signed manifest
  negotiation, settings capability denial, framed settings calls, lost-reply
  retry, and provider reopen. A deterministic capability-report renderer and
  focused tests are wired into `scripts/check.sh`. The combined
  `OZMA_CHECK_MUSL=1 scripts/check.sh` passed: 161 library tests, 51 Supervisor
  tests, 2 signer tests, 2 fake-broker integration tests, Python manifest
  tests, Clippy, formatting, release/static-musl builds, and profile,
  build-family, and 82-entry ledger validation. Log
  `/tmp/ozmaos-project-check-sdk-revocation-manifest-2026-12-09.log`, SHA-256
  `2d4c979eb22c91f2a8456840bd91a007aa70a22b6e8e16de035843fbd0664d96`.
  These remain local development checks: runtime app authority, cross-platform
  providers, live revocation transport, production trust, and power-loss
  qualification are still absent.
- The trusted launcher now offers a guarded construction path that acquires a
  singleton lock, enumerates strict `app-<launch-id>` cgroups, revokes their
  session bindings, then kills and cleans stale process groups. Malformed names,
  unsafe roots, lock conflicts, or uncertain cleanup fail closed by disabling
  shared app authorization. Focused launcher/cgroup/authority tests passed.
  The complete `OZMA_CHECK_MUSL=1 scripts/check.sh` passed with 166 library
  tests, 51 Supervisor tests, 2 signer tests, 2 fake-broker tests, Python
  manifest tests, Clippy, formatting, release/static-musl builds, and the
  profile/build-family/82-entry ledger checks. Retained log
  `/tmp/ozmaos-project-check-launcher-guard-2026-12-09.log`, SHA-256
  `6852accce7b6729d1e1f6d46cab3d6f77b63b587eb3a22904c76881c18c8ff0b`.
  Runtime `ozmad` still does not use the guarded constructor; the unguarded
  launcher constructors remain for standalone development probes.
- A parallel-test flake in the admission restart test was traced to a forked
  test child retaining an inherited `flock` descriptor while paused before
  `exec`. The workspace tests now run serially in `scripts/check.sh`; ten
  repeated serial runs passed, while parallel runs reproduced the collision.
  This changes only check-suite scheduling and does not alter runtime lock
  semantics. The final full check passed with 166 library tests, 51 Supervisor
  tests, 2 signer tests, 2 fake-broker tests, Python manifest tests,
  Clippy/formatting, release and static-musl builds, and manifest/profile/
  build-family/ledger validation. Log
  `/tmp/ozmaos-project-check-final-serial-tests-2026-12-09.log`, SHA-256
  `9506870bbb504394f5e9d2ad3015d415efb8eafc1ea3e41e882b02662b47c368`.
- Portable manifests now also support an optional durable replay journal
  bound to a pinned signer. It persists accepted envelopes before returning
  negotiation, re-verifies signatures on reopen, and denies replay, signer
  changes, tampering, corrupt records, and uncertain writes. A focused suite
  also proves that denied negotiation consumes the nonce. The complete check
  passed with 168 library tests, 51 Supervisor tests, 2 signer tests, 2
  fake-broker integration tests, Python manifest tests, Clippy/formatting,
  release/static-musl builds, and profile/build-family/82-entry ledger checks.
  Retained log
  `/tmp/ozmaos-project-check-durable-manifest-replay-2026-12-09.log`, SHA-256
  `2792218ea32fa0cd91760445423aeccd5e02480f36f4766c6604c9e09de56430`.
  File rollback/deletion by its owner is not prevented without a monotonic
  external anchor; verification still grants no permission, and runtime
  manifest-to-broker policy is not integrated.
- A typed manifest launch-policy helper now verifies the signed envelope,
  intersects negotiated capabilities with explicit local operation grants,
  preserves host-issued context, and returns a one-shot `AppLaunchPolicy`
  authorization. Seven focused tests cover capability intersection, replay,
  invalid context, and the requirement for both local and manifest settings
  grants. The full check passed with 175 library tests, 51 Supervisor tests,
  2 signer tests, 2 fake-broker tests, Python manifest tests,
  Clippy/formatting, release/static-musl builds, and profile/build-family/
  82-entry ledger validation. Log
  `/tmp/ozmaos-project-check-manifest-policy-join-2026-12-09.log`, SHA-256
  `369d812611c71b23e5461360467b7e40fa052f1a454b5c3be5a8b2a784635d88`.
  The helper is not runtime-wired; workload admission remains separate.
- Settings grants now carry their negotiated namespace, value limit, aggregate
  limit, and continuity flag in the durable app-session context. Broker service
  policy checks that scope on every settings request and clamps it to host
  limits. Tests cover distinct session namespaces, persisted scope recovery,
  and denial when an operation bit exists without a scope. The full check
  passed with 177 library tests, 51 Supervisor tests, 2 signer tests, 2
  fake-broker tests, Python manifest tests, Clippy/formatting, release/static-
  musl builds, and profile/build-family/82-entry ledger validation. Log
  `/tmp/ozmaos-project-check-session-settings-scope-2026-12-09.log`, SHA-256
  `48be2134354380ef7d7e550c8cf5fc08f51f5e7746ac2f52cff82788483c6ed6`.
  The production runtime still sets global settings grants false and does not
  instantiate manifest launch policy.
- The Linux fake-broker integration now follows one complete development path:
  signed manifest verification, explicit local grant intersection, one-shot
  launch authorization, durable-shape session binding, then framed settings
  calls through `BrokerServices`. It proves the manifest namespace and
  negotiated value limit reach per-session authorization; the denied case
  mints no session binding. The full check passed with 183 library tests, 51
  Supervisor tests, 2 signer tests, 2 fake-broker tests, C ABI smoke, Python
  manifest tests, Clippy/formatting, release/static-musl builds, and
  profile/build-family/82-entry ledger validation. Log
  `/tmp/ozmaos-project-check-final-reference-join-2026-12-09.log`, SHA-256
  `03bc3143544a1a1a49febca85faae257699d16176c43a631ce936a61c444f469`.
  This still uses development keys and a manually bound local registry; runtime
  launcher integration and production authority remain absent.
- The standalone admission/workload saga is now in the full check. The
  `WorkloadDesired` record durably carries an optional reservation ID, with
  migration from formats 1–3; the coordinator persists a committed capacity
  hold before desired-state mutation, reuses receipts on exact retry, and
  releases only after the linked stopped revision is observed. A failed or
  ambiguous cross-journal commit leaves capacity held. The complete check
  passed with 182 library tests, 51 Supervisor tests, 2 signer tests, 2
  fake-broker tests, Python manifest tests, Clippy/formatting, release/static-
  musl builds, and profile/build-family/82-entry ledger validation. Log
  `/tmp/ozmaos-project-check-admitted-workload-saga-final-2026-12-09.log`,
  SHA-256 `345e8a8656efac6b271910c63219333c3481b9b01a86e1e29d491958698a3b57`.
  This coordinator is not wired into BrokerServices or runtime and does not
  prove backend resource enforcement or atomicity across the two journals.
- A Linux C ABI transport scaffold and fake-provider smoke are now part of the
  workspace and normal project check. The final check passed with 182 library
  tests, 51 Supervisor tests, 2 signer tests, 2 fake-broker tests, Python
  manifest tests, the compiled and executed C smoke, Clippy/formatting,
  release/static-musl builds, and profile/build-family/82-entry ledger checks.
  Retained log `/tmp/ozmaos-project-check-c-abi-2026-12-09.log`, SHA-256
  `785ead37cb0631bdc22adee825cb769521f2734f93eafc736ff74c522c0139c3`.
  This validates only the Linux development transport ABI with a fake provider;
  it is not a native platform broker or complete SDK qualification.
- Final review made the admitted workload coordinator add the immutable
  trusted-artifact verification and native process-tree containment floors
  before hashing, reserving, and committing a workload. A regression test
  proves these floors persist even when the caller omits them. The combined
  full check passed with 183 library tests, 51 Supervisor tests, 2 signer
  tests, 2 fake-broker tests, C ABI smoke, Python manifest tests, Clippy/
  formatting, release/static-musl builds, and project ledgers. Retained log
  `/tmp/ozmaos-project-check-latest-2026-12-09.log`, SHA-256
  `c1dd12581afb85869edd88587aa344a54510efae494c928f2443ae2cdd04d030`.
  Runtime admission remains disconnected and backend enforcement remains
  unqualified.
- Portable-app manifest v2 now separates reusable signed installation metadata
  from per-launch freshness: `ManifestChallengeProof` presents the signed
  manifest digest and fresh host challenge, and verification compares its nonce
  with the host-held expected nonce before replay-journal consumption. A
  regression test covers mismatch without consumption and reuse of the static
  signature with fresh challenges across journal reopen. The host is responsible
  for generating the nonce and pinning the signer; the proof type itself is not
  an independent cryptographic capability. A development fake-broker join
  exercises this path through local grant policy, one-shot launch authorization,
  session binding, and framed settings calls. Runtime `ozmad` still does not
  consume manifest policy or populate app sessions.
- `AdmittedWorkloadService` adds a broker-handler adapter around the durable
  admission/workload saga. Request JSON supplies workload intent only; owner,
  claims, TTL, requirements, and optional pinned admission revision come from
  trusted policy. Missing admission state denies; GET and STOP authorize against
  stored ownership; STOP retains the capacity hold until a trusted backend
  observer confirms the exact stopped revision. The service can attach a
  backend and reconcile only the committed workload after Submit/Stop; absent
  or failed reconciliation reports pending. Five focused tests cover
  submit/get, capacity denial without workload mutation, owner-mismatch stop,
  missing-controller denial, and hold retention until the exact stopped
  revision is observed. Runtime
  broker composition now routes every app Submit/Get/Stop through this adapter
  when explicitly constructed; the default runtime handler denies all
  workload calls. The admitted constructor also denies every workload route
  unless CPU, memory, and process capacity are currently known and the local
  controller reports hard enforcement for all three. User JSON cannot set
  owner, claims, TTL, or requirements. Focused runtime tests exercise
  absent/unknown-capacity denial and a known-capacity Submit/Get/Stop path. The
  listener in `main` still uses the default deny constructor because no local
  observation/enforcement provider is configured. The optional service backend
  hook is not wired by `main`, so the booted profile still has no runtime
  reconciliation or backend enforcement.
- Supervisor now instantiates `RuntimeAppHost` in an explicit disabled mode
  around the durable session authority shared with `RuntimeAuthorizer`. Focused
  tests verify launch and app-route denial, health authorization remains
  available, and prior session bindings are revoked across authority clones;
  the module tests and Clippy pass. No verified app catalog, key pinning, or
  launch policy is configured, so this is a fail-closed integration point and
  does not enable app launch.
- The cgroup QEMU probe now also runs an actual opt-in
  `NativeProcessBackend::open_with_cgroups` launch on the same provisional
  kernel. It verifies immutable artifact FD execution, unique persistent
  workload UID/GID assignment, `NoNewPrivs`, empty capabilities, pre-exec
  cgroup placement, explicit stop, natural exit, and removal of both workload
  leaves. Command:
  `OZMA_QEMU_BOOT_SECONDS=60 scripts/qemu-cgroup-v2-smoke.sh /tmp/ozmaos-provisional-vmlinuz /tmp/ozmaos-native-cgroup-backend-identity-2026-12-09-rerun`.
  Kernel SHA-256
  `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`, guest
  log SHA-256
  `5dce0ec467521cf2c8a0feb30aafc9958583525d5d96b908533a2bc53aaad482`, report
  SHA-256
  `554d7cd5466ffbd38cb21f4f552b1a2d90a17f8024e00baae12455da91ab1c81`.
  This was the first integrated backend guest run on one provisional kernel.
  CPU throttling and memory OOM were not stress-tested; app-owned execution
  remains unavailable pending authenticated admission.
- After sharing durable `SessionAuthority` between runtime authorization and
  the trusted launcher API, the cgroup v2 guest probe passed again on the same
  provisional kernel. It exercised both the native process backend and trusted
  launcher marker; report
  `/tmp/ozmaos-cgroup-shared-authority-2026-12-09/boot-report.json`, SHA-256
  `5cd02f32428cd48c2e4aecd3811a6ffa1203ac7d5af68fe7a849605780b7c8cf`; guest
  log SHA-256
  `c2173631b4c6bdcf53dcf960c36ca5e8748022d80521e79b46f95da1638406fb`.
  This verifies the shared-authority code compiles in the guest build and the
  existing launcher path still passes; it does not prove `ozmad` instantiates a
  launcher or creates app bindings.
- Re-ran `scripts/qemu-bootcount-trial-dev.sh` with the provisional kernel and
  `OZMA_QEMU_BOOT_SECONDS=30` after fixing the guest initramfs ownership and
  `/run` mode. Secure Boot was enabled for all four boots; signed trial B
  committed the synthetic settings update, the boot counter returned to A,
  A recovered the receipt/value, and the manually selected signed recovery
  UKI read it back. Core's owner-UID health socket also became ready in each
  boot. Command output is retained under
  `/tmp/ozmaos-bootcount-integrated-2026-12-09-c`; the four guest log hashes
  are `491af0630cbbfe27423e411f8d04f9ee21c3a953e1c2d5a24bcc3b32a45d4e1c`,
  `266a36815525ab4d9d6b84997d4d5dbf1d2f3b1d8050a0fad8b3951a253f0a98`,
  `08fad5f28b58e2496b8d257baba79338be98d104b3929c25b4eb0565db22bdb3`, and
  `c42f1b361a82e6ecd978d910467f15069c6cd3d527e8f1baf3ae3f914c26783a`.
  A later integration run used the signed `UpdateTransaction` selector to
  write the counted trial default, booted B once, fell back to A, recovered the
  synthetic settings receipt, and booted the signed recovery UKI. The successful
  run used `OZMA_QEMU_BOOT_SECONDS=50` and is retained under
  `/tmp/ozmaos-bootcount-selector-integration-verified-2026-12-09`; kernel SHA-256
  is `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`.
  Guest log SHA-256 values are seed
  `e1905834dbd9f154457c561468f437a36481ecdac3f8aa65ce89cd151172a1ba`, trial1
  `9721fa083434e72580b7c5a69228146475e8a4ea6037cadb29c0039a50d81a14`,
  rollback `d92f60cc55286a9123c2cebb7bde3d40b107545ae8ea0edd1407e87577c5c517`,
  and recovery `4d15cd6b224df4311b6c370da1bb1b075877f76d23fb77dc862f11c44565a6c3`.
  This is development-key evidence only. A later run moved signed slot
  artifacts to stable `EFI/Ozma/slots` paths and retained counted boot aliases
  under `EFI/Linux`; the selector checks the alias digest before writing the
  default. The run used the 256 MiB ESP and is retained under
  `/tmp/ozmaos-bootcount-stable-selector-2026-12-09-r2`. The signed B UKI digest
  in both the stable slot and initial counted alias is
  `3532dee391a6368cda6c129d172c60155136e2aeb5120ddefb35c131c7731ee6`; after
  systemd-boot renamed the counted alias to `ozma-B+0-1.efi`, the stable slot
  file remained present. Kernel SHA-256 is
  `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`. Guest
  log SHA-256 values: seed
  `429a0509de9dc0b12637e2e8a4bf71a2f99802d12d536017d5f84ecb5a9817fa`, trial1
  `f8dfb28ac0c60d271d696800c3b6d2165adc98f3eb24369e99a5665d7d1a9ca7`, rollback
  `f066a19a4d93d08a8e349d17df4691309edd32692020b6e06de09b0238b05746`, and
  recovery `89123dc688bb7985a12561ac3d4ee7488e527efdffa30ce535fc3efe420af1eb`.
  The recovery UKI now records and reopens a synthetic signed rejection receipt
  against the still-pending B trial after the counted boot has fallen back to A.
  The helper re-verifies B at its stable slot path and binds the test receipt to
  the pending journal revision and recovery attempt. This demonstrates metadata
  integration only: the embedded key is test material, no trusted health
  appraisal occurs, and recovery selection remains manual. The broader
  persistence matrix is incomplete. The run used `OZMA_QEMU_BOOT_SECONDS=50`
  and is retained under `/tmp/ozmaos-outcome-receipt-2026-12-09`; kernel
  SHA-256 is `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`.
  Guest log SHA-256 values are seed
  `7becf8d2dc3f89729d4d3adcf1cf2ed27b7ceb041ea72ea662e858aaffcd18d0`, trial1
  `af222f18b7d16f88384cf41e9495a8b5b414e51caae8779293afb430c0884165`, rollback
  `c8c1d48ceb808847d42eab2b76305d2a39f780aa696a9ff01904d6ac86c699ca`, and
  recovery `a8e3e4d60c85f7c9f5ae1a2cedc56d94ad4b4b53406ff50895c62d82668ff226`.
  Recovery log marker confirms the synthetic `health_rejected` receipt was
  written at journal revision 3, reopened, and cleared the pending trial.
  Later hosted testing with systemd-boot 259.9 found that the older persistent
  default named a mixed-case counted UKI ID that did not match systemd-boot's
  case-folded config pattern, and it could select the exhausted trial again.
  The current runner uses a lowercase counted alias, a lowercase
  `LoaderEntryOneShot` glob for B, and persistent default A. Full four-phase
  run with the captured 259.9 binary, OVMF and provisional kernel passed;
  report `/tmp/ozmaos-bootcount-oneshot-fixed-2026-12-10/bootcount-trial-report.json`
  SHA-256 `5b0b097a5aeea12b1727d1db0152042e8c9cffc328b69da91db4b57446b2ce9c`
  validates with `--verify-files`. This is development-only evidence.
- Reproducible packaging command, run twice with output dirs
  `/tmp/ozmaos-dev-image-build-c` and `...-d`:
  `scripts/build-qemu-dev-initramfs.sh /tmp/opencode/linux-image-extract/boot/vmlinuz-6.18.1-061801-generic target/x86_64-unknown-linux-musl/release/ozmad /usr/bin/busybox OUTPUT_DIR`.
  Cpio SHA-256 `f18bd7f2b745a52bb37d60fbb10d2c4d495a5a82dd71adfea6fbe85eb8f3e9e5`,
  compressed initramfs `6ede3731745b8c083e749039c6a2cf4cc96ea8448a40126291f902b5825ef493`,
  provenance JSON `ab0a5586b51b43144d2d886730bfd8594a8d315c1cfd963ef7b1813eb47abc28`;
  all three outputs compared byte-for-byte equal. Provenance binds the
  provisional kernel, static `ozmad` and BusyBox input hashes plus source and
  tool hashes, and marks the image `development-only` / `qualification: none`.
- Booted the generated compressed initramfs with the same provisional kernel
  under QEMU. Expected startup through PID 1 into the Supervisor; actual log
  shows `ozmaos-dev-initramfs`, `supervisor role=forked-child`, and generation
  1 with zero desired workloads. Retained log
  `/tmp/ozmaos-dev-image-build-a/qemu.log`, SHA-256
  `3386768f0286663cd6b5c921ddd1fd9609339dc30251fff5574eb5a933b5d036`.
  This validates packaging and development boot only, not update, recovery, or
  production trust.
- After adding the owner-UID read-only health socket, reran
  `OZMA_QEMU_KERNEL=/tmp/opencode/linux-image-extract/boot/vmlinuz-6.18.1-061801-generic OZMA_QEMU_BOOT_SECONDS=10 OZMA_QEMU_OUT=/tmp/ozmaos-project-health-qemu-fixed-2026-12-09 scripts/qemu-core-persistence-smoke.sh`.
  Expected Supervisor generations 2 and 3 and listener readiness on both
  boots; actual both matched and logged
  `ozmad-broker: owner-UID read-only health socket ready`. Initramfs SHA-256
  `281d5f0471c2243c1a9011109f09e783b1c3bd3470d0a10d49445f16f09534f0`;
  state disk `5f3b6c461df12d708cfb8c878a5e2f795ce001c3f1fd5e5d61a1de9008fcf636`;
  boot logs: `boot1.log` `260d6bf2d6295dbca0aa307fccb659b9ae6d5ad723876f3a5dc7aa78bf49068f`,
  `boot2.log` `62a88556f28a3c49443678ffa4b8fccd854dfc4980ac4795f1c84de51c478535`.
  A host unit test also sends a real framed health request through a Unix
  socket and checks its read-only response. This is guest-tested development
  diagnostics only; no app/session identity or mutating broker route exists.
- Added a repeatable bounded boot runner:
  `OZMA_QEMU_BOOT_SECONDS=8 scripts/qemu-dev-initramfs-smoke.sh /tmp/opencode/linux-image-extract/boot/vmlinuz-6.18.1-061801-generic target/x86_64-unknown-linux-musl/release/ozmad /usr/bin/busybox /tmp/ozmaos-qemu-dev-initramfs-boot-final-b-2026-12-09`.
  QEMU 8.2.2 on host Linux 6.8.0-151 booted PID 1 and the Supervisor, completed
  generation-1 reconcile, and announced the health socket. Kernel SHA-256
  `1dae1dd9ae8a0ede1b31467e7667d69256bc63e007848c4e51a2cf848b1bac8a`;
  compressed initramfs `a03cf27bd7d1b24918251121f91eb513e2e6821601c0698773fe7f8dc1a9ef79`;
  provenance `ab6edc6e936c7948462b7427701508efb002a8e8ce38ce241052516cc9858d1d`;
  guest log `4bf5972fb1a37f97419796bdf119e33e1e59991d38d23d4d8a62db1dee884a08`;
  boot report `c2a8a942e944f72f125229aca2d209f2dd5e75d79a30f1f1128fad7f655b8457`.
  The report binds these artifacts to the runner and QEMU binary. This remains
  development-only boot evidence; the selected kernel is an arbitrary
  provisional input and no boot trust or kernel capability is qualified.
- Rebuilt and booted the current tree with the workflow-equivalent 20-second
  TCG run using a readable copy of a provisional Ubuntu kernel:
  `OZMA_QEMU_BOOT_SECONDS=20 scripts/qemu-dev-initramfs-smoke.sh /tmp/ozmaos-provisional-vmlinuz target/x86_64-unknown-linux-musl/release/ozmad /usr/bin/busybox /tmp/ozmaos-qemu-dev-initramfs`.
  QEMU 8.2.2 found all four markers, including health socket readiness. Kernel
  SHA-256 `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`;
  initramfs `3cc1c5b7b7c8a05769d0aeff5a8cb1d77b023f61fa340167bd72c3be7621df6a`;
  provenance `9cfc0c7feddaa21fd142ea460c5708154bdd62c1d327d6eb87ce6cc925e9679c`;
  guest log `a7ed2c17bfb0aa56719af033c05091ee9139cf4abfd0b65e22996104a6a45593`;
  boot report `f944e21a35b9f5533c8f6313b665bb112c7454aed8e6fa811bbc7655bdeaf3c8`.
  This validates the runner and current development binary; hosted CI execution
  and production security remain unqualified.
- The final Stage 2 tree was booted again with the same 20-second TCG smoke.
  Kernel SHA-256 remains `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`;
  initramfs `eaab711b7c18258b1880a7873fe1d765b75266a3bb0372abf5050fd8aa83107b`;
  provenance `2f7b35463780ece62563c6c5854535a500ec15930bf41a796e62931442146b61`;
  guest log `0d7e7b6aeb79125c89a491d61fb6ccbfddc455821786815ed84d81465cc6037e`;
  boot report `8c3529268eb160c5314419b91505ad0f009d569b90b973c721d75f1597eb9671`.
  All four markers passed, including health socket readiness; this is
  development-only evidence and does not enable the workload service.
- After exporting settings as a library module, adding the broker service
  composition and wiring fail-closed startup reconciliation, rebuilt the static
  musl Core and booted the current tree:
  `OZMA_QEMU_BOOT_SECONDS=20 scripts/qemu-dev-initramfs-smoke.sh /tmp/ozmaos-provisional-vmlinuz target/x86_64-unknown-linux-musl/release/ozmad /usr/bin/busybox /tmp/ozmaos-current-qemu-smoke-2026-12-09`.
  QEMU 8.2.2 on Linux 6.8.0-151 passed all four guest markers, including PID1,
  Supervisor generation 1, empty-catalogue reconciliation and health socket
  readiness. The kernel remains provisional. Kernel SHA-256
  `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`, static
  `ozmad` `ea18bf9247a23b82b494174771a28cbdf6572a2e7487f8a00986040591b758cc`,
  initramfs `4ca4ce09a62eb7cbb0a5617f5ed4b1a0793a1ec959ed9770ee23c814535b0f75`,
  provenance `da7c2e82292875fae57b0330d2e8fe01fb452111fbf6068f73336ffe9134a820`,
  guest log `9cc828ebd949e7cfd80223bd3073b7d9ffb8561372ce3ca1af425b6473636a65`,
  and boot report `68a3b855720598a4e77ad0fae319c06cd685eb621b9278c1a1ad38e160d867e`.
  This is a bounded development boot only; it does not qualify cgroups,
  workload execution, settings authority, boot trust or production recovery.
- Rebuilt and booted the tree after making the cgroup v2 mount optional for
  PID1 startup. The same 20-second QEMU smoke passed all four markers,
  including generation-1 reconciliation and health socket readiness. Kernel
  hash `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`,
  static Core `1edfbc99575f5fe9de0b32f7ec78c864c1b0e9e25f60723b55bf3b22b59a4561`,
  initramfs `b9a5e419bccf13942ffa72feb1f58241193b195893ee8cfd71a41eef1a92d381`,
  provenance `f8afda9ba7faefe85f7de668d97197848f876bb6ec84d144c2ca5d8017c8cf5f`,
  guest log `e79fc53c18b271fa1b5989e273f4edb58ded38e553929e21e2d31b261fd05c80`,
  and boot report `e3d191d63ef42982670f5f4d9e38a1caa40a08bd17903db27267340365c5d59f`.
  This remains provisional development-only evidence.
- Probed cgroup v2 inside the provisional QEMU guest with
  `OZMA_QEMU_BOOT_SECONDS=30 scripts/qemu-cgroup-v2-smoke.sh /tmp/ozmaos-provisional-vmlinuz /tmp/ozmaos-qemu-cgroup-v2-final-2026-12-09`.
  Guest Linux `6.8.0-155-generic`, QEMU 8.2.2. Passed controller propagation
  for cpu/memory/pids, wrote `cpu.max`, `memory.max`, and `pids.max`, placed a
  child before exec, verified UID/GID 65534, `NoNewPrivs=1`, zero permitted and
  effective capabilities, denied workload writes to `cgroup.procs`, observed
  `pids.max` reject an extra fork, and confirmed `cgroup.kill` drained the
  direct child and descendant until `cgroup.events` reported `populated 0`.
  Kernel SHA-256 `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`,
  helper `99da8a1e347fddd952e5adfc44495ebf022483c739fca67b7882605098977578`,
  initramfs `adf8df24aea792779653e6b264f5dd0d7343271f511d1087f3e750489c087964`,
  guest log `eb713e33f49f9d0de3abbdf97a42810007389ef6f712f3261104c133bcc5fede`,
  and report `9c558ae8f477e1d835034b0c744e8f8ecfbb5fdb01c0673050d23b2c2e189623`.
  This is evidence for that provisional kernel only. CPU throttling and memory
  OOM behavior were not stress-tested. This original probe was a direct cgroup
  test using fixed UID 65534; the later opt-in native backend probe and its
  persistent workload identity checks are recorded above.

## Staged delivery

Latest local verification on 2026-12-10:

- `CI=true OZMA_CHECK_MUSL=1 scripts/check.sh` passed after the latest local
  slices. It covered serial workspace tests, the SQLite provider, C ABI and
  fake-broker smokes, conformance runners, contract/vector/ledger validators,
  Clippy, release builds, and static musl Core and guest-helper builds. The
  focused Windows Named Pipe Wine run is separate and explicitly simulated.
- A signed-app workload smoke passed in QEMU 8.2.2 on the same provisional
  kernel: Submit/Get/Stop succeeded with native backend and budget configs;
  the negative boot denied Submit when both configs were absent. Report
  `/tmp/ozmaos-goal-workload-qemu-abi18/runtime-admitted-workload-e2e-report.json`
  (SHA-256 `c0d5d8e9c186555b6df7a571601206db6afa2a5fb0b2ac603182425ba6ddd9ee`),
  positive log `27136830647248773996c8f864ee812562cc83d494250a97953fd3ce07a9e85b`,
  negative log `9a1612ae05e9891e04f549f6e308d5aab919d9346339f3609b0a2f4700edf85b`.
  This is development-only evidence; production authority and workload
  isolation remain unqualified.
- The current development initramfs booted under QEMU 8.2.2 on Linux
  6.8.0-155-generic with the provisional kernel SHA-256
  `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`.
  All four PID1/Supervisor/reconcile/health-socket markers passed. The 10-second
  TCG report is `/tmp/ozmaos-goal-core-qemu-abi18/boot-report.json` (SHA-256
  `1867b80a46deffba468f09abd078bd9857db52ed79545fc4e7c0e744920fc9da`), guest
  log SHA-256 `5d8969f70592f79a2fddbd132d7ce964af1332a017772a21d5c5793c27df0615`.
  This is provisional development boot evidence; kernel, image, boot trust,
  and production recovery remain unqualified.
- `scripts/qemu-runtime-app-catalog-smoke.sh` passed with a signed BusyBox app
  autostarting through the runtime catalog. QEMU 8.2.2 guest log SHA-256
  `bb63f1dd2b5ab9a3603fa22e7146935a9ac9640fef83c1e9754292f50def39af`; report
  `/tmp/ozmaos-runtime-app-catalog-final-2026-12-09/runtime-app-catalog-report.json`.
  Evidence is development-only on the provisional kernel.
- OzmaFS checkpoint export, verification, and restore focused tests passed;
  the restore publishes only after staging and reopening the destination. It
  does not qualify independent backup or power-loss durability.

| Stage | Deliverable | Status and current evidence | Done when |
|---|---|---|---|
| 0. Project baseline | Decisions, contracts, and a traceable work ledger | `in_progress`: machine-validated owner/dependency ledger covers all roadmap stages, 0A–3B, FS0–FS13/7a, mesh phases, SDK delivery, conformance suites, and named build families; threat constraints and contract pins remain incomplete. | Threat model and non-goals are recorded; SDK and mesh contract revisions are pinned; the first QEMU profile and capability vocabulary are defined; every plan has an owner, prerequisite, status, and evidence location. Open architecture choices are either decided for this profile or explicitly deferred. |
| 1. Reproducible Core scaffold | Build, boot, and recovery path for `core-qemu-x86_64-dev` | `in_progress`: CI, static musl build, reproducible development initramfs/provenance, and local QEMU boot/restart evidence exist. A signed `UpdateTransaction` selector now drives counted trial selection from stable slot files in a successful provisional QEMU run; systemd-boot falls back after an interrupted B trial, and the later recovery guest records/reopens a synthetic signed rejection receipt. This is metadata-path evidence only, not health appraisal. Slot writing, validated production authority, and the full persistence-boundary matrix remain absent. Hosted QEMU evidence exists on earlier commits; run `49041029214` on `a77bdf9` completed successfully. | A clean checkout builds the static Core and image from recorded inputs; QEMU boots it; `ozmad` survives Supervisor restart and recovers durable desired state; signed test artifacts and a machine-readable manifest identify source, tools, inputs, and outputs. CI runs formatting, tests, lint, and the QEMU smoke path. |
| 2. Trusted local broker | Authenticated local API and durable settings/provider boundary | `in_progress`: bounded Linux framing, safe serial listener, and pre-read peer/session checks have host integration coverage. Runtime loads a root-owned signed-app catalog, pins its signer, verifies executable digests and fresh challenges, and persists replay state; signed apps completed autostart and a health/private-settings write/read/write roundtrip in provisional QEMU. Workload Submit/Get/Stop have an admitted broker-handler composition; the listener selects it only when strict native-backend and resource-budget configs validate, and remains deny-only without them. A signed app completed scoped settings roundtrips and configured admitted Submit/Get/Stop in provisional QEMU; missing configs deny workload calls. Production signer policy and app isolation are not qualified. | A local client is bound to OS peer credentials and broker-issued instance/session context; requests are bounded and versioned; authorization precedes side effects; receipts and revisions survive the declared crash model; restart and lost-reply behavior have positive and negative conformance cases. QEMU app bindings use a development-pinned signer and do not establish production identity. |
| 3. Admission and local resources | Capability observations, resource accounting, and lease enforcement | `in_progress`: one-node model has durable recovery and conservative lease holds. PID1 bootstraps cgroup roots; the opt-in native backend applies per-workload CPU/memory/PID limits and unique identities in a provisional guest probe. `CgroupV2ResourceObserver` reads finite delegated root limits and can apply a bounded root-owned local budget with readback; partial failure remains unknown for all resources. Supervisor conditionally wires the observer, durable admission saga, and native backend into app workload routes when both strict configs validate; missing or unknown capacity and non-hard enforcement deny. A positive signed-app Submit/Get/Stop smoke now exercises the configured path in provisional QEMU. The default development image does not configure a budget, and configured limits are policy ceilings rather than host-headroom estimates. | Desired, observed, reserved, and granted state remain distinct; unsupported or unknown required capabilities fail before side effects; expiry, duplicate requests, restart, revocation, clock uncertainty, and backend failure are fault-tested. Fake backends prove state-machine behavior only; claims about fencing require a named enforcing backend. |
| 4. Workload lifecycle | Backend-neutral workload controller and first process backend | `in_progress`: reconciliation defaults to an unavailable backend; a strict root-owned config can select cgroup-backed `NativeProcessBackend` for system-owned startup reconciliation and optional app broker execution. Native workload and trusted-app launcher probes cover start/stop/natural-exit and cleanup on one provisional guest. Contained relaunch also drains a stale deterministic cgroup leaf before recreating it; this regression uses a fake cgroup tree. Supervisor conditionally supplies the admitted service, observer, and backend when strict native backend and resource-budget configs validate; targeted reconciliation releases capacity only after durable observation of its exact stopped revision. The default development profile remains deny-only; positive and missing-config negative app workload paths pass in provisional QEMU, but they do not qualify production trust or isolation. A development-only `QemuVmWorkloadBackend` implements the shared lifecycle trait, durably maps workload revisions to QEMU guest identities, and verifies a local digest over QEMU, kernel, initramfs, command line, and resource settings. A strict root-owned QEMU config now selects it only in `qemu-smoke` builds for system-owned startup reconciliation; native and QEMU configs conflict, and QEMU selection never enables app admission. A local standalone `ozmad` Supervisor process started a system-owned VM, was SIGKILLed and restarted to adopt the same QEMU PID, then reconciled a stopped desired record on its next start; report `/tmp/ozmaos-supervisor-vm-live-2026-12-10/report.json` SHA-256 `eb0618b2cd27ba2da5c9a4a1869014ec5e064be22441a462e40ed2864d2631cd`. PID 1 image integration, guest isolation, and host resource enforcement remain unqualified. The OCI backend remains disabled; `docs/oci-workload-backend-contract.md` records the missing artifact identity, runtime pinning, rootless policy, and recovery contracts that block a safe adapter. | Submit/start/readiness/stop/cancel/restart and terminal status are idempotent and durable under the stated model; process trees are owned and cleaned up; restart budgets and resource limits are enforced or reported as unsupported; stale owner and broker restart cases are covered. |
| 5. Mesh-connected Core | Identity, enrollment, revocation, health, and local lease control | `in_progress`: persistent node-bound Ed25519 identity and request proof-of-possession, pinned-key grant verifier, verifier-key-bound replay journal, and enrollment orchestration that rejects grants without a request-bound proof exist. Authority-key provisioning, grant delivery, certificate issuance, live revocation delivery/freshness anchoring, and live identity/control integration remain absent; kernel QUIC is independent. Local signed-snapshot checks and revoked-workload cleanup are model/control-path evidence only. | The QEMU node uses pinned canonical identity/control contracts; enrollment is authority-bound rather than inferred from seed data; stale or revoked authority fails closed; partitions and reconnects preserve local admission rules. Multi-node placement is not implied by a single-node pass. |
| 6. Joined reference application | Dashboard, private setting, status subscription, and update recovery | `in_progress`: a signed catalog app uses the local broker with durable process-lifetime binding and manifest-scoped settings in QEMU. The initial non-graphical dashboard CLI now autostarts in the same provisional runtime-app broker smoke and reads status plus its optional private setting; report `/tmp/ozmaos-dashboard-cli-qemu-2026-12-10/runtime-app-broker-e2e-report.json` (SHA-256 `40fd3deb90449cf86220653d85c6988d9594e87f7589be20f3f2dc4a91c92bb1`) validates as development-only, `qualification=none`. The same C app now has a Windows Named Pipe path through existing operations 30 and 5; GNU build and Wine fixture pass locally, and native Windows SDK/Named Pipe CI passed in run `49041029214`. A four-phase same-run QEMU also exercises a trial-B settings write with lost reply, A fallback and exact receipt replay, recovery read, Core UpdateTransaction journal reopen with synthetic rejection, and a signed model boot claim naming A. The report binds the claim to synthetic policy/evidence and labels qualification as none. This joins the development path, but does not establish independent appraisal, production authority, 2B transport, or qualified data-plane security. | The full bounded reference-build criteria pass with real local broker integration, authenticated app context, and the selected transport/security profile. Settings recovery, image transition, authority decisions, and status delivery are correlated in one retained trace. Any simulated transport or authority is labeled and does not satisfy its qualification gate. |
| 7. Placement and heterogeneous operation | Multi-node candidate ranking and local admission across nodes | `in_progress`: a provider-independent planner filters invalid/future/stale observations and deterministically ranks fitting nodes. Durable local reservations remain held through uncertain stop/fence/drain. A local dispatch seam rechecks signed membership and current capacity before backend start, and a control-plane cleanup saga stops work after the exact node identity is revoked while retaining capacity through drain. Remote dispatch, distributed fencing, and multi-node evidence remain open. | Placement is advisory; every target admits locally and obtains a scoped, expiring lease. Partition, coordinator loss, stale observations, fencing, overcommit, and recovery have multi-node evidence and measurable SLOs. Do not treat a distributed graph as a lock. |

Stages 0–4 form the local implementation spine. Stages 5–7 can progress in
parallel where their contracts permit. A missing transport, image, hardware, or
provider prerequisite blocks only claims and slices that depend on it; continue
independent local work with provisional or simulated adapters and label the
evidence accurately.

## Capability-based tracks

Keep these tracks separately versioned and qualified. They may be developed in
parallel with the QEMU spine, but they join it only through explicit contracts
and conformance evidence.

- **Boot, image, and kernel:** reproducible image composition, signing and key
  lifecycle, A/B update and recovery, kernel/module compatibility, and any
  kernel QUIC adapter. Provisional kernel/image inputs are valid for development
  and are not gates on unrelated work. Kernel-path security claims require the
  exact enforcing adapter, trust profile, helper/UAPI tuple, and booted-image
  evidence.
- **Boot source and installation:** local signed slots, UEFI HTTP(S) Boot,
  network install, firmware TLS/CA policy, anti-rollback and diskless state.
  A profile advertising network or diskless boot passes 2N; the local-slot
  QEMU profile does not require it. See
  [network boot and installation](network-boot-and-install.md).
- **Storage and OzmaFS:** local item store and receipts, Git graph provider,
  catalog/index, backup/restore, editors, remote providers, and collaboration.
  Advance the FS gates in `ozmafs.md`; real writable failover requires a
  backend with verified fencing.
- **Workload backends:** native process, OCI, VM/microVM, WASM, and
  device-native services. Each backend reports actual isolation and resource
  enforcement rather than inheriting claims from another backend.
- **Host SDKs:** Windows Named Pipe and macOS Unix-domain transport clients
  exist for portable apps. Qualify each host authority, settings backend, and
  API independently; QEMU Linux evidence does not transfer to them.
- **Build families:** appliance, edge, hypervisor, desktop, TV, dashboard, and
  vendor-OS profiles. Add a family only with an owner, reproducible build and
  update path, capability manifest, conformance report, and maintenance plan.
- **Secrets, vaults, and device control:** provider-specific secrets, user
  vaults, hardware protectors, and actuator integrations. Keep user authority
  distinct from node membership and require the relevant platform safety and
  recovery evidence.

## External and physical qualification

External prerequisites are tracked as integration tasks, not reasons to stop
local scaffolding. Pin the exact upstream contract, source, tools, and artifact
hashes when they become available. If an owner or service is unavailable, record
the dependency and continue work that can be tested with a local interface or
fake provider.

Physical qualification is a later promotion gate for a named board and
revision. It requires reproducible artifacts, enrolled production trust,
verified update/recovery, tested storage and power-loss behavior, and evidence
for each advertised device capability. QEMU, model tests, and process-kill
tests cannot establish those claims.

## Work ledger and completion reporting

The machine-readable owner/dependency ledger is [work-ledger.json](work-ledger.json);
open profile decisions are tracked in [deferred-decisions.json](deferred-decisions.json).
`scripts/check.sh` validates their schemas, required named-gate coverage,
evidence paths, references, and dependency graph. Local runs require every
retained evidence path to exist. On hosted CI, workspace-relative paths remain
required; absent absolute paths to host-local reports are recorded as
unavailable in that checkout, while each CI QEMU job validates its fresh
reports separately. `none` means no task-specific execution evidence has been
recorded; it must not be inferred from adjacent model or guest evidence.

For every stage and capability gate, keep a ledger entry with:

- status: `ready`, `in_progress`, `blocked`, or `passed`, and a separate
  evidence level such as `none`, `locally-validated`, `model-tested`, `qemu-tested`,
  `joined-development-tested`, `guest-tested`, `native-host-tested`,
  `kernel-path-security-qualified`, or `physical-board-qualified`;
- exact prerequisite and owner, while distinguishing a dependency on one
  capability from a project-wide blocker;
- source revision, host/guest/tool versions, command, fixtures and input
  digests, artifact digests, expected and actual results, and retained log path;
- explicit unsupported, simulated, skipped, and unqualified claims.

Passing a stage means its stated done criteria passed for the named profile and
crash/security model. It does not qualify other profiles or capabilities. The
project is ready for a release claim only when the selected build family has a
maintained signed update/recovery path, a complete capability manifest, and
passing conformance for every capability it advertises. Other build families
remain independently incomplete until they meet the same bar.

### Windows StatusRead development increment (2026-12-14)

The manifest-bound Dashboard SCM fixture now exercises StatusRead before
SettingsPut/LogAppend and again after service restart. Windows Core composition
installs the provider only when strict service configuration explicitly selects
`simulated_development`; omission leaves the route unavailable. The shared
StatusRead route continues to enforce `org.ozma.status.read`, the selected
profile, snapshot profile, and host-clock freshness. The fixture and strict
report validator bind the returned profile, generation, sequence, timestamp,
and flags, and label the source simulated. Hosted run `49211999795` passed the
native Windows host-boundary suite, service configuration, SCM lifecycle, and
strict report validation on Windows Server 2025 Datacenter build 26100. The
report SHA-256 is
`eed5da3623b166b4dcaf83678dced1baaef91a1ee53311455f933ee9ef96bafc`; artifact
digest is `sha256:1af7507214494ed1ccc217f2dbe360dff2b1136e685873378ac8e7c97c9a5384`.
It validates with `failure=null` and `qualification=none`. Keep 2C
`in_progress`; the wider acceptance matrix remains open.

The simulated StatusRead source is rejected by release service configuration,
with a release-mode service-configuration regression in the Windows CI job. The
pre-signal 2C.5/2C.7 crash cut stores `release_pending` before signaling the
keeper; its SCM case checks durable state, restart reconciliation before
readiness, Lost Get, exact Submit replay, and final exact ACE cleanup. It passed
hosted run `49219551784`. Both the pre-signal and post-SetEvent cuts then passed
native host-boundary, service-configuration, SCM lifecycle and strict report
validation on run `49227219530`, Windows Server 2025 Datacenter build 26100.
The report SHA-256 is
`51a8e03b5443726f634ccd8752d43739eef007256f191ab54e22772686165394`, with
`failure=null` and `qualification=none`. Keep 2C `in_progress` because the
broader provider matrix and deferred cases remain open.

Native run `49216653804` reached the first keeper release cut but failed because
the harness required a post-release completion trace that the intentional
crash prevents. The revised harness requires the Job Object's zero-member trace
before the durable pending-release marker and confirms the post-release marker
is absent at the cut. Hosted run `49219551784` passed native Windows SCM
validation on Windows Server 2025 Datacenter build 26100; report SHA-256
`e65a90f3c29da72f8451cf57c8e78ccc2cf156bca81f9966dfb8f73c7e0d00d0`,
`failure=null`, `qualification=none`. That pass covers only the pre-signal
cut. A second local crash slice now aborts after SetEvent succeeds but before
outbox deletion and checks missing-event recovery before readiness. It was not
included in run `49219551784`; it passed in separate hosted native run
`49227219530`. The
overall Core run `49219551784` failed forced-kernel 2B report validation
because the report generator retained the old Dashboard required-capability
order and the strict validator expected an older guest-log marker, although
each runtime smoke passed. The producer now reads capabilities from the signed
manifest and the validator expects the verified status/settings response-bounds
marker. The Dashboard grant covers operations 30 and 5; optional logging
operations 44/45 may be denied and are not claimed by the marker. Run
`49219551784` is not 2B evidence. The corrected report was regenerated by
hosted run `49236943337`: the signed app session report SHA-256 is
`d6973346235e6a0b4139b0c5e36bdd428651dbc6857fbe7e29d50e34e4090203`, and the
mapping-READY report SHA-256 is
`97ebbd25fd9684ee1d43ac15c7a295060476f333a21975f5cb10e8415bc4e40b`. Both
pass `validate_cabi_private_settings_report.py` and bind the corrected
producer/validator inputs, but explicitly state `passed_gate=false` and
`qualification=none`: mapping control records use a synthetic responder, and
peer trust/revocation is development-only. They are supporting guest evidence,
not a 2B pass. Keep 2C `in_progress` and qualification `none`. The
updated GNU SCM harness compiles
in debug and release; 72 report-validator tests, formatting, ledger JSON
validation, and diff checks pass locally.

The signed-app QEMU Dashboard smoke's optional `org.ozma.log.append` grant was
overbroad: it requested 65,536 bytes per minute while the public app manifest
and deployment resolve to 1,024. The strict validator rejected run `49209164726`
for this scope mismatch. The fixture now derives capabilities and effective
logging limits from the checked-in app and deployment sources; focused tests
reject the former limit and missing/unexpected optional grants. Local validation
passes 15/15, but hosted regeneration remains pending. Preserve the prior 2B
guest-tested result only at run `48875592364`; do not count the rejected report.

### RTT measurement and Windows native follow-up (2026-12-14)

The local conformance suite now runs in a separate CI job alongside the QEMU
job (`de0214e`). In the serial baseline, the first QEMU smoke started 9m08s
after the Core job began. In run `49238860629`, it started 3m26s after job
start, 5m42s earlier; the independent local-check job also passed in 7m52s.
This shortens time to first QEMU feedback; the full QEMU chain remains
sequential, so this does not yet prove a shorter all-checks completion time.

Marker-triggered guest shutdown (`ccf447d`) cut the signed-app session, eight
denial cases, and mapping-READY case from 14m44s in baseline run `49229650931`
to 7m22s in run `49236943337`—a 7m22s reduction across the ten sequential
steps. All ten scenario steps passed. The positive session took 175s versus
186s; the eight denials took 238s total versus 621s; mapping-READY took 29s
versus 77s. The overall run failed in the then-current native Windows fixture,
but all ten QEMU scenario steps passed. Cargo cache restore savings are not
established. Full QEMU VM
snapshots remain unused because these scenarios require isolated policy and
initramfs state.

The same RTT review found the Windows private WindowStation/Desktop probe runs
the SCM lifecycle a second time even though it is diagnostic and non-gating.
In run `49244029354` that rerun took 74 seconds. The workflow now offers it
only through an explicit `workflow_dispatch` input; ordinary push and
pull-request gate runs skip it, while the main SCM lifecycle and strict report
validation remain required. Runs `49246737289` and `49250938124` confirm the
diagnostic and its validator are skipped on the ordinary push path. The
end-to-end workflow timing change remains unmeasured. QEMU
checkpoint/reuse does not address this Windows delay. For QEMU, continue using
fresh boots when policy or initramfs changes; measure signed-app scenario setup
phases before deciding whether a prepared immutable artifact or parallel
scenario matrix is worthwhile.

The nine signed-app StatusRead cases are now separate matrix jobs, each with a
fresh policy-bound guest, peer, and report; the aggregate requires every case
report exactly once and invokes the existing strict validator. First hosted
run `49568188203` failed in shared-input preparation because the apt-installed
kernel was root-owned and the copy used unprivileged `install`; the shared
artifact was consequently absent, all matrix cases were skipped, and aggregate
validation failed on the missing artifacts. The aggregate failure is a
downstream consequence and supplies no StatusRead case evidence. Preparation
now uses `sudo install`, and the candidate tree crosses the artifact boundary
inside a symlink-preserving tar archive. Hosted run `49572113130` on `9cbb9cb`
passed all nine isolated guest cases and the strict aggregate validator,
including candidate validation after extraction. The full workflow remains in
progress; this validates the matrix and transfer path, not unrelated Core gates
or production qualification. The matrix duplicates one candidate build to
start before the long Core job completes and caps fanout at three, trading
runner minutes for earlier independent case results. 3A/3B recovery boots
remain separate.

The admitted-workload smoke previously kept each guest running until its
30-second observation timeout even after its success marker. It now requests
guest poweroff after the marker, requires QEMU to exit successfully, and
records build, signing, per-guest setup, and QEMU durations in its report. Two
local QEMU 10.2.1 TCG runs passed both independent positive and negative boots;
the warm-cache run recorded 10 seconds for the positive QEMU phase and 13
seconds for the negative phase, against the existing 30-second per-boot
deadline. Its local report is
`/tmp/ozmaos-admitted-workload-rtt-local-warm/runtime-admitted-workload-e2e-report.json`
(SHA-256 `9d5401c4cfbff44a6d729a26c12fc0fc2ad33565eaf6d8ee6e0e00f48cb43442`).
Hosted run `49278479793` on `549b629` passed the full Rust Core workflow. Its
admitted-workload QEMU step took 14 seconds, down from 67 seconds in run
`49270927368` after Cargo-target reuse—53 seconds (79%) shorter in this single
comparison. The uploaded report SHA-256 is
`a394b19bb5f4465d754503a1d2a7b1d9f45acbb8def533fe029f1d384bd592f6`; QEMU
10.2.1 reports `result=passed` and `qualification=none`. Phase seconds were
Cargo build 1, base initramfs build 1, signing/setup 1, positive initramfs
setup 1, positive QEMU 4, negative initramfs setup 2, and negative QEMU 4.
The report is in the `ozmaos-runtime-admitted-workload-development-evidence`
artifact for run `49278479793`. This one comparison does not establish a
stable RTT budget; keep both fresh boots and separate guest state.

On local candidate source tree `f088772cc11d2ec382fb744d3ba592f88f7db3a7`,
the same smoke passed positive storage-exclusive conflict/stop/reclaim and
negative submit-without-grant denial in two fresh QEMU 8.2.2 guests. The
provisional kernel, static ozmad and BusyBox SHA-256 values were respectively
`1dae1dd9ae8a0ede1b31467e7667d69256bc63e007848c4e51a2cf848b1bac8a`,
`0065b5523f1e4e665e86fe9444af4833cf615ca9025dc5604ca05423eb2f9fc7`, and
`dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14`. Cold
report `/tmp/ozmaos-admitted-workload-ge12-043782c/runtime-admitted-workload-e2e-report.json`
SHA-256 `28c981820ab7d96c396c119ab614c5cc4326e841efb3a7c7a9c082eeeae1eeb0`;
warm report `/tmp/ozmaos-admitted-workload-ge12-043782c-warm/runtime-admitted-workload-e2e-report.json`
SHA-256 `7e82dc3555a4f5313a930eb0983a0252462fa6a6443dd745226029bbe4c5edb1`.
Source inputs, compressed initramfs and guest-log digests and markers match both
reports. Reusing `target/ozmaos-qemu-cargo-target` reduced Cargo build from 45s
to 1s and measured total phases from 69s to 17s in this one cold/warm pair;
each run still performed fresh 5-6s guest boots. Both reports remain
development-only, storage enforcement is `observe_only`, and qualification is
`none`.

The Windows SQLite preflight race fixture now replaces the database leaf;
Windows rejects renaming a parent directory while an open descendant exists.
Hosted run `49239329221` on commit `d652f232e12906e2468d88223a79c8f12d1c0d5a`
passed native host-boundary tests, service configuration, SCM lifecycle and
strict report validation on Windows Server 2025 Datacenter build 26100. The
SCM report SHA-256 is
`081e917c720f3066fc320040488182b5b5d8ff50314d1d007165189e32933c8f`; it records
28 cases and 45 stages, with `failure=null` and `qualification=none`. The
report defers the broader provider/concurrency matrix, other Windows editions,
power-loss and trusted-directory sidecar cases. Keep 2C `in_progress`.

Hosted run `49250938124` on commit `7be51f9` passed the native Windows
host-boundary suite, including pre-acquisition WAL replacement and SHM
appearance regressions, and passed the complete SCM lifecycle and strict
report validator on Windows Server 2025 Datacenter build 26100. The report
SHA-256 is `d19f656d31d620a4ed82208eee0e737420cebbf27daf13b63bc271ef4a5d1da5`;
it records 29 cases and 46 stages, `failure=null`, and `qualification=none`.
The wider provider matrix, other editions, and physical power-loss durability
remain open.

The local SCM StatusRead authorization case exercises the negative side of the configured
StatusRead provider through the installed service. The signed administrative
catalog caller lacks both `org.ozma.status.read` and operation 30; its request
must return typed `Denied`, while the manifest-bound Dashboard retains the
positive simulated StatusRead. The strict report validator binds the denied
caller to that administrative identity and rejects mutations to the missing
grant/operation, requested profile, fault, caller, or positive Dashboard call.
Local report mutation tests pass 73/73 and the Windows GNU SCM harness
test-target compiles with formatting and diff checks clean. Hosted run
`49250938124` passed the authorization denial and strict SCM report validation
on Windows Server 2025 Datacenter build 26100. The report SHA-256 is
`d19f656d31d620a4ed82208eee0e737420cebbf27daf13b63bc271ef4a5d1da5`; it
records the denied admin request and the positive Dashboard StatusRead. This
is one integrated authorization case, not closure of the broader provider
matrix; keep 2C `in_progress` and qualification `none`.

The signed SCM lifecycle now adds an OzmaFS item-count quota case through
`ozma_fs_put`. It creates one valid signed receipt, stops the service and seeds
the global item count to 2,048 while preserving pre-existing foreign-owner
items, then proves that the existing committed
receipt still replays, a new item returns a terminal `quota_exceeded` receipt,
and that receipt replays after service restart without changing item, revision,
head, or payload state. The fixture checks SQLite integrity after seeding and
cleanup, keeps revision/receipt/store/database quotas below their limits, and
removes only its prefixed rows and overflow receipt while the service is
stopped. The strict validator and mutation suite cover the signed scope,
request identities, state transitions, quota headroom, integrity, and exact
cleanup. Hosted run `49287367236` on `8d0c2f1` passed the full Core workflow,
including native SCM lifecycle and strict report validation on Windows Server
2025 Datacenter build 26100. The SCM report SHA-256 is
`db8bbbba35e09fddb39b8ec048503a8ffeeb807ec12a0b4d969033730a516c83`; it records
33 cases, 54 stages, `failure=null`, and `qualification=none`. The corrected
fixture reached 2,048 global items / 2,046 signed-owner items, preserved the
foreign-owner head digest, and restored the 8-item baseline after cleanup. Keep
2C `in_progress` and qualification `none`.

The signed SCM lifecycle also covers the global 4,096-row OzmaFS receipt cap.
At capacity, an existing exact receipt replays. An unseen Put returns
`ResourceExhausted` before mutation and stores no receipt; repeating it after
service restart while full is denied again. Once fixture receipts are reclaimed,
the same request ID commits as its first execution. The fixture validates
stopped-service seed rows, signed owner scope, other quota headroom, SQLite
integrity, exact state restoration and cleanup, and distinct service PIDs. The
strict validator and mutation suite bind these transitions, including a sorted
digest of every non-seed receipt across owners and equality of reported payload
headroom with the revision and receipt byte totals. Hosted run `49295774537` on
`174ffd7` passed the full Rust Core workflow, including the native Windows SCM
lifecycle and strict report validator on Windows Server 2025 Datacenter build
26100. The SCM report SHA-256 is
`b940711badcce1264a0aae654f29ddba9e0a01dc57bc3d0ce3288a904c0f6969`; it records
34 cases, 55 stages, `failure=null`, `cleanup=passed`, and `qualification=none`.
The case seeded 4,086 receipts to reach 4,096 global rows, replayed an existing
receipt at capacity, denied a new request without storing a receipt (including
after restart), reclaimed capacity, and committed that same ID as its first
execution. Receipt-set digests and SQLite integrity were preserved through
reclaim and cleanup. The earlier digest expectation failure in run
`49292322318` is recorded in `docs/failure-log.md`. Keep bounded evidence
`native-host-tested`, 2C `in_progress`, and qualification `none` while the full
provider matrix and other declared deferrals remain open.

### OzmaFS logical payload quota parity (2026-12-15)

The portable logical byte budget now counts committed revision payload bytes
plus `payload_bytes` for every retained Put receipt. A successful Put charges
the revision and its receipt; a new conflict or quota receipt charges its
request payload once; exact replay adds no charge. A quota denial preserves
revision state and retains its terminal receipt, while receipt-table exhaustion
continues to deny unseen requests without writing receipts. Core LocalItemStore
catalogs from before receipt-size persistence load those legacy receipts as
zero-charge for compatibility, an explicit historical undercount. The Windows
64 MiB physical database/page/WAL guard and page reserve remain independent of
the shared logical accounting.

The new 12-byte `ozmafs-byte-capacity-v1.json` vector reaches the exact logical
limit, then verifies a quota receipt without revision mutation and exact replay
after reopen across Core LocalItemStore, Core SQLite, the Core broker route,
and Windows SQLite. It also verifies that a stale-CAS conflict charges only
its retained receipt payload. Focused Core tests, the vector validator, runner
mutation tests, and the Windows GNU selector under Wine pass locally. Hosted
run `49340667956` on commit `bcf6456` passed the native Windows standard-user
host-boundary suite containing this selector, service configuration, SCM
lifecycle, and strict report validation on Windows Server 2025 Datacenter
build 26100. The overall Core/QEMU job remains in progress. This is bounded
provider parity evidence only; retain 2C `in_progress`, qualification `none`,
and all existing physical durability and full-matrix limitations.

### OzmaFS file-entry change-feed capacity parity (2026-12-15)

The shared `file-entry-change-capacity-v1.json` vector tests the 65,536
per-owner and global change-feed gates independently with small limits. Three
accepted changes for owner A trigger an owner denial while the global limit
still has one free slot. An accepted change for owner B fills that slot; a
second B change is denied while B remains below its owner limit. Core
LocalItemStore, Core SQLite, and Windows SQLite compare complete revision,
head, entry, and feed rows at both denial points and after reopen. Item payloads
are checked across the failed writes as well.

The vector validator, mutation tests, focused Core selectors, and Windows GNU
selector under Wine pass locally. The shared storage runner passed 44 checks
with one native-Windows-only selector group skipped on Linux. Report
`/tmp/ozmaos-file-entry-change-capacity.json` SHA-256 is
`94c7125648114f86433fc2f544c9387e01801d2b547737b2a939781a9fa4be61`.
Hosted Windows run 49323206737 records the native change-feed capacity
selector passing in a host suite with 212 passed and 5 ignored tests and 4
passed SCM lifecycle cases. This is native development evidence only; retain
2C `in_progress`, qualification `none`, and the full provider matrix and
durability limitations.

### OzmaFS file-entry row-capacity parity (2026-12-15)

The shared `file-entry-capacity-v1.json` vector sets per-owner/global row caps
to 3/5 while setting both change-feed caps to 8. It rejects owner A's fourth
entry while global row capacity remains, fills the fifth global row for owner
B while B remains below its per-owner cap, then rejects B's next entry. Core
LocalItemStore, Core SQLite, and Windows SQLite compare revisions, heads,
receipts, payload bytes, entries, and feed records across both denials and
after reopen. The validator enforces absolute logical paths and keeps row and
feed capacity gates independent.

The shared storage runner passed 46 checks with one Windows-native-only group
skipped. Report `/tmp/ozmaos-file-entry-row-capacity.json` SHA-256 is
`8d8f80ee5a31d579fb0b4bdc1b39314e95004f3a1e5571cfcd653cbf4384d4f6`.
Core focused selectors pass 2/2 and the Windows GNU selector passes under
Wine 1/1. Hosted run 49329798798 on commit 51c6f76 passed the native Windows
standard-user host-boundary suite, which runs the full host test binary
including the row-capacity selector, along with service configuration, SCM
lifecycle and report validation on Windows Server 2025 Datacenter build 26100.
The overall workflow remains queued on the macOS SDK job; that does not change
the completed Windows result. This is bounded development evidence only;
retain 2C `in_progress` and qualification `none`. Signed SCM route coverage,
signed SCM route coverage, physical power-loss durability, full provider
equivalence, and qualification remain open.

### OzmaFS request-ID changed-body provider parity (2026-12-15)

The new `storage-request-id-conflict-v1.json` vector first commits an item,
reopens the provider, and retries the same owner/request ID with a different
payload. Core LocalItemStore, Core SQLite, the Python SQLite reference, and
Windows SQLite all reject the retry while preserving the original head and
commit receipt. Provider error shapes differ, so the vector compares the
portable `request_id_conflict` outcome and unchanged state. The shared storage
runner passed 48 checks with one native-Windows-only group skipped; report
`/tmp/ozmaos-storage-request-id-conflict-20261215.json` SHA-256 is
`6955efeb5ebdcf6f87d48967035823a33999a321b1981b32435654c5279968a5`. The
Windows GNU selector also passed under Wine. Hosted native Windows run
`49420081591` on `9a95c47` logged
`sqlite_private_settings_tests::windows_storage_provider_rejects_changed_request_id_body_after_reopen`
passing in the unfiltered host-boundary suite. This confirms the Windows SQLite
provider cell. It does not exercise same-ID changed content through the signed
pipe, whose request ID is derived from operation and payload. Keep 2C
`in_progress`, qualification `none`, and the broader provider and durability
gaps open.

### Core file-entry process-interruption recovery (2026-12-15)

Core LocalItemStore now runs child-process termination cuts for create,
create-replacement, move, and move-over-existing replacement at all four
catalog publication stages. Reopen checks compare item snapshots, payload
reads, receipts, file-entry snapshots and feeds for two owners, and verify
catalog temporary cleanup. The focused 16-case selector passes.

Core SQLite runs child-process cuts for create, create-replacement, and
move-over-existing replacement after entry mutation, feed insertion, and
commit, plus after destination deletion where applicable. The persisted table
snapshot and SQLite integrity check prove rollback before commit and complete
state after commit. The focused 11-case selector passes. These are host-side
process-crash tests at completed syscall/transaction boundaries; they do not
prove partial-write or physical power-loss durability. The Windows provider
has separate native insert/replacement interruption tests. Signed SCM now
covers one content-update interruption route; signed create and move
interruption routes, the full provider matrix, physical power-loss durability,
and qualification remain open. Keep 2C `in_progress` and qualification
`none`.

The installed Windows SCM harness now also covers one signed content update
to an existing file entry. A feature-gated service cut terminates after the
item head update and before its receipt transaction commits. The harness
verifies that SQLite reopens unchanged, signed lookup/feed/snapshot reads still
work, and exact retry commits one revision and receipt while preserving entry
and feed state. Locally, the Windows GNU service and lifecycle targets
compile, the scoped failpoint config test passes under Wine, 79
report-validator tests pass, and preflight passes. Hosted run `49390571042`
executed the crash case, but its first strict validation rejected incorrect
cross-case PID and paged-cursor comparisons. The validator was corrected to
check the three process IDs within this crash/recovery sequence and validate
each feed and snapshot cursor page against its resumed page.

Hosted run `49420081591` on `9a95c47` passed the native Windows SCM lifecycle
and corrected report validator on Windows Server 2025 Datacenter build 26100.
Its report SHA-256 is
`5d598dc1ddb0bb8439a645e580bb7df4bdcd6567db4a811e35299a418db1d160` and
artifact digest is
`sha256:2a2d364019f214c4e8fa7d24e9a2c80cc1c586a77c80eca0ff4c7f5cd2045ebf`.
The `file_entry_interrupted_write_recovery` case terminates after the signed
item-head update and before receipt commit, confirms the head, receipt, entry,
and feed state remain at the pre-write values after service restart, then
retries the exact request and commits revision 10 once with clean SQLite
integrity and zero foreign-key violations. The report also validates the
feed and snapshot cursors against their resumed pages. This does not cover
signed create or move routes, partial writes, physical power loss, or the full
2C provider matrix; keep 2C `in_progress` and qualification `none`.

The preceding hosted run `49394972317` stopped before SCM because a separate
native host test tried to open a Named Pipe before the server created the pipe
instance. Its client and server shared a five-second startup deadline. The test
now signals readiness immediately after successful pipe creation and waits for
each pipe instance; its focused GNU/Wine run passed ten consecutive times.
The fresh native rerun in `49420081591` passed SCM and report validation. This
adds native development evidence but does not close 2C or change qualification.

### O1 worker authority invalidation helper (2026-12-15)

`CapabilityWorkerControl` now has registry-aware start, stop, and revoke
helpers, and the shared fake-backend P2 fixture exercises those paths. A failed
start invalidates the generation handle/session only when the durable lifecycle
phase shows a start intent or uncertainty; precondition failures and rejected
exact retries preserve an existing worker session. Stop and revoke persist
their dispatch intent before invalidating pending handles and active sessions,
then proceed to Ozma workload fencing/stopping. Any O1 handler must use the
registry-aware composition; the plain in-process methods remain available to
non-provider callers. This is not a production authenticated provider endpoint
or joined P2 result. Same-owner readmission, controller adapter execution and
provider grant resolution remain open. The P2 development fixture now exercises
authenticated test-child launch delivery and worker-channel readiness, in
addition to interrupted reply, journal reopen, revocation and cleanup.
OzmaOS reuses `ResourceLease`, `FenceCommand`, and `FenceAcknowledgement`, but
has no generic exclusive lease handoff record; require old-owner fencing and a
drain acknowledgement before delivering replacement authority.

### 2C.6 Windows SQLite file-entry move parity (2026-12-15)

`SqliteFileEntryReadProvider::move_file_entry` now implements owner-scoped
logical path movement as one SQLite transaction. It preserves the moved entry
ID, optionally replaces only a destination owned by the same owner, appends
the corresponding `Moved` or `Replaced` feed record, and leaves the signed
Windows ABI unchanged. Focused tests check same-path no-op, replace=false
conflict, owner isolation, stale cursor invalidation, feed/snapshot
consistency, and interruption after entry mutation followed by reopen rollback
and replacement retry. The checked-in
[`file-entry-move-v1.json`](test-vectors/file-entry-move-v1.json) is consumed
by both Core stores, the Python SQLite portability reference, and the Windows
SQLite provider for shared observable outcomes. Core and Python selectors pass
locally, and the Windows selectors pass under Wine; Windows GNU test
compilation passes. This is API/provider-level development
evidence. The native Windows host-boundary step in workflow `49505511418` on
`2fbcd8e` completed successfully with the shared-vector selector included; the
full native Windows SDK job, including service configuration, SCM lifecycle,
and report validation, passed. The separate Core local-check job found a
Clippy warning in the new Rust vector decoder. It is fixed, and
`OZMA_CHECK_MUSL=1 scripts/check.sh` passes on the corrected worktree. A hosted
rerun of that fix is pending. The signed SCM route has no move operation, and
physical power-loss durability and the full 2C provider matrix remain open.

### 2C signed item-create interruption slice (2026-12-15)

The installed Windows SCM lifecycle harness now adds an `ozma_fs_put` create
case for a previously absent item. It terminates the service after the item
head write but before receipt commit, verifies the item remains absent and all
database rows/digests return to baseline after restart, retries the exact
signed request once, confirms stable replay, then deletes the temporary item
and receipt and verifies exact baseline restoration. The strict SCM report
validator requires the new evidence and includes mutation tests. Locally,
formatting, all 82 report-validator tests, and the Windows GNU SCM harness
compile pass. Hosted run `49491207827` reached the new Windows SCM case and
proved rollback/restart/retry/replay, but the harness failed because it
assumed a newly created item's global revision was `1`; the actual monotonic
revision was `10`. The harness and validator now bind the created revision to the pre-cut global
maximum, and require the full database baseline to be restored after scoped
cleanup. Hosted run `49493407543` passed the Windows SCM lifecycle case, but
report validation found that a shared snapshot helper had added `max_revision`
to other exact-schema cases and that Windows CRLF conversion changed the
embedded capacity-vector digest. The snapshot now adds `max_revision` only to
this create case, and `.gitattributes` pins the shared vector to LF so its
digest is portable. Hosted run `49496930571` on commit `1e2f01f` passed the
native Windows host-boundary suite, service configuration, release-mode
simulated-source rejection, SCM lifecycle, and strict SCM report validation on
Windows Server 2025 Datacenter build 26100. Its SCM report SHA-256 is
`d085eebf857c01253bd1b79e20141a254eaf122567e6dda495bf57171bb6a04d`; it
records 38 cases, 58 stages, `failure=null`, `cleanup=passed`, and
`qualification=none`. The new create case records baseline maximum revision 9,
commits revision 10 exactly once, replays identically, and restores the full
baseline after cleanup. The report also validated locally from the downloaded
artifact, and its capacity-vector digest matches the pinned LF blob. The
full Rust Core workflow completed successfully across all six jobs, including
Core/QEMU. This closes the bounded native Windows development slice, not full
2C: the full provider matrix, other Windows editions, broader workload limits,
physical power-loss durability, and production qualification remain open. The
existing content-update interruption remains independently covered; keep
full 2C `in_progress` and qualification `none`.

### 2C signed SCM committed-content feed recovery extension (2026-12-15)

The signed Windows SCM content-update interruption case now exercises the
existing `ozma_fs_committed_feed` operation (C ABI operation 14) alongside the
separate file-entry feed. It captures the owner-local feed head after the
interrupted-create case, confirms the interrupted Put adds no feed record,
then requires exact retry to produce one record at the next sequence with the
committed revision, digest and byte count. Replay returns the same record, the
returned continuation is empty, and a foreign owner's signed feed cannot see
the updated item. The entry-mutation feed remains unchanged; the snapshot
cursor still invalidates when content sequence advances. The strict SCM report
validator now checks these fields and mutation cases. The validator suite
passes 82 tests, the feature-enabled Windows GNU lifecycle target compiles,
formatting and preflight pass. Native Windows lifecycle/report evidence for
this increment is pending; no 2C gate or qualification status changes.

Hosted workflow `49520639947` on `23125f520c81823c124dd0ac66e3f4ca32e89147`
completed the native Windows SCM lifecycle successfully, including cleanup,
but strict report validation failed. The emitted `administrative_identity`
summary still listed the old operation set and omitted operation 14 even
though the signed catalog fixture had the grant. The downloaded report SHA-256
is `1307e734705fcd73755d26146e53f22a373e8044d154a808ba1598dea895f424`.
After correcting the report builder's summary, hosted workflow `49524168828`
on `07bf0c2e262d98c22a952676e193179d669e1b93` passed the native Windows SCM
lifecycle and strict report validation. Its report SHA-256 is
`4e57bdcbc0d2363f5e2a6d20fed75a7f7cc50bfaacf475bb964f45519a2de7f5`; the
report records `failure=null`, `cleanup=passed`, and `qualification=none`.
The committed-feed case observed the interrupted write with no new feed row,
then exact retry and replay with one owner-local record at sequence 5,
revision 10, digest
`4a48319e826738dcbf0f6fcb0beebd4e457db4ee98d5fd02114508205afb7572`, and 17
bytes. The cursor was empty after replay; a foreign owner saw only its own
records, and the content-aware snapshot cursor invalidated after the update.
This closes hosted evidence for this extension on the recorded Windows Server
2025 runner, not the broader 2C provider matrix or qualification.
The complete Rust Core workflow `49524168828` on `07bf0c2` also succeeded
across Core/QEMU, local conformance, Windows SCM, Windows and macOS SDK tests,
Dashboard Named Pipe build, and partial family SDK conformance. It predates the
current 3A algorithm-profile edits; those require their own clean commit run.

### 2C.6 pre-sidecar-identity unsafe WAL replacement check (2026-12-15)

The Windows SQLite path snapshot now has a test-only cut immediately before
the first WAL/SHM identity handle is opened. A regression replaces a populated,
committed WAL with a directory at that boundary and requires the provider to
fail closed without deleting the substitute or changing the parked WAL. After
restoring the original WAL, SQLite reopens with integrity intact and reads the
committed value. The focused selector passes under Wine and the Windows GNU
target compiles. This proves rejection of this unsafe replacement shape only;
it does not detect a correctly owned, ACL-valid replacement by a same-trust
writer. A handle-relative SQLite VFS or an explicit exclusion of such writers
is still required for a broader claim. The native Windows GNU and SCM suites
passed on run `49539085828` (diagnostic commit `0665694`); its SCM report
SHA-256 is `f2759a290984e13fe35705dae50c8be7958718d49fa729ca9ca6daac7a0be83a`,
with `failure=null`, `cleanup=passed`, and `qualification=none`. A subsequent
run `49539859921` failed earlier at a service stop timeout before reaching the
authorization matrix; this intermittent stop/shutdown timeout remains under
investigation. Run `49542242947` also exposed `StartServiceW` error 1056 (the
service is already running), but did not retain the exact restart substage or
post-error state. The next harness revision adds those fields. 2C and
qualification remain open. A later run `49543362162` passed all 58 stages,
including the authorization matrix, with report SHA-256
`826e0c305ddc4a617f74b748861f560c1e2b474209a7880ba9dd81b063b1da09`.
Intermittent SCM behavior remains under observation.

### Controller migration coordination update (2026-12-15)

Kiro's P1 joined-slice gate passed at `733d4ab04`: all 42 fixture steps
matched across legacy Python, Python worker and Rust worker through the same
Rust edge; denied access, node registration and the 4,813-request rollback
rehearsal passed. This is controller evidence and does not close Ozmad P2.

**P2 ownership:** Kiro builds the controller-side `OzmadWorkloadBackend`
behind `ozma-capability::workload::WorkloadBackend`; OzmaOS builds the
authenticated provider and owns the joined P2 acceptance run. The proposed
controller call surface is versioned `CapabilityWorkerControl` (schema v1),
not `MeshWorkloadBrokerService` as a public controller protocol. The latter
is a node-local development executor/admission seam. The existing control
protocol and worker channel are development-only primitives, not a composed
production endpoint: trusted controller identity, durable request receipts,
dispatch/grant resolution, lifecycle handlers, and production readiness,
readmit and revoke composition remain open. The inspected B4 controller
worktree has no Ozmad adapter or joined lifecycle runner. Keep P2 open until
the common admit/start/readiness/interrupted-reply/restart/reconcile/revoke/
stop/cleanup fixture runs through that adapter and provider.

**Joint A4 review:** SDK `sdk-a44` A44-QREF and A44-PROVIDER-GRANT are
candidate-only proposals, absent from normative schemas, validators and ABI
1.1 frames. Preserve pins `549db9b` and `cb78be1` as historical evidence; the
unpublished contract has no deployed-wire compatibility requirement. Make
qualified `{mesh,id}` session/principal identity canonical in the candidate.
Before promotion, settle mesh ID versus key fingerprint and cross-mesh node
identity; no legacy-text migration is needed. Provider grants must remain distinct from controller
scopes and be bound to trusted issuer, principal/session, capability,
request, operation/object and expiry; define substitution resistance,
per-request/session semantics and in-flight revocation, with revalidation at
the provider effect boundary. Add positive/negative vectors and consumer
conformance evidence.

**A6 signing review:** retain six separate signing domains and trust policies
for component releases, device updates, portable-app publishers, core
generations, trial outcomes and controller capabilities. The candidate suite
explicitly maps `ml-dsa-65-v1` to `ml-dsa-65` and suite byte 2. This naming
alignment is not cross-domain trust or signed-byte interoperability evidence;
shared vectors and two-consumer validation remain prerequisites. Enrollment,
membership, revocation, status and peer-wire remain out of scope. Keep both
SDK pins unchanged.

**Lease reuse:** existing Ozmad `ResourceLease`, `FenceCommand` and
`FenceAcknowledgement` provide local reservation and fence/drain foundations,
not SDK service-dispatch lease records. They do not yet define generic worker
lease delivery or a hot-swap handoff record. Require the old worker's fence
and drain acknowledgement before issuing new authority; generic exclusive
lease epoch delivery/enforcement and handoff remain open.

### O1 observe handler increment (2026-12-16)

Added the development-gated `CapabilityObserveHandler` in
[`capability_control_observe.rs`](../core/ozmad/src/capability_control_observe.rs).
It accepts only an `observe` request whose dispatch ID matches an
authorizer-provided context, then reads the dispatch/workload observation and
returns process state, application readiness and `recovery_required` as
separate fields. The three focused selectors pass; the mismatch case asserts
that the observer is never called. This is the first effectful connection
between the versioned O1 handler trait and `CapabilityWorkerControl`, limited
to a read-only operation. The module is compiled only for tests or
`qemu-smoke`; it does not establish a controller identity policy, durable
endpoint receipts, provider grants, mutating lifecycle handlers or production
socket composition. Kiro's adapter and joined P2 remain outstanding.

### Native SCM stop/start race follow-up (2026-12-16)

The hosted report from run `49554120123` identified an SCM lifecycle race in
`file_entry_cursor_authorization_matrix` (report SHA-256
`788e75062675b92968e2e39863753a87978c214cc2aa53c1a9985caa68e13c18`). Two
catalog-variant transitions issued `start` immediately after `stop`; SCM
returned Win32 1056 (`ERROR_SERVICE_ALREADY_RUNNING`). Added bounded
`wait_stopped` calls before both catalog edits/restarts. The Windows GNU SCM
test target compiles with `--no-run`; native Windows execution of the fix is
pending. The report's early failure skipped later cases; cleanup passed and
qualification remains none.

The follow-up local `scripts/check.sh` passed on the current worktree with the
O1 observe increment and the SCM wait fix: preflight, conformance and full
Rust suites, Clippy, release and musl builds, SQLite checks and feature-gated
helper builds. The Windows GNU SCM test target separately compiled with
`--no-run`; it does not execute SCM lifecycle behavior. Hosted run
`49557991966` on `5648948` has Core local conformance passed, while Core/QEMU
and native Windows remain in progress; it predates the SCM fix. Native Windows
validation of the fix is still required, and 2C remains open.

### Kiro handoff: P2 ownership and A4/A6 review (2026-12-16)

Reviewed the current A4 field map in
`/applications/data/projects/ozma/docs/controller-capability-migration-plan.md`
and the `Pending joint review` section in SDK worktree `sdk-a44`. The existing
field map accurately flags unqualified principal/session references and the
missing provider grant, but predates A4.4 and should add explicit rows for
worker lease delivery, exclusive-lease fencing epochs, and hot-swap handoff.
Keep these identities separate in that mapping: SDK service-dispatch lease
ID/scope; Ozmad workload ID; Ozma `ResourceLease` ID; worker-delivered SDK
lease authority; and the fencing epoch on the exact resource lease.
`ResourceLease`, `FenceCommand`, and `FenceAcknowledgement` are reusable for
OzmaOS resource reservation and fence/drain through a versioned mapping. They
do not replace the SDK lease record or supply worker authority. Ozmad has no
generic capability hot-swap handoff record. For `overlap: forbid`, the new
owner must remain blocked until the old owner is fenced and its exact drain
acknowledgement is committed; then deliver the next epoch's authority.

The current A44-QREF draft defines `mesh` as the mesh ID of the authority
that authenticated a principal. OzmaOS recommends preserving that stable mesh
namespace across key rotation. Cross-mesh node principal qualification remains
open. Because this contract is unpublished and undeployed, define the qualified
forms as the initial wire contract and reject unsupported schema versions;
do not add an older-connection projection or legacy-text fallback. Preserve
rejection vectors for equal local IDs on different meshes, ambiguous text, and
P1's `legacy:<sub>` shim principal. This proposal concerns capability-wire
context; it does not alter the qualified lease scopes already supported by
pinned `service-dispatch/1` at `549db9b`.

One modeling gap surfaced in the field-map review: SDK principal/session can be
absent for anonymous, system, or host-native flows, while Ozmad's current
`CapabilityDispatchRecord` requires both. Keep authenticated controller and
dispatch identity distinct from optional end-user principal/session; if those
flows are supported, represent the caller class explicitly and bind the
presence or absence into the provider grant. Do not substitute a fake user
identity.

A44-PROVIDER-GRANT is directionally acceptable, but its sketch (provider,
grant ID, operations, optional objects, expiry) is not yet effect authority.
Require an integrity-protected provider-issued grant bound to issuer/provider,
dispatch, principal/session, instance/generation, request, audience,
operation/object scope, and expiry. Prefer per-request grants; the provider
must check the grant together with controller scope at the effect boundary.
Define canonical object names, one wire spelling (`context.provider_grant` or
`providerGrant`), and how revocation serializes with an in-flight irreversible
effect (or returns `uncertain`). Missing provider authority must deny a
provider-backed effect.

**O1/P2 ownership and surface:** OzmaOS builds the versioned, authenticated
provider API and owns provider-side lifecycle evidence; Kiro builds the
controller `OzmadWorkloadBackend` adapter behind
`ozma-capability::workload::WorkloadBackend` and runs the joined P2 fixture.
The adapter should call a dedicated `CapabilityWorkerControl` service using
the separate versioned O1 capability-control protocol, with trusted identity,
dispatch, artifact and grant resolution. It should not call
`MeshWorkloadBrokerService` or `NativeProcessBackend` as the controller-facing
API. Those, `MeshWorkloadService` prepare/start, and `LocalLeaseCoordinator`
are provider-side implementation seams. The protocol and partial
Start/Observe/Stop/Cancel handlers remain development-gated; production
socket/authorizer and grant resolver, Prepare/Reconcile handler composition,
production receipt policy/durability and joined adapter execution are absent.
Controller retains observation plus host `fence_generation`/`readmit` hooks;
Ozmad owns spawn, restart, containment, adoption and launch delivery. P2 is
still open: its gate must cover admit once, start, readiness, interrupted
reply, restart, reconcile, revoke, stop and cleanup, with one live owner, one
committed effect, no privilege expansion and no stale handles. Record same-owner
readmission and hard process-tree containment as unsupported until proved.

**A6:** accept the common algorithm identifier mapping, including historical
`ml-dsa-65-v1` to canonical `ml-dsa-65` / suite byte 2, while keeping all six
signing domains and trust policies separate: component releases, device
updates, portable-app publishers, core generations, trial outcomes, and
controller capabilities. Enrollment, membership, revocation, status and
peer-wire remain out of scope. Shared identifiers do not establish signed-byte
interoperability or trust transfer; real per-domain positive and wrong-domain
negative signer/verifier vectors remain required. Preserve evidence pins
`549db9b` and `cb78be1` as historical references, not compatibility gates for
the unpublished candidate. Keep the service-dispatch lease identity distinct
from Ozma workload/resource lease IDs and fencing epochs; validate the chosen
candidate mapping with versioned fixtures and both consumers.

### O1 lifecycle handler integration (2026-12-16)

The test/QEMU-only
[`CapabilityLifecycleHandler`](../core/ozmad/src/capability_control_lifecycle.rs)
now composes O1 start, observe, read-only reconcile, signed-revocation revoke,
stop and cancel with the existing coordinator,
launch registry, local workload service and backend. Its crate-private
authorization context binds operation, dispatch, request ID, generation,
signed membership credential, trusted lease context and time. The NativeProcess
P2 fixture routes start and exact retry, observation after readiness, and stop
after revoke through that handler; the child authenticates separately over the
worker channel. The fake-backend and NativeProcessBackend P2 selectors pass,
and `cargo check -p ozmad --features qemu-smoke` passes.

This does not close P2. `prepare` is unsupported at the handler boundary until
manifest/admission and provider-grant resolution are composed; `reconcile`
only reports recovery because no trusted host readmit proof is available;
`revoke` now runs the existing signed-revocation fence/drain path in the
development handler. Production peer-to-controller authentication, verified
provider grants, production receipt policy/durability, same-owner readmission
after Ozmad restart, and containment outside the opt-in cgroup guest remain
unproved. See
[`p2-lifecycle-development-evidence.md`](p2-lifecycle-development-evidence.md).

The production O1 integration must serialize its typed requests and captured
peer credentials through the existing runtime owner. `main` does not install
O1, while a standalone lifecycle listener with its own coordinator/backend
would create a second mutable workload owner. Keep authorization, receipt
begin/finish, and lifecycle effects on the existing owner. A bounded
single-consumer queue now forwards peer credentials, typed requests and an
absolute deadline; its transport adapter returns a typed reply. Expired queued
requests are rejected before authorization/effects, and focused tests cover
FIFO ordering, backpressure, denial, disconnect, expiry and the forwarded
socket path, including zero-capacity rejection.
`BrokerListener::run_with_ready_and_owner_work` now offers a no-op-default hook
that polls one bounded O1 item before each broker-v1 accept,
using the same mutable authorizer and handler; a focused integration test
checks O1/broker ordering through one handler and shutdown. The production
`run_local_runtime_listener` does not supply this hook or compose an O1
authorizer/handler, so there is still no installed endpoint. Effects already
started when a caller times out still require durable receipts and
reconciliation. Do not install mutating operations until production composition
supplies trusted A4 identity/provider-grant verification and receipt policy.

### Kiro reconciliation handoff: P2, A4 and A6 (2026-12-16)

P1's joined grid pilot passed on Kiro's `controller-migration/p1-grid`
revision `733d4ab04`: 42 fixture steps matched across legacy Python, Python
worker and Rust worker through one Rust edge; denied access and node
registration compatibility passed. The 4,813-request Rust → Python → legacy
rollback retained all 1,288 committed claims with one live owner at each
sample; grid availability was interrupted for 1.3–1.7 seconds per switch.
This remains Kiro's evidence at
`/applications/data/projects/ozma-wt/ozma-p1/ozma-controller/gate/P1-RESULTS.md`.
The conventional-host supervisor is `ozma-capability-workload` at
`54a346847`; its journaled single owner, held-before-exec spawn, restart fence
and enforcement report are useful host-side evidence, not OzmaOS workload
containment.

**P2/O1 ownership and surface:** Kiro should build the controller's
`WorkloadBackend` adapter and run the joined lifecycle fixture; OzmaOS owns the
versioned authenticated local provider contract and its development/production
composition. The current callable development surface is the in-process
`CapabilityWorkerControl` coordinator and `MeshWorkloadService` behind
[`WorkloadBackend`](../core/ozmad/src/workload.rs). The controller-facing call
surface should be the versioned O1 `CapabilityWorkerControl` protocol backed
by `CapabilityLifecycleHandler`; `MeshWorkloadService` and local lease
coordination stay behind that provider boundary. The protocol handler currently
has only fixture/QEMU transport coverage, not an installed authenticated
socket. Reuse Ozma's
`ResourceLeaseRequest`/`ResourceLease` and `FenceCommand`/acknowledgement for
OS-side reservation and fence/drain only, with an explicit mapping. Keep SDK
lease identity separate. `CapabilityDispatchRecord` already carries distinct
SDK lease ID/scope, Ozma workload ID, resource lease ID and fencing epoch.
There is no public ozmad socket endpoint for this controller API today.
Prepare, Reconcile and Revoke composition, production peer authentication and
provider-grant verification, production receipt policy/durability, same-owner
adoption after ozmad restart, and hard process-tree containment remain
unsupported. The QEMU-only receipt journal now demonstrates Pending fail-closed,
changed-request conflict and exact outer response replay after reopen; this is
fixture evidence, not production endpoint durability.
Worker launch currently receives a per-use secret through `prepare_launch`;
there is no generic SDK lease delivery or hot-swap handoff record. For the
OzmaOS target, ozmad must own spawn, restart, containment, adoption and launch
delivery; controller integration should observe and use host fence-generation
and readmit hooks.

An opt-in cgroup-v2 QEMU run now passes the shared P2 lifecycle vector through
OzmaOS `NativeProcessBackend`, the authenticated worker channel, and the
versioned O1 framed transport for Start, exact retry, Observe, Stop, and Cancel.
The transport test uses `UnixStream::pair` with a fixture-only peer-bound
authorizer. The closed development report records hard cgroup containment, one
live owner and start effect, authenticated readiness replay, unsupported
same-owner readmission with no replacement, one fence, late-readiness denial,
and cleanup; report SHA-256
`52b5cf8863893e8794dda7e4c4a95e331da3eb3f5067dbef580089865e29c7fc`. This does
not call Kiro's controller adapter or a production O1 endpoint and does not
establish Ozmad restart adoption. The detailed report, fixture digest and
remaining limitations are in
[`p2-lifecycle-development-evidence.md`](p2-lifecycle-development-evidence.md).

**A4 field map:** OzmaOS has reviewed the draft in SDK worktree
`/applications/data/projects/ozma-wt/sdk-a44`, branch
`controller-migration/a44-contract`; joint agreement remains pending. The
proposed qualified `{mesh,id}` principal/session references and request-context
provider grant are not yet normative or carried by ABI 1.1. Make qualified
identity canonical in the unpublished candidate and test cross-mesh equal-ID
collisions; no legacy compatibility path is needed. Bind provider grant to authenticated
dispatch, operation, scope, expiry/revocation and replay semantics. Both
controller scope and provider grant must authorize every effect. A4.4 lease
delivery, exclusive-lease fencing epochs and hot-swap handoff remain SDK
contract gaps; current OzmaOS lease/fence records are internal building blocks,
not worker authority delivery or a generic handoff contract. Preserve SDK pins
`549db9b` and `cb78be1` as historical evidence and keep their lease identities
distinct from OzmaOS workload/resource lease IDs and fencing epochs.

**A6:** preserve six independent signing domains and trust policies. OzmaOS
and the SDK both map `ml-dsa-65-v1` to canonical `ml-dsa-65` / suite byte 2,
but this does not prove signed-byte interoperability. Keep publisher,
controller-capability, component, device-update, core-generation and
trial-outcome trust separate. Enrollment, membership, revocation, status and
peer-wire changes remain out of scope. Shared per-domain positive and
wrong-domain vectors are still required; do not transfer portable-app catalog
trust to controller capabilities.

**A4.4 lease answer:** current OzmaOS `ResourceLease`, `FenceCommand`, and
`FenceAcknowledgement` records are reusable for OS resource reservation and
fence/drain only, through an explicit mapping. They do not carry the SDK service
lease to workers, bind a worker grant to a dispatch, or define a successor
handoff. The local lease model does not prove that a real backend enforces its
fencing token. Keep the next owner blocked until exact old-owner fencing and
drain are confirmed; preserve SDK lease ID/scope, workload ID, resource lease
ID, worker authority, and resource epoch as distinct values.

### O1 Prepare and full P2 development fixture (2026-12-16)

The P2 cgroup-v2 QEMU fixture now routes Prepare, Start, Observe, Reconcile,
Revoke, Stop, and Cancel through the versioned O1 handler. The fixture-only
trusted resolver supplies the `CapabilityPrepareRequest` out of band and binds
its request ID to both O1 and trusted admission context. The closed report
`/tmp/ozmaos-p2-o1-prepare-20261216/boot-report.json` has SHA-256
`db84cb7dd5b4acfca75779bfebe77933012c1e45711ac4e919cdae32e544d60f`; guest-log
SHA-256 is
`e54fed0d9ea0735ada30ac1c1b3bd0c8fe7ed50e0e995911ebbabc3a0f1d16b6`, and the
shared fixture SHA-256 remains
`545bde19801149c67da641cdcbe1d743b6b202d5fd2308f2228e8dc6e6c1dfbc`. It records
Prepare with no spawn, one live owner and one committed start effect,
authenticated readiness with interrupted-reply replay, exact outer receipt
replay after journal reopen, changed-request conflict, readmission fail-closed
without replacement, revoke/fence/drain, late-readiness denial, and cgroup
cleanup. The report validates with `qualification=none`.

This closes the OzmaOS development-handler slice only. The authorization,
receipt scope and provider grant are synthetic; production O1 composition,
provider-grant verification, actual Ozmad restart adoption, and Kiro's
controller adapter/joined P2 gate remain open. The supported reconcile path
reports recovery required and does not readmit or start a replacement.

### Manifest-bound Dashboard WorkloadGet on the installed SCM pipe (2026-12-16)

The signed Dashboard SCM session now selects the manifest's optional
`org.ozma.workload.get` grant and operation 3. The Dashboard client checks the
server response for `dashboard-self`, the staged executable digest, Running
desired/observed state and applied revision, and rejects any returned
PID/path/command fields. The service uses its normal workload manager for all
other sessions and IDs. Only the `scm-test-failpoints` service build accepts
the explicit diagnostic setting that routes an authenticated
`org.ozma.core-dashboard-cli` session's `dashboard-self` read to the existing
host-owned observed-only development provider. The response derives artifact
identity from the verified session and the provider verifies the live bound
pipe peer; it does not start a workload or accept client-selected process
identity. The restart smoke repeats WorkloadGet after service restart.

The strict SCM report validator now requires the manifest-declared optional
grant, operation 3, positive initial and post-restart calls, matching
executable digest and observed-only result. Mutation coverage rejects missing
grant/operation, failed calls and altered workload identity. Focused validator
suite passes 86 tests; Windows GNU SCM lifecycle target and service binary
compile; the focused provider test passes under Wine; Dashboard C client
cross-compiles with warnings denied. Hosted run `49577257455` on
`963341e98e223b8480ac414db85b45aba34cc594` passed the native Windows SCM
lifecycle and strict report validator on Windows Server 2025 Datacenter build
26100. The report covers 38 cases and 58 stages, including initial and
post-restart Dashboard WorkloadGet bound to the staged executable digest;
`failure=null`, `cleanup=passed`, `qualification=none`. Report SHA-256 is
`e9c469665c8c9959485ec92853c698785d62942f77ab02b6dffb4e8472ba30fc` in the
`ozmaos-windows-service-scm-lifecycle` artifact. This remains an SCM
integration fixture with a test-only observed provider; the production manager
path and all non-Dashboard calls are unchanged. Keep 2C in progress and
qualification none.

### Hosted candidate module closure and SCM lifecycle follow-up (2026-12-16)

Hosted run `49602755384` on `359ef75` passed the Core/QEMU job, Core local
conformance, all nine signed-app StatusRead matrix cases, and the strict matrix
aggregator. Its version-4 provisional QUIC candidate report records the
selected guest modules `e1000.ko`, `udp_tunnel.ko`, and `ip6_udp_tunnel.ko` in
the closed artifact set and binds their hashes in build provenance. The report
SHA-256 is
`07eff3725b5d4b26877a9e5ec267af5953e1a87945a9e818a2edb30024e83883` under
`/tmp/ozmaos-quic-candidate-496027/`. The candidate remains development-only;
the hosted run as a whole failed in the native Windows SCM lifecycle and does
not close 2C.

That SCM report reached `file_entry_cursor_authorization_matrix` and failed
with `service CLI stop timed out`; its partial committed-feed evidence shows
no row after the interrupted Put and exactly one owner-local sequence-5 row
after retry, with matching revision, digest and byte count, plus a foreign-owner
page. Cleanup passed, but the strict report rejected the overall lifecycle.
Run `49600061419` on `d97e428` had earlier failed at the same matrix with
`ERROR_SERVICE_ALREADY_RUNNING`. The following change waits for `Stopped`
before catalog edits and labels the affected stop/start transitions; the
timeout's cause remains unknown until a native rerun. Keep the 2C recovery case
and qualification open. Runs `49606854914` and `49607480372` are the native
reruns for this harness change and its formatting correction.

Hosted run `49608843595` on commit `3d5a03dd9128f99313a8b6816623d6578d7b4c47`
passed the native Windows SDK job, including the SCM lifecycle and strict
report validator, on Windows Server 2025 Datacenter build 26100. The retained
`ozmaos-windows-service-scm-lifecycle` report has SHA-256
`2d6e3d08f5f0ff6d6e53182b5dece0884c4bdf941be3522796b8f685217bda4a`; it
records 38 cases, 58 stages, `failure=null`, `cleanup=passed`, and
`qualification=none`. The `file_entry_cursor_authorization_matrix` now passes,
including catalog stop/start transitions, committed-feed recovery, foreign
owner isolation, and cleanup. This confirms the wait-before-transition
correction for this hosted run. The Core QEMU job and all other completed jobs
passed; the native macOS job was canceled, so the workflow's overall
conclusion is failure because that job did not complete. This is not a Core
QEMU or Windows SCM failure. Keep 2C in progress and qualification none.

### Signed SCM file-entry mutation receipts (2026-12-16)

The signed Windows SCM surface now includes OzmaFS entry create (broker
operation 46) and move (47), authorized by `org.ozma.fs.write` under the
existing signed administrative context. Owner-scoped SQLite receipts bind the
operation, stable request ID/body hash, and exact response in the same
transaction as the entry and change-feed update. Exact retries return the
stored response; changed content under a reused ID conflicts. A feature-gated
SCM crash cut terminates after the entry/feed writes and before receipt insert.
The integration fixture checks rollback to the identical entry/feed/receipt
snapshot, retry after service recovery, then create/move receipt replay after
another restart and exact change-feed sequences. Its strict report validator
requires the evidence, and 87 validator tests pass, including malformed and
missing mutation evidence. Rust Windows GNU compile checks, Python bytecode
compilation, and `git diff --check` pass. This remains development integration
coverage and does not close 2C or change qualification from none.

Hosted run `49629133284` on `dfdce6c` executed the new mutation lifecycle on
Windows Server 2025. Its report has SHA-256
`15f2903ff29da532dbf675cff531f0b442519f05f6896bb32781b8b19b422eb6`; the
mutation case itself reports `passed`, with the injected cut leaving the
three-entry/three-change baseline unchanged, then one create and one move
committed and exact replays after service restart. The report records
`failure=null`, `cleanup=passed`, and `qualification=none`. Hosted validation
rejected the report because its then-current expectations omitted the newly
granted operation codes and did not canonicalize JSON object keys when
recomputing request IDs. The corrected validator accepts this retained report
locally and its 87 mutation tests pass. Run `49633391565` is exercising the
corrected validator on the same native Windows path and passed both SCM
lifecycle and strict report-validation steps. Its report SHA-256 is
`629ff27d84450068b42546d1a8327ab80441afd7e3d4ce1ae306756e2d1d0932`; the
mutation case records the same rollback, one create, one move, and exact replay
invariant, with `failure=null`, `cleanup=passed`, and `qualification=none`. The
full workflow's unrelated `core` job remains in progress. The complete local
`scripts/check.sh` now also passes: 664 Ozmad tests, workspace Clippy, musl
release build, and feature-gated helper builds. Keep the overall workflow and
full 2C gate open until the remaining project acceptance jobs complete.

### Controller O1/P2 and joint A4 review (2026-12-16)

**Ownership and adapter surface.** OzmaOS will build O1; Kiro owns the
controller-side `OzmadWorkloadBackend` adapter and the joined P2 lifecycle run.
The adapter target is a new versioned, authenticated
`CapabilityWorkerControl` service, with its own schema version and dedicated
transport, backed by the existing capability dispatch coordinator,
`MeshWorkloadService` prepare/start, and `LocalLeaseCoordinator`. The existing
`capability_control_protocol` is only a development transport seam: peer
credentials and framing exist, but trusted controller identity, grant
resolution, durable request receipts, lifecycle composition, authenticated
worker channel, and production installation do not. Keep production dispatch
fail-closed until those inputs and the service are present. Under OzmaOS,
ozmad owns spawn, restart, containment, adoption, and launch delivery; the
controller retains observation plus host `fence_generation` and `readmit`
hooks.

**A4 field-map review.** Reviewed the pending A44-QREF and A44-PROVIDER-GRANT
text and draft schema at SDK candidate `controller-migration/a44-contract`
(`3a38e61`); neither proposal is normative or present in wire 1.1. QREF's
`{mesh,id}` identity is the right direction and matches the qualified
references in pinned `service-dispatch/1` at `549db9b`. The A4 wire contract
has not shipped, so the candidate can define qualified identity as canonical
without legacy compatibility fallbacks; require that form directly and reject
unsupported schemas or unqualified identities without a negotiation fallback.
Preserve SDK evidence pins `549db9b` and `cb78be1` as historical
references. Their lease-identity difference documents competing inputs; it
does not require wire compatibility. Resolve candidate semantics with
versioned fixtures and conformance runs by both consumers. Further schema review found that A44-QREF narrows the
pinned `service-dispatch/1` `{mesh,id}` constraints. That narrowing is
acceptable for the unpublished candidate, but the SDK schema, prose and
vectors must agree on one canonical grammar. OzmaOS currently validates both
components as nonempty ASCII alphanumeric plus `._-`, up to 128 bytes; decide
whether to adopt that grammar or another single documented rule. Define `mesh`
as the stable mesh ID of the authority that authenticated the principal, and
settle how cross-mesh node principals are represented. Use one principal shape
(`{kind, ref: {mesh, id}}`) consistently across HTTP, RPC, events and caller
contexts; distinguish capability `caller` from end-user principal. `session`
uses the same qualified reference. `on_behalf_of` is a request-ID string, not
a principal: resolve it to the referenced request/generation and carry the
qualified caller from that trusted context.

The provider-grant draft is not yet wired into both HTTP and RPC context
schemas. Use the canonical field `context.provider_grant` consistently in
HTTP, RPC, and any event/stream path that can cause effects. Define exact
operation and object identifiers, including whether missing/empty object lists
permit object-free operations only. Treat the grant as an opaque/unforgeable
provider-minted reference or authenticated envelope, bound to provider
audience, caller/session, dispatch, capability instance/generation, request,
downstream operation/object, and expiry. Controller scopes and provider grant
must both authorize each effect; the provider independently verifies the grant
at the effect boundary. Specify revocation linearization and in-flight
`uncertain` outcomes, retry behavior, and provider-unavailable fail-closed
behavior. Add vectors for cross-mesh identity collisions and delegation,
unsupported-version rejection, forged or misbound/expired grants, object and
operation mismatch, revocation races, provider outage, replay, and
changed-content conflict before promotion.

**OzmaOS lease reuse.** `ResourceLease`, `FenceCommand`, and
`FenceAcknowledgement` plus `LocalLeaseCoordinator` already provide reusable
Ozma resource reservation, monotonic fencing, hold-until-drained, and
membership-recheck semantics. Map them explicitly; they are not the SDK
service-dispatch lease or worker-delivered authority. Keep SDK lease ID/scope,
Ozma workload ID, resource lease ID, delivered worker authority, and fencing
epoch distinct. Existing records do not yet deliver an SDK lease to a worker,
enforce its exclusive epoch at every effect, or define generic hot-swap
handoff. Require exact old-owner fence/drain acknowledgement before delivery
to a replacement. P2 remains open until admit/start/readiness/interrupted
reply/restart/reconcile/revoke/stop/cleanup passes through Kiro's adapter with
one owner, one committed effect, no privilege expansion, no stale handles, and
unsupported paths recorded.

Hosted run `49633391565` completed successfully: Core QEMU, native Windows SCM
lifecycle, strict report validation, and all signed-app matrix jobs passed. The
retained SCM report is documented above. Do not infer 2C completion from the
SCM result; keep 2C and the overall project gate open until the remaining
acceptance lanes finish.

**O1 capabilities query increment.** Added the `capabilities` operation to
the versioned O1 protocol and development handler to match the controller
backend's `capabilities()` requirement. Its default report is unsupported;
the native lease adapter delegates to `NativeProcessBackend`'s actual
enforcement declarations. The QEMU P2 probe queries capabilities through the
framed, receipt-aware handler before Prepare and verifies trusted artifact
verification and process-tree containment are both hard. The report validator
requires the operation and rejects a downgraded report. Report
`/tmp/ozmaos-p2-o1-capabilities-20261216-r3/boot-report.json` SHA-256
`6a21cfa1cd3dd45021890ec635829724fa01be5b764ac2e60c9c3d42787d3bbc`; guest
log SHA-256 `ea6001342b5e34d5fd23a9dc958b7fd0366c3c49ef0103fcfd6e9ac348a39161`;
fixture SHA-256 `545bde19801149c67da641cdcbe1d743b6b202d5fd2308f2228e8dc6e6c1dfbc`.
The first run exposed a required-marker ordering mismatch, corrected before the
passing rerun. This remains test/QEMU-only evidence with synthetic authority;
it does not install O1 in production, run Kiro's adapter, or establish actual
Supervisor restart adoption or joined P2.

### Shared file-entry mutation provider vector (2026-12-16)

Added `docs/test-vectors/file-entry-mutation-v1.json` and wired it to Core
`LocalItemStore`, Core SQLite, and the Windows SQLite provider. It covers
owner-scoped request IDs, create/move receipts, exact response replay after
reopen, changed-body conflict, and a no-op move that leaves the feed unchanged.
The shared vector validator rejects semantic mutations; the storage runner
hashes the vector and executes the Core consumers. The full storage runner
passed 49 checks with one Windows-native provider group skipped. The Windows
SQLite selector passed separately under Wine, which does not establish native
Windows behavior. `scripts/check.sh` also passed, including the full Rust
suite, Clippy, release and musl builds, and guest-helper builds.

The retained storage report
`/tmp/ozmaos-storage-file-entry-mutation-20261216.json` has SHA-256
`fcc086aacffe28c12d45892da75f532a66f81f03941178c9843da55ab2595cc7`; it
binds vector SHA-256
`2dc5f6a743e74559467b2255140d658e86ab96e8dd83e920defeadda99391d28`.
The Windows host test harness now contains the same vector consumer and is
included in the native host boundary suite. Hosted native verification is
pending; this remains provider development evidence and does not close 2C or
claim physical power-loss durability.

### Reusable O1 receipt handler (2026-12-16)

Extracted the QEMU-only receipt wrapper into
`capability_control_receipts.rs` as `O1EndpointReceiptHandler` and reused it in
the cgroup-v2 QEMU P2 path. The wrapper accepts trusted scope from its caller;
authentication and authorization must happen before invocation. It hashes the
complete typed request, persists Pending before dispatch, returns exact saved
response bytes on replay, and leaves Pending with an `Uncertain` result when
response serialization or journal completion fails after a possible effect.
Tests cover execute plus exact replay, changed-request conflict, reopened
Pending without re-execution, and oversized response uncertainty. The nine
receipt tests pass; the feature-gated peer identity/dispatch/allowlist test
passes 1/1; formatting and Clippy pass. Commit `fbcd810` is pushed to `main`.
This remains a receipt primitive and QEMU integration: it does not install
production O1 authority or establish joined P2. The A4 wire contract is still
unpublished, so the candidate uses qualified identities as the sole canonical
form and does not add legacy compatibility fallbacks; historical SDK pins
remain unchanged.

### O1 lifecycle authorization boundary tests (2026-12-16)

Added focused tests for constructing the internal authorized lifecycle context.
They reject invalid IDs and zero Start generation, require trusted Prepare data
to match the authorized request ID and dispatch ID, and reject Prepare data on
other operations. The qemu-smoke selector passes 2/2; formatting and diff
checks pass. These tests protect a fail-closed internal boundary but do not
verify controller peer identity, controller scope, provider grants, or
production composition. Production O1 remains uninstalled until those trusted
inputs are defined and supplied through the single runtime owner.

### A4 candidate qualified identity update (2026-12-16)

The SDK candidate branch `controller-migration/a44-contract` now makes
`Principal {kind, ref: {mesh, id}}` and qualified session references normative
in ABI 1.1. Its canonical reference grammar matches OzmaOS's current grammar:
nonempty ASCII alphanumeric plus `._-`, up to 128 bytes per component. There is
no fallback that converts identity to unqualified text; ABI 1.0 rejects
identity-bearing HTTP/RPC requests. Vectors cover qualified identities,
identical local IDs across different meshes, and malformed/legacy forms. The
controller-capability conformance suite passes 69/69. Candidate commit
`5f8423b` is pushed; preserved pins `549db9b` and `cb78be1` remain unchanged.

Provider grants remain blocked pending joint review of issuer/integrity,
principal/session and dispatch/instance/generation/request/effect binding,
operation/object names, expiry, revocation linearization and uncertain outcomes.
The candidate prose says controller scopes alone do not authorize a
provider-backed effect, and a missing verified grant cannot authorize it.
`context.provider_grant` is not yet in the schema, so effectful integrations
remain blocked. The OzmaOS production O1 endpoint stays fail-closed until a
trusted controller identity and provider-grant verifier can be composed in the
single runtime owner.

### Signed SCM file-entry Move interruption recovery (2026-12-16)

Extended the signed SCM file-entry mutation fixture to apply the existing
mid-transaction service exit cut to Move as well as Create. After the Move cut,
the fixture checks that the full SQLite entry/change/receipt snapshot matches
the committed-create state, the original path still resolves to the created
entry, and the destination returns `not_found`. It then retries Move, verifies
one committed move, and retains the exact response/feed replay checks after a
further service restart. The strict report schema and mutation tests require
separate Move-cut configuration, distinct process identities, before/after
snapshots, old/new path observations, and retry evidence.

Local verification passed: focused mutation validator 1/1, full SCM report
validator 87/87, Windows GNU lifecycle-test compilation, Wine file-entry
provider selector 1/1, rustfmt, and diff checks. Hosted run `49659491289` on
`59fff1e` passed both the native Windows SCM lifecycle and strict report
validation on Windows Server 2025 Datacenter build 26100. The retained report
`/tmp/ozmaos-run-496594-scm/ozmaos-windows-service-scm.json` has SHA-256
`1ddad32adc6551da8095712b105f42491f4ed76e8dada78ec8562959db26dac4`; artifact
zip SHA-256 is `f9ba0f26005737a65076fc40e53a0ccf8b0dc1f23bf972135f1ab424b521f8c1`.
It records `failure=null`, `cleanup=passed`, and `qualification=none`; the Move
cut/recovery/retry/replay case passed. The run's overall conclusion is red only
because the Core local check rejected the ledger's now-corrected status spelling
(`completed` instead of the schema's `passed`). This is process-crash
development evidence, not a partial-write or power-loss claim; overall 2C
remains in progress and qualification remains none.

### Secure Boot QEMU marker shutdown for lower feedback latency (2026-12-16)

The valid A/B/recovery Secure Boot boots now run as separate fresh QEMU
processes and stop after all existing `secureboot-state`, selected-slot,
optional kernel-payload, and Core generation-reconcile markers appear.
`OZMA_QEMU_BOOT_SECONDS` remains the hard marker deadline; early process exit,
missing markers, and a QEMU process that will not stop are errors. Wrong-signer
and tampered UKIs retain their timeout-based firmware rejection checks. This
preserves independent ESP and EFI-variable state rather than reusing a VM
checkpoint that could skip or carry state across Secure Boot cases.

A local same-host comparison used the same kernel
(SHA-256 `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`),
OVMF, and 15-second deadline. The pre-change helper took 85.34 seconds; the
committed helper at `c1c7b52d8d4b5fb107e5b5409d922305c03ae1b2` took 69.89
seconds, a 15.45-second (18.1%) reduction. The three positive boots reported
11, 12, and 12 seconds; invalid-image checks still use their full deadline.
Both runs passed all firmware and guest marker checks. Reports are under
`/tmp/ozmaos-secureboot-slots-baseline-15s-20261216` and
`/tmp/ozmaos-secureboot-slots-marker-c1c7b52-20261216`. Hosted Rust Core
validation is recorded below.

### A4 unpublished contract steering and CI refresh (2026-12-16)

The A4 ABI 1.1 and provider-grant work is not deployed. Treat the candidate as
a greenfield contract: no old-wire compatibility target or migration fallback
is required. Historical SDK pins `549db9b` and `cb78be1` remain evidence only;
their lease-identity difference does not constrain the new wire format. The
candidate's qualified principal/session references and independently checked
provider grants are intentional required forms. This does not change the
fail-closed requirement: absent or invalid identity/grant evidence cannot
authorize an operation. Keep cross-consumer conformance focused on the same
new canonical schema, rather than on accepting old wire forms.

The SDK candidate `controller-migration/a44-contract` now includes the
provider-grant envelope on HTTP, RPC and effect-capable event deliveries,
stable event delivery IDs, provider audience selection and replay/uncertain
effect rules. Its focused suite passes 73 tests (769 schema subtests). Direct
provider effects from HTTP/RPC stream frames are explicitly unsupported. The
candidate commit `89695df` is pushed on the review branch and remains pending
joint review; it is not merged into the pinned SDK.
Production O1 remains fail-closed until trusted controller identity and
provider-grant verification are composed into its runtime owner; Kiro still
owns the controller adapter and joined P2 fixture.

Hosted Rust Core run `49664948763` on `6a4fa6fc86b161ed68098a422429c4307d8d97d0`
completed successfully: Core/QEMU, Core local conformance, Core Dashboard
Windows Named Pipe build, native macOS and Windows SDK jobs, and the signed app
StatusRead matrix all passed. This updates the QEMU marker-shutdown latency
evidence from local-only to hosted Core/QEMU validation. It does not run the
controller adapter or joined P2 acceptance, and does not close full 2C or
overall project acceptance.

Hosted Rust Core run `49685261869` on
`460dc9c14f4a490e59b123908514b9f13a5c2c03` completed successfully after the
empty-event collector fix. All workflow jobs passed, including Core/QEMU and
native Windows SCM. The downloaded SCM report at
`/tmp/ozmaos-run-496852-eventcheck-final/ozmaos-windows-service-scm.json` has
SHA-256 `5632477e3f6680aa68d879518fcf3327ea9fd512668b8545ff781d0a7a40cff4`
and passes the strict local validator: schema 2, 40 cases, failure=null,
cleanup=passed, qualification=none, evidence_level=native-windows-scm-integration.
`file_entry_cursor_authorization` and `file_entry_capacity_boundary` both
passed. The event artifact is valid empty-array JSON (`[]`), SHA-256
`a5338d955b09046ec0b16f3a9625b7955c763aae07dc722e474e6078745f932f`, confirming
the collector preserves its artifact contract when no matching events exist.
This validates the collector correction but remains native development
evidence; 2C and overall project acceptance remain open.

**O1 trust-composition audit:** `TrustedCapabilityControlAuthorizer` now
concretely composes root-owned UID/GID-to-controller policy, exact dispatch
resolution from `CapabilityDispatchStore`, and an injected
`O1ControlGrantVerifier`. Only the peer policy and dispatch resolver have
production-shaped implementations; the only included verifier is deny-all.
`AuthorizedO1LifecycleHandler` bridges the authorization result to an injected
lifecycle context resolver and effect handler, validating controller,
operation/request, dispatch, manifest/template, qualified identity, SDK lease,
OS resource lease/fence, and persisted-generation bindings. This is a typed
fail-closed seam, not a concrete lifecycle resolver or effect implementation.
The verifier still has no trusted O1 token issuer/store, current revision and
time source, or revocation policy. A4 `pg1_` provider grants cannot fill this
gap: O1 `ozc1_` lifecycle authority has a separate audience and token domain.

The trusted lifecycle resolver also lacks authoritative sources for signed
membership credentials and current revocation state, initial Prepare intent,
artifact/manifest policy, and the generation for first Start. The dispatch
record preserves identity and lease mappings but does not contain those
credentials or policy decisions. The O1 request queue and forwarded transport
are implemented, but `main` does not construct the O1 listener, poll its queue
from the workload owner, load the dispatch store or peer policy, or install a
receipt-wrapped effect handler. Production `main` still sets
`mesh_workloads: None`; lifecycle/worker effect modules remain test/QEMU gated.
Installing only the queue or dispatch resolver would either deny all requests
or create a second owner, so production remains fail-closed.

SDK candidate `89695df` defines the unpublished ABI 1.1
`context.provider_grant` envelope and opaque provider-minted token shape.
Historical pins remain evidence only; old wire forms stay rejected. The
provider-local journal persists token hashes, provider-derived claims,
revocation revision, and effect admission/results with process-reopen recovery
and a supplied boot epoch; it does not qualify host power-loss durability.
Trusted controller-to-provider issuance, peer mapping, deployment-owned time
and freshness, and production composition remain open.

The production sequence is now concrete: (1) complete durable grant journal
conformance and provider freshness/issuance policy; (2) define a root-owned
mapping from authenticated kernel peers to stable controller identities and
allowed operations; (3) resolve dispatch, principal/session, SDK lease,
resource lease, generation, artifact and provider policy only from trusted
records; (4) scope O1 receipts from that authenticated context; (5) use the
dedicated O1 transport only to forward peer-bound requests to the existing
runtime owner loop, which executes them against its single mutable backend;
and (6) run the shared lifecycle through Kiro's adapter with interrupted
reply, restart/reconcile, revoke/admit race, worker adoption and cleanup
evidence. Do not run an effectful `run_capability_control` handler alongside
the broker runtime as a second state owner. Production installation stays
fail-closed until trusted composition and joined evidence exist. This is
greenfield ABI work: old wire forms remain rejected.

**A44 provider-grant cryptographic boundary review:** SDK candidate
`controller-migration/a44-contract` at `89695df` defines `provider_grant` as a
version-1 list of qualified provider selectors and `pg1_` opaque 32-byte
random bearer handles. The provider stores a token hash and authorization
record; it does not receive signed claims in the capability context. The prose
requires authenticated controller-to-provider issuance, derives claims from
trusted state, checks freshness and revocation at admission/replay, and has
strong receipt/retry rules. Therefore no A6 signing domain should be reused
for the grant token: the token is provider-local online authorization state,
distinct from controller-capability manifest signatures, portable-app
publisher signatures, and controller request receipts. The candidate does
not yet define the authenticated issuance protocol and peer identity mapping,
provider key/bootstrap/rotation lifecycle, wire/API for current freshness and
serialized revocation, or a shared canonical encoding of bound claims and
effect digests. The OzmaOS prototype selects domain-separated SHA-256 token
hashes and AWS-LC randomness as local implementation choices, and tests
process-reopen receipt recovery; these are not yet cross-consumer profiles or
host power-loss qualification. Add authenticated issuance, wrong-controller,
wrong-claim, expiry, revoked, stale-revision, concurrent-revoke/admit, and
crash/retry evidence before production verifier work. Keep bearer tokens out
of logs and bind issuer and provider audience to independently authenticated
identities. No legacy fallback is part of this candidate.

### A6 portable-app publisher vector increment (2026-12-16)

Added a real ML-DSA-65 v3 portable-app publisher vector at
`docs/test-vectors/portable-app-publisher-ml-dsa-65-v3.json`. The OzmaOS test
reconstructs the canonical signed bytes, checks the expected message digest,
verifies the signature, checks the `ml-dsa-65-v1` alias / suite-byte-2 mapping,
and rejects app-ID tampering. SDK branch `controller-migration/a5-shared-crates`
consumes a byte-identical copy (SHA-256
`3d98fc78628fb58bd07d1eb769ceb0c184432b444f0ee2e73dc233ed39f39ca7`). Its
`DomainTrust::verify_profile` path checks the registered signing domain/profile,
algorithm policy, trust key, validity windows and signature while leaving the
profile message builder with the owning format. Both SDK crypto backends pass
the vector; the full SDK crypto-suite tests pass with AWS-LC and RustCrypto,
and all 14 OzmaOS portable-app tests pass. The deterministic signing seed is
not included. SDK commits `669f83e`, `f91e702`, and `8f39739` are pushed on
the candidate branch, not merged to its pin. Production publisher enrollment,
key custody/rotation and anti-rollback remain open.

### A6 trial-outcome vector increment (2026-12-16)

Added a shared ML-DSA-65 v2 trial-outcome vector at
`docs/test-vectors/trial-outcome-ml-dsa-65-v2.json` and SDK
`conformance/golden/trial-outcome-ml-dsa-65-v2.json`. The files are byte
identical (SHA-256
`5b7b2902f6410b9d72e1a6b1b7562af2f36b5d58422f40ddb2e818942cc621b5`). Both
consumers independently reconstruct the `OZMAOS-TRIAL-OUTCOME\0v2\0` message,
check its digest, and verify the actual signature under the
`trial-outcome` / `core-trial-outcome-v2` domain and the
`ml-dsa-65-v1` / suite-byte-2 mapping. The OzmaOS test uses
`TrialOutcomeAttestation::signing_message()` and rejects payload tampering and
a core-generation domain-prefix substitution. The SDK test uses its own
`DomainTrust` for trial outcomes, rejects tampered bytes and a wrong profile,
and confirms the separate, empty controller-capability trust store does not
accept the trial-outcome profile. The deterministic signing seed is not
included. Focused OzmaOS and SDK tests pass with AWS-LC and RustCrypto, along
with formatting and diff checks. This proves one additional domain vector; it
does not complete vectors for all six domains or establish production trial
health authority.

### A6 core-generation vector increment (2026-12-16)

Added the shared ML-DSA-65 v2 core-generation vector at
`docs/test-vectors/core-generation-ml-dsa-65-v2.json` and SDK
`conformance/golden/core-generation-ml-dsa-65-v2.json`. Both files are
byte-identical (SHA-256
`2e51411e4122e88da4f4c2a105f4aa7d87816f77bf33267b0f51280f24d86955`). The
vector binds a fixed 36-byte artifact, generation ID, signer key ID and
`core-generation-v2` message, and includes the public key/signature without the
seed. OzmaOS verifies through `PqcGenerationIntent::verify_with_pinned_key`,
checks artifact and message digests, and rejects generation-ID tampering and a
trial-outcome domain substitution. SDK independently reconstructs the signed
bytes, checks the registry suite/profile/domain and derived key ID, verifies
through a core-generation `DomainTrust`, and rejects payload tampering, a wrong
profile, and verification through the separate controller-capability domain.
OzmaOS and SDK focused tests pass; SDK formatting, test Clippy, and AWS-LC and
RustCrypto backend runs pass. This is the third shared signing-domain vector;
component-distribution, device-update and controller-capability shared vectors,
production key custody/rotation and anti-rollback remain open.

### Signed SCM file-entry capacity boundary (2026-12-16)

Added a feature-gated service configuration override for small owner/global
file-entry and change-feed limits. The native SCM lifecycle fixture now runs
signed Create and Move denials once with each global pool full and once with
each owner pool full. It requires `resource_exhausted`, unchanged hashes and
row counts for every SQLite table before/after denial and after restoring the
normal config, valid SQLite integrity/foreign keys, and a fresh service PID for
each configuration. Normal service configs reject the diagnostic fields; the
`scm-test-failpoints` feature is compile-time forbidden in release builds.
Windows GNU checks with and without the feature, Wine config tests, and the
strict report validator (88 tests) pass. Native SCM execution is pending a
hosted Windows run; this does not close the broader 2C matrix or qualification.

Hosted run `49675945843` on `6f262b4` reached the signed file-entry grant
revocation and restore sequence, then failed at
`wait_before_restore_file_entry_read_grant`: the stop command returned
success, but SCM did not report Stopped within 30 seconds. Strict validation
then correctly rejected the report because seven later cases were not
reached. The report SHA-256 is
`5abc640e50f8d954f37df1b87ef92b9b89fc6d85f42443a991bf225bdfd771b4`; cleanup
later succeeded, but the artifact has no last-state or service trace, so the
cause remains unknown. Diagnostic capture now records the last SCM status or
query error, workload startup/shutdown trace, and attempts to collect recent
SCM System events. The Windows GNU test binary compiles without warnings.

### Hosted SCM diagnostic rerun (2026-12-16)

Run `49681352228` on `0100883` passed native SCM lifecycle execution and
strict report validation on Windows Server 2025. The retained report
`/tmp/ozmaos-run-496813-diagnostics/ozmaos-windows-service-scm.json` has
SHA-256 `f765394da6a9232180201f9a30cb59dc4ed1cdc1bd3b69a86c6a9e4a8999f7cb`,
schema 2, 40 cases, 60 stages, failure=null, cleanup=passed, and
qualification=none. The previously failing `file_entry_cursor_authorization`
case passed with successful signed grant revocation and restoration; the
file-entry capacity and service-stop workload-drain cases also passed. The
stop timeout did not reproduce, so the added last-status/trace/event
diagnostics were not needed to explain this rerun. The artifact contained the
validated lifecycle report but omitted the event file because the collector
matched no events. Commit `460dc9c` now guarantees an explicit JSON `[]` file
for that case; hosted validation of that collector change remains pending.
The full Rust Core run completed successfully with all 17 jobs passing,
including Core/QEMU, native Windows SCM and the signed-app matrix. This result
is tied to `0100883`, before the empty-event-file correction.
This is native development evidence only; full 2C remains open for the wider
provider, concurrency, retention, other Windows editions, and physical
durability matrix.

### SCM delayed-recovery fixture rerun (2026-12-16)

Hosted run `49764084722` on candidate `142cd33` passed the native Windows SCM
lifecycle and strict report/event validation. The report records 40 cases, 60
stages, cleanup passed, and qualification `none`; its SHA-256 is
`80590aac798540a82e574b777a862f0b84915d3ae41c872a366974f5e2b43bac`. The
event artifact contains 108 SCM events (SHA-256
`de6d709d1878921786ccb31ecc2e93de16b100baa9fce674721692b9bab3b521`). The
fixture's actual installed recovery policy was queried at install and before
each staged start/stop and showed 1-hour restart actions. At
`stop_before_restore_file_entry_read_grant`, PID 1428 stopped cleanly after
11.554 seconds; the explicit restore start followed with no intervening
service turnover or 7031 recovery event. The event stream does record earlier
7031 events that queued 1-hour recovery actions during injected crashes, away
from this stop/start interval. The earlier successful run `49755746977` had a
60-second recovery action due at the target transition, consistent with a
delayed-recovery race. This rerun's non-recurrence supports that as the likely
explanation, but cannot prove it because the failed run `49751364584` has no
SCM event history and the fixture change also added policy verification.
Production recovery policy is unchanged. Keep 2C in progress and
qualification `none` pending the broader matrix.

### SDK A4 candidate conformance correction (2026-12-16)

SDK Core draft conformance runs `49678863384` and `49680125323` failed only
because `test_dropping_adapter_fails_reject` required source recovery to pass
for every dialect. The intentionally lossy adapter drops Zigbee's optional
opaque `future_extension`, so byte-exact source recovery correctly fails for
`zigbee-ir/1`; the reject vectors still fail as required. SDK candidate commit
`c5ba0b6` now pins that one expected source-recovery failure and retains every
reject assertion. Focused tests passed 2/2, and hosted Core draft conformance
`49681328938` plus Protocol compatibility `49681328964` passed. This changes
conformance expectations only and adds no A4 legacy-wire compatibility path.

### A6 OS-profile cross-domain rejection matrix (2026-12-16)

Expanded each existing real shared ML-DSA-65 vector test so its valid signature
is also checked against both sibling OzmaOS signing-domain prefixes. This adds
the six directed rejection checks across portable-app publisher, core
generation, and trial outcome, while keeping each profile's signed bytes and
trust policy unchanged. Focused tests passed:
`cargo test -p ozmad shared_ml_dsa_core_generation_a6_vector_verifies_and_is_domain_separated -- --nocapture`,
`cargo test -p ozmad shared_ml_dsa_trial_outcome_a6_vector_verifies_and_is_domain_separated -- --nocapture`,
and `cargo test -p ozmad ml_dsa_publisher_matches_crypto_suite_a6_vector -- --nocapture`;
`cargo fmt --all -- --check` and `git diff --check` passed. This verifies
cross-domain rejection only for the three OS-owned profiles. It does not supply
the controller-capability vector, cover the other SDK domains, or close joint
six-domain A6 acceptance.

### A6 controller-capability signed-byte vector (2026-12-16)

SDK candidate `controller-migration/a5-shared-crates` commit `7d96569` adds
the real signed-byte vector
`conformance/golden/controller-capability-ml-dsa-65-a6-v1.json` and an SDK
`DomainTrust` test that reconstructs RFC 8785 manifest bytes plus
`algorithm-id-v1`, then accepts the signature only in the registered
`controller-capability` domain. The fixture reuses the controller A4 candidate
manifest `audio` from SDK `89695df` (source golden SHA-256
`3a797c028a5155bba6f6e8612d883811be8d23677571954e93db8c7cf93a92d3`); the
controller-capability signing message SHA-256 is
`5b8d0105c89aade6652ef4d99f48edf6bd3275afe45f76e3958c9489ddc638fb`.

The identical vector is copied to
`docs/test-vectors/controller-capability-ml-dsa-65-a6-v1.json` in this OzmaOS
candidate, SHA-256
`aceb58b245939c313a6066f1177ccbfb257a3e9c7f9602e90b4fdee634ac37da`.
Its test reconstructs and checks the signed message, verifies fixture
integrity at the ML-DSA primitive, then rejects the signature after replacing
the controller domain with each OS profile domain (portable-app publisher,
core generation, and trial outcome). OzmaOS deliberately does not implement
or trust the controller-capability domain: its registry owner is Ozma, and
controller manifest admission belongs to the Rust controller. The OS test
does not add a controller key to any publisher or boot trust store. SDK tests
pass the controller vector and A6 SDK-only cross-domain suite; OzmaOS passes
the copied-vector rejection test. This is cross-consumer candidate evidence,
not joint promotion, and component-distribution/device-update interoperability
or six-domain acceptance remains open.

### O1 provider-grant verification prototype (2026-12-16)

Added `core/ozmad/src/provider_grant.rs` as an unpublished-contract prototype.
It mints `pg1_` bearer tokens with AWS-LC randomness, stores only
domain-separated SHA-256 token hashes, binds them to provider-issued trusted
claims and exact operation/object pairs, caps expiry by request deadline and
configured lifetime, checks policy revision and revocation, and serializes
effect Pending admission with revocation in one owner. A checksummed atomic
JSON journal now persists grants and Pending/Completed effect receipts; Unix
single-writer locking rejects unsafe files and hard links. Tests cover reopen,
exact replay/conflict, revoke-after-admission completion, boot-epoch change,
checksum-valid receipt misbinding, corruption, writer exclusion, and post-rename
sync uncertainty. Focused tests pass 8/8; formatting and library Clippy with
warnings denied pass. The full `scripts/check.sh` also passes, including
workspace/SQLite tests, workspace and SQLite Clippy, release and musl builds,
and all feature-gated guest-helper builds.

This is not production authorization: expected claims must come from trusted
internal code, and authenticated controller allowlisting/issuance transport,
provider freshness integration, downstream pending-effect reconciliation,
trusted boot-epoch provisioning, deployment-owned path/power-loss
qualification, and production O1 composition remain open. The journal fails
closed on a changed caller-supplied boot epoch by revoking every outstanding
grant; its checksum does not protect against a malicious writer who can
rewrite both state and checksum. No A6 signing domain is used for the bearer
token.

**Per-request O1 receipt scope increment (2026-12-16):** Removed the fixed
scope captured by `O1EndpointReceiptHandler`. The wrapper now requires an
`O1ReceiptScope` from the already-authorized context for each request. The
development lifecycle context derives a length-prefixed namespace from trusted
membership identity, credential ID, and dispatch ID; request JSON cannot pick
it. The QEMU unresolved-receipt seed uses the same derivation. This removes
cross-context receipt collisions in the scaffold; the fixture identity is not
the missing production controller-to-peer mapping, and production owner-loop
installation remains open. Formatting and `git diff --check` pass; tests were
not run in this increment.

**Greenfield contract steering (2026-12-16):** The user confirmed that these
unpublished OzmaOS/controller contracts do not need compatibility with old
wire forms or SDK pins. Treat historical pins as evidence only and revise
candidate schemas directly when joined A4/O1 work requires it; no compatibility
adapter or fallback parsing is needed solely for those unpublished contracts.
Keep signing domains distinct and keep Ozmad resource lease records separate
from SDK dispatch lease identity until the joint field map defines their
relationship. For production O1, receipt scope must be derived from the
successfully authorized per-request context, and the listener must forward
requests to the existing runtime owner loop rather than hold a second mutable
effect handler.

**O1 local controller policy scaffold (2026-12-16):** Added
`controller_peer_policy.rs` and its candidate format in
[`controller-peer-policy.md`](controller-peer-policy.md). It maps an exact
kernel `(uid,gid)` pair to one stable controller ID and an explicit operation
set, rejects duplicate pairs/controller IDs and unknown fields, and loads only
a bounded root-owned non-writable file. It deliberately does not treat PID as
controller identity. This is not yet loaded by `main.rs` or wired to an O1
listener. The initial scaffold could not prove dispatch ownership; the schema
binding below closes that specific gap. Current lifecycle, generation,
artifact, and provider-grant resolution plus forwarding through the single
runtime owner remain open.

**Controller-bound dispatch records (2026-12-16):** Revised unpublished
`CapabilityDispatchRecord` to schema 3 and its private snapshot format to 3.
The trusted `CapabilityDispatchIntent` now carries `controller_id`; prepare
copies it into durable state and validates it as an identifier. The peer policy
has an `authorize_dispatch` operation that checks exact controller ownership
and dispatch ID against that record after enforcing the configured operation
allowlist. Receipt scopes now include the stable controller ID. This directly
replaces the earlier record shape; there is no persisted-format fallback.
Fixture constructors use an explicit synthetic `controller-test` ID. Production
policy loading/listener installation, current dispatch-state and generation
resolution, artifact binding, provider-grant verification, and single-owner
runtime integration remain open. Formatting and `git diff --check` pass.
Verification: `cargo check -p ozmad --features qemu-smoke`,
`cargo test -p ozmad capability_dispatch::tests` (15 passed),
`cargo test -p ozmad controller_peer_policy::tests` (2 passed),
`cargo test -p ozmad capability_control` (27 passed), and
`cargo test -p ozmad --features qemu-smoke p2_shared_fixture_runs_through_recovery_revoke_stop_and_cleanup`
(1 passed). The P2 fixture result is synthetic development evidence; it does
not prove production peer-policy loading, live dispatch resolution, provider
grants, owner-loop installation, or joined P2 acceptance.

The lifecycle handler now also checks the stored controller ID before every
non-capabilities operation. A mismatched controller is denied before replay,
observation, start, stop, or revoke; Prepare may create a record only when the
trusted prepare intent binds the same controller ID. The P2 lifecycle fixture
still passes through this guard.

**O1 transport forwarding loop (2026-12-16):** Added
`BrokerListener::run_capability_control_forwarded`. It accepts O1 connections,
captures kernel credentials, performs bounded framing, and submits requests to
the `CapabilityControlRequestSender`; it has no authorizer or effect handler.
The intended caller is a transport thread paired with polling of
`CapabilityControlRequestOwner` on the existing runtime owner thread. The
runtime listener does not yet start this socket or poll the queue, and
`RuntimeHandler` still needs an O1 operation surface over its internal admitted
workload service and backend. Formatting and compile/test evidence are
recorded: `cargo fmt --all -- --check`, `git diff --check`,
`cargo check -p ozmad --features qemu-smoke`, and
`cargo test -p ozmad broker_listener::tests` (10 passed). These verify the
transport code and listener invariants, not production O1 composition.

**Provider-grant Pending recovery API (2026-12-16):** Added a token-free
`pending_effects()` view and `complete_reconciled_effect()`. A downstream
reconciler can inspect durable unresolved effect IDs/targets/digests after
restart and persist a verified terminal result against the exact stored grant
hash and trusted claims, including when that grant was subsequently revoked.
It never treats Pending as permission to execute again. A focused reopen test
passes and proves a misbound claim is denied before completion. This is a
storage primitive only; no production downstream reconciler or O1 effect flow
calls it yet.

**Prepared workload state and O1 grant context (2026-12-16):** Added
`DesiredPhase::Prepared` to the local desired-state contract. A trusted
admission mutation can persist a committed reservation with Prepared state;
reconciliation only inspects and confirms no live owner, and never calls
backend apply. A subsequent Running mutation must reuse the exact reservation,
artifact, backend, and requirements; observed live/failed/lost owners block
the transition. Two focused tests prove no apply during prepare, one apply on
the Running transition, and fail-closed behavior with a live owner.

O1 request schema is now version 2 and carries the A4 version-1
`context.provider_grant` object: unique qualified provider selectors and
opaque bearer tokens. A provider must select its exact `{mesh,id}` entry;
selectors convey no authority. The envelope rejects malformed tokens,
duplicate provider identities, and unsupported grant versions. Debug output
redacts tokens and drop zeroizes them. Receipt input binds qualified provider
identities plus domain-separated SHA-256 token digests, so the durable receipt
journal does not persist bearer tokens. The control suite passes (28 tests); focused tests
cover redaction, receipt token omission, provider selection, duplicate
providers, and version rejection.
Verification also passes `cargo check -p ozmad --features qemu-smoke` and the
synthetic P2 lifecycle fixture (1 test). This prepares a backend-neutral
Prepare/Start seam but does not implement production O1 claims resolution,
grant verification, or owner-loop composition.

**Provider grant claim resolution API (2026-12-16):** Added
`ProviderGrantRegistry::resolve_claims` so an internal caller can resolve an
opaque token to provider-stored claims without accepting claim fields from the
request. Resolution checks provider audience, token hash, current policy
revision, expiry, revocation and journal health. Focused tests cover a valid
resolution and rejection for stale revision, expiry, wrong provider audience
and revoked grants. This is a verification primitive; O1 still needs to bind
the resolved claims to the trusted dispatch and execute the effect through the
single production runtime owner.

The focused audit found no raw grant-token persistence in the O1 receipt path:
receipts bind the token digest, and the provider-grant journal stores token
hashes. The remaining grant gap is at production composition: peer policy only
binds kernel credentials to controller identity/operation, and no production
O1 handler resolves trusted dispatch state or calls grant effect admission and
completion. The existing runtime listener has a same-thread polling seam, but
the effect handler must be integrated into `RuntimeHandler` and its current
admitted workload/backend owner. The development lifecycle handler cannot be
placed alongside it because that would introduce a second mutable owner.

Hosted Rust Core run `49701050240` on `ebc3757` is still exercising QEMU and
native Windows jobs. Its Core local-conformance job failed workspace Clippy
under Rust 1.100 on `filter_map(bool::then)` in provider recovery,
`collapsible_if` in Prepared admission, and an eight-argument lifecycle
authorization constructor. Those three diagnostics are corrected in the
current tree: Pending effects use filter/map, the Prepared condition is
collapsed, and lifecycle authorization receives a named trusted context
record. Local `cargo clippy -p ozmad --all-targets --features qemu-smoke --
-D warnings`, O1 control tests (28), and the synthetic P2 lifecycle test pass;
the pushed rerun is still needed for workspace and hosted verification.

### Controller A4/A6 and O1/P2 reconciliation (2026-12-16)

The greenfield A4 candidate is SDK `controller-migration/a44-contract` at
`89695df`. Review of its pending field map finds qualified `{mesh,id}`
principal/session references and provider grants on HTTP, RPC, and
effect-capable event contexts. Grants bind the provider audience, dispatch and
generation, principal/session, request or delivery, and operation/object; a
provider grant and controller route authorization are both required. SDK pins
`549db9b` and `cb78be1` remain historical evidence, including their differing
lease identity; the candidate has no compatibility requirement because this
contract is unpublished. This is a candidate review, not promotion or
production grant-verifier evidence.

**A4/A6 focused consumer follow-up:** OzmaOS now parses the candidate ABI 1.1
`context.provider_grant` envelope as a separate provider-effect credential:
version 1 only, 1–64 unique qualified provider selectors, and canonical
32-byte `pg1_` tokens. Selection returns only the provider-local token; it does
not authorize an effect. The parser is checked against the acceptance and
rejection cases copied from SDK `89695df`
(`capability-wire-v1.json` SHA-256
`b26726a82ccca94cb7d0c36e82f0030f11b277bbb41a25a98966371b7f9ce6bd`); the
local vector is `docs/test-vectors/a4-provider-grant-context-v1.json`.
Historical O1 `pg1_` context parsing is not reused: O1 lifecycle requests use
only `ozmad_control_authorization` / `ozc1_`, and domain-provider effects use
only `provider_grant` / `pg1_`. Dispatch-to-workload mapping already persists
the qualified principal, instance and session; per-resource SDK lease identity
and scope; workload ID; Ozma resource-lease ID; and fencing epoch. Worker
handshake v3 carries the full SDK lease vector independently from the OS
lease/fence. The new parser only selects an opaque provider token; it does not
resolve that token against those dispatch fields. The missing production join
is a trusted resolver that derives every `ProviderGrantClaims` field from
authenticated controller identity, durable dispatch/manifest/session/lease
state, policy revision, and provider time, then requires both route
authorization and `ProviderGrantRegistry::admit_effect` before an effect. No
provider effect is currently composed with the controller O1 endpoint.

**A4 provider-effect gate fixture (development only):**
`provider_effect_gate.rs` now composes a controller route-authorizer seam with
the provider-local registry. It validates the dispatch record against a
trusted manifest projection, then binds provider-held claims to the dispatch,
manifest revision, qualified principal/session, resolved generation, stable
request/delivery ID, deadline, and exact operation/object before durable
admission. Only a new `Admitted` receipt runs the effect callback; a completed
exact retry returns the stored result, while a `Pending` receipt is left for
explicit reconciliation. Focused tests show route denial, missing or wrong
provider selectors, misbound claims, stale revision, expiration, and revocation
all deny before the callback, and an exact retry commits once. `pg1_` tokens
enter only through the provider grant context; O1 lifecycle `ozc1_` authority
remains separate. This in-process fixture does not provide a production
manifest/claim resolver, controller authorizer, freshness source, issuance or
revocation endpoint, downstream reconciliation, or production effect adapter;
it does not establish joined P2.

**Owner-side provider invocation audit (2026-12-16):** the gate now has an
owner entry point that holds the authenticated worker-channel session fence,
resolves `CapabilityDispatchStore` state, requires the exact active generation
and a persisted Ready receipt, resolves a manifest projection by dispatch
digest, reads provider policy time, then checks controller route scope and
provider-local `pg1_` claims before calling the actual `LocalItemStore::put`
provider method. The owner API is compiled only for tests/QEMU smoke and is
not wired into an effect-serving protocol. Its integration fixture uses a real
persistent dispatch journal, worker launch/session registry, provider grant
journal, and OzmaFS store. It proves route denial and absent/revoked grants
leave the store unchanged; after separate test-only grant issuance and route
authorization, the put commits once and exact retry replays. It also denies
pre-readiness, generation mismatch, dispatch recovery, and a revoked worker
session before routing.

The callsite audit found that the existing `BrokerServices` mutations are
app-session provider operations: they receive `AppSessionContext`, use local
operation policy, and have no controller dispatch mapping or A4 grant context.
The O1 lifecycle API takes `ozc1_` controller-to-Ozmad authority and rejects
A4 context; that credential is not accepted for provider effects. No existing
production effect protocol provides an authenticated controller route plus
provider grant. Production still lacks the A4 request ingress, a trusted
controller-capability manifest catalog/resolver, controller route policy,
provider monotonic clock/current-policy revision and revocation source, and a
trusted `pg1_` issuer/bootstrap. These absent inputs are guarded by explicit
deny-all sources; the test manifest/time/issuer are fixtures only. No A6
signing domain is reused, and the existing signing-domain separation remains
unchanged.

Publisher evidence remains aligned to A6's domain boundaries. OzmaOS accepts
the shared portable-app publisher ML-DSA-65 vector, rejects its sibling OS
domain signatures, rejects exact challenge replay after durable replay-journal
reopen, and accepts the unchanged publisher signature once against a fresh
host challenge after reopen. SDK candidate `f8182c5` independently passes its
portable-app shared-vector and SDK-only cross-domain tests, including the
`controller-capability` domain; that domain uses its own `algorithm-id-v1`
framing and receives no portable-app publisher trust. These are separate
candidate tests, not joint promotion or a controller-capability codec in
OzmaOS.

The SDK A6 suite keeps six independent domains: component releases, device
updates, portable-app publishers, core generations, trial outcomes, and
controller capabilities. OzmaOS maps `ml-dsa-65-v1` and the suite byte
explicitly. OS-owned generation, trial-outcome, and portable-app publisher
signatures have six directed sibling-domain rejection checks. The new
controller-capability vector is accepted by the SDK domain verifier and
rejected under the three OS domain prefixes in OzmaOS. OzmaOS intentionally
does not implement the controller-capability trust domain. Cross-consumer
signed-byte interoperability for component-distribution and
device-update-contract remains open. Enrollment, membership, revocation,
status, and peer-wire formats remain outside this signing review. No publisher
trust is transferred to controller capabilities.

Ozmad's `ResourceLease`, fencing token, durable lease journal/coordinator, and
worker channel binding already provide reusable OS-side records. Commit
`25261ee` now carries the full SDK lease ID, scope kind, and qualified scope
through the v2 worker welcome/readiness exchange, alongside the separate OS
resource lease ID and fencing epoch. Dispatch readiness is persisted in
snapshot envelope v4, and a replacement generation must advance the epoch
within the live launch registry. Focused tests and preflight pass. Resource
lease records and fencing-token allocation are durable across reopen; the
live launch registry's active handles, worker sessions, and per-dispatch
generation/epoch anti-reuse guard are volatile across Supervisor restart.
Restart therefore fails closed without same-owner worker adoption. Durable
hot-swap reservation and transfer remain open.

**A4.4 hand-off candidate (2026-12-17).** Unix builds expose
`core/ozmad/src/capability_lease_handoff.rs`, a versioned, flock-protected,
single-writer durable barrier for `overlap: forbid`: persist
route-withdrawal intent, record withdrawal, persist a newer OS fencing intent,
accept only an exact old resource-lease acknowledgement with effects drained,
then grant the named successor only at a strictly newer SDK lease epoch. The
SDK epoch is stored in `SdkServiceDispatchLease` and carried by the worker
launch binding and readiness echo; the dispatch envelope and record schemas
are bumped with no legacy reader. `ResourceLease.fencing_token` remains a
separate value. Reopen tests cut after each hand-off phase; reconciliation
cross-checks old and successor dispatch records plus the resource-lease
journal, including exact SDK lease IDs and epochs. This candidate state
machine is not yet composed with route withdrawal, `CapabilityWorkerControl`,
successor reservation, or the O1 effect path. Provider-side epoch enforcement
and production hand-off remain open.

Hosted run `49708538876` on `c520950` passed the joined 3B settings/fallback
slice, provisional 2K source-report linkage, module-loader QEMU exercise,
kernel-enabled image payload, QUIC-to-UKI report linkage, and the complete
signed-app StatusRead matrix. The native Windows host suite passed 225 tests
(5 ignored), the SCM lifecycle passed 6 cases, and the Dashboard Named Pipe
smoke passed. Its SCM report is from Windows Server 2025 Datacenter build
26100, SHA-256
`21b362979d7258789c2bd174d2e16ffb0f7a588392055c432dce97e735f9e6cd`; failure
is null and qualification is none. The sole failed workflow step was the
bidirectional independent QUIC peer exchange in QEMU: the kernel client
closed after queueing its datagram completion, racing the Go peer's read. A
completion handshake is being added and its final server confirmation uses
the reliable stream. The revised QUIC source has compiled Go peers and the C
kernel client against the run's pinned QUIC UAPI/helper. Hosted rerun is
pending. All 2K evidence remains provisional development evidence with
qualification none; 2C and joined production O1/P2 remain in progress.

Hosted run `49712332470` on `a2603d5` passed the Core/QEMU job, including the
corrected independent QUIC peer handshake, joined 3B and provisional 2K slices,
and the admitted app workload evidence. The complete signed-app StatusRead
matrix passed. The Windows host-boundary tests passed 225 cases (5 ignored),
but SCM lifecycle again timed out stopping the service at
`wait_before_restore_file_entry_read_grant`: it remained Running for 30 seconds
(PID 7204). The strict validator rejected the partial report because seven
later lifecycle cases were not reached. The report is from Windows Server
2025 Datacenter build 26100, SHA-256
`4736ad5571ec8eafec1b0da0700a424b61b31ed51ecd984fdd1dd36bb95030b5`; cleanup
passed, failure is non-null, and qualification is none. This is an intermittent
SCM stop-responsiveness failure on a later revision; keep 2C in progress.

Hosted run `49716217886` on `a37f5e1` passed Core local conformance and all Core
QEMU steps except the independent QUIC peer exchange. The 3B and provisional
2K slices, including module-loader, kernel-enabled image and QUIC-to-UKI
linkage, passed. The peer failure trace showed the server logged success and
closed while the client still awaited its final stream confirmation; the
kernel client reported `Transport endpoint is not connected`. I changed the
final exchange to use a newly opened bidi stream because the client's first
stream was already FIN-closed, and now hold both endpoints through reciprocal
FIN. Go and C peers compile against the pinned helper/UAPI; the exact candidate
kernel/initramfs pair passed local QEMU four times (one first run plus three
repeats). Hosted verification is pending. No QUIC or kernel qualification is
claimed.

The same run's native Windows host suite passed 225 tests (5 ignored), but
SCM lifecycle again timed out at `wait_before_restore_file_entry_read_grant`
with service Running after 30 seconds (PID 1652). Its Windows Server 2025
Datacenter build 26100 report SHA-256 is
`39a7cbfcef7d40edd67e70331c97670cd76ea96e9c43df2af55c560000b6a09c`; cleanup
passed, failure is non-null, qualification is none. The trace ends with idle
pipe-listener timeouts and no STOP/shutdown event for the final instance. PID
and elapsed-time diagnostic tracing was added in `8118ecd`; hosted capture is
pending. Keep 2C in progress.

Hosted run `49720762724` on `b7bd6ea` completed successfully across all jobs.
Core/QEMU passed the joined 3B settings/fallback appraisal; provisional 2K
source linkage, module loader, kernel-enabled image, QUIC-to-UKI linkage and
packaging; the bidirectional kernel/quic-go peer exchange; and admitted app
workload execution. The full signed-app StatusRead matrix passed. Native
Windows host-boundary passed 225 tests (5 ignored), SCM lifecycle passed all
six cases, and strict report validation passed on Windows Server 2025
Datacenter build 26100. SCM report SHA-256 is
`af6da102136aa3691446191745fcbd295741b9e943f8fbbe91b3a20939b02af2`, with
`failure=null`, `cleanup=passed`, and `qualification=none`. The intermittent
Stop timeout did not reproduce on this instrumented run. These are
host-specific development results; 2C's full provider/edition matrix remains
open and no qualification is claimed. The QUIC/2K artifacts remain provisional.

Hosted run `49734238928` on `1076c9806961f7304d72704782c76fbae83d31d7` then
passed all 17 workflow jobs: Core/QEMU, local conformance, the signed-app
StatusRead matrix and its aggregator, Windows and macOS SDK tests, and the
Windows SCM lifecycle. The retained SCM artifact report was independently
validated locally; it records 40 cases, 60 stages, `failure=null`,
`cleanup=passed`, `qualification=none`, and Windows Server 2025 Datacenter
build 26100. Report SHA-256 is
`ca0506d9db62aecf092854f77598fb370f2850d56f642ff37f65dfd5195319f0`. This is
fresh hosted development evidence for the current revision, not closure of
2C.5–2C.7 or the full provider/edition matrix; qualification remains none.

### A4/O1 trust and lease reconciliation (2026-12-16)

The SDK A4 candidate at `controller-migration/a44-contract` (`89695df`)
matches OzmaOS's qualified `{mesh,id}` principal/session references and the
qualified SDK lease scopes. Principal/session/instance lease scopes are checked
against their corresponding qualified references. O1's authenticated
controller/dispatch identity is separate from the optional end-user identity
that a worker request context may carry; anonymous or system dispatches need an
explicit representation rather than inventing an end-user principal. The
candidate's ABI 1.1 identity rules are greenfield; pins `549db9b` and
`cb78be1` remain evidence only, and no compatibility path is required.

The shared `provider_grant` JSON shape does not make its authority
interchangeable. A4's grant is issued by a domain provider to authorize a
capability's provider-backed effects, bound to route/method, principal/session,
capability generation, dispatch, request and policy. OzmaOS O1 now has its own
schema-v3 `context.ozmad_control_authorization` field and `ozc1_` token
namespace for controller-to-Ozmad lifecycle calls; A4 keeps
`context.provider_grant` and `pg1_`. The O1 fixture currently uses synthetic
authorization context; production issuer, audience, claim binding, freshness
and revocation verification are absent. This is an unpublished API change, so
O1 schema v2 is rejected with no compatibility path. Keep the profiles'
audiences and decisions separate; neither publisher trust nor an A4 effect
grant authorizes O1 lifecycle operations. Require both controller scope and
Ozmad's own control authorization for each O1 effect.

Dispatch-to-workload coverage for A4 is partial: `CapabilityDispatchRecord`
persists qualified principal, instance and session, a per-resource vector of
SDK lease identity/scope, Ozma workload/resource-lease identity and fencing
epoch. Worker handshake v3 delivers and readiness echoes the exact SDK lease
vector separately from the OS resource lease/fence. Ozmad's durable
resource-graph lease journal persists resource reservations and next fencing
epochs, and its coordinator fences and drains before release. The dispatch
journal now commits `LaunchIssued` with generation, resource lease ID and epoch
before minting a one-use handle; `StartIntent` must consume that exact tuple.
After restart an unresolved launch intent requires recovery/fencing and cannot
be retried. Handles and active worker sessions remain volatile, so this does
not provide same-owner adoption. A4's typed `register.leases` fields, exact
manifest-resource coverage, and the durable cross-journal hot-swap saga remain
open; joined P2 adoption remains open.

The smallest production O1 step remains a fail-closed owner-loop resolver:
authenticate kernel peer to controller, resolve the exact dispatch from
durable state, verify Ozmad control authorization from its configured
authority (separate from A4 provider-effect grants),
then scope receipts from that trusted result and forward work to the existing
single mutable runtime owner. The O1 listener/queue and owner-loop poll hook
exist as primitives, but `main` does not compose them, load the dispatch store
or controller policy, or supply trusted provider time/revision. No production
effect path should be enabled until these inputs and the joined controller
adapter lifecycle prove the dual authorization gate.

**P2 ownership and surface:** OzmaOS owns O1's trusted lifecycle owner,
resolver/issuer, process backend composition and authenticated local Ozmad
capability-control service; Kiro owns the controller-side `OzmadWorkloadBackend`
adapter and joined lifecycle fixture. The adapter should use
the versioned `CapabilityControlProtocol` over a peer-credential-checked local
Unix socket and let Ozmad's single owner perform start, restart, containment,
adoption and launch delivery. It should not call an internal Rust API or treat
the `qemu-smoke`-only `o1-p2-dev-endpoint` as a production service. That
endpoint remains a protocol fixture with a logical owner and no worker spawn;
wiring the real native workload owner behind the authenticated surface is the
OS-side O1 deliverable. The existing controller adapter can use the fixture
while proving transport/lifecycle behavior, but that result does not close
joined P2.

### A4 multi-resource worker lease identity binding (2026-12-16)

The dispatch record stores a bounded, nonempty `sdk_leases` vector with a
resource ID, SDK lease ID, scope kind and scope value for each resource.
Principal, session and instance scopes use qualified `{mesh,id}` references;
mesh-wide shared scopes use the SDK's mesh ID string. Validation rejects
duplicate resources, mismatched scope kinds/shapes, and identity scopes not
bound to the dispatch principal, session or instance. A mesh scope is syntax
checked here; trusted admission must establish that each holder belongs to its
`shareWithin` domain because this record does not carry that membership proof.
Dispatch-store envelope version is 6 and record schema version is 5; prior
versions are rejected. Ozma's resource lease ID/fencing epoch remain separate.
The authenticated worker launch binding carries the full vector, handshake
schema is version 5, and readiness must echo the exact vector along with the OS
resource lease/fence fields. Focused dispatch validation passes with both
qualified and mesh-wide scopes.

### A4 authenticated worker lease registration (2026-12-16)

The worker channel now has an additive `register_worker_leases` path. It asks a
typed trusted resolver using the authenticated dispatch, generation, stable
registration request ID, exact manifest digest, and complete SDK lease vector.
The resolver result must echo that binding. The path verifies the digest,
one-to-one equality between dispatch resources and the trusted manifest
projection, kind-specific delivery fields, and exclusive/shared epoch presence
before it sends the SDK ABI 1.1 `lifecycle/register` envelope. It binds the
response to the same request ID and holds the authenticated worker-session gate
through the bounded exchange, so concurrent revocation cannot pass the
delivery.

Opaque `handle` values are held in a `Zeroizing<String>`, redact in `Debug`,
and the serialized registration frame is wiped after writing. Neither grants
nor registration frames enter dispatch, workload, or receipt journals. A
development resolver test sends two resources, confirms the SDK exclusive
lease epoch remains distinct from Ozma's workload fencing epoch, then retries
the identical request ID and verifies identical typed grant material. A stale
manifest digest is rejected before any grant frame is sent. The worker
handshake schema is version 5; older versions are rejected without fallback.

This is a resolver and channel seam, not production lease authority. No trusted
manifest/grant resolver is installed, so production `main` cannot deliver
leases. The resolver must source monotonic per-resource SDK epochs and return
exact grant material for identical request IDs; the OS workload epoch is never
used as an SDK epoch. Mesh shareWithin membership still belongs to trusted
admission. No per-kind effect adapter enforces epochs on resource writes, and
no recoverable cross-dispatch hot-swap saga or same-owner restart adoption is
implemented. The shared P2 fixture remains a development lifecycle vector;
joined controller P2 is open.

### Durable capability launch issuance intent (2026-12-16)

Before `CapabilityLaunchRegistry` mints a worker handle, the dispatch journal
now records `LaunchIssued` with the exact generation, OS resource lease ID and
fencing epoch. `StartIntent` can only consume that tuple. A crash after this
record commits but before the handle is minted leaves the dispatch held for
recovery/fencing; after reopen, no start retry or stale observation is
accepted. Focused dispatch and lifecycle coverage includes a crash/reopen cut,
wrong generation rejection, and the required fence path. The 67 O1/capability
selectors, QEMU P2 selectors, Clippy with warnings denied, and
`scripts/preflight.sh` pass on the integrated branch. This closes generation
anti-reuse persistence before handle delivery; it does not restore volatile
handles or active worker sessions, implement same-owner worker adoption, or
transfer leases atomically across journals. A4 kind-specific lease grants and
exact manifest resource coverage also remain open.

### QEMU P2 replay correction (2026-12-16)

An actual cgroup-v2 QEMU guest run found that the readiness lost-reply retry
used placeholder evidence rather than the exact worker-authenticated evidence.
The receive path now returns the validated readiness record to the fixture,
which replays that exact record after journal reopen. The corrected guest run
passed with one live owner, one committed start effect, authenticated
readiness, revoke/fence, late-readiness denial and cleanup. The development
report is retained at
[`evidence/capability-p2-qemu-2026-12-16.json`](evidence/capability-p2-qemu-2026-12-16.json)
with its guest log. Report SHA-256:
`43bf0ad6cc0349d9fdb5c282f13cb97388713def829a9913252e0c6cc9c439f4`;
fixture SHA-256 remains
`545bde19801149c67da641cdcbe1d743b6b202d5fd2308f2228e8dc6e6c1dfbc`.
Qualification remains `none`; the run still uses synthetic authority and
does not establish production O1 or joined controller P2.

### Restart adoption implementation prerequisites (2026-12-16)

The current fail-closed recovery behavior must remain until all adoption proofs
exist. `NativeProcessBackend` holds direct-child ownership and authenticated
worker sessions in volatile memory; after Supervisor restart it cannot prove
that a PID still belongs to this dispatch and will not signal an unknown
process. The durable dispatch record can identify the expected workload,
generation, SDK leases, resource lease and fence, but those claims alone do
not establish continued process ownership.

An adoption implementation must compose: (1) backend evidence that identifies
the exact surviving worker and excludes another live owner; (2) current
resource-lease readmission tied to dispatch, workload, generation and fencing
epoch; (3) worker reconnect that reauthenticates the same launch binding
without persisting or reusing the one-shot launch secret; (4) a durable
adoption receipt that clears `recovery_required` only after those checks; and
(5) serialized owner transfer so old and new supervisors cannot both control
the worker. Existing restart and P2 recovery/revoke/cleanup selectors pass,
but exercise the safe fence path, not adoption. Until this chain exists,
Reconcile must not adopt or replace the worker; it may only hold or fence it.

### O1 trusted dispatch authorization composition (2026-12-16)

Added `capability_control_authority.rs` as the owner-loop authorization
composition seam. It requires three independent inputs for each request:
root-owned local peer policy, an exact validated dispatch snapshot resolved
from trusted state, and an Ozmad control-grant verifier selected by trusted
provider configuration. A4 `provider_grant` is not accepted. Recovery-required
dispatches deny lifecycle operations except explicit reconcile, and receipt
scope derives from authenticated controller/peer, dispatch, manifest and
configured authority without including bearer tokens or mutable lifecycle
revision. `CapabilityDispatchStore` now implements the resolver directly over
its owner-held durable snapshot; eight focused tests cover exact record and
lifecycle resolution, the dual/triple gate, recovery denial, dispatch and peer
mismatch. Cargo formatting, the focused selector and Clippy with warnings
denied pass.

`AuthorizedO1LifecycleHandler` now provides a typed bridge from this control
authorization result to a separately trusted lifecycle-context resolver and
effect handler. Before forwarding it checks controller, operation, request,
dispatch, manifest/template, qualified principal/instance/session, exact SDK
lease vector, OS workload/resource lease/fencing tuple, and any generation
already fixed by durable lifecycle state. A first Start requires a nonzero
generation from the trusted lifecycle resolver. Focused tests cover matching
context and reject session/manifest and empty or stale generation bindings;
`AuthorizedCapabilityControl` also supplies the authorized receipt scope.

This does not supply the concrete trusted-time/revision control-grant issuer
or verifier, concrete lifecycle-context resolver, production receipt-journal
installation, handler effect implementation, or `main` composition. The
resolver still needs to resolve membership, trusted Prepare intent and initial
generation from local authority state and be installed inside the owner loop
with stable trusted provider configuration.
`DenyAllO1ControlGrantVerifier` is available to keep incomplete assemblies
fail-closed. O1 and joined P2 remain open.

### A4 ABI 1.1 lease delivery validation (2026-12-16)

`register_worker_leases` now resolves and validates an exact delivery against
the authenticated launch binding, then sends the SDK candidate's bounded
ABI 1.1 `lifecycle/register` frame over the live worker session. The lookup is
bound to dispatch, generation, stable request ID, manifest digest and the full
SDK lease vector; the resolver result must echo those fields and cover each
resource exactly once. The worker response must match protocol and request ID.
The live session gate is held through resolution, write and reply; raw grant
bytes are zeroized after transmission, opaque handles use zeroized storage and
redacted debug output, and grants are not persisted. All eight lease kinds and
exclusive/shared epoch shape are validated. Six validator/resolver tests and
two authenticated-channel tests pass; the full Ozmad library suite passes
716/716, and warnings-denied Clippy plus the QEMU feature check pass.

This path is still inside the test/QEMU-gated worker channel and is not
installed in the production listener. It is the worker delivery transport,
not a production grant resolver: the only resolver implementation is a test
fixture; no authenticated signed manifest/grant provider, monotonic SDK epoch
issuer or effect-side epoch enforcement is installed. Mesh `shareWithin`
membership still belongs to trusted admission, and hot-swap epoch transfer
remains open. These unpublished records use no legacy handshake or wire
compatibility path.

### A4.4 exclusive lease hot-swap handoff audit (2026-12-16)

The SDK ABI 1.1 `overlap: forbid` flow requires a transaction across old and
new worker generations: withdraw the old generation from routing, drain it,
fence and release its leases, grant the same manifest resources to the
successor at strictly newer epochs, then deliver `register`, health-check and
serve. A failed successor must return through a new generation and newer
epochs; restoring the old lease or epoch is unsafe.

Ozmad has safe per-lease primitives: `LocalLeaseCoordinator::begin_fence`
persists the required token, the matching dispatch journal records fence
intent and acknowledgement, the backend fences and drains, and
`confirm_fence` releases capacity only after the exact newer drained
acknowledgement. Dispatch launch issuance also persists generation, OS lease
ID and OS epoch before minting the one-use handle. These records protect one
dispatch's stop/revoke path; they do not form a transaction linking the old
and successor dispatches.

Do not claim A4.4 hot-swap support from those primitives. The dispatch record
does not yet persist the trusted manifest resource kind/use/overlap policy,
the OS journals do not bind an SDK lease epoch and grant to the same
resource-specific handoff, and the worker controller has no lease-free
successor hello/drain/route-withdrawal protocol. The synthetic
`exclusive_volume_model` is not a runtime handoff. The next implementation
needs durable handoff intent keyed by stable capability/instance and exact
resource-set digest, old/new dispatch and generations, old lease IDs/epochs,
then phases for route withdrawal, drain, fence intent/ack, release, successor
grant at newer epochs, register delivery, and serve. Every uncertain phase
must keep routes unavailable and both generations unable to write until
current lease authority is reconciled. Cross-journal recovery must query the
lease and dispatch journals and advance only from matching receipts; it
cannot infer success from a phase marker alone.

### O1 control grant journal foundation (2026-12-16)

`ozmad::o1_control_grants` now provides a root-owned, single-writer journal
for short-lived O1 controller-to-Ozmad grants. It persists only a
domain-separated hash of each opaque `ozc1_` token and binds the grant to the
trusted issuer/provider, kernel peer UID/GID, controller, operation/request,
dispatch and manifest, qualified principal/instance/session, SDK lease vector,
and Ozma workload/resource lease/fencing epoch. Expiry uses
`CLOCK_BOOTTIME` under the current kernel boot ID; reopening after a boot
change durably revokes outstanding grants. Revocation retries are journaled by
request ID; multiple IDs for one already-revoked token bind to its original
revocation revision without changing global policy state. A receipt must
reference its grant's exact revocation revision or recovery fails closed.

This is an authorization substrate only. The production opener is Linux-only
because it requires Linux `CLOCK_BOOTTIME` and `/proc` boot ID. O1 still needs
an unforgeable authenticated issuer context, exact issuance retry after a lost
response, authorized revocation, and expiry/receipt compaction so bounded
journals do not eventually fill. Verification must be serialized with the
effect and durable effect receipt, with current lifecycle state revalidated in
that same owner path. No authenticated issuance transport or production
owner-loop composition is installed, so the registry does not complete O1 or
joined P2. Focused grant tests and the serialized 720-test Ozmad library suite
pass; parallel full-suite execution can contend on unrelated writer-lock tests.

**Expiry compaction increment:** journal format v2 supports compacting expired
grants and boot-revoked grants that have no explicit revocation receipt into
bounded issue-key tombstones containing only controller, dispatch, operation
and request ID. Grants referenced by any retained explicit revocation receipt
remain intact so the receipt-to-grant binding continues to validate. The
registry compacts before issuing new grants and exposes the same operation to
its trusted owner. This drops an inactive grant's token hash and full
dispatch/lease claims while preserving permanent denial of the original issue
key; it does not make issuance retryable or discard request history. Tombstone
exhaustion fails closed. Revocation receipts are never pruned: doing so needs a
defined retry horizon and recovery contract, which O1 does not yet have. The
new journal format is greenfield v2; compatibility with unpublished v1
development snapshots is not required. Focused O1 tests cover expiry and
boot-revoked compaction, receipt retention, issue-key replay denial, and
reopen.

### Controller adapter restart-state candidate (2026-12-16)

Controller branch `codex/controller-o1-backend` commit `9244974e7` adds a
bounded, checksummed, atomic adapter-state journal for dispatch bindings and
successful applied revisions. Its owner-only directory and nonblocking
single-writer lock prevent concurrent adapter owners; corruption and a second
writer fail closed, persistence errors poison the live backend, and O1 tokens
and launch secrets are not stored. A local protocol-fixture test performs
Prepare and Start, reopens the adapter, restores the binding/revision, and
issues Reconcile. The controller workload package reports 33 passing tests,
warnings-denied Clippy, formatting, and diff checks.

This is a controller-side restart-state primitive, not joined P2 evidence: the
test does not call Ozmad's authenticated owner endpoint, Supervisor still
requires native PID/signal operations, and Ozmad same-owner worker adoption is
unsupported. The next joint step is to connect the adapter to authenticated
O1 issuance and Ozmad's single effectful owner/receipt path, then run the full
admit/start/readiness/interrupted-reply/restart/reconcile/revoke/stop/cleanup
fixture. Joined P2 remains open.

### O1 production transport owner-loop increment (2026-12-16)

`run_local_runtime_listener` now binds `/run/ozma/capability-control.sock` and
forwards framed O1 requests through a bounded queue of 16 into the same
serialized thread that owns broker-v1 runtime state. The transport captures
kernel PID/UID/GID and performs framing only; the runtime owner polls at most
one O1 request per loop iteration. This removes the need for a second mutable
workload/backend owner.

The installed authorizer and handler are explicitly deny-all. The socket is
available to verify framing, credential capture, bounded queuing, shutdown and
owner scheduling, but no O1 operation can pass authorization or cause an
effect. A4 `pg1_` credentials are not used. Because no authorized request
reaches the handler, the endpoint receipt journal is not opened by this
composition; before any O1 effect is enabled, the same owner path must install
root-owned controller policy, trusted dispatch resolution, the O1 grant
verifier/issuer, lifecycle context and effect handling, plus the durable
receipt wrapper and current lifecycle revalidation. The endpoint does not yet
accept provider grants as substitutes or claim production O1/P2 completion.
The end-to-end Unix-stream test submits schema-v3 O1 through the socket and
queue and receives the owner's deny response. The focused test passes, as do
the full serialized Ozmad library suite (723/723), warnings-denied Clippy and
preflight.

### Cross-process development O1 endpoint and P2 adapter slice (2026-12-16)

Added the `qemu-smoke`-only `o1-p2-dev-endpoint` binary. It listens on a
caller-selected Unix socket, captures kernel peer credentials, checks the
expected UID/GID plus a synthetic `ozc1_` grant/provider and exact dispatch,
then composes the existing lifecycle handler with the durable O1 receipt
journal. Production `/run/ozma/capability-control.sock` remains deny-all. The
development endpoint is a separate fixture authority, not a production
authorization path.

The opt-in controller adapter run passed Prepare loss/replay across controller
backend reopen, Start/Observe, Reconcile, signed Revoke while the owner was
live, Cancel, Observe, Stop and final Observe across the real cross-process
socket. The final audit recorded nine executed receipts, one replay, one
dropped Prepare reply, one launch delivery, one committed start effect, one
fence and zero live owners at cleanup. Controller package tests,
warnings-denied Clippy, formatting and diff checks passed. This is local,
opt-in development evidence. The controller candidate retains
`/applications/data/projects/ozma-wt/controller-o1-backend/ozma-capability-workload/evidence/o1-p2-dev-endpoint-audit.json`
(latest audit SHA-256 `eef659dbbeebed91df897ca03b100618be610084128501bfd3d30eaa128fc3fc`).

The endpoint models a logical owner and does not spawn a worker. It binds the
synthetic `b*64` artifact digest without loading or verifying an artifact, so
artifact verification is reported `observed_only`; process containment and
worker readiness are unsupported. Same-owner adoption after endpoint restart
remains unsupported, and A4 provider-effect grants are outside the fixture.
This greenfield endpoint accepts only the canonical schema-v3 request shape;
it has no legacy wire reader. Joined P2 remains open and production endpoint
support is not established.

The re-based candidate at `9947fdc` on `1ab1b32` passed the controller
integration against the built endpoint (1/1, 0.45 s) and a forwarded-owner
QEMU P2 rerun. The latter used the native process worker and authenticated
readiness ACK retry; report SHA-256
`6f7d1e2109280cdd975c9b68adff844e652c5740b3ed590b8d31680c02744bc0`, guest
log SHA-256 `348412414048d9360a913dfa4eb5e33331e9d6328a986791c9edfd975a12a953`,
qualification `none`. The report/log are retained under
`docs/evidence/capability-p2-forwarded-owner-2026-12-16-r6/`. Ozmad
same-owner process restart adoption remains unsupported; reconciliation
reports unsupported and starts no replacement. The cross-process endpoint
itself still models only a logical owner; native readiness evidence comes
from the separate QEMU fixture. There is no backward compatibility target for
the unpublished contract.

### O1 native worker readiness acknowledgement retry (2026-12-16)

The native-process P2 QEMU fixture now sends authenticated readiness over the
worker socket and waits for a durable acknowledgement. The first acknowledgement
is intentionally dropped after Ozmad commits the readiness receipt; the same
child resends the exact readiness frame on its still-authenticated session.
Ozmad replays the receipt and acknowledges the retry. The fixture then verifies
the O1 observation reports readiness and the actual cgrouped child remains the
single running owner. This exercises the worker reply-loss path, in addition to
the separately journaled O1 Start reply loss.

The focused selector
`cargo test -p ozmad --features qemu-smoke p2_shared_fixture_runs_with_native_process_and_authenticated_worker_channel -- --nocapture`
passed. Full provisional-kernel QEMU P2 run used
`OZMA_QEMU_BOOT_SECONDS=90 scripts/qemu-cgroup-v2-smoke.sh --p2 /tmp/ozmaos-3b-explicit-algorithm-policy-20261215/inputs/provisional-vmlinuz /tmp/ozmaos-p2-o1-worker-ack-20261216-r2`.
Report `/tmp/ozmaos-p2-o1-worker-ack-20261216-r2/boot-report.json` SHA-256
`82e1fda0b11ccd6371ff094d7a020859bb450bf54dfe2562e8e93aaf47f0704a`; guest
log SHA-256 `a41ad5d7cb69ca50ad4fc6dc29aaf6d64123a43cc62cf26f0768eedf350730fe`.
Report validation passed with `qualification=none`. Actual Ozmad process restart
adoption remains unsupported; the run confirms reconciliation reports this
without replacement, then exercises signed revoke, fence/drain and cleanup.

### O1 development owner authorization ordering (2026-12-16)

The serialized owner authorization path now has a focused development
composition check that runs the real `TrustedCapabilityControlAuthorizer`
before `O1EndpointReceiptHandler` and the effect handler. Its negative matrix
covers unbound kernel peer, unknown dispatch, wrong provider selector, forged
O1 token, and recovery-held Start. Every case is denied with zero receipt
records and zero effect calls; the matching authorized request creates one
receipt and invokes one effect. This protects the authorization-before-receipt
ordering used by the owner loop.

This is an in-process development check, not an installed authorized endpoint.
Production `main` continues to compose deny-all O1 authorization and effects.
No trusted production issuer/bootstrap, time/revision/revocation source,
concrete lifecycle context resolver, artifact verification, worker adoption,
or joined P2 production lifecycle is established. Qualification remains
`none`.

### O1 serialized authorized owner-loop development fixture (2026-12-16)

The forwarded O1 listener now has a socket/queue development fixture using
`run_with_forwarded_capability_control`. It runs `TrustedCapabilityControlAuthorizer`
on the serialized runtime owner with a test peer policy, a `CapabilityDispatchStore`
containing the exact prepared dispatch, and a fixture grant verifier. The
authorized context flows through `O1EndpointReceiptHandler` before the effect
handler. A wrong peer is rejected by the same policy; unknown dispatch and
wrong grant requests sent through the Unix socket are denied without receipt
records or effect calls. A valid authenticated request creates one durable
receipt and one effect call on the owner thread.

This fixture uses an in-memory test grant verifier and test peer policy; it
does not install those into production `main`, which remains deny-all. It does
not establish production grant issuance/bootstrap, trusted time/revision or
revocation state, concrete lifecycle/effect authority, worker creation,
restart adoption, or joined P2. Qualification remains `none`.

### Undeployed runtime crypto policy (2026-12-16)

OzmaOS has not been deployed, so new runtime paths have no legacy
compatibility requirement. Select the accepted algorithm explicitly and fail
closed when it is absent or unsupported; retain older pins, vectors, and
reports as historical evidence only. The optional generation-intent startup
hook accepts only an explicitly selected ML-DSA-65 profile, and the 3A
development bootcount runner requires an explicit profile. Its Ed25519 option
is retained only to reproduce the historical development vector. Neither
change wires a production boot authority or closes PQC qualification; see
[`pqc-alignment.md`](pqc-alignment.md) and the `signed-update-metadata` ledger.

### Core-generation and A/B update crypto policy (2026-12-16)

Because OzmaOS is undeployed, the Core-generation and A/B update runtime now
accepts ML-DSA-65 only. Legacy Ed25519 v1 generation descriptors and trial
outcomes are rejected by policy loading, journal verification, and slot staging;
historical vectors and hosted reports remain evidence only. Focused evidence
covers policy, journal reopen, distinct generation/outcome keys, legacy
rejection, and ML-DSA staging. The QEMU selector and joined 3B paths select
only ML-DSA-65. Production provisioning/rotation, rollback floors, durable boot
metadata publication, platform selection/appraisal, and qualification remain
open; see [`pqc-alignment.md`](pqc-alignment.md).

### Signed Core-generation rollback index (2026-12-17)

The unpublished ML-DSA Core-generation envelope now requires a nonzero
`rollback_index`, included in the canonical generation signature. The
development selector requires a platform floor read and checks the signed
active, trial, and recovery candidates, rejecting below-floor entries and
same-index identity substitutions. A missing floor fails before writing the
loader default or one-shot trial variable. The retained Core-generation A6
vector is unchanged and exercised as historical evidence for the prior
unsigned-index statement; descriptors without `rollback_index` are rejected.

The selector's floor read and ESP/efivar write are not one atomic platform
transaction. No qualified TPM/NVRAM authority adapter is available or wired;
production selection, atomic metadata publication, and anti-rollback remain
open. This is API/test evidence only, not boot qualification. See
[`pqc-alignment.md`](pqc-alignment.md) and the `signed-update-metadata` ledger.

### Dual-slot TPM NV boot-authority state machine (model only)

Candidate `codex/tpm-nv-boot-authority` adds a host-testable transport contract
and state machine for the direct predeployment design: one TPM NV counter
selects one of two slots containing the complete active/trial/recovery set and
rollback floor. Writers stage and read back the inactive slot before
incrementing the counter; the increment is the commit point, and lost replies
are resolved from counter and selected-record readback. Metadata commits and
floor advances use this same counter sequence. Crash-cut tests exercise the
before/after increment states, torn staging, stale staged transactions,
unavailable records, and rollback-floor validation.

This is protocol-model evidence only. There is no TPM transport, NV-index
provisioning or authorization policy, UEFI `OzmaBoot` reader, hardware-backed
write lock, or production caller. A real boot chain must select only the
counter-designated record, verify ML-DSA generation envelopes and every
selectable entry against the protected floor, and fail closed on TPM clear,
missing or malformed indices, or readback uncertainty. ESP loader files and
one-shot UEFI variables cannot remain a second selection authority. `swtpm`
can exercise transport behavior but cannot qualify hardware protection,
firmware integration, NV endurance, or physical power-loss recovery. Keep
production anti-rollback and boot qualification open.

### A6 portable-app greenfield runtime signer gate (2026-12-16)

The OzmaOS-owned portable-app runtime trust boundary now accepts only
`ml-dsa-65-v1` publisher keys and v3 envelopes from its root-owned catalog.
The Ed25519 trust variant and v1/v2 signing/verifying helpers are available
only to in-crate historical tests; they are not compiled into production
runtime binaries. The development signer exposes only `keygen-ml-dsa` and
`sign-ml-dsa`. The app-host QEMU scripts explicitly populate
`signer_algorithm=ml-dsa-65-v1` and produce v3 signatures.

This keeps the portable-app profile's `OZMAOS-PORTABLE-APP-MANIFEST\0v3\0`
prefix, `portable-app-manifest-v3` profile, suite byte 2 alias, and
`portable-app-<public-key-hash>` key ID separate from component release,
device update, core generation, trial outcome, and controller capability
trust. The OzmaOS vector is byte-identical to SDK A6's
`conformance/golden/portable-app-publisher-ml-dsa-65-v3.json` from candidate
commit `92d81b1`, SHA-256
`3d98fc78628fb58bd07d1eb769ceb0c184432b444f0ee2e73dc233ed39f39ca7`.
`cargo test -p ozma-crypto-suite --test portable_app_a6_vector` in the SDK
workspace passes 1/1, verifying it under `portable-app-publisher` trust.
The prefix/profile is the SDK candidate's registered `portable-app-publisher`
domain contract, not a distinct OS candidate profile; that SDK candidate is
not a promoted pin. Inventory found no OzmaOS-owned component-release signer, distribution
envelope parser, verifier, or runtime trust callsite; the component-release
helper is in the Rust controller SDK. The controller owns that domain and no
OzmaOS signed-byte interoperability claim applies until OS distribution
consumption exists.

Evidence on `codex/a6-portable-component-ml-dsa` based on `8e55174`:
portable-app unit tests 14/14, root catalog ML-DSA acceptance and Ed rejection
2/2, signer CLI 1/1, portable fake-broker integration 2/2, `cargo check -p
ozmad --lib --bin sign-portable-app`, shell syntax, formatting and diff checks
passed. A generated CLI envelope was v3 with `ml-dsa-65-v1` and a 3309-byte
signature. This is development/test evidence; production publisher
enrollment, key custody/rotation and anti-rollback remain open.

On merged `b042cc3`, the portable-app catalog QEMU smoke passed with a
provisional kernel and static BusyBox. It verified the ML-DSA-65 v3 catalog and
autostarted the app. Retained report SHA-256
`2f80eb3ab21be1c2b8acc55f9e35ade7c18c82b006fdf8e51df34e096d139d78` and guest
log SHA-256
`e7331b5e43351323eccf23013fcb38df9cf6eaa91d2adbefc75b120e2212ba75` are in
[`docs/evidence/portable-app-ml-dsa-catalog-2026-12-16`](evidence/portable-app-ml-dsa-catalog-2026-12-16).
Qualification remains `none`.

### Core-generation production boundary audit (2026-12-16)

The remaining Core-generation/A/B gap cannot be closed by extending the current
root-owned JSON policy or filesystem journal: both live in the same rollback
domain. Restoring an older policy/journal is indistinguishable from its
legitimate earlier state without an independently trusted monotonic authority.
No rotation-only code change in this layer would establish production key
custody or rollback resistance, so this increment records the required
platform boundary instead of adding a software-only claim.

The next implementation boundary must provide (1) a provisioned ML-DSA-65
trust-set source with explicit key IDs, authorized add/retire transitions and
an atomic active-set version; (2) a platform rollback-floor interface with
read and compare-and-advance operations, checked before accepting journal
state or selecting a generation; and (3) a boot-metadata transaction backend
that stages entries, commits the selection, and can inspect/reconcile an
uncertain commit after restart. A real boot path must then verify the selected
artifact and report health under the separate trial-outcome key before the
floor advances. The platform must state what protects each source from file,
disk-image, and power-loss rollback (for example, a qualified firmware/TPM
monotonic primitive); a root-owned file or QEMU variable is not that
primitive.

Acceptance evidence must exercise interrupted key add/retire, stale-floor
denial across journal and boot selection, uncertain boot-metadata commit and
reconciliation, and trial approval/rejection against the platform authority.
Host/QEMU model tests may validate adapter semantics but cannot pass the
hardware/firmware authority or physical durability gates. Runtime inputs are
ML-DSA-65 only because the OS is undeployed; historical Ed25519 evidence does
not create a compatibility requirement. See `signed-update-metadata` in the
work ledger.

### Native worker recovery identity foundation (2026-12-16)

NativeProcessBackend's unpublished journal is now format 2. It records the
boot ID, process start time, workload UID/GID, cgroup leaf, and optional
trusted dispatch/generation/fencing binding. A backend lifetime lock
serializes owners. Cgroup recovery can inspect an existing private leaf and
retain an exact identity-checked process by pidfd instead of killing it
immediately. It rechecks process start time and cgroup membership after
pidfd_open, and verifies the executable digest and workload credentials.
If identity proof fails or the cgroup cannot be inspected, populated or
unreadable cgroups stay untouched and the workload remains Lost. Recovery does
not call `cleanup_stale`; new launches remove only cgroups confirmed empty.

This is an observed/held recovery candidate only. The development O1 Start
path passes trusted dispatch ID, authorized generation and the current Ozmad
resource fencing epoch into NativeProcessBackend before launch. The candidate
remains recovery-required and cannot serve worker evidence or effects until
current trusted lease/fence state is re-resolved, the worker proves a fresh
reconnect credential distinct from its one-shot launch handle, and an
adoption receipt is committed. The launch registry does not supply that
reconnect protocol and production O1 owner composition is not installed.
Focused native process tests passed 22/22, cgroup-v2 tests passed 5/5, and
warnings-denied Clippy passed. The restart test uses a live Linux child and
pidfd with synthetic cgroup-v2 files; it does not claim kernel containment.
No actual process-restart adoption or joined P2 pass is claimed. No journal
compatibility path is required for this unpublished candidate.

### Native worker pre-exec recovery and shared-root ownership (2026-12-16)

The native cgroup launch now reports the child PID and places it in its
workload leaf while the pre-exec barrier remains closed. Before release,
Ozmad fsyncs a `Launching` journal record containing PID start time, boot ID,
assigned UID/GID, exact cgroup leaf, and the trusted dispatch, generation, and
fencing binding. If the process is released, the later `Running` record keeps
that same identity. A crash after release can therefore be inspected and held
as a recovery candidate; a failure before release closes the barrier and
requires confirmed child/cgroup cleanup. Ambiguous journal or cleanup outcomes
remain Lost and cannot start a replacement.

Owner exclusion now holds both the journal lock and a second lock keyed by the
delegated cgroup root's `(st_dev, st_ino)` identity. The root lock lives in a
private `/run/ozmaos/locks` directory, so different journal files and path
aliases for one cgroup root share the same owner exclusion.

Focused evidence: native-process tests 26/26, including durable pre-exec
identity before child side effect, injected pre-release persistence failure
with no child execution, recovery from a durable `Launching` identity, and
same-root lock exclusion across distinct journals; cgroup-v2 tests 5/5;
warnings-denied library Clippy passed. These tests use synthetic cgroup files
and do not qualify kernel containment, crash/power-loss durability, or
production O1 restart adoption. Fresh worker reconnect proof and a durable
adoption receipt are still required before the held candidate can serve work.

### Cross-process native O1 development endpoint (2026-12-16)

The native endpoint selector runs the controller adapter against an actual
spawned worker. It authenticates the worker socket, commits readiness through
the same in-memory/journal owner used by Start, and exercises interrupted
Prepare reply replay, Observe, Reconcile, Revoke, Stop and cleanup. This avoids
interpreting the endpoint's own journal reopen as a real process restart. Its
hard artifact check uses a private copy of the actual endpoint executable.
The explicit uncontained-development apply path is qemu-smoke gated,
default-deny, refuses explicit hard-containment requests, and leaves
ProcessTreeContainment Unsupported in reported capabilities.

The logical and native cross-process selectors pass. Native evidence records
one committed effect, one launch delivery, authenticated readiness, one
maximum live owner, one fence and no owner after cleanup. This does not prove
host containment: worker tree containment is unsupported, stop is best-effort,
and identity/provider authority is synthetic. Provider-effect grants,
production endpoint composition, and same-owner adoption after an actual
Ozmad restart remain open; joined P2 stays open.

The 2026-12-16 cross-process native O1 endpoint integration audit is retained at
[`docs/evidence/o1-native-endpoint-2026-12-16/endpoint-audit.json`](evidence/o1-native-endpoint-2026-12-16/endpoint-audit.json).
Controller candidate `18e8139c7` exercised the adapter against the built native
development endpoint. Audit SHA-256 is
`f1937e61dbc7c7d44892605127c34ffad85a1fe685a62691a875b6a872f64383`; endpoint
artifact SHA-256 is
`6e1bd3808e61f6c1dc118115151acb179d6ce9548a4a89b57a0affad63f6172d`. It records
nine executed receipts, one replay, one dropped Prepare reply, one committed
Start, one launch delivery, authenticated readiness, at most one live owner,
one fence and zero owners after cleanup. The endpoint remains uncontained
development evidence with synthetic authority. Production issuer/policy,
authenticated readiness resolver, process containment and actual Ozmad restart
adoption remain open; joined P2 requires fresh reconnect proof and a durable
adoption receipt across an actual Ozmad restart. The unpublished wire and journal
contracts may evolve without legacy compatibility; SDK pins `549db9b` and
`cb78be1` remain historical evidence only.

### A4.4 field-map review against the SDK candidate (2026-12-16)

Reviewed SDK worktree `/applications/data/projects/ozma-wt/sdk-a44` at
`89695df0d424e789a0c9102e47dbb2f21b52afb0` (`controller-migration/a44-contract`),
including its ABI 1.1 identity schema and pending joint-review grant prose.
The greenfield contract is internally coherent for the cross-boundary fields:
qualified `{mesh,id}` principal/session values, versioned `context.provider_grant`
with unique provider selectors and opaque `pg1_` tokens, independent controller
route authorization and provider effect authorization, stable event delivery
identity, canonical operation/object binding, and provider-side durable effect
receipts keyed by target generation and stable `effect_id`. OzmaOS's existing
`QualifiedRef`, provider grant context parser, token-hash journal, manifest and
route admission seam, and durable effect admission records cover useful local
pieces. This review accepts no SDK pin movement and requires no legacy fallback.

The cross-tree field map is not yet end-to-end. OzmaOS does not install the
candidate HTTP/RPC/event context decoder into production effect ingress, nor an
authenticated controller-to-provider issuer/allowlist, trusted provider policy
freshness/revision source, or serialized policy revocation path. `CapabilityDispatchRecord`
keeps principal/session as qualified references but does not yet preserve the
SDK principal `kind` everywhere. The authenticated `on_behalf_of` identity and
request/generation binding, core event `request_id == delivery_id` validation,
and SDK canonical `effect_id` continuity need explicit mapping tests at the
consumer boundary. Pending effects are durably retained but downstream
idempotency/reconciliation is not implemented. Therefore the candidate review
is positive on the proposed wire semantics and incomplete on the OzmaOS
consumer proof; provider effects remain fail-closed in production. The separate
O1 `ozc1_` control authority and A6 signing domains remain independent.

### A6 controller-capability vector manifest reconstruction (2026-12-16)

The OzmaOS controller-capability fixture test now rebuilds the vector's
canonical manifest bytes from its JSON object and compares them with both the
fixture's UTF-8 and hex encodings before checking the signed message digest and
ML-DSA signature. The manifest uses strings, integers, arrays and objects; this
is a concrete-vector check against the SDK candidate fixture, not a general
RFC 8785 implementation or an OzmaOS controller-capability trust path. The
test retains explicit rejection under the portable-app publisher,
core-generation and trial-outcome domain prefixes. No SDK pin or trust policy
changes.

### Restart adoption proof and receipt foundation (2026-12-16)

**Pre-deployment contract steering:** this O1/controller integration has not
been deployed. Backward compatibility with earlier development schemas,
journal formats, or wire drafts is not a requirement or gate. Prefer one
coherent versioned contract and migrate development fixtures/journals as
needed; keep the SDK revisions `549db9b` and `cb78be1` as historical evidence
pins only. This does not relax identity, authorization, fencing, replay, or
separate-signing-domain requirements.

Native launch now issues a distinct reconnect handle alongside the one-shot
launch handle and journals only its digest with the pre-exec identity. The
worker-channel seam can authenticate a reconnect attempt against a trusted
full launch binding, that digest, host peer policy and `SO_PEERCRED`. After
those checks, NativeProcessBackend can commit an idempotent, binding-scoped
adoption receipt against the exact pidfd-held PID. Receipt serialization is
validated on journal open. A receipt alone leaves the process held and Lost.

Focused tests pass for separate credential issuance, wrong token/binding/peer
rejection, durable receipt tampering, exact receipt replay after journal
reopen, and unchanged held-process behavior. This is only proof and durable
receipt groundwork. Worker reconnect/retry after listener restart, restoration
of a live authenticated session, active backend ownership and stop semantics
for an adopted PID, and current resource-lease readmission are not composed.
No actual Ozmad restart adoption or joined P2 pass is claimed.

### 2C.6 failed SQLite sidecar acquisition rollback candidate (2026-12-16)

Commit `000e46f` changes the Windows SQLite lease acquisition rollback to mark
for deletion only WAL/SHM files created by that acquisition, using the retained
open handle with delete access. It never removes a sidecar by pathname. The
failure-after-WAL-before-SHM regression passes 1/1 under Wine, and the Windows
GNU test harness compiles. The prior preservation regression for a populated,
pre-existing WAL remains in place, but Wine now denies in its earlier database
path snapshot step before reaching that injected branch. Hosted native Windows
validation is running in workflow `49800461322`; this candidate does not close
the SQLite sidecar or full 2C gate. Qualification remains `none`.

The native result for `000e46f` is now available from Windows host-boundary
job `153431992276` in workflow `49800461322`: the new
`sqlite_failed_sidecar_acquisition_removes_only_sidecars_it_created` selector
passed natively, but the standard-user suite failed 94 tests (132 passed, 5
ignored) in 22.99 seconds. The existing WAL-preservation selector and unrelated
SQLite/workload tests failed with `PrivateSettingsBackendError::Denied` during
path snapshot/setup, before the changed rollback routine; launch-boundary
checks also reported access denial at `C:\` and `C:\Program Files`. No SCM
report was produced. This is a broad host-suite failure with cause unresolved,
not a clean native suite and not evidence of a regression in the new cleanup
path. Current-main workflow `49801116990` is the clean rerun; keep 2C open.

### Default-feature O1 proof test build repair (2026-12-17)

Commit `4b4a8e8` exposes the reconnect proof/receipt test seam under `cfg(test)`
while leaving the reconnect operation exercised only by the `qemu-smoke` selector.
This fixes the default library-test compile failure. On main `1fe0e88`,
`cargo test -p ozmad --lib -- --test-threads=1` passed all 748 tests. The serial
run avoids temporary-file exhaustion observed during concurrent runs; the test
suite itself retains the normal short, sticky `/tmp` ancestry required by its
Unix socket and trusted-path checks. Focused `qemu-smoke` reconnect proof and
receipt selectors also passed. These remain unit/selector evidence and do not
establish actual restart adoption or joined P2.

### QEMU-feature O1 reconnect adoption increment (2026-12-17)

Commit `514fdbc` adds a QEMU-feature reconnect owner joining the pidfd-held
native recovery candidate, durable dispatch record, current signed membership,
resource-lease readmission, adoption receipt, backend ownership, and fresh
worker session. Handshake schema 6 is greenfield; no unpublished v5 migration
or compatibility path is required. Launch and reconnect credentials stay
separate. The caller's hello-read window, owner work, and acceptance response
have separate budgets: the caller-selected frame timeout, 30 seconds for owner
work, and a fresh 2-second response timeout. Synchronous filesystem calls
cannot be interrupted; late results close the provisional session and require
an exact reconnect retry.

Focused host tests pass for exact candidate proof/readmission and expiry
denial, no-owner fail-closed behavior, launch handshake, and lost-acceptance
retry over a Unix socket pair. The retry preserves one adopted process and
the exact durable receipt while opening one new session. Formatting and
warnings-denied Clippy pass. This is QEMU-feature host-side evidence with a
synthetic recovery/cgroup fixture; it is not a booted guest or Supervisor
restart. Production still does not install a trusted reconnect owner, and
controller identity/authorization, provider-grant effect enforcement,
production receipt policy, Kiro's backend adapter, hot-swap transfer, and
joined P2 remain open. A4 dispatch-to-workload coverage is therefore still
partial.

### 1B settings continuity policy path validation (2026-12-17)

`load_settings_continuity_policy` now checks the full absolute path before
reading the authority-controlled opt-in. It rejects traversal, symlink
ancestors, and group/world-writable ancestors without sticky protection; the
immediate parent must remain owned by the configured authority and not
group/world writable. Sticky shared ancestors such as `/tmp` remain valid for
the local test fixtures. Focused policy tests pass 6/6, including new
intermediate-symlink and writable-ancestor denials. This protects the local
decision to authorize receipt continuity; it does not establish production
host identity or storage qualification.

The current six-boot QEMU evidence remains development-only: one ext4 state
disk is reused across fresh Supervisors and brokers; same-instance replay
recovers the original receipt/value, while different-instance and disabled
continuity return `outcome_uncertain`. Current report:
`/tmp/ozmaos-run-497943-stop-evidence/ozmaos-3b-joined-settings-fallback-development-evidence/3b-joined-settings-report.json`,
SHA-256 `81e13adfd5d66a842ba61945a4fc2476d768a22513d458b1e963808a3854d598`;
it validates with the current 3B report validator. Power-loss durability,
production app/host authority, and qualified storage remain open.

### A4.4 joint field-map review follow-up (2026-12-17)

Reviewed the pending map in SDK candidate `controller-migration/a44-contract`
against the OzmaOS dispatch, provider-grant, and O1 records. Keep the historical
SDK pins `549db9b` and `cb78be1` as evidence only; they differ on lease
identity, so the selected draft representation must be recorded as the new
contract decision rather than inferred from either historical pin. For this
draft, session and principal references use qualified `{mesh,id}` references;
the current SDK lease-scope union uses a mesh ID string for mesh scope and the
instance ID for exclusive scope. These contracts are unpublished, so record
this as one direct contract without ABI negotiation or legacy identity
fallback.

The map's `{mesh,id}` session reference and `{kind,ref:{mesh,id}}` principal
reference preserve authority and identity boundaries. Its provider grant is a
separate `pg1_` selector/token context, and the proposed provider must intersect
it with controller route authorization before an effect. The prose still has
an older node-principal example `{kind,id}` in the Principals section, which
conflicts with the qualified shape; align that example before treating the SDK
candidate as an agreed field map. Keep `ozc1_` O1 lifecycle authority and all
A6 signing domains separate from provider grants.

OzmaOS dispatch coverage currently persists qualified principal/session,
dispatch and manifest revision, process instance, SDK lease scope/vector,
resource-lease identity, and fencing epoch. Worker lifecycle coverage has
durable dispatch/workload joins and a QEMU-feature reconnect/adoption fixture.
Open production joins are the authenticated request-context ingress and grant
issuer, provider identity allowlist and policy-freshness source, revocation
serialized with effect admission, principal-kind and `on_behalf_of`
preservation, event `request_id == delivery_id` validation, stable `effect_id`
and downstream reconciliation of `Pending` effects. The dispatch journal's
lease records do not yet establish worker lease delivery, provider-enforced
exclusive fencing for every write, or a recoverable hot-swap hand-off saga.
Joined P2 and production O1 remain open.

For the O1 ownership split, OzmaOS owns the trusted resolver, issuer, and
single-owner runtime composition. The controller owns its
`ozma-capability::WorkloadBackend` adapter. The adapter should call the
authenticated Ozmad CapabilityControl protocol over its local Unix socket;
the production socket must use `BrokerListener::run_capability_control_forwarded`
and feed the existing broker runtime's serialized owner queue. Do not call the
QEMU-only `o1-p2-dev-endpoint` as a production surface or create a second
mutable workload owner. The current production broker still installs deny-all
O1 authority, so this identifies the intended seam, not a completed or trusted
endpoint. Exact O1 issuance retries require a dedicated provisioned and
rotatable token-wrapping key; it exists only to recover the original bearer
token for the same issue request after a lost response or process restart. It
does not sign grants or authorize requests. Do not reuse node identity, A4
provider-grant, or A6 signing keys.

### O1 grant issuance retry: keyring primitive; production issuer open (2026-12-17)

O1 uses an O1-only wrapping key solely to recover the exact original bearer
token when the same issuance request is retried after a lost reply or process
restart. This is idempotent issuance behavior; request authorization and token
verification continue to use the domain-separated token hash. The key is not
a signing key, does not authorize a controller, and is not needed to validate
an already delivered token. Node identity, A4 provider grants, and all A6
signing domains remain separate.

`O1TokenKeyring` now has explicit root-owned provision/open/rotate operations;
runtime open never creates missing key material. It seals bearer tokens with
AES-256-GCM, random per-token nonces, and associated data bound to the issuer,
provider, exact issue claims/request, requested TTL, expiry, policy revision,
and key ID. The journal retains the token hash for verification and stores
only nonce+ciphertext for exact retry delivery. Exact request/body retries
return the same live, unrevoked token across reopen; changed bodies conflict.
Rotation selects a new active key while retaining old keys referenced by live
grants, then removes unreferenced keys after expiry/compaction. It does not
revoke grants. The v2-to-v3 journal transition is direct because this
contract has not been deployed; no legacy reader or migration path is needed.

Focused tests cover exact retry across reopen, changed-body conflict, tampered
ciphertext, expiry/revocation, rotation and retirement, and absence of the
plaintext token in serialized journal bytes. This increment supplies the
registry/keyring primitive; trusted production issuer configuration and
composition remain open.

### O1 authenticated grant-minting owner seam (2026-12-18)

Added a crate-private issuer path that takes kernel-authenticated peer
credentials, the root-owned controller peer policy, the single dispatch
resolver, and the O1 grant registry. It validates the request, resolves the
current dispatch, blocks new-effect grants while recovery is required, checks
the peer and dispatch binding, then mints the request-bound token. The
serialized membership wrapper revalidates the signed membership/revocation
state before calling the issuer. The O1 token remains separate from the A4
provider grant; provider-grant verification is still required at each effect
boundary.

`o1_control_grants::tests::authenticated_issue_binds_peer_policy_and_current_dispatch`
passed 1/1, including denial for a wrong peer and unknown dispatch. The missing
membership test also confirms issuance is denied before entering a deny-all
issuer. `scripts/preflight.sh` and `CI=true scripts/check.sh` passed on source
commit `5356b77` (817 workspace tests, 26 SQLite tests, Clippy, release/musl
builds, and build-only guest helpers).

This is the authenticated minting boundary, not a token-delivery endpoint. The
framed grant-issuance transport, production issuer provisioning, provider-grant
effect checks, lifecycle composition, backend adoption and joined P2 remain
open. No authority was synthesized and no hosted run or publication occurred.

### O1 retained-worker fresh-process adoption fixture (2026-12-17)

The qemu-smoke selector
`native_process::tests::supervisor_process_restart_adopts_retained_worker`
now exercises a retained worker across two fresh Supervisor helper processes.
The first helper opens and holds the identity-checked process candidate, then
is killed. The second reopens the same native, dispatch, and resource-lease
journals, verifies the recovery-required bindings, authenticates the worker's
separate reconnect handle, commits and replays one durable adoption receipt,
and establishes a session for the same PID. The first reply is deliberately
lost; the exact retry returns the same receipt, and the worker start marker
shows one launch. The focused test, formatting, diff checks, and
warnings-denied qemu-smoke Clippy pass.

This is a test/development process-boundary fixture with a pre-seeded live
worker journal, synthetic cgroup-v2 filesystem and synthetic authority. It
does not run `run_supervisor()`, boot QEMU, exercise the first-process launch
path, establish kernel containment, or complete joined P2. Production O1
issuer/owner composition, provider-grant effect authorization, Kiro's backend
adapter and lease hot-swap transfer remain open.

### Host active-workload admission cap (2026-12-17)

Candidate `fdcd888` adds a strict service-configured, host-owned
`max_active_workloads` limit (1–4096; library registries default to 64). Apps
cannot select this ceiling. Admission counts pending Starts and keeps a slot
occupied while a Stop is pending against a still-Running durable record. The
SCM fixture exercises full-cap `ResourceExhausted` with unchanged journal and
launch state, concurrent Starts with one admitted effect, a racing Stop that
does not free capacity before commit, and successful readmission after Stop.
Focused unit selectors verify pending Start/Stop accounting and reject
resubmission of an existing stopped workload ID.

Local evidence passed: `scripts/preflight.sh`, Windows GNU cargo test-target
compilation, the service-config bounds selector under Wine, both focused
workload-cap selectors under Wine, `cargo fmt --check`, `git diff --check`,
and validator Python compilation. One existing Wine launch lifecycle selector
failed during process setup with `Unavailable`; Wine launch execution is not
claimed. Native SCM hosted proof of the new cap fixture remains pending. Keep
2C `in_progress` and qualification `none`.

### Controller/OzmaOS joint A4, A6 and P2 review (2026-12-17)

Reviewed the SDK A44 draft at `controller-migration/a44-contract` (`89695df`),
the A6 shared-crates baseline `92d81b1` and later vector candidate `7d96569`,
and current OzmaOS dispatch, grant, lease, and workload records. Preserve the
SDK pins `549db9b` and `cb78be1` as historical evidence; they differ on lease
identity and neither pin is silently moved. Candidate contracts are undeployed,
so consumers should adopt one selected shape directly without old-frame
negotiation or legacy identity fallback.

The A44 normative direction is a qualified `{mesh,id}` session, a qualified
`{kind,ref:{mesh,id}}` principal, and a distinct `context.provider_grant`
selector carrying `pg1_` tokens. The provider must intersect that grant with
controller route authorization before an effect. Two conflicts keep this from
being an agreed consumer contract: SDK prose still shows a node principal as
`{kind,id}`, and the controller migration plan's A4 field map still describes
text principal/session identities and no provider grant. The SDK candidate
also leaves exclusive lease scope as an unqualified instance ID while OzmaOS
stores it as `QualifiedRef`; recommend making exclusive scope a qualified
instance reference in the direct candidate and vectors, alongside the already
qualified principal/session/mesh identities. Keep SDK lease ID, OzmaOS resource
lease ID, SDK lease epoch, and OzmaOS fencing epoch distinct. The candidate is
not jointly frozen until these conflicts and vectors are resolved.

OzmaOS `CapabilityDispatchRecord` currently drops SDK principal `kind` and
does not preserve the `on_behalf_of` request-to-capability/generation mapping.
Production A4 ingress, trusted provider issuer/allowlist, policy freshness and
revocation source, revocation serialized with effect admission, event
`request_id == delivery_id`, stable effect identity, and downstream recovery
for `Pending` effects remain open. Existing `pg1_` parsing, claim journal and
test/QEMU effect gate are development seams, not production ingress. Keep
provider-grant effects separate from O1 `ozc1_` lifecycle authorization and
from every A6 signing domain.

A6 evidence at the reviewed candidate preserves six separate domains:
component releases, device updates, portable-app publishers, core generations,
trial outcomes, and controller capabilities. The OzmaOS consumer vector at
`docs/test-vectors/controller-capability-ml-dsa-65-a6-v1.json` checks the
candidate bytes and cross-domain rejection without adding controller-capability
trust to OzmaOS. Do not reuse publisher trust. Production platform rollback
floor enforcement and atomic floor/boot-metadata publication remain open; the
A6 signature vector does not establish them. Enrollment, membership,
revocation, status, and peer-wire formats remain outside this signing review.

For O1 ownership, OzmaOS builds the trusted resolver/issuer and single-owner
runtime composition; Kiro builds the controller `OzmadWorkloadBackend` adapter
and joined P2 fixture. The adapter surface is the authenticated schema-v3
CapabilityControl protocol over the local peer-credential-checked Unix socket,
forwarded through `BrokerListener::run_capability_control_forwarded` into the
serialized broker owner queue. Do not expose the QEMU-only development endpoint
as production or create another workload owner. Existing resource lease and
fence records are reusable for per-lease stop/revoke: `ResourceLease`,
`FenceCommand`, and `FenceAcknowledgement` in
`core/ozmad/src/model/resource_graph_lease.rs` keep the OS fencing epoch and
require drained effects before releasing capacity. They do not implement SDK
exclusive-write epoch enforcement or an old/new dispatch hot-swap saga. A4.4
still needs worker lease delivery, provider enforcement of SDK epochs, and a
durable handoff/recovery record. Joined P2, production O1, A4 ingress, and A4.4
handoff remain open; keep ledger qualification `none`.


### Native Windows active-workload admission cap evidence (2026-12-17)

Hosted Windows Server 2025 SCM lifecycle on candidate `15513af` completed 41
cases and 61 stages. The native report records `failure=null`, cleanup passed,
and the active-admission capacity case passed: the trusted service cap rejected
a third Submit without mutation or launch, concurrent Start admitted one
winner, a racing Submit did not use a slot before Stop committed, and a later
replacement was admitted. Report SHA-256
`058d6762315510b3d1d35b73f6ff4a51ca76e2501f968ca6315bb121e0aa8d9e`.
The workflow's strict validator used stale revisions for the later Stop-capacity
case; it expected 4/5/6 while the report records 8/9/10. The validator and
synthetic fixture now match the current ordered lifecycle, all 88 unit tests
pass, and the retained report validates locally with that correction. A hosted
rerun is pending; keep 2C `in_progress` and qualification `none`.

### O1 lifecycle handler production build surface (2026-12-17)

The durable capability launch, worker-control, receipt and lifecycle-handler
modules are now available to ordinary Unix production builds instead of being
hidden behind `test`/`qemu-smoke` cfg gates. This exposes the existing
operation handler as a production composition surface; it does not install a
lifecycle effect path. Production loads root-owned O1 authorization inputs
when all are available and otherwise remains deny-all. Worker-channel peer checks, reconnect proof, and
native-process recovery-candidate inspection and trusted existing-lease
readmission proof are production-visible on Linux/macOS; native-process
ownership transfer, the
`CapabilityWorkerControl` adoption operation, and reconnect owner remain
QEMU-gated. Authenticated worker adoption across a real Supervisor restart is
still open. No
backward-compatible reader was added for these unpublished records.

### O1 production trust-input composition (2026-12-17)

`broker_runtime` now tries to load a strict root-owned O1 authority config at
`/etc/ozma/o1-runtime.json`. Its single undeployed shape contains `format: 1`,
qualified `issuer` and `authorization_provider` references, and the absolute
path to the root-owned controller peer policy. The runtime resolves dispatches
from `o1-dispatches.json`, verifies `ozc1_` grants using the root-owned
`o1-control-grants.json` and pre-provisioned O1-only
`o1-control-token-keys.json`, and journals terminal endpoint responses in
`o1-endpoint-receipts.json`. If any input is absent or invalid, the owner loop
uses deny-all authorization. There is no old-shape reader or fallback.

Even with trusted inputs loaded, the installed production endpoint has no
lifecycle effect handler: it records and denies the authorized operation until
trusted workload admission, ozmad backend launch/restart/adoption, and the
single-owner receipt/reconciliation path are composed. This work does not
provide grant issuance or a provider-grant effect gate. The `O1RuntimeConfig`
strict-shape selector passed locally. Kiro's joined controller adapter P2 is
still blocked on this no-effect backend composition and trusted membership and
admission context; no P2 closure or qualification is claimed.
### A4.4 SDK epoch binding follow-up (2026-12-17)

The current Unix candidate persists `SdkServiceDispatchLease.epoch` in
dispatch record schema 6 and dispatch journal envelope 7. Worker handshake
version 7 carries use and epoch inside the exact launch lease vector; readiness
must echo that vector unchanged. Exclusive leases require a nonzero epoch;
shared leases require an absent epoch. The epoch field itself is required in
serialized records, so omission is distinct from a shared lease's explicit
`null`. Lease delivery matches the trusted manifest's use and checks the
resolver's delivered epoch against the dispatch binding. The hand-off
recovery check now requires the old dispatch's exact SDK resource/lease/epoch,
then requires an exact successor dispatch and strictly newer SDK epoch before
it reports `SuccessorGranted`. These SDK epochs are distinct from
`ResourceLease.fencing_token`.

Focused dispatch, delivery, worker-channel, launch-registry, worker-control,
and hand-off selectors pass. The durable hand-off module is available only on
Unix, where its single-writer lock and private-file checks are implemented.
Actual route withdrawal, successor lease reservation/grant composition, and
provider effect-bound SDK epoch enforcement remain unwired and are still
required for end-to-end A4.4 closure. No production hand-off or joined P2
acceptance is claimed.

### O1 production owner and membership-source audit (2026-12-17)

No lifecycle effect handler was enabled after auditing main at `582f636`.
`main.rs` does not open `NodeIdentityStore`, `RootPinnedMeshRuntime`, a signed
membership credential, a revocation journal, a `DurableResourceGraphLeaseModel`
or `LocalLeaseCoordinator`. The seed path only creates a transient
`EnrollmentState` and logs that the node is unenrolled. The configured
`LocalAdmissionController` and `admission-v1.json` serve app workload quota;
they are not the membership-checked resource-lease admission used by
`CapabilityLifecycleHandler`.

`RootPinnedMeshRuntime::load` can verify a root-configured membership key,
credential, current revocation snapshot and rollback anchor against a
`NodeIdentityStore`, then move that trust into `MeshLocalAdmission`. Its config
and policy are explicitly opt-in development composition; main does not load
it and there is no production membership or revocation feed. Main has no
selected persistent node-identity record or mesh-runtime config/journal paths;
the current host has no `/etc/ozma` tree. No accepted signed membership
credential, revocation snapshot/anchor, or production policy source was
available to prove this input chain complete. The missing entry points are
`NodeIdentityStore::open_or_create`, `RootPinnedMeshRuntime::load`, and
`RootPinnedMeshRuntime::into_mesh_service`. Do not synthesize a credential or
treat the provisioning seed as membership.

The `ResourceObservationIngestor` is also not constructed by main. No current
`ResourceBudgetObservation` is committed to the `DurableResourceGraphLeaseModel`
that `LocalLeaseCoordinator` would use for O1 reservation/fencing. The ordinary
`load_runtime_admission` observations are stored in a different
`LocalAdmissionController` journal. There is no safe way to derive a resource
lease from that app quota record.

The broker already serializes O1 and broker requests on one owner thread and
`RuntimeHandler::with_workload_store` can borrow its existing workload store.
However, `run_local_runtime_listener` currently gives O1 a separate
`RuntimeO1Handler` with no effects. Its `o1-dispatches.json` resolver is not
the `CapabilityWorkerControl` dispatch owner, which main does not open. The
O1 receipt journal is connected only to the no-effect denial handler. Main
selects a `Box<dyn WorkloadBackend>` for the ordinary app route, but constructs
neither the `LocalLeaseBackend`/`LocalLeaseCoordinator` required by the
capability lifecycle handler nor a shared owner adapter over the runtime's
workload store. `CapabilityWorkerControl::open` uses its own dispatch store,
while `load_runtime_owner` opens `o1-dispatches.json`; they cannot both become
independent writers to one journal. The crate-private
`O1ControlGrantRegistry::issue_for_control_intent` has no authenticated
production issuer/resolver owner. Main also does not start the capability
worker listener. These are owner-composition gaps; opening duplicate
dispatch/workload stores or minting a trusted context from O1 request fields
would be unsafe.

The existing `CapabilityWorkerControl` and `CapabilityLifecycleHandler`
provide Prepare/Start/Observe/Stop/Revoke primitives; resource leases and
fence acknowledgements support fail-closed stop/revoke. The merged A4.4
candidate records SDK lease epochs and a durable handoff barrier, but route
withdrawal, successor reservation/grant, and effect-bound SDK epoch checks
remain absent. Worker reconnect ownership is still QEMU-gated. Keep O1 effects
and joined P2 deny-by-default until the accepted trust, capacity, and backend
inputs are composed into one lifecycle owner.

### O1 preprovisioned membership verifier startup seam (2026-12-17)

`ozmad` now attempts to load the root-owned
`/etc/ozma/mesh-runtime.json` only when a provisioning node ID is present. The
loader requires the existing root-owned
`/var/lib/ozma/node-identity-v1.key`; `NodeIdentityStore::open_existing` never
creates key material. The signed membership credential, pinned verifier keys,
and revocation snapshot are checked against the private durable revocation
journal and rollback anchor. The accepted `RootPinnedMeshRuntime` is retained
for the broker listener lifetime so its revocation journal remains open.
Missing input keeps authority absent; invalid input is logged and remains
unavailable. The provisioning seed supplies only the expected node label; it
does not establish mesh membership.

Focused tests passed:
`node_identity::tests::open_existing_never_creates_an_identity` and
`mesh_runtime_policy::tests::preprovisioned_loader_reuses_identity_and_fails_without_creating_one`
(each 1/1). `cargo check -j1 -p ozmad --bin ozmad`, formatting,
`scripts/preflight.sh`, and `CI=true scripts/check.sh` passed. The full check
covered workspace tests, 26 SQLite tests, Clippy, release/musl builds, and
feature-gated helper builds; helpers were build-only. This is local fixture
evidence. The inspected host has no accepted mesh config or
preprovisioned identity, and the configured public keys' provenance plus a
current revocation delivery feed remain unestablished. Main retains the
verifier but does not yet use it to produce `AuthorizedCapabilityLifecycle`,
ingest signed current capacity, or enable effects. Shared lease/admission,
backend start/restart/adoption, provider-grant enforcement, and joined P2
remain open.

Graphic Equalisation for the trust-loader decision: recipient outcome—O1/P2
requests remain unavailable without accepted membership inputs; host
contribution—a root-owned verifier and durable revocation/rollback state that
reuses only the preprovisioned node identity; alternative cost—O1/P2 stays
delayed until the operator supplies provenance-backed keys and live revocation
updates and the owner composes them with capacity and workload authority. There
is no key-generation fallback or synthetic trust path.

### O1 shared dispatch and serialized workload-owner scaffold (2026-12-17)

Production O1 authorization now opens `o1-dispatches.json` through the same
`CapabilityWorkerControl` instance used to resolve dispatch state. The forwarded
O1 callback runs on the serialized broker owner and can inspect the current
dispatch and borrow the existing runtime workload store. It rejects a dispatch
whose durable snapshot changed after authorization. This removes the second
dispatch-store writer and creates a single-owner seam for future lifecycle
composition.

The endpoint still delegates to `NoLifecycleEffects`: requests remain denied
and no workload state changes. The seam does not add a lifecycle adapter,
trusted workload context, shared lease/admission graph, backend adoption, or
worker listener. Although the root-pinned membership verifier now loads when
its preprovisioned inputs exist, it is not joined to O1 authorization/effects;
key provenance and live revocation updates remain open. Capacity clock and
freshness, authenticated grant issuer, provider-grant effect gate, SDK epoch
enforcement, and joined controller P2 also remain open. No authority or
credential was synthesized.

Focused selectors passed on the current `main` worktree:
`dispatch_resolver_uses_the_single_capability_worker_control_writer`,
`missing_o1_trust_input_fails_before_creating_dispatch_or_receipt_state`, and
`forwarded_o1_endpoint_uses_runtime_owner_and_deny_all_authority` (each 1/1).
`cargo check -j1 -p ozmad --bin ozmad`, `scripts/preflight.sh`, and
`CI=true scripts/check.sh` passed. The full check covered the workspace suite,
26 SQLite tests, Clippy, release and musl builds, and feature-gated helper
builds; helpers were build-only. These are local development checks, not joined
P2, production authority, or qualification evidence.

Graphic Equalisation for this owner decision: recipient outcome—O1 effects
remain unavailable and denied; host contribution—a single durable dispatch
owner with a current-snapshot check and access to the serialized workload
owner; alternative cost—O1 and joined P2 remain delayed until trusted membership,
capacity, backend and effect authorization are composed. Keep lifecycle effects
disabled while those inputs are absent.

### Interface intent host checkpoint: I4/T4 (2026-12-17)

The SDK interface-intent plan and draft specification at
`/applications/data/projects/ozmadev/ozma-sdk-coherence/docs/interface-intent-plan.md`
and `spec/prose/profiles/interface-intent.md` (`3b832d0`) introduce proposed
I4 and T4 consumer gates. Keep both open until their named inputs and consumer
evidence exist. I4 depends on SDK I2 and controller A2; T4 depends on SDK T3
and I4. This is a host-plan addition only: it does not qualify a renderer,
close A2/A3/A4/A5, or alter existing release and publication approvals.

The controller-A2 reference here means the interface-intent shared consumer
pilot named in the handoff. Do not treat controller migration A2 callback-graph
inventory or SDK delivery-DAG A2 portable-app crosswalk as that pilot. The
closest tracked controller UI work is UI-3/A3's shared trace, which remains
open with its model/adapters unimplemented in
`/applications/data/projects/ozma-wt/ozma-artifacts/docs/controller-capability-migration-plan.md`.
SDK I0/I1/T0 candidate evidence does not establish I2 or T3: the current SDK
plan has no I2 resolver, T3 round-trip, or consumer trace evidence. Keep the
I4/T4 dependencies blocked until the named consumer evidence is linked.

At I4, exercise topology, input, feedback, audience and mode changes through
the shared intent pilot. The host snapshot binds a host generation, audience,
mode, state revision, capabilities, applicable policy and preference
revisions, and resource limits; each topology entry carries its surface
identity, kind, trust, availability and any declared geometry. Do not imply
per-surface generations or capabilities unless a separately versioned record
provides them. Report snapshot changes and capability loss. Display
disconnect, topology/capability change, permission loss, revocation, remount or
generation change invalidates affected bindings immediately. Re-evaluate on
state, mode, authority, audience, device or profile changes. Stage successors
against a fresh snapshot, commit only while all bound generations still match,
and retire the old effect writer before enabling a successor. At dispatch,
recheck authority, guards and binding generation. Refuse stale confirmations;
discard stale deltas; cancel remapped gestures and require held inputs to be
released before rearming. Never transfer confirmation to a new target. Reflow,
reconnect and resnapshot must not dispatch or replay effects. Record the shared
pilot's instance, scoped entity, generation, before/after state, normalized
interaction, rule outcomes, owner receipt and effect count in both translation
directions. The evidence bundle records source and adapter revisions, command,
environment, fixture digest, expected and actual traces, residuals and rollback
path. Measure memory, latency and fallback on the 8 GB class host and identify
simulations. The A4.4 resource-lease handoff barrier is a separate authority
and does not prove a single UI binding writer.

At T4, qualify Linux AT-SPI, Windows UI Automation and macOS AX independently
on native hosts. For each platform, record exported accessibility semantics
and verify live source actions, capability loss/revocation and opaque regions
against the resolved interaction and its single effect owner. A screenshot,
role name or parse success is not action evidence. Leave untested platforms
unassessed and label simulated bridges. Keep accessibility and human
usability evidence distinct from machine trace checks. No login authority,
compositor, display-topology provider, device permission broker, accessibility
tree or native accessibility bridge is currently selected; desktop-session
remains unsupported and display/audio/input/accessibility remain unknown with
observed-only enforcement. This planning entry claims no implementation or
qualification; current O1 owner composition, trusted capability-loss
observation and joined P2 gaps above remain active.


### GE12 host lease and retained-memory checkpoint (2026-12-17)

OzmaOS owns durable host-lease renewal, OS fencing, and retained-memory
accounting. The SDK owns RL1 request and lifecycle fixtures. Ozagia B3 consumes
the host authority while retaining its separate task-claim receipt and
`claimEpoch`; keep that field distinct from the OzmaOS lease epoch and
`ResourceLease.fencing_token`. The handoff adds no SDK renewal or reclamation
authority. No live resource pressure was triggered.

On candidate commit `90e3844aecd2614b20b5a3db31e130457dbf7f28` (based on `befe7bc495dd1721772fb142bad62e364bc4fc97`, merge-base `0090e2753f8263328bec5d56d12c07ec67ab8c3`; source diff SHA-256 `c46800db1904796d4cdc21bb9ce56626ef922df22d86cd9288ec08c4848c0117`),
`resource_graph_lease::durable_tests::durable_renewal_survives_restart_and_keeps_fencing_domain_separate`
passed. It checks durable CAS renewal, exact retry after journal reopen, changed
and stale CAS rejection, stale lease-epoch authorization denial, unchanged OS
fencing token on renewal, and fencing after expiry across another reopen. The
resource-graph tests passed in the workspace suite, including the existing burst replay:
with an 18 GiB modeled budget after a 2 GiB reserve, a protected 2 GiB service
survives reopen while four 4 GiB burst leases are admitted and a fifth is
refused before lease creation. After a burst lease receives a newer fence and
drain acknowledgement, its reservation is released and the exact denied
request is admitted; protected-service authorization remains available.

`CI=true scripts/check.sh` also passed locally on this candidate: 807 workspace
tests, 26 SQLite tests, Clippy, release and musl builds, and feature-gated
helper builds. The script built QEMU helpers but did not boot QEMU. No hosted run was started; the candidate commit is local only.

The follow-up isolated checks passed on candidate commit
`043782c1d5b39cd856edc72b59dc130f4f7d6f88` (the same source tree was tested
immediately before commit): the durable renewal/fencing
replay, protected-service burst/reopen replay, and a new
`fenced_release_returns_reservation_without_claiming_memory_reclamation`
regression each passed (1/1). The added test patch SHA-256 is
`43bf06c71eb551c882e22121a7ccf777675c99799b6d22fa2b81fc4c7498258e`. The
SDK-owned RL1 fixture also passed with
`python3 -m unittest conformance.suites.core.test_resource_lease -v` (10
tests). The new host test verifies that fence plus drain returns the lease
reservation in the durable model; it deliberately does not claim that
retained shared memory was measured or reclaimed. After this regression was
added, `CI=true scripts/check.sh` passed again on the candidate tree, including
workspace tests, 26 SQLite tests, Clippy, release and musl builds, and all
feature-gated helper builds. QEMU helpers were build-only during that full
check. Subsequent isolated QEMU runs on candidate source tree
`f088772cc11d2ec382fb744d3ba592f88f7db3a7` passed both positive and negative
boots; detailed RTT results and artifact hashes are in the roadmap RTT record.
No hosted run was started.

That release is reservation accounting only. The graph has no host-measured
retained-byte source or reclamation receipt, so fence, drain, process restart,
and released capacity do not prove physical memory reclamation. Protected
service behavior is model/journal evidence, not a real backend restart or
kernel pressure test. Retained-allocation measurement/reclamation and actual
protected-service restart/recovery remain open. Keep admission pressure testing
in isolated replay and do not mark RL1, R3 or B3 complete from these results.

Graphic Equalisation for the replay: recipient outcome—protected-service lease
remains authorizable through reopen and burst admission; host contribution—
one-time reserve, durable reservation, lease-epoch CAS and fencing/drain; cost
of the alternative—one 4 GiB burst request waits for a prior reservation to be
fenced and drained, plus replay and recovery overhead. The model does not
measure host resource cost or physical reclamation. The SDK fixture's equal
reserve/no-reserve burst replay admits three of five clients in both cases and
defers 12 GiB of synthetic demand in each; it does not measure recipient
recovery benefit. Keep any future reclamation accounting bound to the exact
host epoch, lease and fence, and require a fresh capacity observation before
using reclaimed bytes for admission.

Focused replay was rerun on isolated OzmaOS worktree HEAD
`8a4dc23df811117c261a9c0333505a3453e7d127`: durable renewal/restart fencing,
fenced release without a reclamation claim, and protected-service reservation
recovery across journal reopen and burst admission each passed (1/1). The
SDK-owned `conformance.suites.core.test_resource_lease` RL1 fixture was rerun
at SDK checkout `c967938f1411538ad11dfec1be20250a7d81c1a2` and passed all 10
tests. This is supplemental current-checkout evidence and does not replace or
move the preserved SDK evidence pins `549db9b` and `cb78be1`, whose lease
identity difference remains material. These are model/fixture results; no
live pressure was triggered, and no physical memory reclamation or real
backend protected-service restart is established.

On 2026-12-17, the isolated `8a4dc23df811117c261a9c0333505a3453e7d127`
replay's complete `resource_graph_lease::durable_tests` module passed 7/7,
including renewal across restart with separate fencing domains, release after
fence and drain without claiming memory reclamation, and protected-service
reservation recovery through reopen and burst admission. This rerun remains
model evidence; no live pressure was triggered.

Current main worktree replay, based on HEAD `2333d55`, adds local tests for
fenced release without a reclamation claim and protected-service availability
through journal reopen and synthetic burst admission. The focused
`resource_graph_lease::durable_tests` selector passed 6/6. With an effective
18 GiB modeled budget after the reserve, four 4 GiB burst leases are admitted;
the fifth is refused before a lease record is created. The protected service
remains authorizable across reopen and after another lease is fenced and
drained so the denied request can be admitted. This is isolated model replay,
not live pressure or a backend recovery test. At commit `a107a51` the current
main model did not implement durable lease renewal or a separate lease epoch;
the follow-up below adds model-level renewal evidence. Host-measured
retained-memory accounting and reclamation remain open.

Graphic Equalisation at this checkpoint: recipient outcome—the protected
service keeps an authorized reservation through the modeled burst; host
contribution—the reserve and durable lease hold, with explicit fence and drain
before reuse; alternative cost—one 4 GiB client waits until a competing claim
is fenced and drained. Released reservation headroom is not measured
reclamation. No live pressure was triggered.

### GE12 durable lease renewal increment (2026-12-17)

The current main worktree ports the already-reviewed renewal model into the
local ResourceLease graph. `ResourceLeaseRenewalRequest` is an exact CAS over
lease ID, owner, host `lease_epoch`, OS `fencing_token`, and prior expiry. A
successful renewal extends expiry and increments only `lease_epoch`; it does
not change the OS fencing token. Operation authorization requires both the
current lease epoch and fencing token, so a stale pre-renewal epoch is denied.
Renewal receipts persist with the graph so an exact retry after reopen returns
the committed lease while changed and stale CAS requests fail. The graph
journal format is version 2; version 1 snapshots fail closed as corrupt and
are not silently rewritten.

The durable graph selector passed 7/7, including renewal/reopen/retry, stale
epoch denial, unchanged fencing token, expiry fencing after reopen, fenced
release without reclamation, and protected-service burst recovery. All `ozmad`
test targets compiled; `scripts/preflight.sh` and `CI=true scripts/check.sh`
passed on the same source worktree. This is local model evidence; no hosted run
was started for the change. SDK pins remain unchanged. Renewal is not yet
composed into the production O1 endpoint or Ozagia B3, and the journal still
has no persisted clock/boot epoch. Cross-supervisor monotonic continuity,
cross-boot recovery, host-measured retained-memory accounting, physical
reclamation, and real backend protected-service recovery remain open.

### GE12 reboot-domain and admission replay follow-up (2026-12-17)

The local changes based on `8d05f90388832c26e36315f3eafea1c56f364d00`,
committed as `c5bba791603bd33d6cdf99ef62dcb81cdf5552f1`, add a Linux boot ID to
the durable ResourceLease graph epoch and use
`CLOCK_BOOTTIME` for runtime lease time. Reopening within one boot preserves
active authority and fresh observations. A changed boot ID retains leases,
reservations, fencing tokens, lease epochs and observation sequence
high-water marks, while clearing old capacity observations and making old-boot
leases unable to authorize. No lease is silently released or auto-fenced.
Signed observation freshness carries verified age at receipt separately from
the new boot-relative receive time. The graph journal is now v3; pre-boot-epoch
v2 snapshots fail closed as corrupt. A call-site audit confirms
`open_on_kernel_boot` is called only by its two durable tests. Production
`main.rs::load_runtime_admission` opens `LocalAdmissionController` and does not
open or consume the ResourceLease graph. This boot-aware graph is therefore
not yet connected to the production O1 runtime and cannot be claimed as full
O1 recovery.

Evidence on the source tree committed as `c5bba79`: the durable graph replay passed
12/12, signed resource-observation tests passed 3/3, all `ozmad` test targets
compiled, and `scripts/preflight.sh` passed. After fixing one Clippy error
(removing a redundant clone of the now-`Copy` runtime clock),
`CI=true scripts/check.sh` passed the workspace tests, 26 SQLite tests,
Clippy, release and musl builds, and feature-gated helper builds. Helpers were
build-only. The modified source SHA-256 values are recorded in the
GE12 ledger row. No hosted run was started.

The isolated replay covers restart fencing and sequence retention, fresh
capacity re-observation before new admission, fifth-claim denial before lease
creation under the synthetic burst, and protected-service authorization
through journal reopen and a competing lease's fence/drain. Fenced release
returns model reservation capacity only; no measured byte-reclamation source
or receipt exists. The burst is not kernel pressure, and protected-service
recovery is not a real backend restart. No live pressure was triggered.
Recipient outcome remains protected-service model availability; contribution
is the reserve, durable hold, boot-scoped lease and explicit fencing/drain;
alternative cost is one 4 GiB request waiting for a competing reservation to
be fenced and drained. SDK owns RL1 fixtures, OzmaOS owns durable renewal,
fencing and host retained-memory accounting, and Ozagia B3 consumes this
authority with `taskClaim.claimEpoch` separate. SDK pins are unchanged.
Remaining gates include production O1 graph-open integration, measured
retained-byte accounting and reclamation, real protected-service restart,
SDK RL1 integration and Ozagia B3 integration. Do not trigger live pressure.

### Consolidated O1 / 2C hosted checkpoint (2026-12-17)

O1 candidate `bb94e76d5c9741b9c657db1d1e4a5ef651064f12`, run
`49975609313`, is now green. Its first Core local conformance attempt
(`154044162920`) stopped before checks when Ubuntu 26.04.1's unrelated
Microsoft apt feed returned HTTP 403. Rerunning only that failed job
(`154132150367`) on the same commit passed package setup and `scripts/check.sh`;
the final run conclusion is success with all 17 jobs green. Core/QEMU, native
SDK tests on Windows and macOS, Windows Named Pipe build, all nine signed-app
StatusRead cases and strict matrix validation passed. No source or workflow
change was required for recovery.

`CI=true scripts/check.sh` also passed locally on the same candidate. It
covered workspace tests, the Linux C/C++ ABI smoke, 26 SQLite tests, Clippy,
release and musl builds, and feature-gated helper builds. An initial local
invocation with an external `CARGO_TARGET_DIR` failed because the C ABI smoke
script uses checkout-relative `target/debug`; rerunning with the candidate's
normal path layout passed. Keep that invocation error separate from the hosted
apt-feed failure.

Earlier integration defects have hosted evidence at their named fixes: the
shared ledger path correction (`c93d7c8a982c559d5936eec251b0e97437232497`)
has passing follow-up `49965177625` on
`4aa3f6f94b1f49f8f13bd0ece04d666d7741a53c`; the QEMU admission fixture
correction (`d5c6030f73066eec5aa64531cb77ee4916578aba`) is covered by the
passing Core/QEMU job on `bb94e76`. 2C run `49968692472` at
`8ef3f9f62d9ecfea5deeab449cf44978468f1f1d` is also green after rerunning the
existing workflow: all 17 jobs passed, including macOS SDK job `154138084963`,
Core/QEMU, and native Windows recovery (229 passed / 5 ignored). The rerun SCM
report validates at 41 cases / 61 stages (`failure=null`, cleanup passed,
qualification none), SHA-256
`f961f2da97c0fa1d08cc13c6d8debb1632fba6c11c8dbcbbb825a87cbad2244b`; its
events artifact has 110 events and SHA-256
`524d69466ad4192db5a8a6f226b4bae4d50cab5f6c805efa566e59649c6832a8`. The
report's `workload_active_admission_capacity` case confirms the host cap,
non-mutating denial, and slot release only after committed stop. Keep 2C in
progress for broader edition, provider/concurrency/retention and power-loss
evidence. O1 production trust and
single-owner composition, backend restart adoption, and joined controller P2
remain open. Qualification remains `none`.

### O1 cross-journal capacity linkage (2026-12-17)

Ported the isolated `O1CapacityLinkJournal` candidate from source HEAD
`48460d8` into this worktree. The journal links an exact local admission hold
to the ResourceLease graph through durable intent, reservation, grant, fence,
drain, and release phases. It owns one link-journal writer and borrows the
existing admission controller and lease coordinator; no second capacity
controller or workload writer is opened. This checkpoint adds the journal and
validation/monotonic-time API seams only. It does not compose a production O1
endpoint, and lifecycle effects remain denied.

The 14 focused `o1_capacity_link` tests passed, covering retry identity,
cross-journal crash cuts, fencing and release preconditions, ambiguous writes,
request validation, corruption, competing writers, and link-file symlink and
hard-link rejection. `scripts/preflight.sh` passed. These are local model and
journal tests; reopen tests use one same-boot clock source and do not establish
process or power-loss recovery. A supervisor restart can change the runtime
monotonic clock epoch, so the journal must fail closed pending an explicit
clock/reconciliation owner. Fresh signed-capacity delivery, shared accounting
for app/system cgroup occupants, production membership and grant authority,
and backend-bound cleanup proof remain unresolved. The journal does not
establish capacity enforcement or O1 / P2 completion.

Follow-up: `begin_fence` now obtains time from the local admission journal's
checked monotonic clock instead of accepting a caller timestamp. The focused
capacity-link suite passes 15/15, including denial when that clock regresses
before and during a fence retry, exact command replay after restoring the
clock, and rejection of an earlier graph time. Fence retries also consult the
checked admission clock and confirm the exact graph command matches the
persisted intent. `scripts/preflight.sh` and `CI=true scripts/check.sh` both
passed on this worktree. The full check covered workspace tests, 26 SQLite
tests, Clippy, release/musl builds, and feature-gated helper builds; helpers
were build-only. This closes the caller-selected clock seam only; restart
epoch reconciliation remains unresolved, so restart recovery still fails
closed and no lifecycle effect is enabled.

Signed-observation clock alignment now verifies the signed Unix timestamp and
freshness against `SystemTime`, then projects the accepted observation age into
the paired process-monotonic epoch before committing it to the graph. This
fixes the prior Unix-vs-monotonic mismatch that made real signed observations
look future-dated to placement. The resource-observation suite passed 3/3 and
the joined same-graph observation/admission replay passed 1/1 with a realistic
Unix observation time and a 100 ms monotonic sample. Stale, future and
monotonic-underflow cases fail closed. This does not resolve durable graph
reopen across a changed monotonic epoch: prior observations can remain
future-dated and block new admission. No boot epoch, trusted clock recovery,
production O1 composition or live resource pressure was added. After this
change, `CI=true scripts/check.sh` passed on the same worktree: workspace
tests, 26 SQLite tests, Clippy, release/musl builds, and feature-gated helper
builds. The helpers were build-only.

### CI run-state reconciliation and local integrated checkpoint (2026-12-17)

Read back the exact hosted runs after the earlier job audit. O1 run
`49975609313` at `bb94e76d5c9741b9c657db1d1e4a5ef651064f12` is terminal
success with all 17 jobs successful, including the macOS SDK job
`154132224210`; the earlier package-feed HTTP 403 was recovered by rerunning
only Core local conformance job `154132150367`. 2C run `49968692472` at
`8ef3f9f62d9ecfea5deeab449cf44978468f1f1d` is also terminal success with all
17 jobs successful, including macOS job `154138084963`. An earlier canceled
macOS attempt is superseded by that successful job. These are runner/retry
events, not remaining test failures. The initial O1 QEMU fixture denial at
`4a741d6` remains a code failure; its correction at `d5c6030` and integrated
O1 QEMU rerun are recorded above.

On the current local main worktree based at `2333d55` (including uncommitted
O1 capacity-link and signed-observation clock changes plus the GE12 replay),
`scripts/preflight.sh` passed and `CI=true scripts/check.sh` passed. The full
check covered preflight, workspace and SQLite tests, Clippy, release and musl
builds, and feature-gated helper builds; helpers were build-only. This local
result does not create hosted evidence for `2333d55` or the worktree changes.
No workflow was active when inspected. The 2C and O1 qualifications remain
bounded to their recorded candidates; O1 production lifecycle trust,
restart-domain reconciliation, and joined controller P2 remain open.

### 2C/O1 local integrated checkpoint after CI reconciliation (2026-12-17)

The reviewed Windows capacity regression from 2C candidate
`8ef3f9f62d9ecfea5deeab449cf44978468f1f1d` was carried into the current local
main as commit `d900dd5ce7a954418f6adb8ece8e7a1fad91c898`; this is a focused
test carry-forward, not a branch merge. The test covers service reopen after
the host active-workload limit is reduced: a desired-Running record recovered
as Lost still consumes a slot, a denied Submit does not mutate journal/replay
state or launch work, and an authorized Stop releases the slot for a later
reservation. Windows GNU execution under Wine passed 1/1 with
`CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine`; SHA-256 of
`platform/windows-host/src/workload_process.rs` is
`14f0c5680a1506a15ec639b4a57533a9e74e300c022c4b63e848dc56af23eabc`.
Invoking the Windows binary without Cargo's Wine runner returned Exec format
error before test execution; that invocation issue was corrected by specifying
the runner. Wine emitted its environment warnings, but the selected test passed.

On the exact source tree including that test, `scripts/preflight.sh` and
`CI=true scripts/check.sh` passed: workspace tests, 26 SQLite tests, Clippy,
release and musl builds, and feature-gated helper builds. Helpers were
build-only. Hosted run `49968692472` remains native evidence for the separate
2C candidate at `8ef3f9f`; O1 run `49975609313` remains evidence for
`bb94e76`. Both are terminal green with 17 successful jobs. They do not form a
hosted result for this local combined tree, and no hosted run was started.
Earlier failures remain classified by their evidence: the Ubuntu package-feed
HTTP 403 was a runner/setup failure recovered by retrying the failed O1 job;
the QEMU denied-admission fixture was a code failure corrected at `d5c6030`;
the shared-ledger/path defect was fixed at `c93d7c8` and its follow-up passed.

The remaining 2C gates are broader editions, provider/concurrency/retention
coverage, physical power-loss evidence, and qualification. O1 still needs
production trust and single-owner composition, backend restart adoption, and
joined controller P2. The local combined candidate is not published or merged;
the SDK worker retains lease-contract ownership and SDK pins remain fixed.

The same local source closure then passed the positive and negative admitted
workload QEMU smoke using QEMU 8.2.2 and two fresh guests. Inputs were the
provisional kernel SHA-256
`3d8ba4b1c3db27ba6cc078e00c9e05884cc1133f6ddead9908b9c2b8dd75d580`, static
musl `ozmad` SHA-256
`28dd8bdeca81234a4eed337b258025fd2fb719102b77fd7bd9a74ede0b4cb9f7`, and
static BusyBox SHA-256
`dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14`. The
base initramfs SHA-256 is `5234a31daeb0cc5acccb5eab138f151b43c8922e36cdc13a1b95805f87fa561c`
and its provenance SHA-256 is
`647a1eaec49a609b0fdee98583ee3b448007aaa30a95f2e0c7302705e66db75d`. The
source closure SHA-256 is
`13d15e0e8d37d0010cd488dae69de59578b39926e593adb61a69b73887d2fb88`, at
revision `7b3cce13affe9257dbeba6a2aae2159eb6f3dad0`. The provenance reports a
dirty worktree because the two preserved untracked paths existed; the declared
source closure and tracked worktree were unchanged.

Cold report
`/tmp/ozmaos-integrated-candidate-d900dd5-qemu/runtime-admitted-workload-e2e-report.json`
SHA-256 `ce431752930bf1b066c90626c2e4ad19036991f0b7b3b700477f477204de649a`;
warm report
`/tmp/ozmaos-integrated-candidate-d900dd5-qemu-warm/runtime-admitted-workload-e2e-report.json`
SHA-256 `6df547d3579bfb8d758cbebc988b330be61ada8aa63a28db9d2195bbcad656cb`.
Both reports passed with `qualification=none`; the positive storage-exclusive
conflict/Stop/reclaim lifecycle and negative missing-config Submit denial
markers were present. Summed measured phases were 60 seconds cold and 19
seconds warm, with Cargo build falling from 41 seconds to below one second;
the positive and negative fresh guest boots remained 7 seconds each. This is
one cold/warm pair, not a stable RTT budget. Storage accounting remains
`observe_only`, and the guest replay did not trigger live host pressure.

### GE12 current-tree isolated replay (2026-12-17)

At local `main` HEAD `74c3a0c72c20f9c7f14712b31bdaa7ef05e3abee`,
`cargo test -p ozmad resource_graph_lease::durable_tests --lib -- --test-threads=1` passed 12/12. This includes durable lease renewal and restart
fencing with separate lease and OS fencing epochs, changed-boot invalidation
and fresh-observation requirement, fence/drain reservation release without a
physical reclamation claim, and protected-service authorization across journal
reopen and a synthetic burst. The burst denies the fifth claim before creating
a lease. This is isolated model replay; no live pressure was triggered.

Handoff remains: OzmaOS owns durable renewal, fencing and host retained-memory
accounting; SDK owns RL1 fixtures; Ozagia B3 consumes host authority while
keeping `taskClaim.claimEpoch` distinct from `leaseEpoch` and
`ResourceLease.fencing_token`. Recipient outcome: protected-service reservation
remains authorizable in replay. Contribution: reserve, durable lease hold,
boot-scoped time, and explicit fencing/drain before reservation reuse.
Alternative cost: one 4 GiB request waits for a competing claim to be fenced and
drained, plus replay and recovery overhead. Admission requires fresh capacity
observations after boot change. Reservation release is not measured memory
reclamation; no retained-byte measurement source or reclamation receipt exists.
Real backend protected-service recovery, production O1 composition, SDK RL1
integration and Ozagia B3 integration remain open. SDK pins are unchanged; no
publication, merge, tag or approval gate was altered. The committed tree then
passed `scripts/preflight.sh` at `2414dd79c7959af4d3ef635b7350b3edad9e2aa3`,
including formatting, pinned digests, selector suites, contract references,
threat and mesh selectors, resource-observation/lease selectors, and whitespace.


### O1 mesh admission clock-domain alignment (2026-12-17)

Local commit `ec76559636d7b0bf3f3e9ee98caca10fceaae228` changes
`RootPinnedMeshWorkloadPolicy` from a process-relative `Instant` to the shared
`RuntimeMonotonicClock` abstraction used by runtime admission. If CLOCK_BOOTTIME
cannot be sampled, policy authorization returns `Unavailable`; it does not
fall back to a process clock. The new Linux
`mesh_runtime_policy::tests::policy_clock_remains_in_boot_domain_across_runtime_reopen`
test verifies that a newly loaded policy continues increasing in the same boot
domain after a runtime reopen. Source SHA-256:
`c87baadad0e6e82dbd67c647bbea4699b8fe66c666ee437d75751795b6894675`.

The focused test, `scripts/preflight.sh`, and `CI=true scripts/check.sh` passed
on the exact code tree. The full check covered workspace tests, 26 SQLite tests,
Clippy, release and musl builds, and build-only feature-gated guest helpers. No
hosted run was started. This fixes the process-restart clock mismatch at the
policy seam; it does not construct the production ResourceLease graph, capacity
link, observation feed, authenticated owner, or lifecycle backend. The
production O1 handler remains effect-disabled. Do not synthesize membership,
capacity, or grants to close those gaps.


### Consolidated CI reconciliation and catalog QEMU repair (2026-12-17)

Read-only `gh run list` at local main commit `5b05eccb58c897b68a6b42ff3de8c87510e6e72b` found no active hosted runs. O1 run `49975609313` at
`bb94e76d5c9741b9c657db1d1e4a5ef651064f12` and 2C run `49968692472` at
`8ef3f9f62d9ecfea5deeab449cf44978468f1f1d` are terminal successes with all
17 jobs passed. They remain evidence for those SHAs only; no hosted run was
started for current local main.

Recent failures were traced to concrete candidate/fixture problems, not runner
capacity: `49954842479` failed ledger validation because the I4 host-snapshot
scaffold referenced prerequisites absent from the ledger; `49961586884` failed
because an O1 ledger evidence path named the pre-move source location;
`49961487952` booted QEMU but its catalog app had no hard admission inputs, so
the correct fail-closed app-host behavior disabled autostart and the smoke timed
out; and `49968268988` denied its initial admitted-workload Submit because the
fixture had no O1 trust input. The shared-ledger path correction is recorded at
`c93d7c8` and follow-up `49965177625` at `4aa3f6f` passed. The admitted-workload
fixture correction is `d5c6030`; the corrected path ran in the green O1
candidate. The canceled macOS SDK job in the earlier 2C attempt was runner
capacity, then the existing run was rerun and completed green.

Local main commit `7fd55ddbe364bef0254a0d764bc8b10cfbf1d26e` restores the
explicit local resource-budget and private cgroup workload-backend fixtures in
`scripts/qemu-runtime-app-catalog-smoke.sh`; validation forbids adding O1 trust
files. The Linux test `scripts.test_qemu_app_admission_fixture` passed 5/5. A
fresh QEMU 8.2.2 boot passed the signed catalog/autostart smoke with provisional
Linux 6.18.1 input. Report:
`/tmp/ozmaos-app-catalog-hard-admission-ec76559/runtime-app-catalog-report.json`,
SHA-256 `44018ba525f0e643756a4611070d1fe35a9be50db4a71214de1a02605e2ebd4b`;
guest log SHA-256
`f2c309694a82080138ceb8ef08eced31c18ebae95da745effabebe6f33d9f0f8`. The
report says `qualification=none`. `scripts/preflight.sh` and
`CI=true scripts/check.sh` passed after this repair, including workspace tests,
26 SQLite tests, Clippy, release/musl builds and build-only guest helpers. No
hosted job, publication, merge or tag was made.

This gives one locally integrated passing candidate with corrected QEMU fixture
and the earlier local Windows capacity regression. It does not make the current
main SHA a hosted green result. Remaining gates include broader 2C
edition/provider/concurrency/retention and physical power-loss evidence, and O1
production trust, graph/observation/owner composition, backend recovery and
joined P2.

### O1 serialized control membership gate (2026-12-17)

Local commit `4b15c29a30b2dcfbdbf685f08270163d7ea9dbe0` connects the
root-pinned membership verifier to the existing serialized O1 control owner.
`RootPinnedMeshRuntime::verify_current_membership` rechecks the signed node
credential, current revocation snapshot freshness, and anchored journal head.
`MembershipGatedO1Authorizer` owns that authority for the listener lifetime and
runs the check before both controller peer preflight and request authorization.
If membership is absent, expired, revoked, or its journal/anchor is unavailable,
O1 denies before controller grant processing. The same owner retains the
revocation journal lock. No lifecycle effect was enabled: the O1 handler still
uses `NoLifecycleEffects`.

Focused tests
`membership_use_rechecks_credential_and_revocation_freshness` and
`missing_membership_denies_before_controller_preflight` passed 1/1 each.
`scripts/preflight.sh` and `CI=true scripts/check.sh` passed on this source
commit, including workspace tests, 26 SQLite tests, Clippy, release/musl builds
and build-only guest helpers. These are local development checks; no hosted run
was started.

The same release binary then passed the existing QEMU 8.2.2 catalog/autostart
smoke with provisional Linux 6.18.1, static BusyBox, and no provisioning seed
or O1 config. The guest reported O1 authority disabled, served the fail-closed
O1 socket, and launched the signed catalog app; the expected observation
timeout ended QEMU with status 124 after the success marker. Report
`/tmp/ozmaos-app-catalog-membership-gate-4b15c29/runtime-app-catalog-report.json`
SHA-256 `fd16f7c4a5f05cf86c769bfe71f6dc484f62fbea1fc4f7698219fb857dbf1a0e`;
guest log SHA-256
`5e82a67d569de5826a909e6e0cd680877cb745bf91d71320e64b724a63a3179f`.
This is a startup/catalog regression smoke, not O1 authorization acceptance,
production membership, hard containment qualification, or joined P2.

The current environment has no `/etc/ozma` or `/var/lib/ozma`. Root-pinned key
provenance and a live revocation delivery feed remain unestablished. Production
O1 still lacks the boot-pinned resource graph, signed capacity ingestion,
`LocalLeaseCoordinator`/capacity-link composition, an authenticated grant
issuer, provider-grant effect checks, and backend/worker restart adoption.
Joined controller P2 and qualification remain open; SDK pins and approval gates
are unchanged.

Graphic Equalisation: recipient outcome—O1 denies before controller policy
when current node membership cannot be established; host contribution—one
serialized membership gate checking the signed credential and anchored
revocation state at both authorization boundaries; alternative cost—two
revocation checks per controller request, and O1 remains unavailable after
credential or snapshot expiry until trusted renewal arrives. Lifecycle effects
remain disabled.

### GE12 current integrated replay (2026-12-17)

At local `main` HEAD `18ebcb7b8ef6c054faab8fb39bd6bd217caa7cd1`,
`cargo test -p ozmad resource_graph_lease::durable_tests --lib
-- --test-threads=1` passed 12/12. The run covers durable renewal CAS and exact
retry after reopen, stale lease-epoch denial while preserving the OS fencing
token, expiry and changed-boot fencing, stale-capacity invalidation before new
admission, fifth burst claim denial before lease creation, and protected-service
authorization through reopen and burst. The fence/drain release test only
returns the modeled reservation; it does not measure retained bytes or prove
physical reclamation.

On the same worktree, `CI=true scripts/check.sh` passed preflight, the full
workspace suite, 26 SQLite tests, Clippy, release and musl builds, and all
feature-gated guest helper builds. Helpers were build-only; no QEMU guest or
live pressure was started. The GE12 graph source is unchanged from the checked
HEAD; the worktree also contained in-progress O1 Observe changes in
`capability_worker_control.rs` and `o1_runtime_authority.rs`. This is local
evidence only and does not create hosted CI evidence.

Handoff: OzmaOS owns durable host-lease renewal, fencing and retained-memory
accounting; SDK owns RL1 fixtures; Ozagia B3 consumes host authority with
`taskClaim.claimEpoch` distinct from `leaseEpoch` and
`ResourceLease.fencing_token`. Graphic Equalisation: recipient outcome—the
protected service remains authorizable in the model through restart and burst;
host contribution—the reserve, durable lease hold, boot-scoped time, and
fencing/drain before reservation reuse; alternative cost—a 4 GiB claim waits
until a competing claim is fenced and drained, plus replay and recovery
overhead. No host retained-byte measurement or reclamation receipt exists, so
reservation release cannot be counted as reclamation. Real protected-service
backend recovery, production O1 composition, SDK RL1 integration and Ozagia B3
integration remain open. No live pressure was triggered; SDK pins and approval
gates remain unchanged.

### O1 current-owner denial replay repair (2026-12-17)

An audit found the runtime O1 callback required a workload observation before
it reached `O1EndpointReceiptHandler`, which caused authorized Start/Stop
requests to return denial without a terminal receipt. The owner callback now
checks the current dispatch for every operation, reads the shared workload
snapshot only for Observe, and sends mutating requests to the journaled
`NoLifecycleEffects` handler. The effect boundary remains deny-only.

The focused regression
`o1_runtime_authority::tests::runtime_owner_receipts_no_effect_denial_for_mutating_request`
passed. It calls the production shared-owner handler, verifies repeated Start
returns the same denial from a durable replay receipt, and confirms the
workload snapshot is unchanged. All five O1 runtime-authority tests passed.
On the same worktree based on `fc606b9`, `scripts/preflight.sh` and
`CI=true scripts/check.sh` passed, including workspace tests, 26 SQLite tests,
Clippy, release/musl builds and build-only helpers. This was local development
verification; no hosted run or QEMU boot was started. The helper test injects
an already-authorized context; it does not establish production trust,
membership, grants, lifecycle effects, or joined P2.

Graphic Equalisation: recipient outcome—a repeated authorized mutating request
gets a stable terminal denial with no workload change; host contribution—the
single current-dispatch check and durable O1 response receipt; alternative
cost—a receipt journal write and retained-capacity use for each terminal
denial. O1 remains deny-only while production lifecycle context and effect
ownership are unresolved.

### GE12 cgroup memory observation seam (2026-12-17)

OzmaOS now has a cgroup v2 sampling seam in `core/ozmad/src/cgroup_v2.rs`.
A sample carries `memory.current`, cgroup device/inode identity, Linux boot ID,
and `CLOCK_BOOTTIME`. A reported reduction requires an ordered second sample
from the same cgroup inode and boot, with `cgroup.events` reporting
`populated 0`; increases and unchanged usage produce `NoReduction`. The seam
is not connected to admission and does not imply shared-memory reclamation;
lease reservation release remains a separate graph event. Fixture-only test
`memory_reduction_requires_same_cgroup_boot_and_ordered_drained_sample` passed
with a lower post-drain value, a higher value, a changed boot ID, and an
unordered timestamp. No live pressure was triggered.

The isolated durable lease replay still passes 12/12, including restart and
boot fencing, reservation release without a reclamation claim, four synthetic
4-GiB admissions after reserve with the fifth denied before lease creation, and
protected-service authorization through reopen/burst. `scripts/preflight.sh`
passed after the sampler change. This evidence establishes an observation
primitive only: there is no durable receipt joining the sample to lease ID,
lease epoch, fencing token and drain proof; samples are not yet persisted or
used for admission. Shared allocations, kernel reclaim timing, real
protected-service recovery, production O1 composition, SDK RL1 integration,
and Ozagia B3 integration remain open. No publication, merge, tag, hosted run,
or pin change was made.

Graphic Equalisation: recipient outcome is protected-service authorization
through the isolated restart/burst replay; host contribution is durable
reservation, boot-scoped lease renewal/fencing, and now a cgroup-scoped
post-drain memory observation; alternative cost is a 4-GiB request waiting for
a competing lease to be fenced and drained, with replay/recovery overhead.
No measured recovery benefit or physical shared-memory reclamation is claimed.

The final local integrated check on the recorded source worktree also passed
`CI=true scripts/check.sh`: workspace tests, 26 SQLite tests, Clippy,
release/musl builds and feature-gated helper builds. Helpers were build-only;
no QEMU guest or hosted workflow was started.

### GE12 durable reclamation receipt replay (2026-12-17)

The durable resource graph now records one immutable
`RetainedMemoryReclamationReceipt` per lease. Construction from cgroup samples
requires the same cgroup device/inode and boot, ordered timestamps, a populated
before sample, an empty after sample, and a positive measured byte reduction.
The graph accepts it only for the exact released lease epoch and accepted OS
fencing token, with the current boot epoch. Exact retry is idempotent; changed
evidence, wrong epochs/tokens, and unreduced samples are rejected. Receipts
survive graph reopen and later boot changes, while old capacity observations
are still cleared. Recording a receipt does not alter held capacity or grant
admission. Journal format is now v4 and older formats fail closed.

`resource_graph_lease::durable_tests::measured_reclamation_receipt_is_fenced_lease_bound_and_durable`
passed. It uses fixture samples and verifies measured delta validation,
post-release fencing binding, exact retry after reopen, rejection of changed
evidence, unchanged capacity, and historical receipt retention across a boot
change. The full durable lease suite passed 13/13, `scripts/preflight.sh` passed,
and `CI=true scripts/check.sh` passed workspace tests, 26 SQLite tests, Clippy,
release/musl builds, and feature-gated helper builds. Helpers were build-only;
no live pressure or QEMU boot was run.

This creates durable host-local evidence but does not yet produce it from an
actual backend stop path, bind a real supervisor drain acknowledgement to the
cgroup object, or use the reported delta for admission. The cgroup charge does
not prove that every shared allocation was freed. Protected-service behavior
remains a model replay, and production O1 composition, SDK RL1 integration,
and Ozagia B3 integration remain open. No live pressure, publication, merge,
tag, or pin change.

### GE12 native cgroup stop to durable receipt path (2026-12-17)

The contained `NativeProcessBackend` now takes a best-effort `memory.current`
sample immediately before killing the workload cgroup and another after the
cgroup reports empty, before removing its directory. `NativeProcessLeaseBackend`
exposes those paired samples to `LocalLeaseCoordinator`. After the durable
lease graph accepts the exact fence/drain acknowledgement and releases the
reservation, the coordinator builds and records the measured reclamation
receipt. A non-reducing or invalid sample creates no reclamation receipt and
cannot affect admission. Samples remain available in the current backend
process if receipt persistence fails, allowing an exact stop retry to persist
the receipt.

The coordinator composition regression
`local_lease_coordinator::tests::successful_native_style_drain_persists_sampled_reclamation_without_extra_capacity`
passed and verified durable receipt reopen with unchanged capacity. The native
adapter lifecycle test passed. `scripts/preflight.sh` and
`CI=true scripts/check.sh` passed on the same worktree, including workspace
tests, 26 SQLite tests, Clippy, release/musl builds and build-only helpers.
This was fixture evidence: no real cgroup was pressured or sampled, and no QEMU
guest was booted.

The receipt is still lost if the supervisor process crashes after the backend
sample and before the graph journal commits; the sample pair currently lives
in backend memory. The staged fence API does not yet have an equivalent receipt
commit helper. Production O1 does not yet construct this
`LocalLeaseCoordinator`/`NativeProcessLeaseBackend` owner, and QEMU/other
backends expose no host cgroup memory measurement. No physical shared-page
reclamation or protected-service backend recovery is established.

### GE12 native sample crash recovery follow-up (2026-12-17)

The native process journal now retains a validated pair of cgroup
`memory.current` samples across backend-process restart, bound to the exact
stopped workload revision and fence revision. The backend restores samples only
for that matching stopped record. It clears and persists the pair only after
the lease graph durably accepts the bound reclamation receipt; a graph receipt
commit failure leaves the sample available for retry. Journal format is v3,
and inconsistent sample records fail closed. This closes the previously
recorded fixture-level supervisor-crash gap between sampling and graph receipt
commit.

`native_process::tests::reduced_memory_samples_survive_backend_restart_until_graph_receipt_commit`
passed in the integrated workspace suite. The first integrated run found a
Clippy `unnecessary_map_or` warning in journal validation; the code was fixed,
then `scripts/preflight.sh` and `CI=true scripts/check.sh` both passed. The
integrated check included workspace tests, 26 SQLite tests, Clippy,
release/musl builds and feature-gated helper builds. Helpers were build-only.

The handoff remains: OzmaOS owns durable lease renewal, OS fencing and retained-
memory accounting; SDK owns RL1 fixtures; Ozagia B3 consumes host authority
while keeping `taskClaim.claimEpoch`, host `leaseEpoch`, and
`ResourceLease.fencing_token` separate. Existing isolated replay covers restart
and fencing, reservation release separately from measured reclamation, denial
before lease creation under a synthetic burst, and protected-service
authorization across reopen/burst. Graphic Equalisation: recipient outcome is
protected-service model availability; contribution is protected reserve,
durable hold, fence/drain and restart-recoverable sample receipt; alternative
cost is one 4 GiB request delayed until a competing lease is fenced and drained,
plus replay/recovery overhead.

These are fixture and isolated-model results. No live pressure or QEMU boot was
run. A persisted cgroup charge does not prove all shared allocations were
reclaimed. Real cgroup measurement, physical reclamation, protected-service
backend recovery, staged-fence receipt support, production O1 composition, SDK
RL1 and Ozagia B3 integration remain open. Keep this ledger gate blocked and
preserve all pins and approval gates; no hosted run, publication, merge or tag.

### GE12 current integrated replay (2026-12-18)

On local `main` HEAD `90ede00a3398393d0935de3e22ab2b17a6236ac4`,
`resource_graph_lease::durable_tests` passed 13/13,
`local_lease_coordinator::tests` passed 5/5, and
`native_process::tests::reduced_memory_samples_survive_backend_restart_until_graph_receipt_commit`
passed 1/1. These exercise renewal and fencing after restart, reservation
release separately from measured reclamation, burst denial before lease
creation, protected-service authorization after reopen, and sample retention
through backend restart until receipt commit. The already-running
`CI=true scripts/check.sh` completed successfully on this tree (workspace
tests, SQLite checks, Clippy, release/musl builds and build-only guest helpers).

Graphic Equalisation remains: recipient outcome is protected-service
availability in the isolated model; contribution is the protected reserve,
durable lease hold, fence/drain and restart-recoverable sample receipt;
alternative cost is one 4 GiB request waiting for a competing claim to be
fenced and drained, plus replay/recovery overhead. This is model and fixture
evidence only: no live pressure was triggered and no physical shared-memory
reclamation or real protected-service recovery is established. Production O1
composition and SDK RL1/Ozagia B3 integration remain open. No hosted run,
publication, merge, tag or pin change; existing approval gates remain intact.

Current-tree revalidation against local `main` HEAD
`54f0ca0ed7adc6c357dba44ea2b27459122e1488` passed the same isolated selectors:
`resource_graph_lease::durable_tests` 13/13,
`local_lease_coordinator::tests` 5/5, and retained-memory sample recovery
through backend restart 1/1. The replay still shows admission denied before
lease creation under the modeled burst, and keeps reservation release
separate from a fenced, lease-bound measured-reclamation receipt. This is
local model/fixture evidence; no live pressure was triggered. No hosted run,
publication, merge, tag, or pin change.

### Consolidated CI candidate reconciliation (2026-12-17)

After fetching `origin/main` at `0090e2753f8263328bec5d56d12c07ec67ab8c3c`,
local `main` is `84ed6014343c455375926eb2cabdfef83c847e6c`, 28 commits ahead.
No hosted run was active. O1 run `49975609313` at
`bb94e76d5c9741b9c657db1d1e4a5ef651064f12` and 2C run `49968692472` at
`8ef3f9f62d9ecfea5deeab449cf44978468f1f1d` are terminal green, 17/17 jobs
each, but neither run validates current `main`. The 2C Windows report passed
`file_entry_capacity_boundary` and `workload_active_admission_capacity` in 41
cases / 61 stages (report SHA-256
`f961f2da97c0fa1d08cc13c6d8debb1632fba6c11c8dbcbbb825a87cbad2244b`). The
bounded Windows result does not close the remaining 2C scope.

The recent shared-ledger and QEMU failures were code, ledger or fixture defects:
run `49954842479` rejected an unknown I4 host-snapshot prerequisite;
`49961586884` used a stale resource-graph evidence path, corrected by `c93d7c`
and followed by successful `49965177625`; StatusRead runs `49949405395` and
`49953288846` rejected workload artifact/fixture state and missed app completion
reports, corrected by `e544e33` and `3a08a43`; and admitted-workload run
`49968268988` denied Submit because its fixture omitted O1 trust, corrected by
`d5c6030` and the hard-admission fixture change `7fd55dd`. The Ubuntu package
repository HTTP 403 and canceled macOS attempt were runner/setup issues recovered
by successful reruns. No hosted run was started for the current local head.

On the current source candidate, `scripts/preflight.sh` and
`CI=true scripts/check.sh` passed, including workspace tests, 26 SQLite tests,
Clippy, release/musl builds and build-only helpers. The first local check exposed
one Clippy `unnecessary_map_or`, fixed before the green rerun. A current-head
QEMU 8.2.2 smoke then passed positive Submit/Get/Stop and exclusive-storage
conflict/reclaim, plus negative Submit denial without backend/budget config.
Report `/tmp/ozmaos-current-84ed-qemu/runtime-admitted-workload-e2e-report.json`
SHA-256 `e2cf37d74df18b09a7b9a715b2e4e1a1f8053de43c10a1e111e0381d2c63a82b`;
positive and negative guest-log SHA-256 values are
`ad9ba94e60505e8abced271bb8fcea4453875bd12dbca2525af46736bd4ffabb` and
`3af9735934d656ab05c4d894890ec47e1464df71dd3b2694996e96ae9f7f759c`. Input,
runner, initramfs and log digests were independently rechecked. The evidence is
development-only, storage enforcement `observe_only`, qualification `none`; no
live pressure was triggered. An initial invocation stopped before boot because
the host kernel symlink was root-readable only; a readable copy of that same
kernel was used, so this was local input permissions rather than a QEMU fixture
or runner failure.

The integrated local candidate is green, but no hosted run attests its SHA.
Keep 2C `in_progress` for broader editions, provider parity, concurrency,
retention, physical power-loss coverage and qualification. Keep O1 open for
production trust/owner composition, backend restart adoption and joined
controller P2. Do not infer those gates from the bounded green runs.

### Integrated candidate update (2026-12-18)

Latest remote `main` remains `0090e2753f8263328bec5d56d12c07ec67ab8c3c`;
local `main` is `6a91711fa4ecd8b0e57ab8e1bb1100f35b9c9eeb`. Read-only GitHub
reconciliation found no active workflow. O1 run `49975609313` at `bb94e76`
and 2C run `49968692472` at `8ef3f9f` remain green, but neither covers this
local head. No hosted run was started.

The integrated `CI=true scripts/check.sh` passed on source HEAD
`90ede00a3398393d0935de3e22ab2b17a6236ac4`; `scripts/preflight.sh` passed
after the documentation-only follow-up. The cgroup v2 QEMU smoke passed after
fixing its initramfs `/run` directory and capability-map assertion. Its report
is `/tmp/ozmaos-current-90ede-p2-fixed/boot-report.json`, SHA-256
`49802eaad3dc5a1a827782a59511c5e38878c23929425149d6f358584224c6e3`;
development-only, qualification `none`. Earlier shared-ledger/path, Windows
capacity, and QEMU admission failures were ledger/code/fixture defects and have
documented fixes; the Ubuntu package HTTP 403 and canceled macOS job were
runner/setup issues recovered by reruns. Current main remains a locally green,
unpublished integrated candidate. O1 production trust/owner composition,
backend restart adoption and joined P2 remain open; broader 2C provider,
edition, concurrency, retention, power-loss and qualification gates remain
open. No push, publication, merge, tag or pin change.

### O1 admitted-runtime Observe replay (2026-12-18)

Extended `runtime_owner_receipts_no_effect_denial_for_mutating_request` to run
the shared dispatch-owner handler with a `RuntimeHandler::with_admission`
runtime and synthetic known capacity. The test verifies that Observe joins the
current dispatch to the already-owned workload snapshot, commits a durable
response receipt, replays the exact response for the same request, and leaves
workload state unchanged. It then verifies that Start still returns a stable
denial receipt without changing workload state. The focused selector passed
1/1; `scripts/preflight.sh` and `CI=true scripts/check.sh` passed on the same
tree, including full workspace tests, 26 SQLite tests, Clippy, release/musl
builds and build-only guest helpers.

This validates the Observe callback core with synthetic capacity and an
already-authorized context. It does not validate the configured membership and
provider-grant authorization chain, enable lifecycle effects, create the
production resource-graph/backend owner, or close worker restart adoption and
joined P2. No live pressure or hosted run occurred; approval gates are
unchanged.

### GE12 ownership and isolated replay revalidation (2026-12-18)

Handoff recorded: OzmaOS owns durable host-lease renewal, fencing and retained-
memory accounting; SDK owns RL1 fixtures; Ozagia B3 consumes the host authority
while keeping task `claimEpoch` distinct from the host lease epoch and
`ResourceLease.fencing_token`. The handoff adds no SDK renewal or reclamation
authority.

On worktree HEAD `fd0e0512d29ec36b4505a8bf08bf4d7900ad8def` (with separate
uncommitted O1 protocol edits), isolated replay passed
`resource_graph_lease::durable_tests` 13/13,
`local_lease_coordinator::tests` 5/5, and
`native_process::tests::reduced_memory_samples_survive_backend_restart_until_graph_receipt_commit` 1/1. The coverage exercises restart/fencing, reservation release separately from measured reclamation, recovery of a retained-memory sample receipt, pressure rejection before lease creation in the modeled burst, and protected-service authorization after reopen. No live pressure was triggered.

Graphic Equalisation: recipient outcome is protected-service availability in
isolated replay; contribution is durable lease renewal and hold, host fencing,
and restart-recoverable retained-memory receipt; alternative cost is one 4 GiB
request delayed until a competing claim is fenced and drained, plus replay and
recovery overhead. This remains model evidence: it establishes neither physical
reclamation nor real protected-service recovery. Production O1 composition, SDK
RL1 fixtures/integration and Ozagia B3 integration remain open. Existing
safeguards and approval gates remain; no hosted run, publication, merge, tag or
pin change.

### O1 grant-issue protocol scaffold (2026-12-18)

On worktree HEAD `fd0e0512d29ec36b4505a8bf08bf4d7900ad8def`, the separate
pre-token grant-issue request now carries request ID, operation, dispatch ID
and bounded TTL. Controller policy authorizes the authenticated peer and
current dispatch; the membership-gated issuer delegates to the existing O1
registry. A bounded queue and Unix-stream forwarding helper keep minting on
the serialized owner. Focused tests passed 3/3 for request bounds, full-queue
rejection and expiry before issuer invocation. `scripts/preflight.sh` and
`CI=true scripts/check.sh` passed on this exact source tree: 820 ozmad library
tests, 77 binary tests, 26 SQLite tests, Clippy, release/musl builds and
build-only guest helpers.

The transport is not yet composed into `run_local_runtime_listener`: no issue
socket is bound or polled, and no live listener test verifies credential
redaction, exact lost-reply retry, or fail-closed membership denial over the
wire. This is a protocol scaffold only and does not deliver a token. O1 stays
open for owner-loop integration, production trust/provisioning, provider-grant
effect checks, lifecycle/backend composition, restart adoption and joined P2.
No hosted run was started; no live pressure, publication, merge, tag or pin
change occurred.

### O1 grant-issue owner-loop integration (2026-12-18)

The prior grant-issue scaffold is now wired into `run_local_runtime_listener`.
It binds `/run/ozma/o1-grant-issue.sock`; one O1 transport thread handles both
the existing capability-control socket and the separate pre-token issue socket.
The serialized broker owner loop polls both bounded queues with the same
membership-gated authorizer, so dispatch and grant state remain single-owner.

Focused protocol tests passed 4/4, covering malformed version/TTL, full queue,
expired intent before issuer, and framed token delivery with redacted Debug. A
listener-level test passed 1/1, proving the issue socket routes through that
owner and denies when configured trust is absent. Existing grant-registry tests
cover request-bound exact retry, but retry after a lost socket reply and a
successful live socket issue through provisioned membership are not yet tested.
The full `CI=true scripts/check.sh` passed on this code: 822 library tests,
77 binary tests, 26 SQLite tests, Clippy, release/musl builds, and build-only
guest helpers; `scripts/preflight.sh` passed.

This does not complete O1. Production trust provisioning, A4 provider-grant
effect checks, lifecycle/backend composition, restart adoption and joined P2
remain open. No hosted run, publication, merge, tag or pin change.

### O1 grant-issue lost-reply transport replay (2026-12-18)

`broker_listener::tests::forwarded_grant_issue_retry_after_lost_reply_reuses_owner_token` passed 1/1. It drops the first framed reply, retries the exact issue request on a new socket, and receives the same token from the same serialized owner. The test issuer keeps an in-memory idempotency record; durable exact-retry behavior is separately covered by O1 registry reopen tests. On this source tree, preflight and the full local check passed: 823 library tests, 77 binary tests, 26 SQLite tests, Clippy, release/musl builds and build-only helpers.

The socket’s production-membership success path and journal-backed lost-reply round trip remain unverified. O1 trust provisioning, provider-effect gate, lifecycle/backend composition and joined P2 remain open. No hosted workflow or publication action occurred.

### GE12/O1 isolated replay and integrated local revalidation (2026-12-18)

On local `main` source HEAD `31de3dee477191955cc69bbba3a7effe8e9c87bf`
with O1 secret-memory patch SHA-256
`fa2c3c5594cad300befb94560557b61ea927b2277a7e477726318a95b7f8b316`,
focused replay passed: O1 grant-issue protocol 4/4, resource-graph durable
lease tests 13/13, local lease coordinator 5/5, and retained-memory sample
restart recovery 1/1. The GE12 coverage exercises durable lease renewal and
fencing across restart, reservation release separately from measured
reclamation, retained-memory receipt recovery, denial before lease creation
under the modeled burst, and protected-service authorization after reopen.
No live pressure was triggered.

`scripts/preflight.sh` and `CI=true scripts/check.sh` both passed on this
source tree. The integrated check covered the workspace suites, 26 SQLite
tests, Clippy, release and musl builds, and
feature-gated guest helper builds; helpers were build-only. The O1 patch uses
the zeroizing framed-response writer for bearer-token JSON and removes `Clone`
from the token-bearing response type. It does not change O1 authorization or
enable lifecycle effects.

Graphic Equalisation: recipient outcome is protected-service availability in
isolated replay; contribution is durable lease renewal, OS fencing and
restart-recoverable retained-memory accounting; alternative cost is one 4 GiB
request delayed until a competing claim is fenced and drained, plus replay and
recovery overhead. The replay does not establish physical reclamation or real
protected-service backend recovery. O1 production trust and lifecycle
composition, provider-grant effect checks, SDK RL1 integration and Ozagia B3
integration remain open. Local `main` remains 42 commits ahead of `origin/main`;
no hosted workflow, merge, push, publication, tag or pin change occurred.

### Windows capacity current-tree replay (2026-12-18)

On local source HEAD `58c522e59a4b78c2f41a1f3a6b6647fed8e54c2b`, Wine ran the
Windows GNU target capacity cases successfully:
`reopened_active_workload_cap_counts_lost_running_records_after_policy_reduction`
1/1 and `active_workload_cap_counts_pending_starts_and_pending_stops` 1/1.
The first case reopens a Lost desired-Running record after a host limit
reduction and verifies it still consumes capacity. Wine emitted missing
wine32/display warnings, but test execution completed with zero failures. This
is local cross-runtime evidence; the native hosted SCM report remains on its
recorded SHA and is not replaced by Wine.

No hosted job was active when checked. Remote `main` remains
`0090e2753f8263328bec5d56d12c07ec67ab8c3c`; dispatching the workflow against
that ref would not validate this unpushed candidate. No current-head hosted run
was started. No push, publication, merge, tag or pin change.

### Current candidate QEMU app-catalog fixture replay (2026-12-18)

The current O1/runtime source candidate (code HEAD `58c522e59a4b78c2f41a1f3a6b6647fed8e54c2b`; current local `main` is `319cbbd714bff609908c7e8cbbdfc58b0203b0de` with documentation-only follow-up) passed `scripts/qemu-runtime-app-catalog-smoke.sh` under QEMU 8.2.2. It booted provisional Linux 6.8.0-155 and BusyBox inputs, confirmed the signed catalog app launch, and observed the expected timeout after 25 seconds. The guest correctly reported no provisioning seed and O1 authority disabled; the O1 socket remained fail-closed. Independent checks verified report classification `development-only`, qualification `none`, expected exit 124, guest-log and initramfs digests, and required launch/readiness markers.

Report `/tmp/ozmaos-qemu-current-319cbbd/runtime-app-catalog-report.json` SHA-256 `d896d20e77f83d4e34770f749ef2063ae3a6d979ddae6a57749904bbe6c4db54`; guest log SHA-256 `be046e9bee79824d604da05fbdd8d0e422205643732953733b9d126c085826ee`; compressed initramfs SHA-256 `f7fa5e3e7e41c929d3b5d445e23cd1a3cac66c8aad47e00163bbb915df24920b`. This exercises the fixed admission/autostart fixture on the current runtime binary, not production O1 authority, kernel qualification, or production isolation. The smoke did not trigger memory pressure. No hosted workflow was active; no hosted run, push, publication, merge, tag or pin change.

### Current-tree P2 cgroup/O1 lifecycle replay (2026-12-18)

On source HEAD `e27fafd00002f552a63edfb5a0fe5c975cbd7c9c`,
`scripts/qemu-cgroup-v2-smoke.sh --p2` passed under QEMU 8.2.2 with provisional
Linux 6.8.0-155. The validated development-only report records one live owner,
one committed start effect, authenticated worker readiness, interrupted-reply
exact retry, durable outer receipt replay after journal reopen, revoke with one
fence/drain, late-readiness denial, zero active sessions and removed/empty
cgroup cleanup. Prepare committed without spawning; the restart reconcile path
records recovery required, readmission unsupported and zero replacement starts.
No live pressure was triggered.

Report `/tmp/ozmaos-qemu-p2-current-e27fafd/boot-report.json` SHA-256
`59ccee3ffec4c8f59bfe6fc7388da83728b31c2971de199ca47fa74c9a837a46`; guest
log SHA-256 `1bbe8d80409722d0dec872530af45181a46a22f4ee45aca1f8bc2d84cd0ee9f8`;
initramfs SHA-256
`23d882eb09e620ea2d207a49e217977f47040c1696540299d73efba4bd953ecf`. The
strict `validate-qemu-cgroup-v2-report.py` passed and the report classifies the
run as development-only with qualification `none`. It explicitly says
`production_endpoint=false`, synthetic peer policy and O1 grant verification,
and “A4 grant not wired.” This is useful local P2 lifecycle evidence, not the
Kiro adapter's joined acceptance or production O1 success. Production trust,
provider-grant enforcement, same-owner restart adoption and joined P2 remain
open. No hosted run, push, publication, merge, tag or pin change.

### GE12 isolated replay revalidation on current tree (2026-12-18)

On source HEAD `84826802db31ec12c39c1f66ca0e7ef3d22b943e`, isolated replay
passed `resource_graph_lease::durable_tests` 13/13,
`local_lease_coordinator::tests` 5/5, and
`native_process::tests::reduced_memory_samples_survive_backend_restart_until_graph_receipt_commit` 1/1.
This revalidates durable renewal and restart/fencing, reservation release
separately from measured reclamation, retained-memory sample recovery, modeled
burst denial before lease creation, and protected-service authorization after
reopen. No live pressure was triggered.

Handoff: OzmaOS owns durable host-lease renewal, fencing and retained-memory
accounting; SDK owns RL1 fixtures; Ozagia B3 consumes host authority while
keeping task `claimEpoch` separate from host `leaseEpoch` and
`ResourceLease.fencing_token`. Graphic Equalisation: recipient outcome is
protected-service availability in isolated replay; contribution is durable
lease hold, fencing and restart-recoverable retained-memory accounting;
alternative cost is one 4 GiB request delayed until a competing claim is
fenced and drained, plus replay and recovery overhead. Evidence is model and
fixture level: no physical reclamation or real protected-service recovery is
established. Production O1 composition, SDK RL1 integration and Ozagia B3
integration remain open. No hosted run or live pressure; existing approval
gates, pins and publication restrictions remain unchanged.

### Integrated local CI candidate and gate review (2026-12-18)

Current local `main` HEAD `89fc6c25520d1fcf611951d919bdc10fbdfe3e44`
passed `scripts/preflight.sh` and `CI=true scripts/check.sh`, including the
workspace test suites, 26 SQLite tests, Clippy, release and musl builds, and
feature-gated guest helper builds (build-only). On the same tree, the Windows
GNU capacity regressions passed under Wine:
`active_workload_cap_counts_pending_starts_and_pending_stops` 1/1 and
`reopened_active_workload_cap_counts_lost_running_records_after_policy_reduction`
1/1. Wine emitted missing-32-bit-runtime/display warnings; both selected tests
executed and passed. An earlier invocation with an overly strict `--exact`
filter ran zero tests and was discarded; this is an invocation issue, not a
code or runner failure.

The current-tree P2 QEMU replay passed under QEMU 8.2.2 with provisional Linux
6.8.0-155. Report `/tmp/ozmaos-p2-current-89fc6c2/boot-report.json` SHA-256
`95821a2b81a6a59d966ed7375d8dfdf5eb10151d1b7856537ffa36ec2e8937dd`; guest log
SHA-256 `ecc6dee2882b245327614738508712837ba2d580a677f2413dd8e80c99a4cb35`;
compressed initramfs SHA-256
`23d882eb09e620ea2d207a49e217977f47040c1696540299d73efba4bd953ecf`. The
strict report validator passed. Evidence includes one owner/effect,
authenticated readiness and exact retry, revoke/fence/drain, late-readiness
denial and cgroup cleanup. It explicitly records restart readmission as
unsupported, `production_endpoint=false`, synthetic peer/grant policy and A4
grant unwired; classification is development-only, qualification `none`. No
live pressure was triggered.

GitHub reports no active workflow. Latest green hosted O1 run 49975609313 is
on `bb94e76d5c9741b9c657db1d1e4a5ef651064f12`, and 2C run 49968692472 is on
`8ef3f9f62d9ecfea5deeab449cf44978468f1f1d`; neither SHA is an ancestor of this
local candidate. Historical shared-ledger/path and QEMU fixture failures were
code/ledger/fixture issues fixed in later commits; Ubuntu package HTTP 403 and
canceled macOS attempts were runner/setup issues recovered by reruns. Current
local candidate is green, not hosted-green. Full 2C remains open for broader
Windows editions, provider parity, concurrency/retention, physical power-loss
durability and qualification. O1 remains open for production trust and owner
composition, provider-grant enforcement, same-owner restart adoption and
joined controller P2. No hosted run, push, publication, merge, tag or pin
change.

### Current-candidate joined P2 QEMU replay (2026-12-18)

At local source HEAD `dc23bbcb8c5c2e6c9b7bc9f64a9b5c32fd556388` (O1 queue
implementation commit `8d6db6906921c3b850016145a60dff8dfb308103`),
`scripts/qemu-cgroup-v2-smoke.sh --p2` passed with the provisional kernel
`/tmp/ozmaos-current-84ed-vmlinuz`. The report
`/tmp/ozmaos-current-dc23bbc-p2/boot-report.json` has SHA-256
`64c921a09e1196e34963a4a309da7c605577124db9dba18e57146c89a8b52ae2`; the
guest log SHA-256 is
`937690afb76d4a07cd3c330ca9b5d00e9f1a54c9b12c44f6c9832da611091d69`, the
compressed initramfs SHA-256 is
`5ea496b494969dc0d8235fdc63cc680ea5ca068511ac10fb0c17159b9dc9aa19`, and
the kernel SHA-256 is
`83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`.
Strict report validation passed; QEMU was 8.2.2; classification is
development-only and qualification is none.

Coverage includes one live owner and one start effect, authenticated readiness
with interrupted-reply retry, exact outer-receipt replay after journal reopen,
signed revoke with fence/drain, late-readiness denial, and cgroup cleanup. The
report still says `readmit_after_restart=unsupported`,
`production_endpoint=false`, synthetic peer/grant policy, and A4 grant
enforcement unwired. This does not close joined controller P2. No live memory
pressure was triggered; no hosted run or approval/pin change occurred.

### O1 restart-adoption primitive revalidation (2026-12-18)

On local HEAD `1dcecdc6de48c4f2a4c73389bb1be59e5cd9245a`,
`cargo test -p ozmad --lib --features qemu-smoke native_process::tests::supervisor_process_restart_adopts_retained_worker -- --nocapture`
passed 1/1 in 20.22 seconds. Two fresh Supervisor processes reopened the
dispatch and resource-lease journals, authenticated and adopted the same
retained worker, and replayed the exact durable adoption receipt; the output
reported one launch and one unchanged worker PID. This is the qemu-smoke-gated
cross-process primitive over synthetic cgroup files and fixture authority.

It does not close the joined O1/P2 gate: the production broker does not install
the reconnect owner into its serialized lifecycle authority, the worker-listener
reconnect API remains test/QEMU-gated, and the current P2 guest reports
readmission unsupported. Production composition must serialize reconnect with
controller effects and verify the final A4 provider-grant and lease/fencing
bindings before enabling it. No production authority or effect was enabled.

### O1 control/grant transport isolation (2026-12-18)

On source base HEAD `1367ec98a67e5b8ad431615e0c7fcbe1fefbe87b`,
`broker_listener.rs` now polls the O1 control and grant-issue sockets on
independent transport threads. Framing and peer capture remain transport-only;
both request queues continue through the same serialized runtime owner. A
regression holds an incomplete control frame open with a two-second deadline
and verifies grant issuance still responds within 750 ms. The focused test and
all 14 broker-listener tests passed. `scripts/preflight.sh` and
`CI=true scripts/check.sh` passed on the implementation tree, including the
workspace, 26 SQLite tests, Clippy, release/musl builds and build-only guest
helpers. This removes cross-socket head-of-line blocking; it is not an overall
RTT benchmark and does not remove sequential handling within each socket.
Production trust, provider-grant verification, lifecycle/backend composition,
restart adoption and joined P2 remain open. No hosted workflow was started.

### Controller adapter to Ozmad development endpoint join (2026-12-18)

Rebuilt `o1-p2-dev-endpoint` from OzmaOS HEAD `517eab148be7c1d767d5dac913fbf21142e0c645`
and ran the existing ignored adapter integration in controller worktree
`/applications/data/projects/ozma-wt/controller-o1-backend` at HEAD
`ac923bf5e7de3cddf0d130a83eef60b3219ddd63`. The locked/offline test passed
1/1. Audit `/tmp/ozmaos-controller-o1-p2-517eab1-audit.json` SHA-256
`7ea927fd0f4d8bb543138d6d469e0c7d027c632ed86241da7b3535b21162cac3` records
one committed start effect, one dropped Prepare reply, one exact receipt
replay, one launch delivery, one fence effect, and zero live owners after
cleanup. The controller worktree's pre-existing modified evidence file was
left untouched; this run wrote its output under `/tmp`.

This confirms the adapter path against the current OzmaOS development endpoint,
not joined production P2: the endpoint uses synthetic authorization and lease
effects, verifies no production artifact, spawns no worker, exposes no worker
readiness, and does not adopt across endpoint restart. A4 provider-effect
grants are outside this fixture. Joined P2 remains open.

### O1/P2 native worker readiness replay (2026-12-18)

Extended the existing controller adapter integration on its current branch at
controller commit `b30e9dfae1b92dfd43304b58966c9be373f469a2` to run the same
lifecycle trace against either the logical fixture or native-worker endpoint
mode. Both locked/offline runs passed 1/1. The native run used the OzmaOS
development endpoint built from the current source tree; binary SHA-256
`ee999d6330349bb5cfcb6365f67dcfe664015f52267e50cc0dbfc7b3c96c7c47`. Its
audit at `/tmp/ozmaos-o1-p2-native-replay/audit-native.json` has SHA-256
`421e82e9eafc703f5ee3b87c5f61529444ce461df72f2d359f923af1fc7aa27e` and
records one committed start, one dropped Prepare reply and exact replay, one
launch delivery, authenticated worker readiness from PID `1164294`, one fence,
and zero live owners after cleanup. The worker process had exited when checked
after the run. The logical-mode audit remains separately available under
`/tmp/ozmaos-o1-p2-native-replay/audit-logical.json`.

This strengthens dispatch-to-worker coverage but remains a development fixture:
membership, controller grant and provider authority are synthetic; native host
process-tree containment is unsupported; readiness uses the development
resolver; and same-owner daemon restart adoption remains fail-closed. Adapter
reopen follows the interrupted Prepare on the same live endpoint; it does not
restart the endpoint. A4 provider-effect grants and joined production P2 remain
open. The controller change is local to its existing branch and was not
published or merged; its pre-existing modified evidence file was left
untouched.

For the A4 dispatch-to-workload pilot, this fixture exercises the qualified
principal, instance and session references plus the exact exclusive SDK lease
identity/epoch echoed by worker readiness. It does not verify the pending
provider grant in request context or prove cross-implementation
`service-dispatch/1` conformance. SDK lease-contract ownership and pins remain
with the existing SDK work; no parallel lease contract was introduced here.

The separate retained-worker primitive was rerun on current OzmaOS HEAD
`fe3588cdd9222461c45f759379cd0ddb6d504a30` with
`cargo test -p ozmad --lib --features qemu-smoke
native_process::tests::supervisor_process_restart_adopts_retained_worker --
--nocapture`; it passed 1/1 in 20.15 seconds. Two fresh Supervisor processes
reopened dispatch and resource-lease journals, authenticated/adopted the same
worker PID `1218937`, replayed the durable adoption receipt, and kept launch
count at one. Receipt digest:
`80c5d71a60e39be53a99f56069fbeb9f959be2193f61de56a4f699222f147518`.
Containment is synthetic-cgroup evidence, qualification remains none. This
validates the Ozmad adoption primitive only; the controller adapter's native
endpoint run remains on one live endpoint and does not exercise adoption or
production composition.

### GE12 isolated replay checkpoint (2026-12-18)

At local `main` HEAD `8d328c1ad2a60fe4a453fbf4aa41a1f2fbd22d0e`, the durable
lease suite passed 13/13, including renewal and restart fencing with separate
lease and OS fencing epochs, changed-boot capacity invalidation, release after
fence/drain without a reclamation claim, lease-bound measured-reclamation
receipt validation, denied burst admission before lease creation, and
protected-service authorization across reopen and burst. The native backend
sample recovery test passed 1/1, and local lease-coordinator tests passed
5/5, including sampled reclamation persistence and uncertain-termination
capacity retention until drain acknowledgement.

Graphic Equalisation: recipient outcome is protected-service authorization
through isolated restart and burst replay; host contribution is durable lease
renewal, boot-scoped fencing, retained-capacity reservation, and restart-safe
reclamation evidence; alternative cost is a competing 4 GiB request waiting
for a fenced and drained lease, plus recovery/replay overhead. Release returns
reservation capacity but does not itself prove memory was reclaimed. The
sample/receipt checks are fixture and model evidence; real retained shared
allocation measurement, real protected-service backend restart/recovery, and
live pressure remain untested. No live pressure was triggered. Handoff remains
OzmaOS durable renewal/fencing/retained-memory accounting, SDK RL1 fixtures,
and Ozagia B3 consuming host authority while keeping `taskClaim.claimEpoch`
separate from host `leaseEpoch` and `ResourceLease.fencing_token`. RL1/B3 and
production O1 composition remain open; pins and approval gates are unchanged.

### GE12 isolated replay revalidation (2026-12-18)

On local main HEAD `a7e914a29f28a8af884a3cf590ab2746abc50580`, isolated
replay passed `resource_graph_lease::durable_tests` 13/13,
`local_lease_coordinator::tests` 5/5, and
`native_process::tests::reduced_memory_samples_survive_backend_restart_until_graph_receipt_commit`
1/1. The worktree also contained separate uncommitted O1 protocol edits in
`capability_launch.rs` and `capability_p2_cgroup_qemu.rs`; GE12 implementation
files were unchanged.

Coverage includes durable lease renewal/restart fencing with separate lease
and OS fencing epochs, reservation release distinguished from sampled
reclamation evidence, retained-sample recovery, denial before creating a fifth
synthetic burst lease, and protected-service authorization through reopen and
burst. Graphic Equalisation: recipient outcome is protected-service
availability in isolated replay; host contribution is durable renewal,
fencing, retained-capacity hold and restart-recoverable sample evidence;
alternative cost is a 4 GiB request waiting for a competing claim to be fenced
and drained, plus replay/recovery overhead. No live pressure was triggered.

This remains model and fixture evidence: physical shared-allocation
reclamation and real protected-service backend restart/recovery are not
established. Handoff remains OzmaOS durable lease renewal, fencing and
retained-memory accounting; SDK RL1 fixtures; and Ozagia B3 consuming host
authority while keeping `taskClaim.claimEpoch` distinct from `leaseEpoch` and
`ResourceLease.fencing_token`. Production O1 composition, SDK RL1 and Ozagia B3
integration remain open. Pins and approval gates are unchanged; no hosted run,
publication, merge, tag or pin change.

### O1 retained-worker reconnect validation (2026-12-18)

The local O1 worker-channel patch now retains the zeroized reconnect credential
in the worker process, retries after a transient owner denial, and accepts a
reconnect only when the returned launch binding exactly matches the original.
A retained worker receives a session explicitly marked as reconnected so the
QEMU readiness handler holds it for the adoption owner instead of waiting for a
fresh Start. Fresh launch sessions remain distinguishable.

On the local tree based on source HEAD `a7e914a29f28a8af884a3cf590ab2746abc50580` with O1 reconnect edits, the QEMU-gated supervisor process-restart/adoption replay
passed 1/1 with launch count one and receipt digest
`5fcbeeb439879e24473a866e5799523f66f81cb1f8eea83cc95b3637f3eb366c`. Focused
reconnect retry/binding checks and the session marker check passed 1/1 each.
`scripts/preflight.sh` and `CI=true scripts/check.sh` passed on the same
worktree: 823 workspace tests, 26 SQLite tests, Clippy, release/musl builds,
and build-only guest helpers. An initial compile failure for serializing
`Zeroizing<String>` was corrected by serializing its string view.

This is a synthetic-cgroup development replay, not a QEMU boot or production
O1 endpoint adoption. The endpoint must still own the reconnect listener and
recovery state across its own restart; production containment, trusted launch
authority, and joined controller P2 remain open. The hosted O1 and 2C runs are
successful on separate SHAs and do not attest this unpublished local candidate. No
hosted run, push, publication, merge, tag, or pin change was made.

The tested implementation changes were committed locally as
`a07285d8fc3032eefe7bec5bee472df88b86220d`; post-commit preflight and ledger
validation passed. The full integrated check preceded only the final roadmap
and ledger wording updates; no implementation source changed afterward. This
local commit has not been pushed.

### Exact local integrated CI candidate (2026-12-18)

Local main HEAD `19535c61b54217615c942b1752554d96cf19a2be` passed
`CI=true scripts/check.sh`: 823 workspace tests, 26 SQLite tests, Clippy,
release/musl builds, and build-only guest helpers. The reconnect-specific
supervisor restart/adoption replay and retry/binding checks passed separately
on implementation commit `a07285d8fc3032eefe7bec5bee472df88b86220d`.

`origin/main` remains `0090e2753f8263328bec5d56d12c07ec67ab8c3c`; local main
is 56 commits ahead. No workflow was active. Hosted O1 run `49975609313` at
`bb94e76d5c9741b9c657db1d1e4a5ef651064f12` and 2C run `49968692472` at
`8ef3f9f62d9ecfea5deeab449cf44978468f1f1d` remain successful but cover other
SHAs. No hosted run was started because this candidate remains local and
unpublished. 2C native Windows capacity passed; shared-vector parity remains
open. O1 production composition, joined P2 and qualification gates remain open.

### GE12 current-tree isolated replay and CI revalidation (2026-12-18)

On local HEAD `8044c3ef9142d5bdaf6005128f806255298ff640` (with the separately
modified, uncommitted A4 provider-effect API source present), the isolated
GE12 replay passed: durable resource-graph lease tests 13/13, local lease
coordinator tests 5/5, and retained-memory sample recovery across backend
restart 1/1. This covers durable renewal and restart fencing, reservation
release separately from measured reclamation, sample receipt recovery,
denial before burst admission creates a lease, and protected-service recovery
authorization across reopen. No live pressure was triggered.

Graphic Equalisation: recipient outcome is protected-service availability in
the isolated restart and burst replay; host contribution is durable lease
renewal, fencing and restart-recoverable retained-memory accounting; alternative
cost is a competing 4 GiB request waiting for fence and drain, plus replay and
recovery overhead. This is model and fixture evidence: physical reclamation
and real protected-service backend restart/recovery remain untested. Handoff
remains OzmaOS durable lease renewal/fencing/retained-memory accounting, SDK
RL1 fixtures, and Ozagia B3 consuming host authority while keeping
`taskClaim.claimEpoch` separate from `leaseEpoch` and
`ResourceLease.fencing_token`.

The same worktree passed `scripts/preflight.sh` and `CI=true scripts/check.sh`:
823 workspace tests, 26 SQLite tests, Clippy, release/musl builds and all
build-only guest helpers. Production O1 composition, SDK RL1 and Ozagia B3
integration remain open. Existing pins and approval gates are unchanged; no
hosted run, live pressure, publication, merge, tag or pin change.

### O1 grant transport review follow-up (2026-12-18)

Current-tree review confirmed the grant response path uses the bounded sensitive
JSON frame writer, and control and grant-issue sockets are serviced on separate
transport threads. The O1 socket lost-reply/same-owner tests passed 2/2 and
`o1_grant_issue_protocol::tests` passed 4/4. This resolves the previously
reported unwiped serialized-frame and cross-socket blocking concerns in the
current implementation. It does not close production trust: a provisioned
membership success-path with journal-backed lost-reply round trip remains
unverified. The grant socket tests use the current test issuer; production
manifest, membership and lifecycle authorities remain unwired. No approval
gates or pins changed; no hosted run or publication action occurred.

### P2 current committed-candidate QEMU replay (2026-12-18)

At local source HEAD `e2aa919d5f2585caa54d7b2ba8444bc28f8d628f`,
`scripts/qemu-cgroup-v2-smoke.sh --p2` passed under QEMU 8.2.2 using the
provisional Linux 6.18.1 kernel input. Strict report validation passed. The
report covers one live owner and one committed start effect, authenticated
readiness with interrupted-reply retry, reopened exact outer-receipt replay,
revoke/fence/drain, late-readiness denial, and cgroup cleanup. No live pressure
was triggered.

Report `/tmp/ozmaos-p2-current-e2aa919/boot-report.json` SHA-256
`15eb6e76957c991714029716ffa0a7b4e00cf182ed88f82b26387041807e1ce3`; guest
log SHA-256 `9080113eca8e45c6e6b1c39e64ac8daef267af31ab932a238e77b2dda3890981`;
compressed initramfs SHA-256
`6cc70ec69fdcf6a7b12da773927975b04815c9c0be3155d23c3ad8da78346bb0`. This
remains development-only evidence: report says `production_endpoint=false`,
restart readmission unsupported, synthetic peer policy, and A4 grant not wired;
qualification is none. Joined controller P2 is not closed. No hosted run,
publication, merge, tag or pin change.

### A4 owner-side provider effect gate revalidation (2026-12-18)

On committed local HEAD `526b22a965be327a47debbb1208331eaeca507d0`,
`cargo test -p ozmad --lib provider_effect_gate::tests -- --test-threads=1`
passed 6/6 and `cargo check -p ozmad` passed. The real OzmaFS `put` test
requires both controller route authorization and a separate provider grant; it
proves denial before storage mutation when either is missing, one committed
revision with exact retry replay, and denial after provider grant revocation
or worker launch revocation. The APIs compile for the normal production
`ozmad` build.

This does not install an adapter into `BrokerServices` or the O1 lifecycle
owner. Production manifest catalog, provider-owned current policy/time source,
route grant resolver, and trusted A4 grant delivery are still absent. The
QEMU P2 transport therefore still reports A4 grant enforcement as unwired;
joined P2 and A4 pilot closure remain open. No hosted run or approval/pin
change.

### O1 production-build restart-adoption API seam (2026-12-18)

The proof-gated restart-adoption chain is now available in normal Linux/macOS
builds, rather than only with `qemu-smoke`: authenticated reconnect proof,
`CapabilityWorkerControl::adopt_reconnected_worker`,
`LocalLeaseBackend::activate_recovery_adoption`, and the native backend receipt
and ownership-transfer method. Backends without the feature still deny by
default. Callers must supply a peer-authenticated reconnect proof and the
current verified lease-readmission proof; no startup path was wired to invoke
adoption.

On the modified source based on HEAD `133c44f1c06dfe8678f4b07319d170b35033eaac`,
`cargo check -p ozmad` passed, the supervisor restart/adoption replay passed
1/1, and `scripts/preflight.sh` plus `CI=true scripts/check.sh` passed (823
workspace tests, 26 SQLite tests, Clippy, release/musl builds, build-only guest
helpers). The current source also passed
`scripts/qemu-cgroup-v2-smoke.sh --p2` under QEMU 8.2.2 with provisional
Linux 6.18.1. Report `/tmp/ozmaos-p2-adoption-api/boot-report.json` SHA-256
`8683696b60632af1a5730f19d3286330579aa8dc94f1d375636f48392e1c92e2`; guest
log SHA-256 `04c2d831f367e394bd08063c61f33d3880148f1e620fa9a77d17789143860d4c`;
compressed initramfs SHA-256
`4be134e63dd32f09a7a4585f0de3a2460b50e521fef0c192b68d5268294cdf4d`. The
QEMU report remains development-only, with synthetic peer and O1 grant
authorization, A4 grant unwired, production endpoint false, restart readmission
unsupported, and qualification none. This promotes the checked primitive;
production owner composition and joined P2 remain open.

### GE12 and O1 current-tree checkpoint (2026-12-18)

On local source HEAD `22ec0bb3417056745a33d10aa8714fe4b6d76c66` with
uncommitted O1 reconnect-owner API promotion, `scripts/preflight.sh` and
`CI=true scripts/check.sh` passed. The integrated check covered 823 workspace
tests, 26 SQLite tests, Clippy, release and musl builds, and build-only guest
helpers. GE12 isolated replay passed: durable resource-graph tests 13/13,
lease coordinator tests 5/5, and retained-memory sample recovery through
backend restart 1/1. The cases exercise durable renewal and restart fencing,
release separately from measured reclamation, retained-sample receipt recovery,
denial before burst admission creates a lease, and protected-service
authorization after reopen.

The current-tree P2 QEMU replay passed under QEMU 8.2.2 using the provisional
Linux 6.18.1 kernel input. Report `/tmp/ozmaos-p2-reconnect-owner-current/boot-report.json`
SHA-256 `b380e014a44d3eac07f39c944dc262e5f4eab54a296ac90c69566ba39e723905`;
guest log SHA-256 `abbf1ef70c6c99ce2e03a70c4ee140702da05c6bdc4a270166ca65b30434f3e1`.
The report records one live owner/effect, interrupted-readiness retry,
fence/revoke, late-readiness denial and cleanup. It also explicitly records
`readmit_after_restart=unsupported`, `production_endpoint=false`, synthetic
peer policy, A4 grant unwired, and `qualification=none`; this does not close
joined P2 or production O1 composition.

GE12 handoff: OzmaOS owns durable lease renewal, fencing and retained-memory
accounting; SDK owns RL1 fixtures; Ozagia B3 consumes host authority while
keeping `taskClaim.claimEpoch` distinct from `leaseEpoch` and
`ResourceLease.fencing_token`. Graphic Equalisation: recipient outcome is
protected-service availability in isolated replay; contribution is durable
renewal, host fencing and restart-recoverable retained-memory accounting;
alternative cost is a competing 4 GiB request waiting for fence and drain,
plus replay and recovery overhead. These are model and fixture results: no live
pressure was triggered, and physical reclamation or real protected-service
backend recovery is not established. SDK pins and approval gates are unchanged;
no hosted run, publication, merge, tag or pin change.

### CI consolidation revalidation at local HEAD (2026-12-18)

At the time of this revalidation, local main HEAD was
`1f20f6ba7e0422aa9a90d83a5a0602cc22c32d69`, 64 commits ahead of `origin/main` at
`0090e2753f8263328bec5d56d12c07ec67ab8c3c`. A read-only GitHub run-list
check found no active workflow. The latest green hosted O1 and 2C runs remain
`49975609313` at `bb94e76d5c9741b9c657db1d1e4a5ef651064f12` and
`49968692472` at `8ef3f9f62d9ecfea5deeab449cf44978468f1f1d`; neither attests
this local candidate.

The source and Windows execution scope tested by hosted 2C run `49968692472`
are unchanged at local source commit `de030dec8be040070626a29f0b3e1bc7b3c48bee`:
`git diff 8ef3f9f..de030de` is empty for the Windows host, service/report
validators, relevant workflows and scripts, workspace manifests/lockfile, and
the check/preflight scripts. The current 2C code therefore retains that green
native Windows result for its unchanged tested scope; the Wine selectors below
also ran on the current source. The candidate still has no whole-tree hosted
run, and untested 2C breadth remains open.

On this candidate, the ledger evidence-path policy tests passed 5/5, the
Windows workload-capacity regression pair passed 2/2, and shared-vector
selectors passed 11/11 under Windows GNU/Wine. Coverage includes pending
starts/stops, lost Running records after policy reduction, file-entry
snapshot/feed/mutation/move and reopen, row/change/receipt/logical-byte
capacity, SQLite settings, and sequenced log vectors. These runs exercise
Windows GNU binaries under Wine. Wine emitted missing
`wine32`/display warnings; all selected tests executed successfully. The native
Windows SCM capacity report remains the prior Windows Server 2025 evidence on the
separate hosted 2C SHA above, not a native test of this candidate. The
current-source shared-vector replay is likewise Wine-simulated, not native
Windows evidence.

The repaired admitted-workload QEMU fixture passed on this candidate with
QEMU 8.2.2 and provisional Linux 6.18.1. Report
`/tmp/ozmaos-ci-consolidation-de030de-qemu/runtime-admitted-workload-e2e-report.json`
SHA-256 `57618009a4eb3b35ca2d8c82485d8d825685827d48423e6e38219891f39cbd69`;
positive and negative guest log SHA-256 values are
`164a8d74405c59effc124228d206469aa4e9cb21b67ded31560d52f8facc9c3c` and
`53fbc822fcb36d42891f29e98f11f7c0c50feb73565b14fe713f9d89ad43c41b`. Positive
Submit/Get/Stop and exclusive-storage conflict/stop/reclaim passed; the
negative guest denied Submit without backend and budget configuration. This
is development-only evidence: storage claim enforcement is `observe_only`,
qualification is none, and this does not prove production O1 trust or joined
P2.

The earlier ledger failures were plan/path defects (`49954842479` unknown I4
prerequisite; `49961586884` stale moved-source path), corrected and followed by
green `49965177625`. The admitted-workload fixture failure was missing
authorized O1 fixture inputs (`49968268988`), corrected in `d5c6030` and
replayed successfully here. These were code/ledger/fixture failures, not
runner failures. The Ubuntu package-source 403 and canceled macOS attempt were
runner/setup failures recovered by reruns. 2C remains `in_progress` for broader
Windows editions, provider parity, concurrency/retention, physical power-loss
and qualification. O1 remains open for production trust/owner composition,
provider-grant enforcement, restart readmission and joined controller P2.
No hosted run was started for this local-only SHA; no publication, merge, tag
or pin change.

### O1 reconnect listener production-build API seam (2026-12-18)

The worker listener's `run_capability_workers` and explicit
`run_capability_workers_with_reconnect` entry points, plus the RAII
`WorkerSessionGuard`, now compile in normal Linux/macOS builds. The ordinary
entry point continues to pass no reconnect owner, and the reconnect handler
denies reconnect frames without a supplied trusted adoption owner. The owner
is still not instantiated or installed by `run_local_runtime_listener` or the
production O1 runtime composition.

On modified source based on local HEAD
`7ddd88268baaf5b26c3a6c46ce1ae048610d6c46`, `cargo check -p ozmad` passed,
broker-listener tests passed 14/14, and `scripts/preflight.sh` plus
`CI=true scripts/check.sh` passed. The integrated check covered 823 library
tests, 77 binary tests, 26 SQLite tests, Clippy, release/musl builds and
build-only guest helpers. The first preflight caught rustfmt-only attribute
layout; formatting was applied before the passing run. An initial ad hoc exact
test filter omitted its module path and selected zero cases; the corrected
`capability_worker_channel::tests::reconnect_socket_message_without_trusted_adoption_owner_is_denied`
selector passed 1/1.

The exact modified source also passed the P2 cgroup-v2 QEMU replay on QEMU
8.2.2 with provisional Linux 6.18.1. Report
`/tmp/ozmaos-p2-worker-listener-current/boot-report.json` SHA-256
`47f6190eb26fcff1cff692642d5fa6d865b7345af1174d3d86e7b549416da074`; guest
log SHA-256 `3436a2e5e4cf505b53c51c701f104d5af018145e98c9de4455c40ce7d86565c5`.
The report records one launch effect/owner, one fence, late-readiness denial
and cleanup. It still records `production_endpoint=false`, restart readmission
unsupported, synthetic peer/grant policy, A4 grant unwired and
`qualification=none`. This exposes a normal-build API for future composition;
it does not install production reconnect ownership or close joined P2.

### GE12 isolated replay on current CI-consolidation source (2026-12-18)

At source HEAD `fe2bec7b903db52b6897063cb9492184aa0fbfa8`, the focused GE12
replay passed: `resource_graph_lease::durable_tests` 13/13,
`local_lease_coordinator::tests` 5/5, and
`native_process::tests::reduced_memory_samples_survive_backend_restart_until_graph_receipt_commit`
1/1. Coverage includes durable renewal across restart and distinct fencing
domains, fence-and-drain before release, reservation release without claiming
memory reclamation, durable measured-reclamation receipts, retained-sample
recovery, modeled burst denial before lease admission, and protected-service
reservation/authorization after reopen. No live pressure was triggered.

Handoff remains: OzmaOS owns durable host-lease renewal, OS fencing and
retained-memory accounting; SDK owns RL1 fixtures; Ozagia B3 consumes this host
authority while keeping `taskClaim.claimEpoch`, SDK `leaseEpoch`, and
`ResourceLease.fencing_token` distinct. Graphic Equalisation: recipient outcome
is protected-service availability through restart and an isolated modeled
burst; contribution is durable renewal/fencing and restart-recoverable
retained-memory accounting with release separated from measured reclamation;
alternative cost is the competing 4 GiB request waiting for fence/drain and the
replay/recovery overhead. The evidence remains model/fixture evidence, not
physical reclamation or real protected-service backend recovery. Current CI
consolidation remains the priority; no hosted run was started. No publication,
merge, tag, pin change, or approval-gate change.

### Integrated local check for consolidated candidate (2026-12-18)

The exact committed tree at `f4d50d553b5af3216b01d29f9bc5c8b6fafa3f88`
passed `scripts/preflight.sh` and `CI=true scripts/check.sh` locally. The
integrated check passed 823 workspace library tests, 77 binary tests, 26 SQLite
tests, ledger validation for 109 work items, Clippy, release/musl builds and
build-only guest helpers. This is a local candidate; no hosted workflow was
started and prior native Windows results remain scoped to their recorded
execution SHAs. Shared-ledger/path and QEMU fixture defects are fixed; native
Windows shared-vector parity and broader 2C gates remain open. O1 still needs
provisioned trust/capacity inputs, provider-grant effect enforcement, production
owner composition, restart readmission and joined P2.

### O1 serialized listener with root-pinned membership fixture (2026-12-18)

On the current main worktree based on source HEAD `f12d70d`, extended the
existing authorized owner-loop regression
`broker_listener::tests::forwarded_o1_authorized_fixture_uses_one_owner_for_membership_peer_dispatch_grant_and_receipt`.
The fixture now loads explicit test-only Ed25519 membership and revocation keys,
a signed node credential and sequence-1 empty revocation snapshot through
`RootPinnedMeshRuntime`, then sends the control request over the forwarded
Unix listener. The same serialized owner wraps its
`TrustedCapabilityControlAuthorizer` with `MembershipGatedO1Authorizer`, then
verifies membership and peer policy, resolves the dispatch, checks the fixture
grant, records one receipt and reaches the fixture effect once. The focused
selector passed 1/1. This exercises the joined authorization path with fixture
trust; it does not establish production key provenance/config or enable
production effects. Production `NoLifecycleEffects` and `mesh_workloads: None`
remain unchanged. After this test-only integration, `CI=true scripts/check.sh`
passed the full workspace, SQLite provider, Clippy, release/musl and build-only
guest-helper checks; `scripts/preflight.sh` and the focused selector passed.

A live revocation-head advance is not currently expressible through public APIs
on the accepted authority. `RootPinnedMeshRuntime` privately owns and locks its
`RevocationJournal` and `FileRevocationAnchor`; another opener cannot safely
mutate that owner, and no O1 owner method ingests a signed successor snapshot.
The test therefore does not fake an update or claim post-update denial. A
future revocation-feed slice must deliver a verified signed snapshot through
the serialized owner, advance the journal and external anchor atomically, then
prove the next control and grant request is denied before receipt/effect state
changes. Production key provenance, live feed, capacity observation, provider
grant checks, shared lease/backend lifecycle composition, worker adoption and
joined P2 remain open. No release, main merge, pin or approval-gate status
changed.

### O1 serialized membership revocation update owner API (2026-12-18)

On source HEAD `53c5408`, `RootPinnedMeshRuntime` now retains its pinned
`PinnedRevocationVerifier` and exposes `accept_signed_revocation_snapshot`,
which advances the existing `FileRevocationAnchor` and `RevocationJournal`
through `accept_revocation_with_anchor`. `MembershipGatedO1Authorizer` exposes
a crate-local owner forwarding method so an O1 owner can apply an update while
it holds the authority and its journal locks. No socket or transport was added;
`run_local_runtime_listener` does not yet poll a revocation-feed queue, so
external trusted feed ingress and production key provenance remain open.

The focused unit regression
`mesh_runtime_policy::tests::serialized_o1_owner_accepts_new_signed_revocation_then_denies_before_grant_receipt_or_effect`
passed 1/1. On one MembershipGatedO1Authorizer instance it first allows a
fixture request, then accepts a correctly signed sequence-2 snapshot revoking
the fixture node, verifies sequence 2 in both durable journal and anchor, and
checks the next preflight and authorization are denied without increasing the
inner grant counter or receipt/effect counters. After dropping and reopening
the authority, loading the revoked membership is denied. The inner controller,
grant, receipt and effect counters are test fixtures; this is not a production
effect path or feed integration. `NoLifecycleEffects`, main's
`mesh_workloads: None`, and approval gates are unchanged.
After this update, `CI=true scripts/check.sh` passed the full 824-test library
suite, 26 SQLite tests, Clippy, release/musl builds and build-only guest helpers;
the focused selector and preflight also passed on this implementation.

### Bounded O1 signed revocation update queue (2026-12-18)

On worktree source HEAD `fab3ca8`, added the bytes-only bounded queue in
`core/ozmad/src/o1_revocation_update.rs`. A queue accepts at most 32 pending
snapshots of at most 256 KiB each (8 MiB aggregate). Submission reports
`TooLarge`, `Full` or `Closed`; owner replies are `Accepted` only after the
pinned verifier, freshness/sequence checks, external anchor and durable journal
commit complete, otherwise `Denied`. The sender accepts no verifier keys or
policy. Snapshot decoding is bounded and strict and occurs on the owner thread.

`MembershipGatedO1Authorizer` holds the optional queue owner. The producer and
authorization path share a submission mutex: each preflight, authorize and
controller grant issuance locks it, drains updates in FIFO order, applies each
through its `RootPinnedMeshRuntime`'s pinned verifier and anchor/journal, then
rechecks membership before peer/grant authorization. The lock defines update
submission versus authorization ordering. A configured sender disconnect is
fail-closed for later O1 authorization; production main passes `None`, so no
feed is currently configured. No new socket or upstream source was added.

Focused checks passed: queue capacity/closure/size test; missing-membership
denial; same-owner signed update, invalid-signature and replay rejection,
revocation and reopen denial; and the forwarded listener case where sequence 2
revokes the node and the next request is denied with unchanged grant/receipt/
effect counters. Test grant/effect handlers remain fixtures. `NoLifecycleEffects`
and `mesh_workloads: None` are unchanged. Production key provenance, trusted
feed acquisition, and feed-to-owner source wiring remain open. No release,
main merge, SDK work or pin change.

Current integrated local candidate is source base
`fab3ca8dcbc8020ee7828add9e0054894b8da7ef` plus implementation diff
SHA-256 `a2d2b48ae43bbc7395cc4a7965534366cf021ca4812bbd63273a6bca9848071c`,
implementation committed locally as `8d6db6906921c3b850016145a60dff8dfb308103`.
`scripts/preflight.sh`, `CI=true scripts/check.sh` (825 workspace library
tests, 77 binary tests, 26 SQLite tests, Clippy, release/musl builds and
build-only guest helpers), and `cargo check -j1 -p ozmad --bin ozmad` passed.
The current-tree admitted-workload QEMU 8.2.2 positive lifecycle and negative
missing-config smoke also passed. Report
`/tmp/ozmaos-current-fab3ca8-qemu/runtime-admitted-workload-e2e-report.json`
SHA-256 is `c292835948b1374c5dfb2b7e169f08f070e90de5d9a2ee6f1f14095d56105d64`;
it remains development-only with `storage_claim_enforcement=observe_only` and
`qualification=none`. Read-only hosted run inspection found no active workflow;
the latest green O1 and 2C runs are on separate SHAs and do not attest this
candidate. Historical code/ledger/fixture failures and runner/setup issues
remain distinguished in the work ledger. Native Windows shared-vector
acceptance and broader 2C gates remain open. O1 still needs trusted production
feed/key provenance, provider-grant enforcement, production owner/lifecycle
restart adoption and joined P2. Main still uses `NoLifecycleEffects` and
`mesh_workloads: None`. No hosted run, push, publication, merge, tag or pin
change.

### Cross-repo O1 development endpoint replay (2026-12-18)

Ran the existing controller worktree at
`/applications/data/projects/ozma-wt/controller-native-p2-endpoint`, branch
`codex/controller-native-p2-endpoint`, HEAD
`18e8139c76eb7c60826092141eeb2989a4237f11`, against the OzmaOS
`o1-p2-dev-endpoint` built with `--features qemu-smoke` from O1 implementation
commit `8d6db6906921c3b850016145a60dff8dfb308103` (binary SHA-256
`150bff17f4f70cc410c62dd25050c730c6e67405ae1e58ba7f8e70b9b97a1da3`).
The focused command
`OZMA_O1_DEV_ENDPOINT_BIN=... cargo test -p ozma-capability-workload --test ozmad_o1_dev_endpoint -- --ignored --nocapture`
passed 2/2: committed Prepare replay after adapter reopen, and the native worker
readiness/revoke/stop path. The endpoint audit reported one committed start
effect, one dropped reply, one replay, one launch delivery, and at most one
live owner; the native worker reached authenticated development readiness and
was fenced/stopped.

This is joined development evidence only. The first case spawns no worker and
has no readiness. The native case uses synthetic membership/controller/provider
authority, has no A4 provider-effect grant, does not verify a production
artifact, uses uncontained best-effort native process-group stop, and leaves
same-owner restart adoption fail-closed. Those gates remain open. No SDK lease
work was duplicated and no cross-repo branch was changed.

### Current-source O1 restart-adoption primitive replay (2026-12-18)

At OzmaOS source commit `8d6db6906921c3b850016145a60dff8dfb308103`,
`cargo test -p ozmad --lib --features qemu-smoke
native_process::tests::supervisor_process_restart_adopts_retained_worker --
--nocapture` passed 1/1. Two fresh Supervisor processes reopened dispatch and
resource-lease journals, authenticated and adopted the same retained worker,
and replayed the exact adoption receipt. Output reported one launch, one
unchanged worker PID, and receipt digest
`118784119d4aa9a84817aee96d021d2c38e7ad8b85398cf8e691504b06677aa7`.
Containment was synthetic cgroup and qualification none.

This confirms the restart primitive on the current code. The P2 endpoint still
reports readmission unsupported because production O1 has not composed this
adoption owner with its serialized controller effects and A4 provider grant.
The fixture uses synthetic authority and does not prove production containment
or close joined P2.

### O1 revocation-feed production boundary review (2026-12-18)

Read-only review of `RootPinnedMeshRuntime` and the mesh plan confirms that
`/etc/ozma/mesh-runtime.json` supplies a local revocation verifier pin and an
optional initial signed snapshot, but does not establish signer provenance,
key rotation or a live feed source. The current snapshot's canonical signed
bytes bind sequence, validity times and revoked `(node_id, public_key_fingerprint)`
pairs; they contain no explicit mesh/audience field. A root-only Unix socket
could be a manual local-ingest adapter when local root is explicitly trusted,
but would not itself establish production feed trust.

Before production feed wiring, define the authenticated source identity,
signer provenance and rotation, and whether each mesh has a distinct pinned key
or the signed format needs audience binding. Verify update ordering against
control and grant calls, invalid/replayed/expired/oversized input, queue
exhaustion and disconnect, stale-feed failure, and recovery where the external
anchor advances before the journal write. The existing queue remains optional
and main passes `None`; no key or feed source was invented.

### GE12 current-tree isolated replay (2026-12-18)

Revalidated on local main HEAD `0c06e436a584db77ef413b134f3656c7391979ae`.
The focused isolated tests passed: `resource_graph_lease::durable_tests`
13/13, `local_lease_coordinator::tests` 5/5, and
`native_process::tests::reduced_memory_samples_survive_backend_restart_until_graph_receipt_commit`
1/1. Coverage includes durable lease renewal and restart fencing, release
separated from measured reclamation, restart-recovered retained-memory samples,
denial before lease creation in a modeled burst, and protected-service
authorization after reopen. No live pressure was triggered.

Handoff: OzmaOS owns durable lease renewal, fencing and retained-memory
accounting; SDK owns RL1 fixtures; Ozagia B3 consumes host authority while
keeping `taskClaim.claimEpoch`, host `leaseEpoch`, and
`ResourceLease.fencing_token` distinct. Graphic Equalisation: recipient outcome
is protected-service availability in isolated replay; contribution is durable
renewal, fencing and restart-recoverable retained-memory accounting; alternative
cost is a competing 4 GiB request waiting for fence/drain plus replay and
recovery overhead. Evidence is model/fixture level: reservation release does
not prove physical reclamation, and protected-service authorization replay does
not demonstrate real backend recovery. Production O1 composition, SDK RL1 and
Ozagia B3 integration remain open. No hosted run, publication, merge, tag or pin
change.

### CI consolidation current-tree integrated candidate (2026-12-18)

Current local `main` HEAD `0c06e436a584db77ef413b134f3656c7391979ae` passed
`scripts/preflight.sh` and `CI=true scripts/check.sh`. The integrated check
passed 826 library tests, 77 binary tests, 26 SQLite tests, Clippy,
release/musl builds, and all feature-gated guest helper builds (build-only).
No source changes were made by the validation.

Windows GNU shared-vector conformance passed 11/11 under Wine, including
file-entry row and change-feed capacity, receipt and logical-byte capacity,
settings and sequenced-log reopen/replay. The Windows workload-capacity
selectors passed 2/2, covering pending starts/stops and a reopened Lost
desired-Running record after policy reduction. Wine emitted its missing
`wine32`/display diagnostics; both selected suites executed and exited zero.
This is local Windows GNU/Wine evidence, not native Windows evidence.

The same source HEAD passed `scripts/qemu-cgroup-v2-smoke.sh --p2` under QEMU
8.2.2 with the provisional Linux 6.18.1 input. The strict report validator
passed. Report `/tmp/ozmaos-ci-consolidation-0c06e43-p2/boot-report.json`
SHA-256 `08e1df17d046eacee5b4fc28e290802e706cfcd7db5bee37def4b4fcc1eaeea3`,
guest log SHA-256
`ef0f21e3183245c00855ef948f679469ccf0ea17db260ec82b7ce8c3836dbc76`, and
compressed initramfs SHA-256
`5ea496b494969dc0d8235fdc63cc680ea5ca068511ac10fb0c17159b9dc9aa19`. It
records one owner/effect, authenticated readiness retry, exact receipt replay
after reopen, revoke/fence/drain, late-readiness denial, and cleanup. It also
records `production_endpoint=false`, restart readmission unsupported, synthetic
peer/grant policy, A4 grant unwired, and qualification `none`; this remains
fixture evidence and does not close joined P2.

The admitted-workload fixture from the historical failed hosted step was also
rerun on this HEAD:
`scripts/qemu-runtime-admitted-workload-e2e-smoke.sh` passed its signed-app
Submit/Get/Stop path, exclusive-storage conflict/stop/reclaim case, and negative
Submit denial without backend and budget configuration. Report
`/tmp/ozmaos-ci-consolidation-0c06e43-admitted-e2e/runtime-admitted-workload-e2e-report.json`
SHA-256 `03d118f13c9765c45456bc142c2b5649507ad7fdf0eb5bc4ae32f4bbb61c0a45`;
positive and negative guest logs SHA-256
`0d122a4ec6ade132435c3f9d84fddcfd81b649004afa71f2cbe9bbdcd5b0fbb5` and
`0fe9131e59646dc510afb7fbe51cedbc8ee28887c79fa3ffb764f8c310e258f4`.
Storage claim enforcement remains `observe_only`; classification is
development-only and qualification `none`.

No workflow was active when checked. The latest hosted O1 and 2C successes
remain on their recorded separate SHAs, so this local candidate is not
hosted-green. The previously recorded shared-ledger/path and QEMU fixture
defects remain fixed by their later code/ledger changes; earlier package-source
HTTP 403 and canceled macOS attempts were runner/setup issues recovered by
reruns. Native Windows shared-vector acceptance is evidenced for the unchanged
Windows execution scope by hosted run `49968692472` on
`8ef3f9f62d9ecfea5deeab449cf44978468f1f1d`: the Windows host suite reported
229 passed and 5 ignored, including shared file-entry snapshot/feed/mutation/
move, settings, receipt/logical-byte capacity and sequenced-log vectors. A
current-source diff confirms the Windows host/SDK, shared vectors, workflow,
Windows dependencies and manifests are unchanged through the current
candidate. This transfers the Windows-scope evidence, not whole-tree hosted
green status. Broader 2C remains open for the other editions and providers,
concurrency/retention, physical power-loss and qualification gates.
The hosted suite also exercised concrete 2C.4/2C.5 cases: eight-worker Named
Pipe saturation and shutdown drain, queued-client admission after release,
exact concurrent Submit replay, concurrent durable Stop receipt reservation,
active-workload caps across pending and reopened Lost records, and workload
limit validation. Log tests covered persistent rate quotas/drop counters,
replay without consuming rate, and retention-gap reporting; the signed SCM run
recorded 324 accepted and 376 dropped bytes at a 1,024-byte quota. These cases
passed in the same native suite and SCM report; broader concurrency and
retention bounds remain open.
Production O1 trust/composition, provider grants, restart readmission and
joined P2 remain open. No hosted run, publication, merge, tag or pin change.

### 2C narrow provider/vector reconciliation (2026-12-18)

At code candidate `abb2b6532ab5a86c9a731c0dcd181858db569bee`,
`python3 scripts/run-storage-conformance.py --report
/tmp/ozmaos-2c-reconciliation-abb2b65-storage.json` passed 49 of 50 checks.
Report SHA-256 is
`dfb3d551a6738cb227cb3f1e62001fd0fca75b17874f64095cb17b65a0042cce`. Core
LocalItemStore, Core SQLite, and the Python SQLite reference passed the
selected shared storage, request-ID conflict, file-entry snapshot/feed/mutation,
capacity, settings/log, receipt, and byte-quota checks. The one reported skip is
the Windows memory/SQLite provider selectors, which run in the native Windows
host suite rather than this Linux runner.

The Windows cell is evidenced by hosted run `49968692472` on
`8ef3f9f62d9ecfea5deeab449cf44978468f1f1d`: its Windows host suite passed
229 tests with 5 child-fixture tests ignored, including the shared file-entry,
settings, receipt/logical-byte capacity, and sequenced-log vectors. The Windows
host/SDK, shared vectors, their dependencies, workflow and manifests are
unchanged through the current candidate. This reconciles the selected shared
provider/vector slice across Core, Python, and native Windows. It does not close
the full provider matrix, other-edition, broader concurrency/retention,
physical power-loss, production authority, or qualification gates. Reported
limitations also retain different provider-specific conflict receipts and the
lack of an end-to-end changed-body request ID over the signed Windows pipe.


### GE12 ownership handoff and isolated replay (2026-12-18)

GE12 coordination is recorded as: OzmaOS owns durable lease renewal and
retained-memory accounting; SDK owns RL1 fixtures; Ozagia B3 consumes host
authority while keeping `taskClaim.claimEpoch`, host `leaseEpoch`, and
`ResourceLease.fencing_token` separate.

On local main HEAD `abb2b6532ab5a86c9a731c0dcd181858db569bee`, isolated replay
passed `resource_graph_lease::durable_tests` 13/13,
`local_lease_coordinator::tests` 5/5, and retained-memory sample receipt
recovery across backend restart 1/1. Coverage includes restart/fencing, release
separately from measured reclamation, a durable reclamation receipt, modeled
pressure rejection before lease admission, and protected-service recovery
across reopen/burst. No live pressure was triggered.

Graphic Equalisation: recipient outcome is protected-service availability in
isolated replay; contribution is durable lease authority, fencing and
restart-recoverable retained-memory evidence; alternative cost is one synthetic
4 GiB request delayed until competing capacity is fenced and drained, plus
replay/recovery overhead. This is model/fixture evidence: release does not
prove physical reclamation, and replay does not prove real protected-service
recovery. Production O1 composition, SDK RL1 and Ozagia B3 integration remain
open. Existing pins and approval gates are unchanged; no hosted run,
publication, merge, tag or pin change.


### CI consolidation exact-HEAD revalidation (2026-12-18)

`CI=true scripts/check.sh` completed successfully on local main HEAD
`5b714bfde2450e90a2d28a2f40f1ff3b7fa93cbc`. This includes preflight, the
Linux workspace/profile checks, Clippy, release and musl builds, SQLite checks,
and build-only feature-gated guest helpers. Changes since code candidate
`0c06e436a584db77ef413b134f3656c7391979ae` are documentation-only; Windows
GNU/Wine, QEMU P2 and admitted-workload evidence, and the hosted native Windows
execution-scope evidence remain applicable to unchanged source inputs.

No hosted workflow was active. Hosted O1 and 2C green runs remain on separate
older SHAs, so this exact local HEAD is not hosted-green. The branch remains
unpublished; no merge, tag or pin change. Existing 2C breadth and production
O1 trust/composition and joined P2 gates remain open.


### Current-source joined O1 adapter replay (2026-12-18)

Built `o1-p2-dev-endpoint` with `--features qemu-smoke` from OzmaOS HEAD
`0b0f602ccec3a2bbe4f479a7f758085a4341781e`; binary SHA-256
`150bff17f4f70cc410c62dd25050c730c6e67405ae1e58ba7f8e70b9b97a1da3`. Ran
the ignored `ozmad_o1_dev_endpoint` integration in the existing clean
controller worktree at HEAD `18e8139c76eb7c60826092141eeb2989a4237f11`; 2/2
passed. Retained audits are
[logical-audit.json](evidence/o1-p2-current-2026-12-18/logical-audit.json)
(SHA-256 `b868989424535b582b2c5c0466bc7a7d7b1e5b8de06f97fe4bce3ef7493bbaaf`)
and
[native-audit.json](evidence/o1-p2-current-2026-12-18/native-audit.json)
(SHA-256 `65fd3089e0e1c49c95e0379263cb1048e8a949d12a59cc749220cb042fffc898`).

Both runs show one committed start, one dropped reply with exact replay, one
launch delivery and one fence. The native worker reached authenticated
development readiness with at most one live owner and zero live owners after
cleanup; its process exited. This is joined development evidence only: the
authority is synthetic, A4 provider-effect grants are not enforced, the host
backend is uncontained best-effort process-group mode, readiness uses a
development resolver, same-owner endpoint restart/readmission is unsupported,
and production artifact verification is absent. The P2 production gate remains
open. No SDK lease work, branch, pin or hosted run changed.


### O1 ownership and A4 grant-boundary review (2026-12-18)

Response to the Kiro handoff: the controller owns the adapter behind
`ozma-capability::WorkloadBackend` and Supervisor integration; OzmaOS owns the
versioned O1 Unix endpoint, trusted admission and effect owner, durable O1
receipts, and host workload backend. The adapter calls O1 and does not reach
into OzmaOS RuntimeServices directly.

Keep the signing and authorization boundaries separate. OzmaOS `ozc1_`
authorizes a controller's lifecycle request to Ozmad. SDK A44's
`context.provider_grant` and `pg1_` token authorize a capability's request to
a domain provider. A provider effect requires both controller route
authorization and that provider's own request-bound grant, checked at the
provider effect boundary. Neither credential is accepted as the other.

Reviewed SDK A44 draft at `sdk-a44` HEAD
`89695df0d424e789a0c9102e47dbb2f21b52afb0`; its provider-grant section remains
pending joint review, so this is an OS boundary recommendation, not promotion
of the candidate contract. Pins `549db9b` and `cb78be1` remain unchanged; no
legacy compatibility path is needed for this unpublished migration. The
current controller adapter replay is recorded above. Production O1 effect
composition, provider-grant issuance/delivery/enforcement through the worker
boundary, restart readmission and joined production P2 remain open.


### O1 read-only backend capabilities query (2026-12-18)

On the local source tree based on HEAD
`ea5458c137486e70b6955adfb5318a21e1dda366`, `RuntimeO1Handler` now handles
the authorized `Capabilities` operation through the existing serialized
`RuntimeHandler` owner. It returns the selected workload backend's actual
enforcement declaration and persists/replays the exact O1 receipt. If no
admitted backend is available, the query is unavailable. Lifecycle mutations
remain deny-only.

The focused test
`cargo test -p ozmad --lib read_only_observation_and_backend_capabilities_are_receipted_and_mutations_stay_denied -- --nocapture`
passed 1/1: hard artifact verification and unsupported containment were
reported as declared, the exact query retry replayed, and `Start` remained
denied. `scripts/preflight.sh` and `CI=true scripts/check.sh` passed on the same
source tree, including SQLite, Clippy, release/musl and build-only helper
checks.

The adjacent `scripts/qemu-cgroup-v2-smoke.sh --p2` replay also passed on this
tree under QEMU 8.2.2. Retained [report](evidence/capability-p2-o1-capabilities-2026-12-18/boot-report.json)
SHA-256 is `05d1a8d0f1bb2ad1aa33fe572594e77d88eb359474629e854b3b66ea2c66239e`;
[QEMU log](evidence/capability-p2-o1-capabilities-2026-12-18/qemu.log) SHA-256
is `61e6a3a229622a4a35739d6c32ebd3b96350f92116d6aa9d3fc27127f9651a6a`. This
is development fixture evidence and does not exercise the new production
callback: report fields retain `production_endpoint=false`, synthetic peer and
controller grant, A4 grant unwired, restart readmission unsupported, and
qualification `none`. No live pressure was triggered.

Production lifecycle effects, trusted authority/feed provenance, provider-grant
issuance and enforcement across the worker boundary, and joined production P2
remain open. No hosted run, publication, merge, tag or pin change.


### GE12 current-head isolated replay and ownership handoff (2026-12-18)

Revalidated on local `main` HEAD `217cb5a080f1110b0cc81200432993c113a7ccaf`:
`cargo test -p ozmad resource_graph_lease::durable_tests --lib --
--test-threads=1` passed 13/13; `cargo test -p ozmad
local_lease_coordinator::tests --lib -- --test-threads=1` passed 5/5; and
`cargo test -p ozmad
reduced_memory_samples_survive_backend_restart_until_graph_receipt_commit
--lib -- --test-threads=1` passed 1/1. The replay covers durable lease
renewal across restart, distinct host lease and OS fencing epochs, release
without claiming reclamation, fenced durable measurement receipts, pressure
rejection before lease admission, and protected-service reservation and
authorization across reopen and burst. No live pressure was triggered.

Handoff: OzmaOS owns durable lease renewal and retained-memory accounting; SDK
owns RL1 fixtures; Ozagia B3 consumes host authority. Keep
`taskClaim.claimEpoch`, SDK lease epoch and `ResourceLease.fencing_token`
distinct. Graphic Equalisation: recipient outcome is protected-service
availability through isolated restart and burst replay; contribution is durable
renewal, fencing and restart-recoverable retained-memory evidence; alternative
cost is a competing synthetic 4 GiB request waiting for fence/drain plus replay
and recovery overhead. Reservation release is not measured reclamation; only a
persisted lease-bound receipt records measured reduction. This fixture/model
evidence does not establish physical reclamation or real protected-service
backend recovery. Production composition, SDK RL1 consumption and Ozagia B3
integration remain open. CI consolidation and existing approval gates remain
active; no hosted run, publication, merge, tag or pin change.


### GE12 current-head isolated replay and handoff (2026-12-18)

At source HEAD `b7a87becf5b693d8070d78f6434b6982a1be1799`, the focused durable
resource-graph replay passed 13/13, including lease renewal across restart,
epoch separation and fencing, reservation release without a reclamation claim,
the fenced durable measured-reclamation receipt path, refusal before lease
creation when burst demand exceeds the model budget, and protected-service
reservation and authorization after reopen. The retained-memory sample test
passed 1/1: before/after observations survive backend restart until the graph
receipt commits. An initial `--exact` selector matched zero tests; the corrected
non-exact selector passed 1/1. These are isolated model/backend tests; no live
pressure was triggered.

Handoff remains: OzmaOS owns durable lease renewal, OS fencing, and retained-
memory accounting; SDK owns RL1 fixtures; Ozagia B3 consumes host authority.
Keep Ozagia `taskClaim.claimEpoch`, SDK lease epoch and
`ResourceLease.fencing_token` distinct. Graphic Equalisation: recipient outcome
is protected-service authorization through restart and modeled burst;
contribution is durable renewal/fencing and retained-memory evidence bound to a
fenced lease; alternative cost is delaying a competing 4 GiB request through
fence/drain plus replay and recovery overhead. Reservation release only returns
modeled capacity; reclamation is counted only with a persisted, lease-bound
measurement receipt. This does not establish physical memory reclamation or a
real protected-service backend restart/recovery path. Production integration,
SDK RL1 consumption, and Ozagia B3 integration remain open. Current CI
consolidation priority and approval gates are unchanged; no hosted run,
publication, merge, tag or pin change.


### CI consolidation current-head reconciliation (2026-12-18)

Local `main` is at `b7a87becf5b693d8070d78f6434b6982a1be1799`, 85 commits
ahead of `origin/main` `0090e2753f8263328bec5d56d12c07ec67ab8c3c`. A read-only
fetch confirmed the remote head is unchanged. No hosted workflow is active.
Latest hosted O1 run `49975609313` passed on
`bb94e76d5c9741b9c657db1d1e4a5ef651064f12`; latest hosted 2C run `49968692472`
passed on `8ef3f9f62d9ecfea5deeab449cf44978468f1f1d`. Neither SHA is an ancestor
of this candidate, so neither is whole-candidate hosted evidence. The Windows
host execution inputs tested by `49968692472` are unchanged through this HEAD
(`git diff --quiet 8ef3f9f..HEAD` over the Windows host/SDK, broker contracts,
settings/runtime services, workflow, test vectors and manifests returned 0);
this preserves the bounded native Windows evidence, not full 2C completion.

The current source candidate passed `scripts/preflight.sh` and
`CI=true scripts/check.sh` locally; after the documentation-only GE12 update,
preflight and ledger evidence-policy checks passed again. Current QEMU P2
evidence remains development-only: report
`docs/evidence/capability-p2-o1-capabilities-2026-12-18/boot-report.json`
SHA-256 `05d1a8d0f1bb2ad1aa33fe572594e77d88eb359474629e854b3b66ea2c66239e`,
guest log SHA-256
`61e6a3a229622a4a35739d6c32ebd3b96350f92116d6aa9d3fc27127f9651a6a`.
It demonstrates one owner/effect, authenticated readiness retry, exact outer
receipt replay, revoke/fence/drain and cleanup. It explicitly reports
`production_endpoint=false`, `readmit_after_restart=unsupported`, synthetic
peer/controller authority, A4 grant unwired and qualification `none`.

Failure classification remains: hosted run `49968268988` failed because its
admitted-workload fixture omitted O1 trust inputs and Submit was correctly
denied; fixture defects in the shared-ledger paths, Windows capacity and QEMU
inputs were code/ledger/fixture failures repaired by later changes. The
packages.microsoft.com HTTP 403 and canceled macOS attempt were runner/setup
issues recovered by reruns. Remaining 2C gates include broader native Windows
shared-vector acceptance, editions/provider parity, concurrency/retention,
physical power-loss and qualification. Remaining O1 gates include production
trust and owner composition, provider-grant enforcement, restart adoption and
joined P2. Local integrated checks are green, but no hosted run was started
because this candidate is unpublished; no push, publication, merge, tag or pin
change was made.


### Current-head admitted-workload QEMU fixture replay (2026-12-18)

On local `main` commit `e1e64135158bcae759628e83d3fcf698e4460893`, after local
preflight, `scripts/qemu-runtime-admitted-workload-e2e-smoke.sh` passed under
QEMU 8.2.2. The positive boot completed signed app Submit/Get/Stop and
exclusive-storage conflict/stop/reclaim. The negative boot denied Submit with
backend and budget configuration absent. This reproduces the previously failed
hosted fixture on the current candidate; the earlier failure at
`49968268988` was a fixture omission of O1 trust inputs, with fail-closed
denial as intended, not runner instability.

Retained artifacts: [report](evidence/ci-current-e1e641-admitted-e2e/boot-report.json)
SHA-256 `cf381b6c3e37cb70c0beea06718f6436634cdb69e2f823d53bad295c2b308d70`,
[positive log](evidence/ci-current-e1e641-admitted-e2e/positive.log) SHA-256
`cd0813875b3105d21d48ea1a97b182d2bfbd7d337e1836fbd1746886d1cf5939`, and
[negative log](evidence/ci-current-e1e641-admitted-e2e/negative.log) SHA-256
`94d26a92e1dd5cd93c0bebd2e9c4d4ff077f586411da1edc3dcd222d8ffb524a`. Inputs:
provisional kernel SHA-256
`83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`, static
ozmad SHA-256 `f30bd209e5f02e48572234927eb8350f58b640701cd7ab43816825f6a6321cd8`,
and BusyBox SHA-256
`dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14`.
The report is development-only, records storage enforcement as
`observe_only`, and qualification as `none`; no live resource pressure was
triggered. This closes the current-source QEMU fixture replay, not whole-tree
hosted CI or production resource enforcement.


### Current-head CI dependency checks: ledger and Windows capacity (2026-12-18)

On commit `eb7fc43872cf3668a82c86bdc34ab690507375b7`, the shared ledger/path
checks passed in `scripts/preflight.sh`, including ledger evidence-path policy,
contract references and whitespace. The Windows GNU capacity selectors passed
under Wine: `active_workload_cap_counts_pending_starts_and_pending_stops`
(1/1) and
`reopened_active_workload_cap_counts_lost_running_records_after_policy_reduction`
(1/1). Wine printed missing `wine32` and display-driver diagnostics, but both
test executables ran and exited successfully. This is current-source
Windows-GNU/Wine evidence, distinct from native Windows evidence in hosted run
`49968692472`; neither local selector establishes whole-tree native Windows
coverage. No hosted run was started.


### Current-source joined O1 adapter replay (2026-12-18)

Built `o1-p2-dev-endpoint` from OzmaOS commit
`e79088c2bc3c4fac45eb51fdfabb9ad5048bf72d`, binary SHA-256
`67d491b36ff58cce985ec1d24dbc932f339b8cea99873a3665dd9a49de114380`. Ran the
existing ignored adapter suite in the clean controller worktree
`controller-native-p2-endpoint` at `18e8139c76eb7c60826092141eeb2989a4237f11`;
`cargo test --locked --offline -p ozma-capability-workload --test ozmad_o1_dev_endpoint -- --ignored --nocapture`
passed 2/2. Audits are retained
in [logical-audit.json](evidence/o1-p2-current-e790/logical-audit.json), SHA-256
`bd931b2c5d99a40ee6454e9e79407883d46e4b2e1b01dac7c61b1ae623aba99e`, and
[native-audit.json](evidence/o1-p2-current-e790/native-audit.json), SHA-256
`44d0f4a0442a761ade1e0be36dc182bfdc7c1c8f86c9b1bf89df5e4477754a87`.

Coverage includes a dropped Prepare reply and exact replay after adapter reopen,
one committed start, one launch delivery, native development readiness, a
maximum of one live owner, revoke/stop, and zero owners at cleanup. This joined
development result still has synthetic membership/controller/provider
authority, no A4 provider-effect grant, no production artifact verification,
uncontained best-effort process-group stop, and no same-owner endpoint restart
adoption. Logical mode spawns no worker and has no readiness. It therefore does
not complete the requested restart/readmit/reconcile lifecycle or production
P2. No controller files were changed; audit outputs were written to `/tmp`
before being copied here. Pins and approval gates remain unchanged.

### P2 restart-owner composition audit (2026-12-18)

The local test confirms why P2 restart remains open. In
`capability_control_lifecycle.rs`, `CapabilityWorkerReconnectOwner` privately
owns its `CapabilityWorkerControl`, `MeshWorkloadService` and current authority
behind a separate mutex; `CapabilityLifecycleHandler` independently receives
mutable control/service/backend/launch-registry references. The native
development endpoint refuses a non-empty state directory, and its worker
listener currently uses the no-reconnect-owner path. Production main likewise
does not install a reconnect owner and still supplies `NoLifecycleEffects` for
O1 mutations. Restart support must route lifecycle commands and reconnect
adoption through one serialized owner of the same dispatch writer, lease
service, native backend, launch registry and receipts. Opening a second
`CapabilityWorkerControl` for the same journal would violate that owner model.
This is a design constraint for the next O1/P2 implementation slice; no
restart capability or production effect is claimed here.

Follow-up: `CapabilityWorkerReconnectOwner::set_current_authority` now checks
the Reconcile operation, validates the current dispatch controller and stores
that authority while holding one state lock. This removes the former
check/reacquire window in which dispatch state could change between validation
and installation. The retained-worker restart adoption selector passed 1/1 in
20.23 seconds on source based on commit `5a237705213e014ec88d446d7f78025efdd464f9`
(implementation diff SHA-256
`30c12adcd522d436a407752d96e80329afae4527e81b45caa9a4dd6cc4599750`). This
exercises synthetic-cgroup restart adoption only; it does not compose this
owner with the joined controller endpoint or enable production O1 effects.

### O1 reconnect readmission clock freshness and ledger repair (2026-12-18)

On working-tree source based on HEAD
`217cb5a080f1110b0cc81200432993c113a7ccaf`, reconnect adoption now samples a
fresh `SystemTime` and Linux `CLOCK_BOOTTIME` value immediately before lease
readmission, preserves the trusted observation-age limit, and rejects
unavailable or regressed time. The owner advances its stored time sample
monotonically on Reconcile and rejects a later Reconcile sample that regresses.
Production construction uses the runtime kernel clock; the deterministic
synthetic-cgroup fixture injects its matching boot-time sample.

The clock regression selector passed 1/1, and the feature-gated
`reconnect_listener_retry_after_lost_acceptance_reuses_adopted_owner` replay
passed 1/1, including lost acceptance followed by exact reconnect retry.
`scripts/preflight.sh` and `CI=true scripts/check.sh` passed on this source tree.
The integrated check includes workspace tests, 26 SQLite tests, Clippy,
release and musl builds, and build-only guest helpers. An initial fixture run
exposed its synthetic timestamp mismatch with the production boot clock; the
fixture now injects the matching deterministic source. No hosted run was
started.

CI consolidation found that `scripts/check.sh` rejected ledger evidence labels
already used by current items and unresolved prerequisite IDs. The validator
now accepts the existing `locally-validated`, `qemu-tested`, and
`joined-development-tested` evidence levels with scoped meanings in the
engineering process, and dangling dependency references were linked to
existing gates or explicit gate entries. The integrated ledger validation and
preflight now pass. The local candidate is not hosted-green; the existing
native Windows run remains evidence for its recorded older SHA only.

Working-tree file SHA-256: `capability_control_lifecycle.rs`
`e397fbe5b62172071de52f313819b1f64cd11e58292741aa4f7201f685842713`,
`native_process.rs`
`f9b40294239f707a6eb97fbc8b5c6fa6679bfb5bb6d5b0aa5e9adcc40aa180a0`, and
`scripts/check.sh`
`dcb35e34ae88095840bb5645cf8f2c6cef184ab134863bc36a8b08484017a0db`.
This is isolated joined-development evidence; production runtime owner
composition, provider-grant enforcement, joined controller restart/readmission,
and production P2 remain open. No pin, publication, merge, tag or approval
gate changed.

### Current-source QEMU P2 replay (2026-12-18)

After local preflight, `scripts/qemu-cgroup-v2-smoke.sh --p2` passed on the
working tree based on HEAD `217cb5a080f1110b0cc81200432993c113a7ccaf`, using
QEMU 8.2.2 and the available Linux 6.18.1 kernel (SHA-256
`1dae1dd9ae8a0ede1b31467e7667d69256bc63e007848c4e51a2cf848b1bac8a`). The
closed report validates and records authenticated worker readiness, exact
retry after an interrupted reply, one live owner/effect, revoke/fence/drain,
late-readiness denial, and cgroup cleanup. Retained [report](evidence/o1-current-head-217cb5a-qemu-p2/boot-report.json)
SHA-256 `25674a5588fa6bf6c13e5d4cd8890e0e06431e77281a69aadd54f178b8f84fbc`
and [serial log](evidence/o1-current-head-217cb5a-qemu-p2/qemu.log) SHA-256
`6131fda3679061c35258570ed1b7eb1d7ec14ec7b02f8da89332dc81f5c5f9cf`.

The report remains development-only: `production_endpoint=false`, synthetic
peer/controller authority, A4 grant not wired, restart readmission unsupported,
and qualification `none`. The first attempt used a root-only `/boot` kernel
path and stopped before launching QEMU; retrying with the readable cached
development kernel passed, so this was an input-permission issue rather than a
guest or runner failure. No host pressure or production resource claim is
established. No hosted run, publication, merge, tag or pin change.

### CI consolidation after local checkpoint (2026-12-18)

Read-only fetch confirmed `origin/main` remains
`0090e2753f8263328bec5d56d12c07ec67ab8c3c`. Local `main` is committed at
`54f0ca0ed7adc6c357dba44ea2b27459122e1488`, 92 commits ahead with the remote
head as merge-base and no divergence. The latest hosted O1 run
`49975609313` is green on `bb94e76d5c9741b9c657db1d1e4a5ef651064f12`; hosted 2C
run `49968692472` is green on `8ef3f9f62d9ecfea5deeab449cf44978468f1f1d`.
Neither SHA is an ancestor of the current candidate. A read-only run-list query
found no active hosted workflow.

`CI=true scripts/check.sh` passed on the exact source/evidence tree immediately
before the local commit; post-commit `scripts/preflight.sh` passed. The current
candidate has local integration evidence, including the validated QEMU P2
replay, but is not hosted-green. No push, publication, merge, tag or pin change
was made. Existing 2C and production O1 gates remain open.

### Ozagia B3 host-lease handoff evidence review (2026-12-18)

The host-side checks ran with local `main` at
`fe263d5bbe7e81e27c7d0eb297ab11de2d64d694`; the tested source is based on
`54f0ca0ed7adc6c357dba44ea2b27459122e1488`. The evidence was recorded in
documentation commits `04015e74b9dfb249b7b02c42ff5f7f441b2202ad` and
`87a71db0b9da8af2a4de2ca279c955553cf763a5`. `ResourceLease` in
[`resource_graph_lease.rs`](../core/ozmad/src/model/resource_graph_lease.rs#L144) records
`lease_id`, request and owner, workload/policy identity, issuer/node, claim and
permitted operations, expiry, host `lease_epoch`, OS `fencing_token`, boot
epoch, and phase. `ResourceLeaseRenewalRequest` at
[`resource_graph_lease.rs:54`](../core/ozmad/src/model/resource_graph_lease.rs#L54)
compare-and-swaps lease ID,
owner, lease epoch, fencing token, and previous expiry.

With `CARGO_BUILD_JOBS=1` and targets under `/applications/data`, the current
source selectors passed: `resource_graph_lease::durable_tests` 13/13,
`local_lease_coordinator::tests` 5/5, and
`native_process::tests::reduced_memory_samples_survive_backend_restart_until_graph_receipt_commit`
1/1. The durable renewal replay advances `lease_epoch`, leaves the OS fence
token unchanged, denies the old epoch, and recovers exact retry and pending
fence state after journal reopen. The release-only replay returns reservation
capacity only after a newer fence is acknowledged and effects are drained; it
explicitly makes no reclamation claim. The measured-reclamation receipt replay
binds before/after samples to lease ID, lease epoch, fence token, cgroup device
and inode, and boot epoch, then recovers the receipt after reopen. These
samples are synthetic fixtures. The native-process restart test also injects
samples; it proves their retention through backend restart, not a live cgroup
measurement. Production cgroup code at
[`cgroup_v2.rs:480`](../core/ozmad/src/cgroup_v2.rs#L480) samples
`memory.current` around an empty cgroup, but no live pressure or
physical/shared-page reclamation was tested.

Ozagia B3 was reviewed at branch `codex/ozagia-b3-admission`, HEAD
`6b88370cc339932172b76fc15fa2dad124459332`. Its offline
`ozagia-project-task-journal` suite passed 54/54 using one Cargo job. In
`rust/noncore/project-task-journal/src/admission_adapter.rs`,
`AdmissionRequest` in
`rust/noncore/project-task-journal/src/admission_adapter.rs:37` takes
caller-provided budget/capacity numbers and returns `QualifiedClaim` from
`rust/noncore/project-task-journal/src/lib.rs:258`; that record carries task
address, snapshot/revision pins, owner/generation and receipts. The B3
`CoordinatorState.epoch` fences
per-task pause/resume/revoke transitions. The README explicitly says this
adapter cannot validate host leases or reserve capacity. Those task/control
epochs are not the OzmaOS host `lease_epoch` or `fencing_token`, and no B3
binding to OzmaOS `ResourceLease.lease_id`/owner/workload authority exists.
No mapping from the requested `taskClaim.claimEpoch` to a host lease or OS fence
is implemented in this B3 checkout.

The related admitted-workload fixture was rerun on this source with QEMU 8.2.2.
Its retained [report](evidence/ci-fe263d5-admitted-workload-qemu/runtime-admitted-workload-e2e-report.json)
SHA-256 is `a459fd499251c46a81e1e2ffafcd8881d179c376ba46c34d326f15e1f4310429`.
The raw positive and negative logs are retained losslessly as
[`positive.log.gz`](evidence/ci-fe263d5-admitted-workload-qemu/qemu-admitted-workload-positive.log.gz)
and
[`negative.log.gz`](evidence/ci-fe263d5-admitted-workload-qemu/qemu-admitted-workload-negative.log.gz);
their decompressed SHA-256 values are
`85f8021762e97ca728a2943f8a83907bf6ab7f2cc0254dc04e17600441228992` and
`49ca1650fc8f802695b42a9afec0d3928d4324e464a65282fd643a689cb55c70`.
The compressed files have SHA-256 values
`920834580a2fb5146d3ae9d7de38f3498d25e3caf41d5026a0c3ddf7edbc2bcf` and
`a6820e0fc604010228e2a4f08ba9d78220c4d6b30e9beb8ce3d094c08eb9b6b0`.
It passes the signed-app workload lifecycle and fail-closed missing-config
case, but reports `storage_claim_enforcement=observe_only`; it does not test
lease renewal, fencing, restart adoption, or reclamation.

Handoff: B3 must consume the OzmaOS-issued lease identity and validate its
owner/workload binding, host renewal epoch, OS fence token, expiry and boot
domain at admission and effect dispatch; keep B3 task claim/control epochs,
SDK service-lease epochs, host `lease_epoch`, and `ResourceLease.fencing_token`
separate. Restart/adoption must retain one serialized host lease owner and
deny stale epochs. Reservation release must remain distinct from measured
reclamation; a receipt is accepted only for the exact fenced/drained lease and
decreasing cgroup charge. The unproven conditions are B3 host-grant/lease
integration, production O1 owner and effect composition, restart readmission
through that owner, actual post-drain cgroup sampling under a controlled
workload, physical/shared-memory reclamation, and protected-service recovery
on a real backend. The current admitted-workload QEMU fixture replay is
development-only and does not cover these lease gates. No live pressure or
service change occurred; approvals, SDK pins, publication, merge and tag state
are unchanged.

### Ozagia B3 current-head handoff checkpoint (2026-12-18)

Rechecked at local `main` HEAD
`1dc4f34e07f3a58ca9374a8979e49c6a0826ea8e`; all focused builds used one Cargo
job and the repository target directory under `/applications/data`. The
current-tree isolated checks passed: `resource_graph_lease::durable_tests`
13/13, `local_lease_coordinator::tests` 5/5, and
`native_process::tests::reduced_memory_samples_survive_backend_restart_until_graph_receipt_commit`
1/1.

Current evidence for the host authority shape is
[`ResourceLease`](../core/ozmad/src/model/resource_graph_lease.rs#L144): its
lease ID binds request, owner, workload/policy digests, issuer/node, claim,
permitted operations, expiry, host `lease_epoch`, OS `fencing_token`, boot
epoch and phase. The durable-renewal replay at
[`resource_graph_lease.rs:1794`](../core/ozmad/src/model/resource_graph_lease.rs#L1794)
checks lease ID/owner/epoch/fence/expiry CAS, advances only `lease_epoch`,
rejects the prior epoch, and reopens exact renewal plus pending fence state.
The release replay at
[`resource_graph_lease.rs:1956`](../core/ozmad/src/model/resource_graph_lease.rs#L1956)
returns reservation only after a newer fence and drained-effects acknowledgement
and makes no reclamation claim. The measured-receipt replay at
[`resource_graph_lease.rs:1999`](../core/ozmad/src/model/resource_graph_lease.rs#L1999)
binds a decreasing sample to the fenced lease and survives graph reopen. The
native-process restart replay at
[`native_process.rs:2470`](../core/ozmad/src/native_process.rs#L2470) proves
sample retention until receipt commit, but injects the before/after samples.
Production sampling reads cgroup `memory.current` only after drain through
[`WorkloadCgroup::measure_drained_reduction`](../core/ozmad/src/cgroup_v2.rs#L532);
no controlled live workload measurement or pressure was run.

Unproven for the Ozagia handoff: B3 admission/effect dispatch still has no
integration that consumes and validates the host lease identity, renewal epoch,
OS fence, expiry and boot domain; production O1 lease/effect owner composition
and restart readmission are not established. Physical/shared-memory reclamation
and real protected-service backend recovery are also unproven. Keep B3 task
claim/control epochs and SDK service-lease epochs distinct from host
`lease_epoch` and `ResourceLease.fencing_token`. Recipient outcome remains
protected-service availability across restart/burst; host contribution is
durable renewal, fence/drain and restart-recoverable receipt evidence;
alternative cost is a competing synthetic 4 GiB claim waiting for fence/drain
plus recovery overhead. No live pressure or service change occurred; no
publication, merge, tag or pin change.

### Current O1 runtime owner and effect boundary review (2026-12-18)

Correction from source inspection at local HEAD
`1ea145e387987b05de7bd8fd99049c0b647c1878` (runtime code based on `54f0ca0`):
the production broker does install the O1 control transport. `main.rs` calls
`run_local_runtime_listener`; `broker_runtime.rs` binds the control and grant
issue sockets, loads `load_runtime_owner`, falls back to deny-all on any load
error, and routes O1 through the broker's serialized runtime owner using
`handle_with_runtime`. The earlier in-session statement that the O1 transport
was absent was incorrect.

Three focused selectors passed with `CARGO_BUILD_JOBS=1`: the forwarded O1
endpoint deny-all test, missing-trust startup denial test, and the authenticated
provider-effect boundary test (1/1 each). The last proves a real OzmaFS put
requires both controller route authorization and a separate provider grant.
This establishes the library boundary, not its production installation.
`RuntimeO1Handler` still limits the production callback to read-only Observe
and Capabilities; mutations use `NoLifecycleEffects`. The provider-effect
resolver/policy-time interfaces remain test-fixture inputs and are not wired
to a trusted production source. Main passes `mesh_workloads: None` and
`o1_revocation_updates: None`; the reconnect-adoption owner is not installed
in that runtime loop. Thus transport and fail-closed O1 trust loading exist,
while lifecycle effects, provider-grant issuance/delivery, production grant
resolution, same-owner restart adoption and joined P2 remain open. No service
configuration or live service was changed.

Current-source correction to the earlier membership-owner audit: at local HEAD
`88b97b16fdf53070f5364ca552bc2ed0daa2016e`, `main.rs` does call
`RootPinnedMeshRuntime::load_root_owned` when provisioning supplies a node ID
and passes the resulting optional runtime into `MembershipGatedO1Authorizer`.
That membership/revocation check is installed. `main.rs` does not call
`RootPinnedMeshRuntime::into_mesh_service`, create `MeshLocalAdmission` or
`LocalLeaseCoordinator`, ingest signed capacity observations, or install
`CapabilityLifecycleHandler`; it still supplies `mesh_workloads: None` and
`o1_revocation_updates: None`. Missing trust still produces no membership
authority and denies the O1 path. The accurate gap is absent production
admission/lifecycle-owner composition, not absent construction of the optional
membership verifier. This distinction does not enable effects or change the
remaining O1/P2 gates.

### Current integrated CI checkpoint after B3 handoff (2026-12-18)

At source HEAD `1dc4f34e07f3a58ca9374a8979e49c6a0826ea8e`, with only the
current B3 documentation checkpoint uncommitted, ran
`CI=true CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR=/applications/data/projects/ozmadev/ozmaos/target scripts/check.sh`.
It exited 0 with `result=passed local Rust and profile checks`. This reran
preflight, ledger/contract validators, linked threat and mesh selectors,
storage and reference-build conformance, the full Rust workspace tests,
Clippy, release/musl builds, and build-only guest helpers. The B3 host-lease
selectors had also passed separately on this same source HEAD. No guest pressure
or hosted workflow was started.

The latest hosted O1 and 2C successes remain runs `49975609313` and
`49968692472` on older SHAs; neither covers this local candidate. The earlier
shared-ledger/path, Windows capacity, and QEMU fixture defects have local
reproductions/fixes recorded in the dependency-ordered entries above. The stale
shared-ledger source path was corrected at `c93d7c8`, with follow-up hosted run
`49965177625` green; the unresolved interface-intent prerequisite from
`49954842479` was corrected in the ledger dependency entries. The Windows
capacity hosted evidence is run `49968692472` (17/17 jobs) on its recorded SHA;
the current-source GNU/Wine workload-cap regressions passed 2/2 but are not
native Windows coverage. The current-head admitted-workload QEMU positive and
negative fixture replay is recorded under `e1e6413`; the earlier failure
`49968268988` was an omitted O1 trust-input fixture, while the
`packages.microsoft.com` HTTP 403 and canceled macOS attempt were runner/setup
issues recovered by reruns. These results do not make the current full tree
hosted-green. Next CI step is to keep the integrated local candidate and
reviewed evidence together until authorized remote CI can exercise that exact
candidate; do not supersede runs or infer whole-candidate hosted green from the
older successes.
Remaining 2C and production O1 gates listed above are still open. No push,
publication, merge, tag, or pin change was made.

### Ozagia B3 host-lease handoff refresh (2026-12-18)

At local `main` HEAD `64eafd8b711098b13d141a329a8ba250811059d6`, the B3 handoff
reuses the focused lease evidence recorded at `1dc4f34e07f3a58ca9374a8979e49c6a0826ea8e`:
`ResourceLease` identity and authority fields at
[`resource_graph_lease.rs:144`](../core/ozmad/src/model/resource_graph_lease.rs#L144),
durable renewal CAS and reopen at
[`resource_graph_lease.rs:1794`](../core/ozmad/src/model/resource_graph_lease.rs#L1794),
fence-plus-drain reservation release explicitly separate from reclamation at
[`resource_graph_lease.rs:1956`](../core/ozmad/src/model/resource_graph_lease.rs#L1956),
durable decreasing sample receipt at
[`resource_graph_lease.rs:1999`](../core/ozmad/src/model/resource_graph_lease.rs#L1999),
injected sample retention across backend restart at
[`native_process.rs:2470`](../core/ozmad/src/native_process.rs#L2470), and the
production post-drain `memory.current` sampling path at
[`cgroup_v2.rs:532`](../core/ozmad/src/cgroup_v2.rs#L532). On the current working tree based on this HEAD, the corresponding isolated
selectors passed 13/13, 5/5 and 1/1 with one Cargo job and targets under
`/applications/data`; the integrated `scripts/check.sh` also exited 0 with
`result=passed local Rust and profile checks`. The O1 feed work does not add B3
lease consumption.

B3 still does not validate the host lease identity, owner/workload binding,
renewal epoch, OS fence, expiry or boot epoch at admission and effect dispatch.
Production O1 owner/effect composition and restart readmission, controlled
post-drain cgroup measurement, physical/shared-page reclamation and protected-
service recovery on a real backend remain unproven. Keep `taskClaim.claimEpoch`,
SDK service-lease epochs, host `lease_epoch` and
`ResourceLease.fencing_token` separate. Recipient outcome: protected-service
availability across restart/burst; host contribution: durable renewal,
fence/drain and restart-recoverable accounting; alternative cost: a synthetic
4 GiB claim waiting for fence/drain plus recovery overhead. No live pressure or
service change; approval gates, pins and publication/merge/tag authority are
unchanged.

### O1 revocation ingress and retry checkpoint (2026-12-18)

On the current working tree based on `main` HEAD
`64eafd8b711098b13d141a329a8ba250811059d6`, O1 revocation snapshots now enter
through a bounded Unix socket under the trusted state directory. The listener
checks the expected kernel peer UID before queueing; the bounded queue forwards
snapshot bytes to the same serialized `MembershipGatedO1Authorizer` that holds
the pinned verifier, durable journal and external sequence anchor. O1
authorization and grant checks drain pending updates through that owner before
evaluating requests. Feed framing, owner-loop forwarding, UID denial, bounded
queue behavior and integration selectors pass on the local tree.

A lost `Unavailable` acknowledgment is now retryable: only an exact canonical
signed digest matching the persisted journal head is acknowledged again, and
the external anchor must confirm the same signer, sequence and digest. A
conflicting same-sequence snapshot or rollback remains denied. The focused
expired exact-head retry regression passed 1/1. The integrated
`CI=true CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR=/applications/data/projects/ozmadev/ozmaos/target scripts/check.sh`
completed with `result=passed local Rust and profile checks`, including
preflight, workspace tests, Clippy, musl builds and build-only guest helpers.

This establishes a root-peer local ingress and commit-retry behavior. It does
not provide authenticated upstream feed identity, signer provenance or key
rotation, per-mesh audience binding, an automatic update client, or stale-feed
policy. No new signing domain is shared: enrollment/membership/revocation
remain separate from A6 controller capability signatures. Production O1
lifecycle effects, provider-grant enforcement and restart readmission remain
open. No hosted run, publication, merge, tag, pin change, live pressure or
service change occurred.

The integrated source tree and O1 revocation retry fix were committed locally as
`c340a48e1ac603d8a29ed12c058ad1f38f83cff8`. Post-commit preflight, ledger evidence-policy tests (5/5), and
`git diff --check` passed. This is the consolidated local candidate; it has not
received hosted CI and has not been pushed or published.

A fresh read-only `git fetch origin main` left `origin/main` at
`0090e2753f8263328bec5d56d12c07ec67ab8c3c`; local `main` remains ahead. A
read-only `gh run list --limit 20` found no active runs. Latest green hosted O1
run `49975609313` (`bb94e76d`) and native Windows SCM/2C run `49968692472`
(`8ef3f9f`) are completed on older SHAs, so neither validates local candidate
`c340a48e1ac603d8a29ed12c058ad1f38f83cff8`. Hosted validation of this exact
candidate remains open pending an authorized CI-visible ref; no run was
started, and no push or publication occurred.

### GE12 reboot-domain replay guard and B3 handoff (2026-12-18)

The local candidate is committed on `main`, based on prior HEAD
`ac4d859e7e17f3f24963dde91d563b7a93cd5cd1`. A boot-domain guard now
prevents an exact `o1_capacity_link` retry from returning an old lease as
current authority after `CLOCK_BOOTTIME` resets. Same-boot reopen uses the
production `RuntimeMonotonicClock` pair and preserves a committed reservation;
changed-boot replay denies the old authority while keeping the reservation
held until explicit higher-token fencing and drained-effects acknowledgement.
The focused `o1_capacity_link::tests` selector passed 17/17. This is isolated
replay evidence, not live reboot or backend evidence.

For Ozagia B3, the current host evidence is specific: [`ResourceLease`](../core/ozmad/src/model/resource_graph_lease.rs#L144)
binds the lease identity to owner/workload/policy, issuer/node, permitted
operations, expiry, host renewal `lease_epoch`, OS `fencing_token`, boot epoch
and phase. The renewal CAS/reopen test at
[`resource_graph_lease.rs:1803`](../core/ozmad/src/model/resource_graph_lease.rs#L1803)
advances only the host renewal epoch and rejects stale epoch/fence/expiry
inputs. Release at
[`resource_graph_lease.rs:1965`](../core/ozmad/src/model/resource_graph_lease.rs#L1965)
requires newer fencing and drained effects and returns reservation capacity
without asserting memory reclaimed. The separate measured-reclamation receipt
replay at [`resource_graph_lease.rs:2008`](../core/ozmad/src/model/resource_graph_lease.rs#L2008)
binds a decreasing sample to the exact fenced lease and survives graph reopen.
[`native_process.rs:2470`](../core/ozmad/src/native_process.rs#L2470) retains
injected samples over backend restart until receipt commit. Production
post-drain sampling reads cgroup `memory.current` at
[`cgroup_v2.rs:534`](../core/ozmad/src/cgroup_v2.rs#L534), but no controlled
workload measurement was run.

The unproven handoff condition remains that B3 admission and effect dispatch do
not consume and validate the host lease identity, owner/workload binding,
renewal epoch, OS fence, expiry and boot domain. Production O1 lease/effect
owner composition and restart readmission, actual controlled cgroup reduction,
physical/shared-page reclamation, and protected-service recovery on a real
backend remain unproven. Keep B3 `taskClaim.claimEpoch`, SDK lease epochs, host
`lease_epoch` and `ResourceLease.fencing_token` separate. Graphic Equalisation:
recipient outcome is protected-service availability through restart/burst;
host contribution is durable renewal, fence/drain and restart-recoverable
accounting; alternative cost is a synthetic 4 GiB claim waiting through
fence/drain plus recovery overhead. No live pressure or service change. No
publication, merge, tag or pin change; existing approvals remain in force.

Integrated check result for this source tree: `CI=true CARGO_BUILD_JOBS=1
CARGO_TARGET_DIR=/applications/data/projects/ozmadev/ozmaos/target
scripts/check.sh` exited 0 with `result=passed local Rust and profile checks`,
including full workspace tests, Clippy, release/musl builds and build-only guest
helpers. The ledger/docs update then passed JSON parsing, `git diff --check`, and
`PYTHONPATH=. python3 scripts/test_ledger_evidence_policy.py` (5/5). This is
local evidence only; it does not close B3, live measurement, or hosted CI gates.

Remote-state reconciliation for this candidate: read-only `git fetch origin main`
left `origin/main` at `0090e2753f8263328bec5d56d12c07ec67ab8c3c`; local `main` is
105 commits ahead and zero behind. Hosted O1 run `49975609313` remains success on
`bb94e76d5c9741b9c657db1d1e4a5ef651064f12`; hosted 2C run `49968692472` remains
success on `8ef3f9f62d9ecfea5deeab449cf44978468f1f1d`. Neither includes this
candidate. Read-only `gh run list --status in_progress` returned no active runs.
The exact candidate has not had hosted validation; exposing it to CI requires a
CI-visible ref and publication, which is outside the current authorization.

### Exact local integrated candidate revalidation (2026-12-18)

At source HEAD `d452203858fc7e94ee9bafc5f19fbab1d074805b`,
`CI=true CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR=/applications/data/projects/ozmadev/ozmaos/target scripts/check.sh`
exited 0 with `result=passed local Rust and profile checks`. This covered
preflight and ledger checks, all workspace tests, full SQLite provider tests,
Clippy, release/musl builds, and build-only guest helpers. O1 capacity changed-
boot replay and the GE12 lease renewal/fencing/reclamation-receipt selectors
passed within the workspace. This is local development evidence; it does not
replace hosted Windows, QEMU, or whole-candidate hosted CI evidence.

### Read-only O1 Reconcile checkpoint (2026-12-18)

`RuntimeO1Handler` routes the authenticated `Reconcile` operation through the
serialized dispatch owner. It reports the durable dispatch/workload
observation, recovery-required state, and explicit unsupported status for
readmission and host lease validation. It starts no replacement. The exact
request response is receipt-backed and replayed on retry; the focused
`o1_runtime_authority` selector passed. This reports the current dispatch
snapshot only; it is not joined lifecycle or lease reconciliation. Controller
adapter integration, host lease validation/readmission, lifecycle effects,
production provider grants, and joined P2 remain open. With one build job and
`CARGO_TARGET_DIR=/applications/data/projects/ozmadev/ozmaos/target`, the
integrated `scripts/check.sh` passed on source based on local `main` HEAD
`b42a8e6ea142f858813662309165bf154aab1329` plus this working-tree change. It
reported `result=passed local Rust and profile checks`, covering preflight,
workspace and SQLite provider tests, Clippy, release/musl builds, and
build-only guest helpers. This local result does not replace hosted CI or
close B3, production O1, or joined P2.

### Read-only O1 host-lease observation increment (2026-12-18)

The authenticated Reconcile path now opens the boot-aware ResourceLease graph
and O1 capacity-link journal once in its runtime owner and retains both
single-writer locks. It observes the request link phase and compares the
dispatch lease ID/fencing token with the linked graph lease, its immutable
grant fields, active phase, expiry and current boot domain. The response
includes the host renewal `lease_epoch` while keeping it distinct from the OS
`fencing_token` and SDK lease epochs. No fence, release, readmission, process
start or other lifecycle effect occurs.

`o1_runtime_authority::tests::host_lease_observation_joins_link_graph_and_dispatch_without_readmission`
and `o1_capacity_link::tests::read_only_observation_exposes_only_phase_and_binding_check`
passed 1/1 each. The full `ozmad` library suite passed 835/835 with one test
thread; the integrated single-job `scripts/check.sh` also passed from source
based on HEAD `569e5b7af4e271658df548aa4923f6e8ecca9d4b`. An unconstrained
parallel direct library-test invocation hit nine single-writer fixture
collisions; this was an invocation concurrency issue, and the repository check
uses serial test threads and passed.

This is partial host identity observation only. The test builds an isolated
graph/link fixture; no production writer currently populates these new
runtime-owned journals, and no lifecycle owner consumes the observation. The
dispatch does not bind the host lease owner/workload identity, so the response
marks that binding unsupported and keeps Reconcile recovery-required. Host
lease readmission, provider-grant enforcement, production lifecycle effects,
Ozagia B3 consumption, measured physical reclamation and joined P2 remain
open. No live pressure or service change occurred.
