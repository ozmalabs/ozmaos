# Native OzmaPack A/B for Core

Design target for A/B-capable machines. The SDK draft in
`spec/prose/ozmapack-update.md` defines the portable distribution process.
The production selector remains [deferred](deferred-decisions.json).
Existing [signed image tests](image-recovery-conformance-runner.md) cover
the earlier boot path only.

## Host experiment

With [SDK revision 7b2e579](https://github.com/ozmalabs/ozma-sdk/commit/7b2e579)
adjacent under `../ozma-sdk`, run from OzmaOS:

```sh
cargo test --locked -p ozmad --lib ozmapack_ab
cargo test --locked -p ozmad --lib platform_update_authority
cargo build --locked --manifest-path sdk/ozmapack-ab/Cargo.toml --example fixture
cargo build --locked --manifest-path ../ozma-sdk/rust/Cargo.toml -p ozmapack-update
uv run --script ../ozma-sdk/tools/test-core-update.py ../ozma-sdk/rust/target/debug/ozmapack-update sdk/ozmapack-ab/target/debug/examples/fixture
```

The optional adapter verifies a pinned Core v2 envelope over the exact
`core.json` bytes, then checks both projections against the descriptor on a
host-owned immutable slot. The example signs synthetic data with a public
test seed only. It exercises admission and plans a one-shot trial without
writing boot metadata. It cannot establish UKI validity or bootability.
The planner assumes trusted appraisal, consumed one-shot selection and exact
revision increments. Tests simulate four upgrades with a reserved rescue
index; reaching that index blocks further promotion pending rescue renewal.

## Storage and boot

### Development QEMU runtime handoff

Run unprivileged with a trusted x86-64 Linux kernel, static BusyBox and sibling SDK:

```sh
cargo build --locked --release --target x86_64-unknown-linux-musl -p ozmad --bin ozmad --features qemu-smoke
cargo build --locked --manifest-path ../ozma-sdk/rust/Cargo.toml --release --target x86_64-unknown-linux-musl -p ozmapack-boot --features deflate --example verified-copy
PYTHONPATH=../ozma-sdk/python python3 scripts/qemu-ozmapack-smoke.py "$KERNEL" target/x86_64-unknown-linux-musl/release/ozmad "$BUSYBOX" ../ozma-sdk/rust/target/x86_64-unknown-linux-musl/release/examples/verified-copy NEW_OUTPUT_DIR
```

The initramfs holds two OZMARO01 projections and trusted fixture pins. The
guest streams `init` into a temporary file and executes `ozmad` only after
every block passes. Three independent boots check B, fallback to A after
corrupting B's last executable block, and refusal with both damaged. Logs
and generation IDs remain in the output directory. QEMU supplies the kernel
directly. This tests a RAM copy, without signed firmware selection, native
filesystem mounts, durable attempt accounting or protected floor changes.
Repeat with `--trial-slot A` and a fresh output directory to exercise A first,
fallback to B and dual rejection in the reverse order. The default is B.

### Production target

Each slot is an independently bootable, immutable OzmaPack release set.
The selector binds slot, descriptor digest, package generation and security
epoch. The running system reads the selected pack directly. An installer
that unpacks files into an ordinary mutable root does not meet this profile.

Proposed UEFI layout:

| Region | Contents |
| --- | --- |
| Firmware entry | Secure Boot authenticated, pack-aware first stage |
| A and B, independently | Signed descriptor, OZBOOT01 projection containing a signed UKI, OZMARO01 Core resources for that same generation |
| Recovery | Separately trusted, independently readable rescue environment |
| Protected metadata | Recoverable selection records, attempt budget and security floor |
| Mutable state | Settings, journals, application data and migration checkpoints |

The first stage authenticates selection and release metadata, verifies the
boot projection and loads the bound UKI through firmware signature checks.
Early userspace authenticates the selected resource header and verifies
reads against its pinned tree. Require a read-only filesystem adapter for
Core paths and executable mappings. Fail closed on missing resources or
verification errors. No fallback lookup into the other slot or a network
cache. The existing range reader alone cannot provide this boot path.

Apply the trusted-root principle from [Linux dm-verity](https://docs.kernel.org/admin-guide/device-mapper/verity.html)
to the native reader: authenticate the header pin through the selected
descriptor before resolving paths. Verify data before exposing pages, including
executable faults and cache refills. Key caches by verified generation and
resource identity. A verification failure must stop the affected read and
invalidate trial health. Exercise corruption after successful staging.

Keep selector, recovery and update authority independently recoverable under
the protect/detect/recover model of [NIST SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final).
An ordinary Core update cannot rewrite the first stage or the only working
rescue copy. Qualify a separate recovery replacement transaction before
allowing updates that depend on it. Boot must work without network, current
repository timestamps or a functioning updater in either slot.

## Update A to B (symmetric on the next update)

1. Keep committed A selected. Confirm B is disposable under retention policy.
   Following [Android A/B](https://source.android.com/docs/core/ota/ab),
   durably remove B from all selection paths before its first write. Confirm
   actual boot identity, active slot and absence of any unresolved trial.
   Stage the complete SDK release into B, flush and verify from storage.
   Record B as ready. A partial write never makes B selectable.
2. Recheck A and B identities, release authority, security floor and recovery
   availability. Require reversible state changes or a tested state snapshot.
   Isolate trial writes to Core state. Preserve user and workload writes;
   defer incompatible migrations until fallback is retired. Reject the plan
   if either boot path would misinterpret shared state. Atomically record a
   one-shot B trial with A as fallback and a protected remaining attempt count.
3. Persist each attempt before entering B. Bind health evidence to the exact
   trial, boot and generation. Require verified Core reads, Supervisor and
   required services, and usable state under a watchdog deadline. A trusted
   appraiser checks evidence; B cannot approve itself. A reset consumes the
   attempt. Only the coordinator may re-arm a remaining attempt.
4. On failure or exhausted attempts, restore compatible state and select A
   if still authorized; otherwise enter recovery. Preserve failure evidence.
5. On success follow the promotion procedure below. Retain A's bytes until
   explicitly released. Retention does not establish boot eligibility.

## Promotion and interrupted commits

[Android Verified Boot](https://android.googlesource.com/platform/external/avb/+/master/README.md)
delays rollback-index updates until successful boot. OzmaOS additionally
requires the [platform authority transaction](contracts/platform-update-authority.md).
The protected floor binds a nonzero rollback index, generation ID and artifact
digest. Require the signed Core index to equal the release security epoch.
The experimental artifact digest is SHA-256 of the complete distributed
`core.json` bytes, including both projection digests and header pins.

1. Before trial and again before promotion, check recovery against the
   proposed B floor. Equal index requires identical generation and digest.
   A distinct rescue image therefore needs a strictly higher index under the
   current contract. If unavailable, block promotion and provision qualified
   recovery separately. Do not invent a recovery exemption.
2. Persist the appraised decision and expected metadata revision, old floor,
   B identity and recovery identity. Atomically promote B to active and clear
   trial selection against that revision and exact old floor. Read back the
   complete snapshot. A below-floor A must not remain selectable.
3. Advance the floor against that exact promoted snapshot and old floor under
   shared serialization with metadata commits. Verify protected readback
   before recording SDK success. Block concurrent updates during reconciliation.

| Observed after interruption | Coordinator action |
| --- | --- |
| Prior snapshot and old floor | Revalidate decision and authority before promotion; never infer success from a journal alone. |
| Exact promoted snapshot and old floor | Revalidate approval and finish the pending advance. Do not start another trial. |
| Exact promoted snapshot and B floor | Complete the original receipt once, including after a lost reply. |
| Unreadable, mismatched or unexpected state | Report `OutcomeUnknown`, preserve evidence and stop mutation. Use only independently authorized recovery if safe boot cannot be established. |

## Qualification order

`scripts/appimage_update_gate.py preflight` accepts `--catalog`, `--plans`
(absolute private directory), `--current`, `--target`, `--approved-json`
(array of exact Core generations), `--profiles-json` (installed app generation
to supported profiles), and `--runtime-profile`. Run `verify` with the plan
ID, catalog and policy inputs immediately before a trial. Running guests,
pending launches or changed application selections invalidate the check.
`cancel` and `commit-marker` record plan disposition only. For a coordinated
trial, use `freeze` instead, with the same options as `verify`. A SQLite write
transaction rechecks the plan and installs a durable admission lock covering
Python and Rust clients. Wait for success before attempting a trial. This is
per catalog: the operator must account for every participating catalog.

Optional `--migrations-json` on preflight maps each affected installation ID
to `{"generation":"…","digest":"…"}` for an already verified managed pack.
Profile policy covers the resulting application selection. Once boot authority
independently confirms promotion or rollback, run `reconcile --catalog DIR
--plans PLAN_DIR --plan-id ID --confirmed-core GENERATION`. Supplying the
old generation keeps existing selections. The new generation rechecks staged
packs and atomically switches the specified revisions, retaining predecessors,
disabling their services and invalidating grants. Failure rolls back the
transaction and keeps the lock. Repeat the same command after a lost receipt.
An interrupted freeze without a journal row requires confirmation of the old
generation. User data is preserved byte-for-byte; schema conversion is outside
this mechanism. The operator-supplied confirmation is a development boundary,
not hardware boot evidence. This command never selects a boot slot.

For provider-driven release, include `--authority-key HEX` at preflight. This
pin becomes part of the durable plan identifier. Manual and unsigned release
are then unavailable. The platform owns the association between that ID, the
consumed trial, the protected floor and its independent health appraisal.
`ozmapack_ab::finish_trial` applies a trusted decision using the transactional
platform traits. A retry after an uncertain response reads the selector and
floor before taking any further action. `signed_catalog_readback` is a
read-only operation and cannot start a promotion. The platform must protect
its private key and keep its own serialized update history.

At startup, `appimage_catalog.py ROOT serve KERNEL BUSYBOX CGROUP_ROOT
--boot-provider PLANS SOCKET` looks up the frozen plan and requests a fresh
signed terminal snapshot before scheduling applications. A missing socket,
wrong key, replay or pending floor fails closed. For a manual retry invoke
`appimage_update_gate.py reconcile-provider --catalog ROOT --plans PLANS
--plan-id ID --endpoint SOCKET`. See [the wire format](foreign-app-compatibility.md#native-development-desktop-and-guest-services).
The test provider uses ephemeral keys and simulated metadata; it cannot attest
physical boot. The default hardware authority remains unavailable.

For slow TCG hosts the smoke runner accepts `--timeout SECONDS` (1–120 per
case, default 14). The markers for trial, fallback and dual rejection are
unchanged. This option has no effect on installed boot policy.

On a dedicated Linux UEFI/TPM2 lab target, run `python3 scripts/ozmapack_hardware_preflight.py LABEL_A LABEL_B LABEL_RECOVERY`
with the actual GPT partition labels. This reads the firmware SecureBoot flag,
TPM major version and distinct block device numbers. An exit status of zero
means only that these prerequisites are visible. The check cannot establish
device ownership, prove independent recovery, appraise the boot chain or
authorize writes. `hardware_qualified` stays false until a separate hardware
qualification record is reviewed. No device is opened for writing.

Start with offline full releases. Boot each slot with its peer absent. Inject
power loss during staging, selection, attempt accounting, state migration,
commit and floor advancement. Check signed QEMU boots in both directions,
corrupt boot and resource projections, mixed generations, failed health,
exhausted retries, rollback and independent recovery. Repeat with network
distribution and reused blocks; require identical final slot digests.
Keep production enablement gated on hardware-backed selection and recovery
evidence for the target platform.

Include torn selector writes, reset before health acknowledgement, stale
appraisal, a competing metadata writer, recovery at equal index with a
different digest, floor readback failure and user writes during rollback.
Capture pre/post snapshots, floor identity, actual boot identity, attempts,
state compatibility and SDK receipt for every injected failure.
