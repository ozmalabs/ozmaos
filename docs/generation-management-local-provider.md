# Local generation-management receipt provider

`core/ozmad/src/generation_management.rs` provides a single-writer local
provider for the pinned SDK `binding-generation-management` draft-1 contract.
It scopes request IDs by caller and the journal's binding ID, persists the
operation body before returning an uncertain outcome, checks authority before
replay/inspection, returns identical stored dispositions before evaluating a
stale generation, rejects conflicting request-ID reuse, and reports
`not-found` only when the local receipt history is marked complete. Atomic
snapshot publication uses file sync, rename, and parent-directory sync.

The transition model can validate a caller-scoped reconcile receipt through
`verify_transition_receipt`. It requires a committed cutover receipt, exact
request ID and plan revision, and the receipt generation produced by the
expected generation increment. This supports a local structural rollback
transition check; the number is a provider counter, not an image identity.

`reconcile`, `cancel`, and `release` take a local effect disposition. An
uncertain record blocks new mutations until `resolve_uncertain` records the
inspected disposition. Prepared/cutover/released/cancelled receipts record
provider disposition only; release does not prove that I/O settled, and
cutover does not prove that a backend rejects stale writers. The provider
serializes `initialize` and `open` handles with a nonblocking per-journal
`flock`; the lock must be a regular file with the expected UID, mode `0600`,
and one hard link. A second writable handle receives `WriterLocked` until the
active handle closes. This advisory lock coordinates callers using this
adapter but cannot stop an external writer that bypasses it. The provider does not perform
the effect, verify hardware fencing, or authenticate the boolean authority input. Its caller IDs,
binding ID, selected plan, and effect-inspection decisions must come from a
trusted host. Evidence is process-crash local-model evidence only.

`BrokerServices` exposes typed `generation_management_reconcile`,
`generation_management_inspect`, `generation_management_cancel`, and
`generation_management_release` operations. Request bodies use `requestId`,
`expectedGeneration`, and `planRevision`; they cannot select a caller,
binding, or effect disposition. The local grant policy derives caller identity
from `AppSessionContext.app_instance`, derives binding identity from its owner
and app instance, and checks an explicit app-instance/owner/operation
allowlist. The manifest mapper assigns these operations the distinct
`org.ozma.generation.manage` capability. A session authorizer must also allow
the operation before dispatch. The test grant's `Cutover` disposition is a
simulated local result, not a backend operation.

## Opt-in runtime and QEMU smoke

The `ozmad` runtime leaves these routes unavailable unless the root-owned,
bounded `/etc/ozma/generation-management.json` explicitly enables them. The
config pins the app owner, app instance, selected plan, initial local counter,
and effect disposition. Its parent directory and file ownership/modes are
checked; the journal is opened as a private root-owned file and is not
silently reinitialized if its existing state directory has lost the journal.
The disposition is loaded into local policy and cannot be supplied in an app
request. The signed app's generation-management manifest capability is
optional and is advertised only when the provider opened successfully.

The signed QEMU app smoke has two boots. Both load a root-owned status profile;
the single signed app reads it and completes a private-settings put/get
roundtrip. With generation config absent, only generation management is denied.
With the explicit local config, that same app/session reconciles generation 4
under `plan-qemu`, inspects and exactly replays the committed generation-5
cutover receipt, then releases and inspects its generation-6 receipt. An app
request that tries to add an effect disposition is denied. Both configs are
mode `0600` and root-owned in the generated initramfs. This is a joined local
app subpath, not image trial/fallback/recovery, boot appraisal, or the full 3B
sequence; the smoke remains development-only and does not execute a real
generation cutover.

Retained run report: `/tmp/ozmaos-generation-management-qemu/generation-management-qemu-report.json`
(SHA-256 `eea3ab4ce2a6cbfea2f5dddd41f212efb5d4ad455d10eda135a2aac1f84def61`).
QEMU 8.2.2 TCG used provisional Ubuntu 6.8.0-155-generic kernel SHA-256
`83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`, static
Core SHA-256 `a175ed505de3148ac4facc3c3f0b2f3b5a06b4b412b3a65864d41896911b4ce7`,
BusyBox SHA-256 `dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14`,
and signed app SHA-256 `24268dc0123ebc285e959b4e4c148bed40a53bba3a8ceaf6a74459ab0aecb58f`.
Missing-config guest log SHA-256 is
`5882fd54d09ff00fc25c4034e8fe7978e27ff1c7d845e132529af5b7ae120966`; enabled
guest log SHA-256 is
`3eda002698a8baa77f151b245913b7a2c116b53462c0ec03cf7e28c7068de8ad`.
Neither boot qualifies the kernel, firmware, image, external authority, backend
fencing, I/O drain, or production receipt persistence.

Joined status/settings/generation-management QEMU report:
`/tmp/ozmaos-3b-joined-runtime-qemu-2026-12-10/generation-management-qemu-report.json`
(SHA-256 `baa0fc3c4144a3a5f1d74956fec85a1d585de851b490669a19047fefae7c005b`).
The enabled guest log SHA-256 is
`d74e646535063f1fa3474342745715c9ab37558b28c690a0b5dfe6c59b154af9`; the
missing-generation-config guest log SHA-256 is
`6c0827f8302e9173e436513e848fbb4df3b743ecfecc7b2dc98386a4de10124d`. The
report records the signed app, manifest, envelope, both status/generation
configs, catalogs, initramfs images, source files, provisional kernel, Core,
BusyBox, and QEMU hashes. Enabled initramfs SHA-256:
`f283c8fca57833877b5085647d19b5819590b92362548bd41172f062667346ea`;
missing-config initramfs SHA-256:
`d1185ee4f4586512562235539a106c3ee40456ec9cc4c471c0cbcba8d849004b`. The
signed app SHA-256 is
`170524110f33a77c22f07248c4e5784af14346887de2f26171105b0eaf087c2e`; source
SHA-256 values are recorded in the report.
