# OzmaOS development mode

## Purpose

Development mode is the intentional “let me break my setup” profile for users
who want to hack on OzmaOS itself, test unsupported kernels/drivers/runtimes,
run local builds, tune compiler options (including things like
`-C target-cpu=native` or `-C opt-level=3`), and experiment without pretending
the result is production-qualified.

It is not the default production profile, not a remote mesh feature flag, and
not required for ordinary app development. Prefer running a development
workload/container/VM against immutable Core when it achieves the task. Core
read/write mode exists for changes that genuinely require mutating the system
image or kernel.

## Modes and transition

Keep at least these modes distinct in user-visible status and the build manifest:

- **Protected production:** signed immutable active Core, verified update and
  rollback, production trust policy; unsupported Core mutation refused.
- **Developer workloads:** protected Core stays immutable; compilers, shells,
  debuggers, custom apps and experimental runtimes run in isolated workloads
  with explicit device/resource grants.
- **Core development / mutable:** local operator explicitly permits changes to
  Core files/configuration, custom kernel/modules, unsigned local artifacts, or
  unsupported runtimes. The active system may become unbootable or insecure.

Entering Core development mode requires local physical or already-authorized
administrative confirmation, a clear consequence summary, and confirmation of
backup/recovery state. It cannot be enabled by a mesh controller, workload,
ordinary SDK call, or unattended remote command. On systems with secure boot,
custom kernels/modules may require a developer key or a documented boot-policy
change; report whether verified boot, measured boot, and rollback remain active.

Returning to protected production is not a boolean toggle. The supported path is
to boot/reinstall a clean signed production generation, validate it, restore or
migrate explicitly selected user/workload data, rotate secrets/keys if trust may
have been exposed, and revoke development credentials. The system must not
declare a mutated Core trusted merely because the user requests production mode.

## Status, provenance, and warnings

Expose `operating_mode`, `core_mutable`, `verified_boot`, `core_generation`,
`image_signature_state`, `unsupported_changes`, `developer_key_state`, and
`production_recovery_available` in local diagnostics and the authorized SDK.
Mesh advertisements expose only the security/capability summary needed for
placement, not local paths, command lines or secrets.

Show a persistent visual/login/CLI warning when Core mutation or unsupported
builds are active. Label locally built artifacts with source revision, build
inputs, toolchain, target features, digest and signing identity. Record changes
in bounded append-only logs; do not claim tamper-proof audit in mutable mode.

Any update operation must state whether it updates the protected base slot, a
developer deployment, or an ephemeral dev overlay. Production signed updates
must not silently erase or absorb developer mutations. Core mutability and
arbitrary workload access are independent switches.

## Resource, storage, and security behavior

- Development builds can use local source/workspace caches, but these are
  separate from protected Core and do not masquerade as workload/user data.
- Reserve enough space for a known-good production recovery image or require
  explicit removable/recovery media; warn if the developer consumes it.
- Disk encryption remains independently selectable. Dev mode does not disable
  encryption automatically; however, a running mutable OS can read mounted data
  and may expose secrets, so state the threat model plainly.
- Development uses separate enrollment and test secrets. Production unlock,
  secret and placement authorities deny mutable or unknown hosts. They require
  fresh, independently appraised evidence bound to the requesting device,
  session and approved boot policy. Neither a signed build manifest nor the
  running kernel reporting `protected` establishes its current posture.
- Custom kernel modules, unsigned components and relaxed sandboxing are
  reported as capabilities/risks, not silently accepted as production-ready.
- A modified kernel can impersonate the login UI, read mounted vaults and
  suppress local audit. Keep production vaults locked on developer boots;
  local owners may use independent development vaults. Returning to production
  requires fresh external appraisal and replacement of exposed credentials.

## Acceptance requirements

- Production image boots immutable by default and rejects unsupported Core
  mutation without explicit local development-mode confirmation.
- Development mode cannot be activated via mesh RPC, portable app SDK, or a
  workload-supplied request.
- Status and manifest accurately show mutable Core, signature/verified-boot
  state, developer keys, unsupported changes and recovery availability.
- Failed Core experiments can recover from clean signed media/slot; documented
  recovery is tested after corrupting the active development deployment.
- Returning to production installs a clean signed generation and does not claim
  trust until verification and health checks pass.
- Development updates do not accidentally overwrite protected recovery images,
  persistent user data, or production rollback metadata.
- Tests prove developer mode does not implicitly turn off disk encryption,
  user-vault isolation, SDK secret access controls, or log redaction.
