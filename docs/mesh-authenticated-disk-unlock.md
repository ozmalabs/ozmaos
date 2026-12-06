# Mesh-authenticated disk unlock

## Goal and security boundary

Allow an unattended, enrolled OzmaOS device to boot encrypted persistent data
without asking a person to re-enter a passphrase on every reboot, while keeping
the volume key local to that device. The mesh can authorize an unlock; it must
not become a network key-distribution channel.

OzmaOS also supports a **user-authenticated vault** mode, analogous to
ChromeOS-style user data protection: Core boots and joins the mesh, but a user's
encrypted home/profile vault remains locked until that user authenticates.
Machine boot unlock and user-vault unlock are distinct mechanisms and may be
combined (for example, mesh-authorized system volume plus user-authenticated
home vault).

**Invariant:** the volume encryption key (or a reusable secret sufficient to
derive it) is never sent to the mesh authority, another node, or an application.
The trusted local boot/unlock component asks a device-bound key protector to
release or unwrap the key only after validating a fresh authorization and the
device's boot/security policy. Apps receive scoped decrypted volume access only
after boot and separate workload authorization.

This is a high-risk security design. Exact mechanisms depend on hardware root
of trust and boot chain; this document describes the contract, not a claim that
every build has TPM/secure-element-backed unlock.

## Actors and key separation

- **Volume key (DEK):** random data-encryption key held/used locally by the
  cryptographic storage layer. Never leaves the device in plaintext.
- **Device key protector:** TPM, secure element, TEE, platform keystore, or
  explicitly weaker software protector. It binds an encrypted DEK/wrapping key
  to device identity, boot measurements/policy and key epoch.
- **Device identity key:** proves the enrolled device identity to the Ozma mesh;
  separate from volume DEKs and preferably non-exportable.
- **Mesh unlock authority:** evaluates enrollment, revocation, policy, image
  trust, boot measurement and operator authorization; returns only a signed,
  short-lived authorization bound to this device, boot nonce, volume/key epoch
  and policy digest.
- **Recovery authority/material:** a separately controlled recovery path, such
  as operator passphrase, threshold escrow, or hardware recovery process. It is
  not the routine mesh authorization and cannot be silently reconstructed from
  ordinary mesh membership.
- **User authenticator:** passphrase, PIN combined with a hardware protector,
  passkey/security key, platform biometric-unlock gesture, or other approved
  factor. A biometric is an activation/unlock factor for a local protected key,
  not a network password or a biometric template sent to the mesh.
- **User vault key hierarchy:** per-user vault key and recovery mechanism,
  cryptographically separated from the machine/system DEKs and mesh identity
  key. A user's cloud/mesh account credentials alone do not reveal the vault key.

Use envelope encryption where practical: data is encrypted under a DEK, and the
DEK is wrapped by a hardware-protected key and/or recovery key. Rotation can
re-wrap the DEK without rewriting all data when the backend supports it; changing
the DEK requires a controlled re-encryption operation.

## Boot/unlock flow

1. **Verified boot:** bootloader verifies the selected Core generation and
   records/attests the expected measurements where hardware permits. Trial
   update state is not committed merely because the encrypted volume unlocked.
2. **Minimal unlock environment:** start only the trusted boot/Core unlock
   component. It has network access only to the configured mesh authority and
   required bootstrapping services; it exposes no application APIs or user data.
3. **Fresh challenge:** after mutual device/authority authentication the verifier
   issues a random single-use challenge. Bind hardware evidence to that challenge,
   authenticated channel, device, local boot nonce, measurements, volume, key
   epoch and policy digest. The verifier checks the binding, consumes the
   challenge atomically and rejects unknown measurements. A device nonce alone
   is not evidence freshness. Bind the signed grant and local release to this
   same transcript; reconnect requires a new exchange. Test replay of production
   evidence after a mutable boot using the same device identity.
4. **Authorization decision:** authority checks enrollment and revocation,
   device/profile policy, image/measurement allowlist, operator/device state,
   and any required quorum or approval. It returns a signed authorization with
   a short expiry, nonce, key epoch, policy digest and permitted volume scope.
   It does not return the key.
5. **Local release:** the trusted component validates the signature, audience,
   nonce, expiry, volume/key epoch and measurements, then asks the local
   hardware/device protector to unwrap or release the local key. The filesystem
   or encrypted block layer is opened only after successful validation.
6. **Post-unlock mesh admission:** Core completes enrollment/session setup,
   publishes appropriately redacted health, and accepts workload leases. The
   disk-unlock grant does not grant app access, workload placement, or device
   control.
7. **Audit:** record authorization result, authority/key ID, policy digest,
   boot/image measurement reference, volume/key epoch, timestamp/nonce hash and
   failure reason. Never log secret material or reusable credentials.

The authorization should be a signed capability or equivalent proof-of-policy,
not a wrapped DEK. Binding to a fresh nonce prevents replay; a boot counter or
monotonic hardware state can add rollback protection where available. Wall-clock
expiry alone is insufficient if the device clock is untrusted.

## Update and fallback transaction (system volume)

Before staging B, persist a signed plan naming current A, candidate B,
their approved measurements, key epoch and readable data-schema range. Verify
that both have a permitted unlock/recovery path. Trial B without retiring A
or migrating data beyond A's readable range. Commit only after protected boot,
system-volume unlock and a durable read/write health check; a private user
vault stays locked throughout. Retire A's authorization only after a compatible
replacement fallback or independently tested recovery is available. If A is
revoked for security, refuse A even during rollback: enter signed recovery,
preserve ciphertext and require separately authorized recovery. Never widen an
allowlist just to boot. Replay the journal after power loss at every boundary;
test authority outage in both slots under the declared offline policy.

## User-authenticated vault flow

1. Core boots and performs machine-level unlock using the build's selected boot
   policy. Machine unlock exposes only system/Core state, not a user's private
   vault.
2. The user selects/signs into a local profile. A trusted login/unlock UI
   authenticates the user and requests local release of that user's vault key.
3. The local protector validates the user factor and device/boot policy, then
   unwraps the vault key locally. Optional mesh policy can authorize account
   status, profile access or a second approval, but the mesh does not receive
   the password, biometric, passkey private material, or vault key.
4. Core mounts the user vault into that user's session namespace only. Other
   users, workloads and the mesh agent receive no implicit access.
5. Lock/sign-out suspends or unmounts the vault where feasible, revokes session
   handles, clears key material from memory as far as platform guarantees allow,
   terminates or suspends user workloads per policy, and records a redacted
   audit event. Fast-user-switching must preserve isolation between simultaneously
   active user sessions.

Screen lock blocks interactive access; sign-out requests vault closure. Report
`closing` while handles, mappings or key slots remain live. Only report
`sealed` after backend-confirmed teardown; if busy or unobservable report that
condition and deny new grants. This cannot recall plaintext already copied.

User authentication and mesh authorization answer different questions:

- User factor: “may this person unlock this local profile/vault?”
- Mesh policy: “is this device/profile currently permitted to participate or
  access mesh services?”
- Workload lease/SDK grant: “may this specific app/instance access this volume,
  resource or service?”

Policy may require all three, but none substitutes for the others. A mesh
controller should not be able to impersonate a local user by issuing a normal
machine unlock grant. Account recovery/reset must state whether it recovers the
existing encrypted vault, creates a new empty vault, or destroys old data; a
password reset must not silently imply cryptographic recovery.

## Bootstrapping and availability

The unlock path must not depend on a credential stored only on the volume being
unlocked. Keep the minimum network identity, trust anchors, authority endpoint,
boot policy and recovery UI in the verified Core/boot environment or a
hardware-protected store. Prevent those materials from becoming an alternate
plaintext volume key.

Per build, select and disclose one offline policy:

- **Online-required:** no mesh authority, no unlock; use explicit local recovery
  if permitted. Strong revocation behavior, lower unattended availability.
- **Bounded offline authorization:** device protector allows unlock under
  cached policy/authorization only for a bounded period or boot count, with
  hardware anti-rollback where available. Revocation may be delayed; report
  that residual risk and maximum window.
- **Local operator recovery:** a person enters a passphrase or uses an offline
  recovery token. This remains a distinct recovery event and may require
  re-enrollment/rotation before returning to normal mesh service.

User vault policy is separately selected: local-only user authentication may
unlock offline after Core boot; mesh account status may gate new sign-ins while
offline behavior for already enrolled users is defined; and remote reset may
not decrypt an existing vault unless a separately designed recovery mechanism
authorizes it. Machine unlock being unavailable must not be conflated with a
locked user vault, or vice versa.

Do not silently fall back from online-required to indefinite offline unlock.
Each profile must document authority outage, network/DNS failure, clock failure,
revocation-feed staleness, corrupted boot state, and key-protector failure.

## Threats and mitigations

| Threat | Required mitigation / explicit limit |
|---|---|
| Network attacker replays an old unlock grant | Mutual authentication, signed grant, fresh random nonce, device/volume/key-epoch binding, expiry and replay cache. |
| Stolen disk moved to another machine | DEK wrapped to device-bound key protector; recovery path separately controlled. |
| Stolen device with unlocked/running OS | Full-disk encryption does not protect data while unlocked; screen/user-session lock, workload isolation, device revocation and remote wipe policy are separate controls. |
| Stolen device while a user's vault is locked | Per-user vault encryption and local authentication; revoke mesh account/device access separately. Data in the machine-level system volume may still be available to the OS. |
| Mesh authority tries to unlock a user's private vault | Do not make routine mesh machine-unlock grants sufficient for user-vault unlock; require the local user factor or explicit separately governed recovery. |
| Compromised mesh controller | Controller can at most authorize policy-defined unlock; cannot learn DEK. Use threshold/quorum or independent approval for high-risk profiles; signing-key compromise still may authorize a stolen enrolled device unless hardware/measurement policy blocks it. |
| Old vulnerable Core booted to obtain unlock | Bind release to signed/approved Core measurement and key epoch; anti-rollback policy with documented emergency recovery. |
| Revoked device boots while partitioned | Online-required or bounded cached offline policy; no claim of immediate revocation while offline. |
| Device identity key stolen/cloned | Non-exportable hardware key where available, enrollment rotation/revocation, duplicate identity detection, hardware attestation limits declared. |
| Logs or crash dumps leak secrets | Redact before persistence; no keys/tokens in logs; bounded, access-controlled diagnostics. |
| Recovery escrow becomes a universal master key | Separate escrow authority, threshold/dual control, per-device scoping, audit and rotation; never derive escrow from mesh transport keys. |

No design can simultaneously guarantee unattended offline boot, instant remote
revocation, and protection against a physically present attacker with the
device. Each profile chooses and documents its availability/security tradeoff.

## Enrollment, revocation, and key lifecycle

- First enrollment is an explicit trust ceremony: owner approves device identity
  and key protector, binds the device to a mesh/tenant, establishes recovery
  authority, and stores a recovery procedure.
- Routine unlock authorization is per boot/session and scoped; it does not
  change membership or keys. Mesh membership alone is insufficient if the
  device is revoked, policy-disabled, or running an unapproved Core image.
- Device revocation blocks new online unlock grants and workload leases. Offline
  revocation delay is bounded by the profile's cached authorization policy.
- Key rotation increments a monotonic key epoch and records which encrypted
  volumes have been rewrapped/re-encrypted. Re-enrollment must not implicitly
  decrypt or migrate data.
- Device transfer requires explicit ownership transfer, key rotation or secure
  wipe, removal of old mesh authorization, and backup/recovery decision.
- Decommissioning distinguishes logical unlink, crypto-erase (only if all key
  copies are destroyed), and physical media destruction; report evidence level.

## Build capability manifest

Report, per build and device:

- encryption backend, algorithms/modes, protected volume classes and key epoch;
- machine-level unlock mode and user-vault unlock mode separately; local user
  authentication factors supported, session isolation, lock/sign-out behavior,
  and account/vault recovery semantics;
- protector type (TPM/secure element/TEE/software), non-exportability and
  measured-boot binding status;
- unlock authorization policy (online-required / bounded-offline / operator
  recovery), offline duration/boot limit and revocation delay;
- recovery authorities, threshold/approval policy, recovery-test date and
  custody model without exposing recovery secrets;
- secure boot/anti-rollback assurance, clock/nonce source and known gaps;
- whether logs/system/workload/user volumes are encrypted and when each becomes
  available during boot.

Unknown hardware/protection must be reported as unknown or weaker, not as
“mesh encrypted.”

## SDK and app semantics

Applications do not call the boot unlock API. After Core unlock and workload
admission, the SDK gives an app only its authorized volume handle and reports
encryption status as a capability/provenance fact. The SDK never returns keys,
recovery material, TPM quotes, or unlock grants. An app cannot make a locked
volume available by requesting it; that is Core/owner policy.

For a user-session app, SDK access to user data is scoped to the authenticated
user session and its lock/sign-out lifecycle. Machine services and mesh
workloads receive no user-vault access unless the user and policy explicitly
delegate a scoped capability; a device's successful mesh authentication is not
user consent.

An app may request encrypted-at-rest storage as a requirement. Admission checks
the actual build/volume guarantee and rejects or returns an explicitly allowed
weaker mode. Encryption at rest says nothing by itself about data while mounted,
other local administrators, backups, snapshots, RAM/swap, or remote replicas;
those are separate properties.

## Acceptance tests

- No DEK/recovery key/reusable unlock secret appears on network captures, SDK
  responses, ordinary logs or crash diagnostics.
- A grant for another device, volume, key epoch, policy, Core measurement or
  boot nonce is rejected; replayed and expired grants are rejected.
- Machine boot unlock does not unlock a user vault; one user's successful
  authentication cannot expose another user's vault; mesh machine identity
  cannot impersonate a local user.
- User lock/sign-out revokes session volume handles and app access according to
  policy, while Core/other user sessions remain isolated.
- Password reset and account recovery follow documented recover-existing,
  create-new, or destroy-old semantics; tests verify no silent decryption.
- Revoked/unapproved device and unapproved/rolled-back Core are rejected when
  online policy requires it.
- Power loss at every boot/update/unlock phase recovers without corrupting
  encrypted data or committing an unvalidated Core image.
- Online outage follows exactly the declared offline policy; no hidden fallback.
- Recovery works with mesh unavailable and is audited; tested recovery does not
  weaken routine unlock policy.
- Key rotation, device transfer, revocation, backup/restore and decommissioning
  have fault-injected lifecycle coverage.
- Host profile manifest accurately reports hardware protector and offline
  revocation limits; software-only emulation is not reported as hardware-backed.
