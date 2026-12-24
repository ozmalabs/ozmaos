# Vaults and secret management

See the [Ozma Mesh Vault implementation design](mesh-vault/README.md) for
the native provider, personal and shared custody, broker contract, research,
and executable policy examples. These are proposals, not available grants.

## Goal

Provide a provider-neutral, policy-enforced secret and vault API for native Ozma
apps and managed workloads. The same app contract should work with Ozma-native
encrypted vaults, AWS secret services, 1Password, host OS keychains, HSM/TPM
backends, or other approved providers without embedding provider-specific
credentials or APIs in application logic.

The broker/SDK is an access-control and portability boundary, not a claim that
all providers share identical storage, audit, rotation, availability, or
cryptographic guarantees. Each grant reports the actual backend capability and
limitations.

## Terminology

- **Vault**: policy and namespace boundary containing versioned secret objects.
- **Secret**: named value or credential material with owner, classification,
  version, rotation and retention policy.
- **Provider**: backend adapter that stores, retrieves, rotates or delegates
  access to secrets.
- **Reference**: stable logical app-facing name such as
  `vault://payments/stripe-api`; it contains no secret material or provider
  credential.
- **Grant**: policy authorization for a specific workload/user/device and
  purpose, actions, audience, conditions and time window.
- **Lease/handle**: short-lived opaque capability to retrieve/use a secret or
  invoke a provider operation; revocable and scoped.
- **Credential broker**: trusted local/remote service that evaluates grants and
  talks to providers without exposing broad provider credentials to the app.

Do not conflate a user vault (private profile/data unlock), disk encryption
keys, machine identity keys, workload secrets, or provider API credentials.
They have different owners, unlock conditions, rotation and recovery rules.

## SDK contract

The cross-platform SDK exposes provider-neutral operations such as:

- list/query only references explicitly discoverable by the caller;
- resolve a logical reference under an authorized workload/user context;
- retrieve bytes or typed secret material with size/type/version constraints;
- issue a short-lived credential/token lease for a declared audience and scope;
- perform an approved provider operation (for example sign, decrypt, or fetch a
  short-lived cloud credential) without exporting the underlying key;
- watch rotation, expiration, policy revocation and provider-health events;
- release a handle and confirm best-effort local buffer cleanup.

SDK requests carry request/idempotency ID, app/workload identity, user-session
identity if applicable, target reference, requested operation, purpose/audience,
maximum lifetime, version/consistency requirements, and optional constraints
such as residency or provider class. The broker returns the minimum allowed
material or an opaque operation handle, plus provider-neutral metadata:
version/epoch, issue/expiry, rotation state, provider capability evidence,
cache/offline status, and audit correlation ID.

Typed errors distinguish not found (policy may intentionally mask existence),
denied, unsupported operation/provider, unavailable, stale version, expired,
revoked, rate limited, malformed result, and uncertain provider outcome.
Retries are idempotent where possible; secret values are never included in
error messages or tracing fields.

## Security and least privilege

- Bind every grant to authenticated principal, app/workload digest, tenant,
  environment, secret reference, allowed operation, audience, purpose, expiry,
  and optional device/region/network/attestation conditions.
- Default-deny listing and wildcard references. No ambient “read entire vault”
  permission for ordinary apps.
- Use separate provider identities per Ozma deployment/tenant/environment;
  store provider credentials in OS/hardware-protected storage or a dedicated
  broker. Never package them into app artifacts, images, command arguments,
  environment variables, logs, crash dumps or mesh capability advertisements.
- Prefer workload identity federation and short-lived provider credentials over
  long-lived static keys. Where a provider lacks delegation, use a narrow broker
  role and expose only the approved operation/result.
- Support short TTL, audience restriction, use count/rate bounds, optional
  approval, rotation epoch and immediate revocation. A handle cannot be reused
  by another app, workload generation, user session, or device.
- Separate secret retrieval from mesh membership. Being enrolled in Ozma or
  running on OzmaOS never grants access by itself.
- Separate app secret grants from machine boot disk unlock and user-vault
  unlock. The SDK never returns disk DEKs, vault master keys or device identity
  private keys.
- Redact before persistence. Audit principal, reference (policy-redacted if
  sensitive), operation, decision, provider, version, time, and result class;
  never audit the value itself.
- Minimize plaintext lifetime/copies. SDKs should offer zeroizing buffers where
  practical, but must describe that garbage-collected languages, OS paging,
  crash dumps and process compromise limit zeroization guarantees.

## Provider adapter contract

Each provider adapter declares:

- provider identity/type, API version and supported operations;
- authentication mechanism and where its credentials are protected;
- secret size/type limits, versioning/consistency semantics, atomicity and
  idempotency behavior;
- rotation and revocation latency, cache/offline behavior, audit guarantees and
  failure modes;
- residency/location, replication and durability properties if known;
- whether secrets are materialized to the client or consumed through a brokered
  operation;
- evidence source, freshness and tested provider/account/version matrix.

Adapters expose one neutral contract but preserve backend differences. Do not
claim a uniform rollback or version-pinning guarantee when a provider has
eventual consistency or mutable aliases. Pin exact versions for reproducible
workloads when possible; otherwise return the resolved version and mark it
mutable.

### Initial adapters

1. **Ozma-native vault:** encrypted, versioned secret store with per-mesh/tenant
   namespaces, local agent broker, audit and explicit replication policy. Key
   custody/recovery must be defined; do not couple all secret encryption to one
   mesh transport key.
2. **AWS:** adapter to approved AWS Secrets Manager/SSM or STS federation APIs.
   Use role/workload identity and temporary credentials where available; do not
   ship static IAM access keys in Ozma images.
3. **1Password:** adapter through its supported service-account/Connect or
   platform integration, with vault/item scope and account-specific capability
   limits. Service-account tokens stay in broker storage, not application
   config.
4. **Host keychain:** Windows Credential Manager/DPAPI, macOS Keychain/Secure
   Enclave-backed APIs, and Linux Secret Service or hardware-backed store where
   present. Report session/user binding and whether a headless system service
   can access it.

Adapter selection is policy/configuration, not a secret-provided provider URL
that an untrusted workload can use to exfiltrate credentials (SSRF/confused
deputy). Broker egress is constrained to allowlisted provider endpoints and
identity contexts.

## Secret rotation and workload lifecycle

- Rotation creates a new version/epoch and emits an event; apps receive a
  bounded overlap window only where policy permits.
- New instances resolve the declared version constraint during prepare. A
  restart/update may intentionally pick up the new version and records the
  resolved version in its config digest, without recording the value.
- Existing leases have explicit semantics: remain valid until expiry, revoke
  immediately, or force refresh. High-risk credentials default to short leases.
- On workload stop, user sign-out, device revocation, or lease expiry, broker
  revokes handles and prevents renewal. It cannot guarantee erasure of plaintext
  already copied by a compromised process; scope and threat model say so.
- Provider outage and stale cache behavior are declared per secret class. Never
  silently use an expired credential or fall back to a less secure provider.
- Secret deletion, version destruction and crypto-erasure are distinct and
  provider-specific. Audit requested and confirmed state separately.

## Offline and mesh behavior

Secret access is authorized by a local/remote broker under signed policy. For
offline capable workloads, explicitly choose one of:

- no offline access;
- bounded encrypted cache with TTL/use count and device-bound protection;
- cached short-lived credential lease with a declared revocation delay;
- app-owned data that is not secret and follows normal storage semantics.

Mesh replication of a secret is never inferred from graph replication. Each
replica is separately encrypted, authorized, located and revocable. For
high-value secrets, keep single-provider custody and let remote nodes request a
brokered operation instead of copying the secret. Network partitions do not
grant new secret access beyond already issued, unexpired, scoped leases.

## Cross-OS implementation

The SDK schema, authorization semantics, errors and tests are shared across
OzmaOS, Windows, macOS and other supported hosts. Host adapters provide secure
credential storage and local IPC; cloud/provider adapters may be shared Rust
libraries. Where a host cannot safely protect provider credentials or enforce a
grant, its manifest reports the weaker/unsupported capability and strict
requests fail closed.

The application can use the same API everywhere, but local vault references
and provider configuration are provisioned per host/tenant. Never embed
developer workstation credentials as production defaults.

## Acceptance tests

- Cross-OS contract fixtures produce equivalent authorization and typed error
  semantics; host capability differences are explicit.
- An app cannot enumerate or read an ungranted vault/secret; wildcard and
  cross-tenant requests are denied.
- Provider/root credentials never appear in app environment, command line,
  logs, traces, crash reports or workload bundle.
- Expired/revoked/wrong-audience/wrong-workload handles are rejected; rotation
  and retry behavior is deterministic and idempotent.
- Provider outage, stale alias, version race, timeout-after-success and
  uncertain write outcome are represented without leaking values.
- Secret value fixtures are absent from audit records and diagnostics; tests
  scan logs and crash artifacts.
- Disk/user-vault keys cannot be fetched through the ordinary secrets SDK.
- Offline access honors its configured TTL/use-count and does not silently
  extend after mesh revocation.
- Ozma-native, AWS, 1Password and host-keychain adapters publish capability
  manifests and pass the provider-neutral adapter conformance suite.

