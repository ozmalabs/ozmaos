# Ozma Mesh Vault: proposed implementation

**[Release DAG and execution record](RELEASE.md)** · [Editable release graph](release.drawio)

![Mesh Vault dependency graph](plan.drawio.png)

[Editable DAG](plan.drawio) · [Run the prototype](../../mesh-vault/README.md) ·
[Controller policy simulation](https://github.com/ozmalabs/ozma/tree/research/ozma-mesh-vault-v1/mesh-vault-policy)

The implementation below is a design target. The standalone Rust research
workspaces now execute synthetic checks at each node. Green, blue and amber
denote work categories. Production gates remain separate from test results.

**Decision proposed for review:** ship an Ozma-owned credential store as the
first provider behind a shared Rust broker. Use one contract for personal
logins, team resources, native applications, CLI tools, unattended workloads
and automation. Existing providers can stay in place. A mesh can operate
without a third-party password manager. No new broker grant, storage service,
or credential handling is enabled by this design.

## What exists and what is missing

| Evidence reviewed | Implementation consequence |
|---|---|
| [OzmaOS secret management](../vaults-and-secret-management.md) specifies logical references, capability evidence and policy. [App session authority](../../core/ozmad/src/app_session.rs) and [manifest policy](../../core/ozmad/src/manifest_policy.rs) bind peers and narrow operations. | Reuse admission and revocation. Add explicit operation grants. `Health`, mesh enrollment and application settings never imply vault access. |
| [Ozma SDK vault draft](https://github.com/ozmalabs/ozma-sdk/blob/a397fc56b2155cba12318827a370391642e1b87d/spec/prose/core/vaults.md) and its `tools/vault_graph.py` describe vaults, custody, revisions and release modes. | Reuse `org.ozma.vault-graph/1` as a restricted metadata projection. It has no persistence, transport, transaction or runtime consent implementation. |
| [Controller Rust keystore](https://github.com/ozmalabs/ozma/blob/b6b66db37fdf82c046ec263f1d611e7015cb5790/ozma-controller-keystore/src/lib.rs) provides scoped handles, sealing, recovery mechanisms and staged rewrap. [Identity services](https://github.com/ozmalabs/ozma/blob/b6b66db37fdf82c046ec263f1d611e7015cb5790/ozma-identity-services/src/vault.rs) manages Vaultwarden and its administrative configuration. | Review reusable libraries with independent key domains. A controller administration token is never a user's item-store API. Preserve existing `secrets.*` callers and stored formats. |
| [Secret Service](https://specifications.freedesktop.org/secret-service/latest/), [SPIFFE Workload API](https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/) and [Vault leases](https://developer.hashicorp.com/vault/docs/concepts/lease) | Separate unlock from caller identification and short-lived use. Provider capabilities vary: revoking a handle cannot recall a previously disclosed static secret. |
| [AWS rotation](https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotate-secrets_lambda.html), [OAuth security BCP](https://www.rfc-editor.org/rfc/rfc9700.html), [WebAuthn](https://www.w3.org/TR/webauthn-3/) | Stage, verify and promote versions. Prefer audience-restricted delegation; never represent passkeys as passwords. |

## Ownership and trust

| Namespace | Custodian and unlock | Default use |
|---|---|---|
| Personal | User-controlled, on a chosen trusted node. Explicit unlock in trusted local UI. | Consent per use. Mesh administrators cannot reset a user's unlock to read existing items. |
| Team | Dedicated organizational vault authority with separate operator and item-user roles. | Group membership plus an item grant, membership epoch and purpose. Optional separately approved recovery. |
| Service | Dedicated service vault, operator unlock initially; hardware-bound unattended unlock only after platform qualification. | Signed workload identity, exact generation and destination. No interactive user's unlock is inherited. |
| Device | Device keychain or hardware provider. | Local-only operations under that provider's policy. Non-exportable keys stay local. |

Disk unlock, mesh CA, controller signing roots and account authentication
verifiers remain in their respective subsystems. Login verifiers are one-way
records. A saved third-party login must be recoverable for its approved use.
Do not give an AI agent raw passwords, an unrestricted signing interface or
an inventory of the user's vault. A workflow requests a specific operation
through an admitted tool, subject to its own grant and user approval.

**Threat boundary.** Assume untrusted pages, other apps, unrelated tenants,
stale replicas, hostile network and stolen storage. Trust the selected vault
authority while unlocked, the authenticated local broker, the consent surface
and approved endpoint for delivery. A compromised unlocked host, malicious
authorized recipient or same-origin script can read delivered material. A
graph observer can learn relationships even without values; restrict graph
visibility. V1 makes no zero-knowledge, root-compromise or instant global
revocation claim.

## Components and interfaces

1. **`ozma-vault-contract`**: versioned neutral request/reply types, errors,
   capability evidence and conformance fixtures shared with SDK bindings.
2. **`ozma-vault-broker`**: local authenticated IPC front end. Resolve native
   peer credentials through Supervisor bindings. On other OSes require equivalent
   caller evidence or refuse the requested assurance. Revalidate the signed
   app digest, instance, tenant, session generation and revocation state on
   every operation. No page-accessible JS, HTTP listener or environment token.
3. **`ozma-vault-native`**: isolated unprivileged Rust authority owning the
   encrypted store, unlock state, revisions, policy epochs and writer journal.
   Only this provider opens its database. No browser or controller-wide read key.
4. **Adapters**: keychain, Vaultwarden through supported user-authorized clients,
   cloud secret stores, hardware and other managers. Server-side routing maps
   opaque references to a specific adapter and account. Reject caller-selected
   provider URLs, unapproved egress and silent fallback. No adapter is required
   for initial native deployment.
5. **`ozma-vault-ui` and CLI**: create, unlock, lock, approve, search within a
   permitted collection, update, rotate, revoke, recover and review audit history.
   Use a trusted UI or protected interactive input. Never accept material as a
   command argument or emit it in normal CLI output.

Processes use authenticated local IPC. Across nodes, authenticate both peers
using the existing approved mesh transport and route only to the provisioned
authority. Require a separate user/workload delegation accepted by that authority.
Mesh identity alone authorizes transport only. Do not put secrets or bearer
leases in general broker JSON, graph events, telemetry, redirects or job queues.
Bind an ephemeral data channel to the authenticated control request and
recipient. If the host cannot prove channel binding, return `unsupported`.

### Proposed contract v1

Use `vault://<opaque-vault-id>/<opaque-item-id>` with lowercase ASCII IDs,
no query, fragment, credentials, port, wildcards or percent encoding. Resolve
within the authenticated mesh and tenant. Original provider identifiers stay
opaque inside a restricted mapping. IDs identify resources; possession grants
no authority. Public graph or app manifests must not disclose origin, username,
account labels, tokens or sensitive provider paths.

| Operation | Request and outcome |
|---|---|
| `capabilities`, `status` | Return only caller-visible operations, lock state, version/atomicity support, custody, materialization, availability, residency and evidence age. |
| `create`, `replace` | Grant for one collection or item, kind, request ID and secure input channel. Create requires absence. Replace requires current revision. Return opaque ref and revision. |
| `choose` | Trusted UI shows eligible items for a fixed purpose and verified audience. Caller receives a selection bound to its instance and destination. No wildcard listing. |
| `authorize` | Exact ref, pinned revision, action, purpose, audience, destination generation, requested TTL, request ID. Broker supplies authenticated identity and consent. Return an opaque handle and actual constraints. |
| `consume` | Recheck all bindings, policy and revision. Atomically spend before dispatch. Return a receipt, provider operation result, audience-limited delegation or authorized one-time delivery. |
| `rotate`, `revoke`, `delete` | Separate administrative grants, expected revision, idempotency ID. Report staged, committed, tombstoned or uncertain outcomes. Rotation of storage keys is independent of rotation at the upstream service. |
| `lock`, `release`, `watch` | Lock clears key access and increments epoch. Release discards an unused handle. Watch emits authorized invalidation notices only. |

Dispatch authorization is the intersection of host support, signed request,
local policy, mesh and tenant policy, vault ACL, exact item/release mode,
provider capability, authenticated session or workload, current item revision,
purpose, audience and required approval. A provider's broader authority must
never expand a client's grant. Deny before checking existence or lock state.
Return `denied` for unknown and unauthorized items alike. Authorized errors:
`locked`, `unsupported`, `unavailable`, `conflict`, `expired`, `revoked`,
`rate_limited`, `invalid_request`, `outcome_unknown`. SDK v1 maps stale pinned
use to `unavailable`; write conflicts remain explicit. A denied request never
triggers an unlock prompt.

**Proposed initial defaults:** online-only, one use, 30-second maximum handle
lifetime bounded by the grant, monotonic local deadlines, no renewal, 64 KiB
maximum secret payload, 16 KiB control messages. Invalidate on lock, logout,
principal/device removal, app exit, broker restart, destination change, item
rotation or policy epoch change. Use opaque random handles from established
platform libraries. Serialize consumption and revocation at the authority;
restart invalidates outstanding handles. Already dispatched operations may
finish. After timeout never repeat a disclosure or irreversible effect; query
operation status by request ID. A receipt never contains the prior response
material. Require a new decision for a fresh use.

### Native data model and durability

Use a private per-vault SQLite database on local storage, a single writer,
foreign keys, explicit transactions and durable commits. Neither SQLite nor
its WAL, temporary files, search indexes or backups receive plaintext values,
origin names or usernames. Decrypt and search eligible metadata in memory
after unlock. Treat directory names, sizes, timestamps and access patterns as
potentially observable. Never share an open database over the mesh.

| Record | Minimum fields |
|---|---|
| Vault | mesh, tenant, vault ID, custody policy, authority ID, key epoch, ACL epoch, commit sequence, format version |
| Item | opaque ID, encrypted descriptor, current revision, deleted flag, policy ID |
| Version | immutable revision, encrypted payload, wrapped data key, key epoch, state, predecessor, creation sequence |
| Grant | principal, app and instance constraints, actions, purpose, audience, approval rule, expiry, policy epoch |
| Mutation | scoped request ID, operation, expected revision, result class, committed revision and audit correlation; no material or password hash |
| Replica | approved destination, authorization epoch, last acknowledged commit, highest accepted checkpoint, deletion acknowledgement |

Use reviewed envelope-encryption libraries from the approved Ozma suite. A
separate random vault key protects independently generated item-version keys.
Bind authenticated encryption to the full namespace, item, kind, revision,
format and key epoch. Review existing controller wrapping facilities for reuse
without sharing controller, transport, disk or identity roots. Require unique
nonces under the library contract, authenticated backups, locked-memory best
effort, crash dump exclusion and explicit buffer cleanup. Never invent a new
cryptographic format as part of the browser. Key custody and recovery require
independent security review before real credentials are accepted.

For a personal vault, provision a separate recovery wrapper only at user
opt-in. Test recovery before enabling backups. Loss of all authorized wrappers
means loss of access. For teams require audited recovery by separately assigned
custodians under explicit organizational policy. Changing an unlock factor
rewraps protected keys. A suspected key compromise requires new keys and
rotation of affected upstream credentials. Tombstones prevent resurrection;
physical purge and backup expiration have separate confirmed states.

### Mesh distribution

Start with one authoritative writer per vault, remote use by explicit grant,
and **no automatic replication**. An encrypted backup is a separately approved
operation. Later replicas accept only authenticated ordered commits, reject gaps,
duplicates with different contents and stale policy epochs, and retain a
trusted checkpoint outside rollback-prone snapshots. No disconnected writes,
automatic failover or offline secret use in v1. A missing trusted checkpoint
after restore requires recovery approval. A network partition fails closed.
On device removal stop new dispatch, revoke leases and replication access,
rewrap future keys, track deletion acknowledgements and rotate upstream values
where an old recipient could still possess them. A remote wipe is not guaranteed.

## Client profiles

* **Browser:** default ephemeral mode stays unchanged. First release offers
  explicit Save/Update through a trusted native prompt and user-selected Fill.
  Bind to the canonical committed HTTPS origin (scheme, IDNA host, effective
  port), main frame, current document generation and same-origin HTTPS target.
  Reject subframe, opaque, mixed or invalid TLS contexts and late responses
  after navigation. Never auto-submit. [WebKit submit-form](https://webkitgtk.org/reference/webkit2gtk/stable/signal.WebView.submit-form.html)
  is a pre-submit signal, not evidence of successful authentication. Do not
  record every form or block navigation on vault availability. Start with
  manual save; defer filling until a reviewed frame-bound delivery mechanism
  exists. Page scripts can observe filled fields. No cookie or session capture.
* **Desktop and CLI:** request a user-chosen account for an authenticated service
  endpoint. Prefer scoped use over display or clipboard. The app cannot enumerate
  unrelated accounts. Provider switching is an explicit user decision.
* **SSH and signing:** constrain key operations to the approved protocol and
  destination. Never export private keys or allow an unrestricted signing oracle.
  WebAuthn requires a separate authenticator profile with RP ID, user presence
  and verification semantics. It is outside the current graph's password kind.
* **Services and automation:** prefer short-lived workload credentials and
  provider-side operations. Use a separate service principal per workload
  generation. Keep OAuth refresh tokens with the broker. Where a legacy app
  must receive a static value, require explicit materialization permission,
  a bound channel and a documented exposure window. No environment injection.

## Delivery order and release gates

| Stage | Depends on | Acceptance gate |
|---|---|---|
| V0: metadata and policy model | existing SDK | Synthetic graph passes the SDK; denied combinations, expiry and single-use transitions tested. **Prototype here.** |
| V1: neutral SDK and fake provider | V0 | Rust contract, wire schema, bounded parser, cross-language fixtures, typed errors, redaction and no production grants. |
| V2: native provider | V1 | Encrypted create/read/update/delete, revision races, crash recovery, recovery drills, corrupt record rejection, key rotation and no plaintext in WAL/backups. |
| V3: local broker and trusted UI | V1 | Authenticated peer binding, independent consent, two-user isolation, concurrent spend, revoked session, restart and timeout tests. |
| V4: local vertical slice | V2 + V3 | Native UI and CLI use the same item through separate grants. Disposable service workload exercises delegation. Independent review before user data. |
| V5: mesh authority | V4 | Two devices, explicit enrollment, cross-tenant denial, revocation, partition refusal, ordered changes, restore and rollback tests. |
| V6: client and provider matrix | V4; V5 for remote use | Browser origin suite, desktop integration, workload rotation, second adapter with weaker guarantees correctly rejected. |
| V7: replication and deployment | V5 + V6 | Encrypted replica, removal, backup restore, signed upgrade/rollback, platform-specific custody evidence and operational runbook. |

Measure broker and provider PSS separately, unlock peak memory, per-operation
latencies, lock cleanup, database growth and revocation latency. Use synthetic
fixtures; publish aggregates only. Never log material, account labels, URLs,
provider references or handles. Audit policy decision, pseudonymous actor,
operation, version, correlation and outcome under retention and access policy.

## Run the design checks

From this directory with Python 3.11+, `jsonschema`, Rust and an Ozma SDK
checkout at `a397fc56b2155cba12318827a370391642e1b87d`:

```sh
python3 -B verify_sdk.py /path/to/ozma-sdk
out=$(mktemp -d)
rustc --edition=2021 -Dwarnings --test model.rs -o "$out/model"
"$out/model"
```

[graph.json](graph.json) contains synthetic metadata only. [verify_sdk.py](verify_sdk.py)
checks 24 decisions using the SDK implementation. The synthetic SSH reference
has no public algorithm evidence and correctly receives `algorithm-unknown`.
[model.rs](model.rs) models exact binding, a serialized spend and revocation
checks. It assumes trusted normalized observations and models no secret bytes,
real authentication, concurrent persistence, cryptography or transport.
