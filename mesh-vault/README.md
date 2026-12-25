# Ozma Mesh Vault · execution record

Standalone research workspace. **Synthetic data only.** The browser has an
opt-in `vault-trial` feature, disabled by default. No daemon is installed and
no user credentials are requested. [Design and editable DAG](../docs/mesh-vault/README.md).

## Reproduce

On Linux with Rust, C build tools, Python 3.11+ and `jsonschema`, check out
OzmaOS and Ozma at `research/ozma-mesh-vault-v1` and ozma-sdk at
`a397fc56b2155cba12318827a370391642e1b87d`. From this directory:

```sh
for manifest in Cargo.toml host/Cargo.toml consent/Cargo.toml webkit/Cargo.toml service/Cargo.toml ../apps/ozma-browser/Cargo.toml /path/to/ozma/mesh-vault-{policy,transport}/Cargo.toml; do
    cargo fetch --locked --manifest-path "$manifest"
done
python3 -B ../docs/mesh-vault/test_plan.py
python3 -B ../docs/mesh-vault/execute.py --sdk /path/to/ozma-sdk --controller /path/to/ozma
```

Use Bash for the loop above. Full execution also requires the [GTK prerequisites](consent/README.md)
and [Secret Service prerequisites](keychain/README.md), plus [WebKitGTK and namespace support](webkit/README.md). `--plan-only` requires neither checkout. The runner reads the actual draw.io
edges and rejects cycles, unknown IDs, repeated edges and missing join inputs.
V2 and V3 can be built independently; the local verifier serializes them so
the broker can also run against the native provider. It executes tests only,
never production operations. `cargo run --locked --offline --example local_demo`
is a standalone, disposable integration example with no arguments.

## Executed gates

### Follow-up implementation

* [Staged Linux service](service/README.md): run the full DAG as an ordinary
  user with `DESTDIR` unset. The package check uses temporary paths and two
  real process starts. Default mode is control-only. The optional shared-store
  test connects the CLI and browser to the same encrypted fixture backend,
  verifies that lock denies use and reopens across a service process restart.
  It has no production identity, key custody or real credential interface.
* [Browser chooser](webkit/README.md): Alpha and Beta have independent marker
  revisions. The driver reopens the disposable database in a new helper after
  updates. The browser-local test uses a public factor. Shared service runs use
  a fresh random factor delivered by anonymous pipe. All markers are disposable.
* `sh webkit/browser.sh session` checks the same shared store with a signed
  development manifest and short-lived `SessionAuthority` binding for each
  measured client. An otherwise permitted CLI launched outside the expected
  process family cannot lock the store. The test launcher is the authority.
* Controller `Recovery::open_signed` authenticates the policy checkpoint with
  an external public key and generation before accepting witnessed node state.
  Separate process checks include controller revocation during replica downtime.

* [Provider registration](ROUTING.md) requires exact scope, provider, generation,
  unexpired registration and operation capabilities. The browser trial uses
  the pinned adapter and requires a separate native approval before each request.
* `Channel::release` cancels one connection-local alias. A stale release cannot
  discard the next pending operation, and a different connection cannot use it.
* [Combined controller recovery](https://github.com/ozmalabs/ozma/tree/research/ozma-mesh-vault-v1/mesh-vault-policy)
  revalidates the policy checkpoint and witnessed replica state on each call.

* [Offline key rotation](NATIVE.md) replaces the vault key and all historical
  data keys in one transaction. This is independent of account password rotation.
* The [joined snapshot trial](join/trial.rs) transports a disposable encrypted
  SQLite image over mutually authenticated loopback TLS to a separate helper
  process. The runner builds the helper from the controller checkout. Six rejected transfers
  leave empty destinations. The approved transfer requires a separately held
  digest and authorized revision for restore. A retired item remains retired.
  The controller also records durable deletion acknowledgements for verified
  replica metadata. These checks do not establish remote erasure or failover.
* The [seven-client host trial](host/README.md) includes signed workload and AI
  profiles with one fixed status operation. Neither profile reads a vault item.
  A synced allowlisted audit records decisions and tracks up to 1,024 synthetic
  mutation IDs across restarts when using the same trusted journal.
* The [live WebKit trial](webkit/README.md) refuses two in-memory pages with
  missing TLS evidence, then checks two verified HTTPS navigations. A separate
  [native browser trial](../apps/ozma-browser/src/vault_trial.rs) exercises a
  disposable marker through the toolbar handler and a separate broker process.
  The standalone trial also rejects an untrusted HTTPS certificate before any
  HTTP request. The browser workflow also runs the isolated chooser. No page
  credential collection or fill is enabled.

* [Signed host trial](host/README.md): the broker signs the local build with
  a disposable key, checks the signed manifest and launches each child through
  its admitted descriptor. This tests the launch mechanism, not build provenance.
* [Recovery](BACKUP.md): the offline snapshot and guarded restore trial uses
  independently retained evidence. The controller's metadata witness can now
  survive a full process restart in a separately provisioned directory. It
  assumes protected storage and cannot detect rollback of all stores together.
* [GTK lifecycle](consent/README.md): five sequential prompts drive a temporary
  encrypted provider. Synthetic browser observations stay inside the trial.

* V2.1: stale unlock checks, private file/sidecar checks, database replacement
  detection and a real process-death recovery test. See [storage limits](NATIVE.md).
* V3.1/V4.1: the [separate Linux integration](host/README.md) adds five real
  child processes and an OzmaOS session registry to the original local model.
* V3.2/V6.1: the [GTK dialog](consent/README.md) exercises allow-once, denial,
  closure and timeouts. It cannot grant access. The [keychain trial](keychain/README.md)
  uses only a new disposable session.
* V5.1: the [transport fixture](https://github.com/ozmalabs/ozma/tree/research/ozma-mesh-vault-v1/mesh-vault-transport)
  exercises seven TLS and policy outcomes over loopback. V7 adds restartable
  metadata journals in separate directories.
* The [two-repository integration](join/trial.rs) builds the controller policy
  and native broker together in a temporary Cargo workspace. It checks a live
  authorization twice, requires an independent local grant and refuses changes
  in reachability, membership, expiry, lock state, audience, tenant or destination
  before dispatch. This is an in-process mapping for the synthetic personal
  fixture. A second test runs the broker inside the TLS authority callback
  with eight combinations of transport, device and local authorization. Only
  the fully approved check succeeds. SDK and joined checks require the
  local multi-repository runner; neither CI workflow has cross-repo access.

### Original prototype coverage

| Node | Executed on Linux | Remaining for release |
|---|---|---|
| V0 | 24 SDK decisions, three policy model tests and two graph tests | Preserve the SDK's unknown-algorithm warning on the synthetic SSH reference. |
| V1 | [13 operation shapes](wire/README.md), 446 cross-language cases, typed errors, bounded parser, volatile provider | Version negotiation and real adapter evidence. Parsing an operation does not activate it. |
| V2 | [Native provider](NATIVE.md): encrypted SQLite versions, expected-revision writes, two-writer race, restart, passphrase rewrap, tombstone, tampering and snapshot restore | Independent security review, power loss, key rotation, authorized recovery and external rollback witness. |
| V3 | [Broker](src/broker.rs): exact host bindings, pinned revisions, expiry, policy invalidation, bounded pending set and one dispatch across 16 competing threads | Real Supervisor app proof, trusted consent, durable audit, idempotency journal, revocation subscription and protected delivery channel. |
| V4 | [Local example](examples/local_demo.rs) and [Linux socket test](tests/local.rs): two synthetic clients, encrypted reopen, lock, stale handle denial, control frames and peer PID/UID/GID | Both socket clients run in the same test process. No real desktop/CLI grant, user prompt, data transport or unattended workload delegation. |
| V5 | [Controller simulation](https://github.com/ozmalabs/ozma/tree/research/ozma-mesh-vault-v1/mesh-vault-policy): personal and service scopes, enrollment, delegation, partition and removal | Actual authenticated mesh transport, distribution and cross-process enforcement. |
| V6 | [Origin policy](src/destination.rs): verified HTTPS, IDNA, port, primary frame, generation and action destination. Volatile and native provider lifecycle exercised. | Broker-owned origin mapping, frame-bound WebKit integration, trusted save/fill UI and actual external provider. |
| V7 | Controller tests include ordered metadata, duplicate/conflict rules, tombstones and exact in-memory checkpoint comparison; example restoration compiled and passed | No encrypted replication, durable independent witness, deletion acknowledgement, signed upgrade or rollback trial. |

## Boundaries

The trusted test host supplies policy, bindings, approval, online state and
observed destinations. Each broker instance owns one provider for exactly
`mesh/tenant/vault`. The service policy simulation uses separate synthetic
identifiers; it does not issue real grants to this library. `Channel` holds
one pending operation and uses a per-connection alias, with 30-second maximum
life. Hosts must close channels on disconnect, revoke on session changes and
serialize provider operations. The test Unix socket carries control data only.
Secret input and output stay in the trusted harness. There is no ambient read,
bulk migration, signing or provider delegation fallback. Storage is opaque
bytes under an item reference; typed item descriptors and ACL persistence are
future work. Unknown mutation outcomes must not trigger automatic replay.

All test secrets are disposable. No storage encryption guarantees apply to
host memory, crash dumps or a rolled-back filesystem. Do not enroll devices,
enable autofill or use real credentials with this prototype.
