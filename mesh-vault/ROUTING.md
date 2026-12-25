# Local provider routing

The browser helper uses `pinned::Pinned` to provision one backend for the
broker's lifetime. It uses elapsed monotonic milliseconds, requires lock and
exact revision support at startup and rechecks operation support at dispatch.
The browser trial pins the native backend for at most 120 seconds. Lock drops
the backend even after expiration. A new provider or generation requires a new
broker and fresh grants. The keychain compatibility probe remains separate:
it has no qualified conditional-write or permanent tombstone guarantees.

`routing::Registry` owns provisioned `Provider` instances. The caller supplies a
trusted `Route` from policy: a full `mesh/tenant/vault` namespace, a provider
identifier and a positive registration generation. Each name uses the contract's
identifier grammar. The backend namespace must match at registration and use.
An item reference supplies only the vault and item; it cannot select a tenant,
mesh or backend. The vault component must match exactly.

Each namespace/provider pair has one current generation. Registering a higher
generation replaces and drops the previous instance. Duplicate and older
generations conflict even after expiry. Other providers in the same namespace
remain independent. Dispatch requires equality, including for requests that
name a future generation. Item revisions are separate from these generations.

Pass `now` from a trusted monotonic clock in the same units as `expires_at`.
Registration and dispatch require `now < expires_at`. `negotiate` checks one
operation without issuing a handle. Each dispatch checks again at entry. An
expired entry remains resident until replacement or registry drop; expiry does
not erase data, cancel an in-flight call or lock the backend. Arrange lifecycle
cleanup separately. Generation history is process-local; provisioning must
prevent rollback across restarts.

`Capabilities::default()` denies every operation. `Capabilities::FULL` describes
Memory and Native. For every item operation the registry requires both revision
lookup and the `exact_revisions` guarantee, plus the specific operation flag:

| Call | Required behavior |
| --- | --- |
| `revision` | Return the positive current live revision. |
| `get` | Read only if the requested revision is current. |
| `put(None)` | Atomically create once; never reuse a tombstoned name. |
| `put(Some(n))` | Update only at revision `n`, advancing the revision atomically. |
| `delete` | Retire the name only at the exact current revision. |
| `lock` | Explicit provider lock; independent of revision support. |

Missing capabilities return `Unsupported`. The registry never emulates a
conditional operation with a read and an unconditional write. It forwards
provider errors unchanged, including uncertain outcomes, without retry or
fallback. Provider identity and capability declarations come from trusted local
configuration; the trait cannot independently attest them. The registry does
not perform authentication, consent, authorization or remote discovery.

Run `cargo test --locked --offline --test routing` for synthetic Memory and
temporary [Native](NATIVE.md) coverage. No installed credential store is used.
