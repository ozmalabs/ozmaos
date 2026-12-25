# Synthetic service backend

`Backend::open` takes an existing, trusted, caller-owned 0700 directory on a
local filesystem. The service must hold its exclusive directory lock and pass
the physical path and a `Secret` from the [launcher pipe](README.md#fixture-launcher-contract).
Keep this directory and the same in-memory random factor across restarts.
All four fixture values remain public constants. Never use this backend for real secrets.

Opening a fresh directory initializes `store` with Native, then exclusively
creates and syncs `initialized` (0600, single link, exact bytes
`mesh-vault-service-v1\n`) and syncs the directory. Native refuses stale SQLite
sidecars on creation. If exactly one file exists, the marker is invalid, or
the database cannot be opened, startup fails. Investigate interrupted setup
or restore a trusted pair before restarting. Losing both files looks like a
first run. The marker cannot detect rollback or substitution. See
[Native storage assumptions](../NATIVE.md) for path, recovery and history limits.

| Exact commands | Allowed transition or check | Receipt |
| --- | --- | --- |
| `savealpha`, `savebeta` | Create revision 1 once | `saved` |
| `updatealpha`, `updatebeta` | Replace revision 1 with revision 2 once | `updated` |
| `verifyalpha`, `verifybeta` | Compare the live revision's bytes with its fixed fixture internally | `verified` |
| `deletealpha`, `deletebeta` | Retire the live reference at revision 1 or 2 | `deleted` |

Every other result is `denied`. Commands take no arguments. Native rejects
creation over a tombstone, including after restart. At open, the backend reads
the two live revisions through Pinned. Each dispatch installs one five-second
Broker grant for the selected item and action, consumes one handle, then
revokes the grant even on error. With the [fixture allowlist](README.md),
the service checks the peer before dispatch and supplies the measured
executable SHA-256 as `app_digest`. Other binding fields and approval remain
synthetic. Broker
checks the expected revision again before dispatch; Native enforces it on the
operation. A stale handle cannot follow another writer to a newer revision.
Locking drops the provider. An uncertain commit also locks the backend; check
durable state before retrying. The pinned registration expires after 24 hours;
reopen to renew it.

Run `cargo test --locked --lib backend::` from `service` for the backend tests.
