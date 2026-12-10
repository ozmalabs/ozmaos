# Local mesh revocation update path

`MeshLocalAdmission::accept_revocation_snapshot` accepts a signed snapshot
through an explicitly supplied `PinnedRevocationVerifier`. The durable
`RevocationJournal` binds its state to that verifier's key fingerprint, writes
the accepted snapshot before returning, and rejects a sequence that is not
strictly greater than the persisted head. Reopen coverage proves that stale
signed sequences remain rejected after process restart and that the next
sequence can advance the durable head.

Membership is checked against the journal's current, unexpired snapshot before
lease reservation and again before starting the backend. The local admission
test accepts a newer snapshot revoking the authenticated node and confirms the
backend is not started. A restart case now reserves a local lease under a
non-revoking snapshot, accepts a newer snapshot revoking that node, closes and
reopens both journals, and proves the reservation remains held while the
reopened revocation head prevents the backend start. Snapshot acceptance is a
local control hook; it does not fetch or authenticate a remote revocation feed.

This is single-writer process-crash state. It has no external monotonic anchor,
so an owner able to restore an earlier valid journal can roll the local head
back. This restart test covers admission before backend start only; it does not
stop already-running work after a later revocation. Key provisioning and
rotation, live transport, independent authority, production credential
eviction, and running-workload revocation handling remain open. No mesh-wide or
production authority is claimed.
