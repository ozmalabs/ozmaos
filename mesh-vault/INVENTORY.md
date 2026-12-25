# Offline recovery inventory (synthetic Native stores only)

Keep the restored candidate isolated and writers stopped. Verify backup provenance
and digest separately. Open the candidate with `Native::open` and call
`inventory::verify(&candidate, namespace, &entries)` before allowing any use.
Treat every error as a failed recovery gate. Verification does not promote the
candidate or change the snapshot and restore APIs.

Supply the full `mesh/tenant/vault` namespace and a complete, current list from
an independently protected record. Never build this list from the candidate.
Each `inventory::Entry` has an `item` (`Reference`), `revision` (`u64`) and
`state` (`State::Live` or `State::Retired`). Include retired names permanently.
For example, deleting live revision 4 requires a retired entry at revision 5.
Order is irrelevant; duplicates fail. An empty list requires an empty store.

In one SQLite read transaction, Native checks the unlocked header and authenticates
each version's wrapped key and payload. The gate requires contiguous revisions from
1 through each declared revision, with an authenticated empty payload only at a
declared final retirement. Missing or additional items, gaps, stale revisions and
state mismatches fail. The caller receives no plaintext or inventory listing.

Success covers only that snapshot. Keep the candidate isolated through cutover.
This comparison cannot establish the freshness of the external record, distinguish
valid divergent histories with identical metadata, or detect rollback of a key
rewrap alone. Native's trusted local filesystem and SQLite assumptions still apply.
