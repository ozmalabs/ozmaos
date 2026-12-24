# Offline Native snapshots (Unix, synthetic data only)

Use this library locally on a trusted host. Stop writers, rewraps and other
maintenance for the entire operation. Start with a known-good Native database;
never use snapshot creation to certify an unknown SQLite file. See `NATIVE.md`.

1. Prepare a private directory (0700) for each destination. Use absolute paths
   without symlinks or `..`. Choose fresh filenames without SQLite sidecar
   suffixes. Existing files and sidecars must be regular, single-link, private
   (0600 recommended) and owned by the effective UID. The immediate parent must
   also be private and owned by that UID. Trust the ancestors, ACLs and filesystem
   and all same-UID processes
   against substitution. Require local SQLite locking, hard links and reliable
   file and directory sync. Reserve enough space for the entire copy.
2. Call `backup::snapshot(source, image, namespace, passphrase, intended)`.
   Supply the full `mesh/tenant/vault`, a `Secret` and a nonempty slice of
   `(Reference, u64)` pairs for the exact live revisions required. SQLite's
   backup API includes committed WAL data. The staged copy must pass SQLite
   integrity checking, Native unlock and authenticated revision reads.
3. Retain the returned 32-byte SHA-256, namespace, intended revisions and
   snapshot identity in a separate trusted record protected against replacement
   and rollback. Keep the unlock factor separately protected. Never take the
   expected digest from the file being restored or a companion checksum on
   the same untrusted media. SHA-256 alone supplies no provenance or freshness.
4. Reconcile the record with current authorized revisions and retirements.
   Call `backup::restore(image, new_path, expected_sha256, namespace, passphrase,
   intended)` with independently approved values. Use a new private location
   away from the active vault. Restore rejects image sidecars, hashes a private
   copy before opening it with SQLite, repeats the snapshot checks, and verifies
   the bytes again before publication. On success open the result separately
   with `Native::open`. Switching active databases requires a separate decision.

Both operations reserve a random 0600 staging file, sync the verified file,
publish by exclusive hard link, unlink staging and sync the directory. Existing
targets and leftover destination sidecars block publication. Ordinary failures
attempt staging cleanup. A crash may leave `.snapshot-*` files, sidecars or a
second link; `OutcomeUnknown` means publication may have happened. Quarantine
uncertain files, keep the original and retry with fresh names. Never promote a
partial file or trust an image whose independent record was lost.

Native encryption protects secret values and keys. SQLite metadata including
references, revisions and sizes remains visible. Snapshots retain history,
deleted ciphertext and the original unlock wrapper even after later rewraps.
Protect and retire all copies accordingly. Verification decrypts requested
values internally through `Native::revision`; the API returns no secret values.
It checks only the listed live heads. Empty or fully retired vaults cannot be
verified this way. It cannot establish completeness, authenticate every historical
row, or detect replay of an old image together with old expectations. An omitted
deletion can resurrect a value. Reject recovery if the approved state is unclear.
