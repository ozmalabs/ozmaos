# Shared storage provider vector v1

[`storage-provider-v1.json`](storage-provider-v1.json) defines one owner-scoped
item sequence consumed by the Rust `LocalItemStore` tests and the Python SQLite
reference tests. The vector checks an absent head/read, a CAS commit with exact
bytes and SHA-256, an exact request retry, and a stale write after that commit.
`scripts/validate-storage-vectors.py` checks the vector schema, digest fields,
and the relation between the commit, replay, and stale revision.

The stale-write disposition is common at the observable level: the request
conflicts against revision 1 and leaves the current head and bytes unchanged.
Provider response shapes intentionally differ. Rust returns a `Conflict` error
from `put` and persists a terminal conflict receipt for later inspection with
`lookup_receipt`; the SQLite reference raises `Conflict` and does not record a
conflict receipt. The shared vector does not erase that distinction.

This is one local process-level conformance case. Rust process-reopen and SQLite
reopen behavior have separate tests; neither the shared vector nor those tests
qualify power-loss durability, distributed fencing, broker authorization,
lease behavior, or interoperability beyond the fields this vector covers.

[`storage-request-id-conflict-v1.json`](storage-request-id-conflict-v1.json)
defines the complementary changed-body case. After the original commit and a
provider reopen, a request with the same owner/request ID but a changed payload
must return the provider's request-ID conflict and leave the original head and
receipt intact. Core LocalItemStore, Core SQLite, Python SQLite reference, and
Windows SQLite consume the same vector. It is provider-level replay evidence;
the Windows signed SCM transport derives request IDs from the operation and
payload, so this vector does not claim same-ID changed-body behavior through
that transport.
Run the focused Python consumer with:

```sh
python3 -m unittest discover -s providers -p 'test_sqlite_reference.py' -v
```

The Rust consumer runs with `cargo test -p ozmad shared_storage_vector`.
