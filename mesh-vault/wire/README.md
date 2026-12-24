# Mesh Vault V1 control frames

`decode_request` accepts one UTF-8 JSON object per frame. `decode_error` reads
the separate neutral error direction. Use these bounded entry points on raw
bytes. Limit reads to 16,384 bytes **including whitespace** before buffering.
Reject duplicate decoded keys, trailing data, nested values, non-integer
number spellings (including `1.0` and `1e0`), and unknown fields. JSON Schema
alone cannot check the original encoding or duplicate names. Numbers are
positive and limited to 2^53−1 for interoperable precision. V1 TTL is 1–30
seconds. Unknown operations and malformed frames yield `invalid_request`;
an unrecognized positive version in a well-framed scalar map yields
`unsupported`. Never log raw frames, identifiers or parser diagnostics.

[Synthetic examples](examples.json) cover all 13 operations. For example:

```json
{"version":1,"request_id":"r8","op":"rotate","reference":"vault://v.1/i-1","expected_revision":2}
```

```json
{"version":1,"error":"denied"}
```

The schema grants no access. Resolve IDs only within authenticated broker
context. Identity, mesh, tenant, consent and policy come from trusted sources.
Purpose and audience are requested registry IDs. A destination is a 32-digit
lowercase hex registry ID plus a positive generation; verify both against the
actual recipient. Never interpret IDs as addresses, paths or provider routes.
Handle IDs identify session-local entries and cannot be bearer credentials.
Recheck bindings and spend atomically at consume. Lock is vault-scoped;
watch is item-scoped. Status and capabilities are caller-scoped. Create
requires absence; replace and administrative changes require an exact revision.
Use request IDs for scoped idempotency. Bind write input separately to the
authenticated request. No secret bytes, unlock data or provider credentials
belong here, even in identifiers. Syntax checks cannot detect data disguised
as a valid ID. Treat every decoded field as untrusted.

`encode_error` hides local `spent` as `denied`; the broker must also mask
unknown items as `denied` and map stale pinned use to `unavailable`. Transport
correlates errors. Success replies, operation receipts, secure channels,
events, authority checks and provider dispatch are outside this schema.

From `mesh-vault`, run `cargo test --test wire -- --include-ignored` with
Python 3.11+ and `jsonschema` (Draft 2020-12). The optional Python test emits
synthetic raw frames with independent schema decisions. Rust checks each
decision and round-trips accepted objects. `cargo test --test wire` alone
runs the dependency-free Rust smoke test without Python.
