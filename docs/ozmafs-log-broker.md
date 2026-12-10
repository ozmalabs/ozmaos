# OzmaFS local log broker routes

The development broker can optionally attach `LocalLogStore` and serve three
operations: `ozma_log_append`, `ozma_log_tail`, and `ozma_log_export`. The
Supervisor's `RuntimeOzmaFs` accepts an optional store, but current startup does
not configure one; routes therefore return unavailable unless an embedding
runtime explicitly attaches the provider.

The authorizer checks the operation against the app session grant before the
service runs. Manifest negotiation maps append to
`org.ozma.log.append` and tail/export to `org.ozma.log.read`; local host policy
must also allow the operation. Owner and caller are derived from authenticated
session context, never request fields. The caller is folded into a stable
opaque stream key, so a second app instance under the same owner cannot read or
append to the first instance's stream. The stream label is bounded and scoped
inside that namespace.

Append uses the broker request ID as its idempotency key. An I/O failure can
happen after publication, so append reports an uncertain outcome; retry the
same request ID and body to resolve the durable local receipt. Reusing an ID
with a changed body conflicts. Records are limited to 8 KiB at the broker, and
tail/export pages are reduced to fit a bounded response. Export returns the
NDJSON bytes and their SHA-256 digest; the digest binds the returned bytes, not
the truth or completeness of the log source.

This route set exposes a private, process-crash local store only. It does not
collect kernel/system logs, prove that callers reported truthful events,
provide tamper-resistant auditing, send remote acknowledgements, or establish
power-loss durability. C ABI v1.5 maps operations 20–22 through the Unix/macOS
and Windows Named Pipe protocol layers. This is transport mapping only; no typed
convenience API or native Windows runtime qualification is included. The
Supervisor currently attaches no log provider unless explicit configuration
enables it.

## Optional Supervisor configuration

The Supervisor leaves the log provider unavailable unless
`/etc/ozma/log-store.json` exists as a root-owned, not group/world-writable, single-link
regular file in a root-owned non-group/world-writable directory. The file is bounded to
4 KiB, rejects unknown fields, and currently accepts:

```json
{"format":1,"enabled":true,"retention_per_stream":256}
```

When enabled, the Supervisor opens `/var/lib/ozma/local-logs-v1` before it
starts serving broker requests. The log store enforces a private root and
single-writer lock. Missing or disabled configuration keeps routes unavailable;
invalid configuration, permission errors, lock contention, or failed recovery
also leave the provider unattached. Catalog launch advertises `org.ozma.log.append`
and `org.ozma.log.read` only after the provider opened successfully; manifests
requiring them are denied while unavailable, and optional capabilities are
omitted. This is local process-crash recovery only.

## Provisional guest evidence

The signed-app QEMU smoke explicitly enables the root-owned store, then verifies
append replay, changed-body conflict, tail payload, and the SHA-256 of exact
NDJSON export bytes. Report SHA-256
`21deee25e5a0bbe7156a20dc1db858ea236786726c865b4ae12229a1bac156d9`; guest-log
SHA-256 `44fee49b328ee89e8f246054b219503c6ab0edd5d8f59b8c3809d57dee473759`.
The provisional kernel and development signer keep qualification at `none`.
Log-route grant denial and cross-app stream isolation remain host-listener tests.
