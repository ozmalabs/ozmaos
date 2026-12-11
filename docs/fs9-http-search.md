# FS9 HTTP item and delegated search scaffold

`core/ozmad/src/ozmafs_http.rs` is an executable, transport-injected Rust
boundary for bounded HTTP/S item reads and caller-selected delegated search.
`UreqHttpTransport` now supplies a concrete native HTTP/S path for public
resources. It uses ureq with platform certificate and hostname verification,
disables proxy configuration and redirects, requests identity encoding, and
limits each request to the caller's absolute deadline. Its response reader is
capped at the requested body limit plus one byte before the common layer
checks item digests or parses bounded search pages.

The transport interface receives an absolute deadline, body limit, explicit
deny-redirect policy, and optional `HttpAuthorizationContext` containing the
trusted caller, owner, and an opaque credential handle. Credentialed requests
require HTTPS at the common layer. `UreqHttpTransport` refuses any such context
because it has no host credential resolver; use the injected interface for
other explicitly authorized adapters. The common layer also rejects a changed
final URL. URLs, search results, and test transports provide no authorization
by themselves.

Item bodies are capped at 8 MiB and may be checked against an optional exact
lowercase SHA-256 digest. Search pages are capped at 256 KiB and 100 hits;
queries, cursors, hit fields, and timeouts have explicit bounds. Search results
are metadata and locators only. Consumers must make a separate authorized item
open for each hit. The search endpoint is caller-selected and must not contain
a query string or fragment; query and cursor values are percent-encoded by the
client.

Focused tests cover digest success/failure, missing caller-authority inference,
credentialed HTTPS enforcement, redirects, body bounds, endpoint/query
validation, pagination, and unsafe search-hit URL rejection. The native
transport is exercised against loopback HTTP for exact GET behavior, identity
encoding, redirect denial, fail-closed credential handling, and deadline
enforcement while reading a stalled body.

Search page validation also rejects duplicate item IDs within one page and a
`next_cursor` identical to the requested cursor. This avoids ambiguous
duplicate locators and an obvious no-progress pagination loop. The rule is
specific to this local response model; it does not define an SDK wire contract.
Here, `complete: true` means the result set is terminal, so a page that also
returns `next_cursor` is rejected as contradictory. Conversely, an incomplete
page (`complete: false`) must include a continuation cursor so callers can make
progress; an incomplete page without one is rejected.

## Broker integration

The local runtime exposes Rust broker operations `OzmaFsHttpOpen` and
`OzmaFsHttpSearch`, both covered by the `org.ozma.fs.http.read` capability.
Dispatch requires the app's manifest capability and local operation grant.
The request contains an origin ID and a safe relative item path or bounded
search query/cursor; it cannot provide a URL, caller, owner, or credentials.
The broker derives caller and owner from the authenticated app session, uses
only root-configured origins, and rejects search hits whose origin is outside
that configured set. Broker item reads are limited to 8 KiB before response
serialization; the lower broker limit complements the general 8 MiB HTTP item
API limit.

The runtime reads `/etc/ozma/public-http-origins.json` as an optional root-owned
configuration file. Its parent directory must be owned by the expected root
UID and not group/world writable. The file must be a non-symlink, owned regular
file, have one link, avoid group/world write permission, and be at most 16 KiB.
Format 1 accepts 1–64 unique origins with no unknown fields, for example:

```json
{
  "format": 1,
  "origins": [
    {
      "id": "docs",
      "origin": "https://docs.example.org",
      "search_path": "/api/search"
    }
  ]
}
```

Each origin is validated as an origin URL without user information, path,
query, or fragment. Search paths must be safe absolute paths. Missing
configuration leaves the routes unavailable; malformed configuration fails
closed. ABI 1.11 maps these routes as operation 33 (`ozma_fs_http_open`) and
operation 34 (`ozma_fs_http_search`) through the Unix and Windows Named Pipe
transports. The shared wire vectors pin both numbers. This exposes the existing
broker routes to C ABI clients; the host still needs the matching route and
grant.

This integration does not qualify public HTTPS trust, DNS/egress policy, or
peer identity; platform trust and hostname verification are configured but
have not been tested against public CA infrastructure. There is no credential
provider, cache, conditional revision read, follow stream, retry/resume policy,
native search index integration, or shared-provider conformance. FS9 remains
incomplete.
