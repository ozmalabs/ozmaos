# OzmaOS C transport ABI (development scaffold)

`include/ozmaos_sdk.h` is the versioned C consumer contract. The current
version is `1.17`; the library accepts same-major requested versions at or
below its minor version and reports the current version through
`ozma_sdk_negotiate_abi`. Provider creation follows the same rule and still
checks the provider struct size before reading its v1 fields.
Operation 30 (`status_read`) was added in ABI 1.7. Operation 31
(`mapping_bootstrap`) is available only with ABI 1.8. Operation 32
(`ozma_fs_residency_renew`) is available with ABI 1.10. Operations 33
(`ozma_fs_http_open`) and 34 (`ozma_fs_http_search`) are mapped by ABI 1.11
through Unix and Windows Named Pipe providers; they require the matching host
HTTP broker route and grant. Older same-major ABI callers remain compatible
but cannot request those operations. ABI 1.12 maps operations 35–36 to
metadata-only file-entry lookup and owner-scoped entry change feed. The broker derives owner from trusted session context and enforces the read
capability plus operation grant. Unix and Windows Named Pipe clients map these
requests. The C shim rejects operations 35–36 when the embedding provider
negotiated ABI 1.11 or older. ABI 1.15 adds operation 37 for the owner-scoped
current file-entry snapshot. It requires an ABI 1.15 provider, and its cursor
carries owner, entry sequence, content sequence, and after-path. The Windows
pipe boundary forwards it, while concrete Windows Core item-store composition
remains unavailable. ABI 1.13 adds typed C and C++17 collaboration helpers for existing
operations 23–29. It changes only the consumer library surface: operation
numbers and JSON schemas remain unchanged, provider ABI 1.12 remains sufficient
for existing collaboration operations, and operation 29 retains its separate
payload-read capability and grant. The collaboration helpers return opaque broker JSON and
do not add authorization or parse session tokens. ABI 1.14 adds typed C and
C++17 helpers for metadata-only entry lookup and owner-scoped entry feed
operations 35–36. These helpers preserve broker response JSON and the feed
cursor fields; providers must still negotiate ABI 1.12 or newer for these
operations.
ABI 1.15 adds a typed helper for current file-entry snapshots (operation 37).
Its cursor preserves owner and graph/content continuation state; response JSON
remains opaque.
ABI 1.16 adds operations 44–45 and typed C/C++ helpers for sequenced log
append and append-authorized head lookup. Sequenced append includes the
expected previous sequence in its payload, so its stable request ID binds the
stream, sequence precondition, and event bytes. Clients must persist and reuse
the expected sequence and payload for an ambiguous retry. Querying head and
resubmitting the payload at the new head creates a new append; it does not
recover the pending request. Stale/future requests must be surfaced as
conflicts, not automatically resent with a new sequence. The existing
operation 20 helper and wire shape remain available for legacy clients. New
operations require an ABI 1.16 provider.
ABI 1.17 adds typed C/C++ helpers for file-entry create (operation 46,
`{item,path,replace}`) and move (operation 47, `{from,to,replace}`). Exact
operation/payload retries derive the same request ID from the transport's
operation plus canonical payload digest; retain the original arguments after
an ambiguous reply. These are client-surface additions only: current server
operations 46–47 are implemented by the OzmaOS local and Windows development
providers with owner-scoped durable receipts; this does not qualify a
production provider. The helpers require an ABI 1.17 provider.
`examples/fake_settings_client.c`
shows client creation, one exchange, response access, and handle destruction.
Its provider is deliberately fake; it demonstrates the transport seam and is
not an authenticated host integration.
`include/ozmaos_sdk.hpp` adds C++17 move-only RAII wrappers over the exact same
C ABI, and `examples/fake_settings_client.cpp` demonstrates them with the same
fake response. C++ `client` also exposes typed
`ozmafs_residency_warm/read/release/renew` methods over the C helpers. Warm
accepts `std::vector<residency_item>`; the returned `response` owns and releases
the broker JSON buffer. `tests/cpp_residency.cpp` verifies all four operations
against a fake provider, including exact operation IDs, request JSON, and one
release per returned buffer. This is API-shape and ownership evidence; it does
not parse broker response JSON or add provider authority.
ABI 1.9 adds typed C helpers and C++ `client` methods for log append, tail, and
NDJSON export over operations 20–22. Stream IDs are limited to 128 ASCII
identifier bytes, appended payloads to 8192 bytes, and tail/export pages to 16
records. Responses remain owned JSON buffers and preserve broker status codes.
`tests/cpp_logs.cpp` checks exact wire payloads for all three operations,
response release on success, and typed denial with provider buffer cleanup.
The C smoke checks the same operation shapes and rejects invalid stream, page,
and payload bounds before calling the provider. These tests do not establish
broker authorization, log durability beyond the provider contract, or an audit
service guarantee.

## Build and run the example on Linux

From the repository root:

```sh
cargo build -p ozmaos-sdk-c-abi
cc -std=c11 -Wall -Wextra -Werror -I sdk/c-abi/include \
  sdk/c-abi/examples/fake_settings_client.c -L target/debug \
  -Wl,-rpath,"$PWD/target/debug" -lozmaos_sdk_abi -o /tmp/ozma-c-client
/tmp/ozma-c-client
g++ -std=c++17 -Wall -Wextra -Werror -I sdk/c-abi/include \
  sdk/c-abi/examples/fake_settings_client.cpp -L target/debug \
  -Wl,-rpath,"$PWD/target/debug" -lozmaos_sdk_abi -o /tmp/ozma-cpp-client
/tmp/ozma-cpp-client
```

The expected output is `{"value":"dark"}`. The extended contract smoke is
`bash scripts/test-c-abi-sdk.sh`.

## Ownership and authority

- `ozma_client_create` copies the provider struct. Its `user_data` remains
  owned by the embedding host and must stay valid through client destruction.
- A successful provider exchange transfers its response allocation to the
  shim; the shim calls the provider's `release` exactly once, including when
  validation fails. The returned `ozma_buffer_t` is owned by the C caller and
  must be destroyed exactly once.
- A non-OK provider status may still return a response allocation; the shim
  releases it before returning the mapped status.
- The shim validates bounded JSON, rejects duplicate keys recursively, and
  returns a copy independent of the provider buffer.
- Operation numbers identify requests. They grant no permissions. The host
  provider must authenticate the process and enforce policy; callers cannot
  supply an identity or capability through this ABI.
- Stable broker operation IDs are 1 health, 2-4 workload, 5-6 settings, and 7 get, 8 put, 9 open, 10 read, 11 renew,
  12 release, 13 snapshot, 14 committed feed, 15 metadata index query, 16
  observe batches, 17 residency warm, 18 leased residency read, 19 residency
  release, 20-22 legacy log append/tail/export, 23-28 collaboration
  open/join/propose/observe/revoke/close, 29 payload-bearing collaboration
  observe, 30 typed status read, and 31 mapping bootstrap. Operations 44–45
  provide sequenced log append and append-authorized head lookup; operations
  46–47 provide typed file-entry create/move payloads. Operation 31 was
  added in ABI 1.8 and requires a separate manifest capability and local
  operation grant. These operations accept the broker's
  bounded typed JSON payloads and retain the same typed error mapping as the
  other operations. The Linux/macOS Unix and Windows named-pipe transports map
  these IDs to their stable snake-case wire operations.
- `ozma_ozmafs_residency_warm`, `ozma_ozmafs_residency_read`, and
  `ozma_ozmafs_residency_release` build the v1 broker payloads from typed C
  arguments and return the broker response JSON in an owned buffer. Warm
  accepts at most 64 item descriptors and supports current-head or explicit
  revision requests. These helpers do not establish caller identity, grant
  access, persist cache data, or provide renewal.
- ABI 1.9 provides `ozma_ozmalog_append`, `ozma_ozmalog_tail`, and
  `ozma_ozmalog_export` with typed stream, record, cursor, and page arguments.
  The returned buffer contains the broker receipt, page, or export JSON. The
  broker derives owner and caller scope from its authenticated session; these
  client helpers add no authority and do not qualify log storage.
- ABI 1.16 provides `ozma_ozmalog_append_sequenced` and
  `ozma_ozmalog_head`. Preserve the expected previous sequence and payload to
  replay a pending append; a stale sequence must be surfaced for reconciliation
  rather than retried as a new append. A head query followed by resubmission at
  that new head starts a new append and cannot resolve an earlier lost reply.
- ABI 1.17 provides `ozma_ozmafs_entry_create` and
  `ozma_ozmafs_entry_move`. Exact retries of the same operation and payload
  reuse the transport-derived request ID; keep and resend the original fields
  after an ambiguous reply. The current broker/server does not yet implement
  these operations, so its response may report unsupported.
- A major version change is incompatible. Minor additions preserve the v1
  prefix and are accepted by newer shims when the caller requests an older
  minor version; a caller requesting a newer minor is rejected.
- The Linux/macOS Unix provider uses a stable digest of operation plus canonical
  JSON payload as its broker request ID. Identical operation/payload calls
  intentionally replay the same durable receipt; callers must change the
  payload (usually through its expected revision) to express a distinct write.

The compile-only cross-target check is reproducible with
`scripts/check-c-abi-cross-targets.sh`. It installs and checks Windows GNU,
Windows MSVC, and macOS Apple Silicon targets with `cargo check --all-targets`.
The examples and fake-provider execution run natively on Linux and macOS; the
cross-target check does not execute Windows/macOS binaries or establish native
runtime/provider support.
The Linux/macOS `ozma_unix_provider_*` API connects to the existing length-prefixed
local broker protocol with a 64 KiB frame bound and one absolute deadline
(including nonblocking socket connect). It maps broker errors to typed C ABI
statuses. The OS supplies Unix peer credentials to the server; the client
does not assert an app identity, and the server must still establish any
session/policy binding. `examples/unix_settings_client.c` shows connecting to
an existing broker socket; its object is compile-checked by the smoke script,
while the native Linux/macOS tests exercise the live fake server and deadline behavior.
`examples/unix_provider_e2e.c` is linked and run against
`examples/fake_unix_broker.rs` on Linux and macOS by that script. It verifies successful response
handling, typed denial/conflict, a response lost after broker receipt, and exact
retry using the same deterministic request ID. The fixture tests wire behavior
only; it does not authenticate the connecting process or mint an app session.
Request IDs are SHA-256 digests of the operation and canonical JSON payload,
so exact retries replay the broker receipt. Identical future operations with
unchanged payloads are treated as the same request; callers should advance
expected revisions for a distinct write.

The Windows-only `ozma_windows_pipe_provider_*` API uses named pipes with
overlapped I/O and one absolute deadline covering pipe-open retries and all
frame reads/writes. It enforces the same 64 KiB frame limit and typed broker
status mapping as Linux. The pipe server can inspect the connecting process
token through Windows impersonation; this client sends no app identifier, and
server-side session/policy authorization remains necessary. The Windows code is
cross-compiled in CI and the platform-neutral framing seam is fake-pipe tested
on Linux; native Windows execution is not available in this qualification.
`examples/windows_pipe_settings_client.c` shows the C call sequence for a pipe
name such as `\\.\pipe\ozma-broker`; the Linux smoke script checks its header
declarations with `_WIN32` defined.
