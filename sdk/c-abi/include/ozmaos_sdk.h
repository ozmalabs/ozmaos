#ifndef OZMAOS_SDK_H
#define OZMAOS_SDK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OZMA_SDK_ABI_VERSION UINT32_C(0x00010011)
#define OZMA_LOG_MAX_STREAM_BYTES 128
#define OZMA_LOG_MAX_RECORD_BYTES 8192
#define OZMA_LOG_MAX_PAGE 16
#define OZMA_COLLABORATION_MAX_EDIT_BYTES (15 * 1024)
#define OZMA_COLLABORATION_MAX_PAGE 128
#define OZMA_COLLABORATION_MAX_IDENTIFIER_BYTES 256

typedef struct ozma_client ozma_client_t;
typedef struct ozma_buffer ozma_buffer_t;
typedef struct ozma_unix_provider ozma_unix_provider_t;
typedef struct ozma_windows_pipe_provider ozma_windows_pipe_provider_t;

typedef struct ozma_residency_warm_item {
    const uint8_t *item;
    size_t item_len;
    uint32_t has_revision; /* 0: current head, 1: use `revision` */
    uint64_t revision;
} ozma_residency_warm_item_t;

typedef enum ozma_collaboration_coordination {
    OZMA_COLLABORATION_DIRECT = 0,
    OZMA_COLLABORATION_ARBITRATED = 1
} ozma_collaboration_coordination_t;

typedef enum ozma_collaboration_role {
    OZMA_COLLABORATION_EDITOR = 0,
    OZMA_COLLABORATION_OBSERVER = 1
} ozma_collaboration_role_t;

typedef struct ozma_collaboration_token {
    const uint8_t *id;
    size_t id_len;
    const uint8_t *incarnation;
    size_t incarnation_len;
} ozma_collaboration_token_t;

/* Owner-scoped opaque continuation returned by operation 36. */
typedef struct ozma_file_entry_cursor {
    const uint8_t *owner;
    size_t owner_len;
    uint64_t watermark;
    uint64_t after_sequence;
} ozma_file_entry_cursor_t;

/* Owner-scoped current snapshot continuation returned by operation 37. */
typedef struct ozma_file_entry_snapshot_cursor {
    const uint8_t *owner;
    size_t owner_len;
    uint64_t entry_sequence;
    uint64_t content_sequence;
    const uint8_t *after_path;
    size_t after_path_len;
} ozma_file_entry_snapshot_cursor_t;

typedef enum ozma_status {
    OZMA_STATUS_OK = 0,
    OZMA_STATUS_INVALID_ARGUMENT = 1,
    OZMA_STATUS_ABI_MISMATCH = 2,
    OZMA_STATUS_UNSUPPORTED_OPERATION = 3,
    OZMA_STATUS_MESSAGE_TOO_LARGE = 4,
    OZMA_STATUS_PROVIDER_ERROR = 5,
    OZMA_STATUS_DENIED = 6,
    OZMA_STATUS_UNAVAILABLE = 7,
    OZMA_STATUS_INVALID_JSON = 8,
    OZMA_STATUS_OUT_OF_MEMORY = 9,
    OZMA_STATUS_INTERNAL = 10,
    OZMA_STATUS_CONFLICT = 11,
    OZMA_STATUS_NOT_FOUND = 12,
    OZMA_STATUS_RESOURCE_EXHAUSTED = 13,
    OZMA_STATUS_UNCERTAIN = 14
} ozma_status_t;

/* Stable operation numbers. They identify requests, never grant them. */
typedef enum ozma_operation {
    OZMA_OPERATION_HEALTH = 1,
    OZMA_OPERATION_WORKLOAD_SUBMIT = 2,
    OZMA_OPERATION_WORKLOAD_GET = 3,
    OZMA_OPERATION_WORKLOAD_STOP = 4,
    OZMA_OPERATION_SETTINGS_GET = 5,
    OZMA_OPERATION_SETTINGS_PUT = 6,
    OZMA_OPERATION_OZMAFS_GET = 7,
    OZMA_OPERATION_OZMAFS_PUT = 8,
    OZMA_OPERATION_OZMAFS_OPEN = 9,
    OZMA_OPERATION_OZMAFS_READ = 10,
    OZMA_OPERATION_OZMAFS_RENEW = 11,
    OZMA_OPERATION_OZMAFS_RELEASE = 12,
    OZMA_OPERATION_OZMAFS_SNAPSHOT = 13,
    OZMA_OPERATION_OZMAFS_COMMITTED_FEED = 14,
    OZMA_OPERATION_OZMAFS_INDEX_QUERY = 15,
    OZMA_OPERATION_OZMAFS_OBSERVE = 16,
    OZMA_OPERATION_OZMAFS_WARM = 17,
    OZMA_OPERATION_OZMAFS_RESIDENCY_READ = 18,
    OZMA_OPERATION_OZMAFS_RESIDENCY_RELEASE = 19,
    OZMA_OPERATION_OZMALOG_APPEND = 20,
    OZMA_OPERATION_OZMALOG_TAIL = 21,
    OZMA_OPERATION_OZMALOG_EXPORT = 22,
    OZMA_OPERATION_OZMAFS_SESSION_OPEN = 23,
    OZMA_OPERATION_OZMAFS_SESSION_JOIN = 24,
    OZMA_OPERATION_OZMAFS_SESSION_PROPOSE = 25,
    OZMA_OPERATION_OZMAFS_SESSION_OBSERVE = 26,
    OZMA_OPERATION_OZMAFS_SESSION_REVOKE = 27,
    OZMA_OPERATION_OZMAFS_SESSION_CLOSE = 28,
    OZMA_OPERATION_OZMAFS_SESSION_OBSERVE_PAYLOADS = 29,
    OZMA_OPERATION_STATUS_READ = 30,
    OZMA_OPERATION_MAPPING_BOOTSTRAP = 31,
    OZMA_OPERATION_OZMAFS_RESIDENCY_RENEW = 32,
    OZMA_OPERATION_OZMAFS_HTTP_OPEN = 33,
    OZMA_OPERATION_OZMAFS_HTTP_SEARCH = 34,
    OZMA_OPERATION_OZMAFS_ENTRY_LOOKUP = 35,
    OZMA_OPERATION_OZMAFS_ENTRY_FEED = 36,
    OZMA_OPERATION_OZMAFS_ENTRY_SNAPSHOT = 37,
    OZMA_OPERATION_OZMALOG_APPEND_SEQUENCED = 44,
    OZMA_OPERATION_OZMALOG_HEAD = 45,
    OZMA_OPERATION_OZMAFS_ENTRY_CREATE = 46,
    OZMA_OPERATION_OZMAFS_ENTRY_MOVE = 47
} ozma_operation_t;

/*
 * The embedding host supplies an authenticated transport implementation.
 * `exchange` allocates a JSON response and returns it through response_json;
 * `release` must free that exact buffer. `user_data` remains caller-owned and
 * valid until the client is destroyed. The provider is a transport seam, not
 * an identity or capability source.
 */
typedef int32_t (*ozma_provider_exchange_fn)(
    void *user_data,
    uint32_t operation,
    const uint8_t *request_json,
    size_t request_len,
    uint8_t **response_json,
    size_t *response_len);

typedef void (*ozma_provider_release_fn)(
    void *user_data,
    uint8_t *response_json,
    size_t response_len);

typedef struct ozma_provider_v1 {
    uint32_t abi_version;
    uint32_t struct_size;
    void *user_data;
    ozma_provider_exchange_fn exchange;
    ozma_provider_release_fn release;
} ozma_provider_v1_t;

uint32_t ozma_sdk_abi_version(void);

/*
 * Accepts the current major version and a requested minor version no newer
 * than this library. On success, writes the library's supported version.
 * A major-version mismatch or newer requested minor returns ABI_MISMATCH.
 */
ozma_status_t ozma_sdk_negotiate_abi(
    uint32_t requested_version,
    uint32_t *out_supported_version);

/* C callers cannot pass or mint an app identity, session, or capability. */
ozma_status_t ozma_client_create(
    const ozma_provider_v1_t *provider,
    ozma_client_t **out_client);

ozma_status_t ozma_client_exchange_json(
    ozma_client_t *client,
    uint32_t operation,
    const uint8_t *request_json,
    size_t request_len,
    ozma_buffer_t **out_response);

/* Typed payload helpers for the broker's bounded process-local residency cache.
 * Responses retain the documented broker JSON schema in an owned buffer. */
ozma_status_t ozma_ozmafs_residency_warm(
    ozma_client_t *client,
    const ozma_residency_warm_item_t *items,
    size_t item_count,
    uint64_t ttl_ms,
    uint64_t request_byte_limit,
    ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_residency_read(
    ozma_client_t *client,
    const uint8_t *token_id, size_t token_id_len,
    const uint8_t *incarnation, size_t incarnation_len,
    const uint8_t *item, size_t item_len,
    ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_residency_release(
    ozma_client_t *client,
    const uint8_t *token_id, size_t token_id_len,
    const uint8_t *incarnation, size_t incarnation_len,
    ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_residency_renew(
    ozma_client_t *client,
    const uint8_t *token_id, size_t token_id_len,
    const uint8_t *incarnation, size_t incarnation_len,
    uint64_t ttl_ms,
    ozma_buffer_t **out_response);

/* Typed OzmaLog helpers. The broker binds owner/caller scope from the session;
 * callers cannot select either field. Responses retain broker JSON schemas in
 * owned buffers. A zero-length append payload may use a null pointer. */
ozma_status_t ozma_ozmalog_append(
    ozma_client_t *client,
    const uint8_t *stream, size_t stream_len,
    const uint8_t *payload, size_t payload_len,
    ozma_buffer_t **out_response);
/* Sequenced v2 append and append-authorized stream head query (ABI 1.16).
 * Persist and reuse the expected sequence and payload for an ambiguous retry.
 * Querying head and resubmitting at the new head is a new append, not recovery
 * of the pending request. */
ozma_status_t ozma_ozmalog_append_sequenced(
    ozma_client_t *client,
    const uint8_t *stream, size_t stream_len,
    uint64_t expected_previous_sequence,
    const uint8_t *payload, size_t payload_len,
    ozma_buffer_t **out_response);
ozma_status_t ozma_ozmalog_head(
    ozma_client_t *client,
    const uint8_t *stream, size_t stream_len,
    ozma_buffer_t **out_response);
ozma_status_t ozma_ozmalog_tail(
    ozma_client_t *client,
    const uint8_t *stream, size_t stream_len,
    uint64_t after_sequence, uint32_t limit,
    ozma_buffer_t **out_response);
ozma_status_t ozma_ozmalog_export(
    ozma_client_t *client,
    const uint8_t *stream, size_t stream_len,
    uint64_t after_sequence, uint32_t limit,
    ozma_buffer_t **out_response);

/* Typed collaboration helpers map only to existing broker operations 23–29.
 * Responses retain broker JSON schemas in owned buffers. They do not grant
 * access: the host still enforces session capabilities and operation grants. */
ozma_status_t ozma_ozmafs_session_open(
    ozma_client_t *client, const uint8_t *item, size_t item_len,
    uint32_t coordination, uint64_t ttl_ms, ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_session_join(
    ozma_client_t *client, const ozma_collaboration_token_t *token,
    uint32_t role, ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_session_propose(
    ozma_client_t *client, const ozma_collaboration_token_t *token,
    const uint8_t *bytes, size_t bytes_len, ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_session_observe(
    ozma_client_t *client, const ozma_collaboration_token_t *token,
    uint64_t after_sequence, uint32_t limit, ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_session_revoke(
    ozma_client_t *client, const ozma_collaboration_token_t *token,
    const uint8_t *participant, size_t participant_len,
    ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_session_close(
    ozma_client_t *client, const ozma_collaboration_token_t *token,
    ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_session_observe_payloads(
    ozma_client_t *client, const ozma_collaboration_token_t *token,
    uint64_t after_sequence, uint32_t limit, ozma_buffer_t **out_response);

/* Typed metadata-only file-entry helpers map to operations 35–37.
 * The broker still derives owner scope and enforces read policy/grants. */
ozma_status_t ozma_ozmafs_entry_lookup(
    ozma_client_t *client, const uint8_t *path, size_t path_len,
    ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_entry_feed(
    ozma_client_t *client, const ozma_file_entry_cursor_t *cursor,
    uint32_t limit, ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_entry_snapshot(
    ozma_client_t *client, const ozma_file_entry_snapshot_cursor_t *cursor,
    uint32_t limit, ozma_buffer_t **out_response);

/* ABI 1.17 file-entry mutation helpers. Provider/server support is required
 * separately. Retries with the exact same operation and payload derive the
 * same stable request ID and replay the original receipt. */
ozma_status_t ozma_ozmafs_entry_create(
    ozma_client_t *client,
    const uint8_t *item, size_t item_len,
    const uint8_t *path, size_t path_len,
    uint32_t replace,
    ozma_buffer_t **out_response);
ozma_status_t ozma_ozmafs_entry_move(
    ozma_client_t *client,
    const uint8_t *from, size_t from_len,
    const uint8_t *to, size_t to_len,
    uint32_t replace,
    ozma_buffer_t **out_response);

const uint8_t *ozma_buffer_data(const ozma_buffer_t *buffer);
size_t ozma_buffer_len(const ozma_buffer_t *buffer);
void ozma_buffer_destroy(ozma_buffer_t *buffer);
void ozma_client_destroy(ozma_client_t *client);

/* Linux/macOS Unix-domain provider. The server derives peer credentials from
 * the OS socket and must authorize any app session; this API sends no app ID. */
#if defined(__linux__) || defined(__APPLE__)
ozma_status_t ozma_unix_provider_create(
    const uint8_t *socket_path,
    size_t socket_path_len,
    uint32_t timeout_ms,
    ozma_unix_provider_t **out_provider);
const ozma_provider_v1_t *ozma_unix_provider_descriptor(
    const ozma_unix_provider_t *provider);
void ozma_unix_provider_destroy(ozma_unix_provider_t *provider);
#endif

/* Windows-only Named Pipe transport. The server can obtain the connecting
 * process token through Windows pipe impersonation; the client sends no app
 * ID, and server-side session authorization remains required. */
#if defined(_WIN32)
ozma_status_t ozma_windows_pipe_provider_create(
    const uint8_t *pipe_name_utf8,
    size_t pipe_name_len,
    uint32_t timeout_ms,
    ozma_windows_pipe_provider_t **out_provider);
const ozma_provider_v1_t *ozma_windows_pipe_provider_descriptor(
    const ozma_windows_pipe_provider_t *provider);
void ozma_windows_pipe_provider_destroy(ozma_windows_pipe_provider_t *provider);
#endif

#ifdef __cplusplus
}
#endif

#endif /* OZMAOS_SDK_H */
