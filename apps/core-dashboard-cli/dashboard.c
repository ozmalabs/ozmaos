/* Development terminal dashboard for the existing local C ABI operations. */
#include "ozmaos_sdk.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define DASHBOARD_RESPONSE_MAX 4096u

#if defined(_WIN32)
static int bytes_contain(const uint8_t *data, size_t length,
                         const char *needle, size_t needle_length) {
    if (!data || !needle || needle_length == 0 || length < needle_length) return 0;
    for (size_t i = 0; i <= length - needle_length; ++i) {
        if (memcmp(data + i, needle, needle_length) == 0) return 1;
    }
    return 0;
}
#endif

static const uint8_t status_request[] =
    "{\"profile\":\"org.ozma.indicators/1\"}";
#if defined(_WIN32)
static const uint8_t workload_request[] =
    "{\"workload_id\":\"dashboard-self\"}";
static const uint8_t settings_put_request[] =
    "{\"key\":\"dashboard.view\",\"value\":{\"density\":\"compact\"},\"expected_revision\":0}";
static const uint8_t denied_log_read_request[] =
    "{\"stream\":\"dashboard\",\"after_sequence\":0,\"limit\":16}";
#endif
static const uint8_t settings_request[] = "{\"key\":\"dashboard.view\"}";

static int read_latest_log_sequence(ozma_client_t *client,
                                    const uint8_t *stream, size_t stream_len,
                                    uint64_t *latest_sequence) {
    ozma_buffer_t *response = NULL;
    if (ozma_ozmalog_head(client, stream, stream_len, &response) != OZMA_STATUS_OK ||
        response == NULL) {
        ozma_buffer_destroy(response);
        return 0;
    }
    const uint8_t *body = ozma_buffer_data(response);
    size_t body_len = ozma_buffer_len(response);
    static const char marker[] = "\"latest_sequence\":";
    if (body == NULL || body_len == 0 || body_len >= DASHBOARD_RESPONSE_MAX) {
        ozma_buffer_destroy(response);
        return 0;
    }
    char json[DASHBOARD_RESPONSE_MAX];
    memcpy(json, body, body_len);
    json[body_len] = '\0';
    const char *number = strstr(json, marker);
    if (number == NULL) {
        ozma_buffer_destroy(response);
        return 0;
    }
    number += sizeof(marker) - 1;
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(number, &end, 10);
    while (end != NULL && (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')) {
        ++end;
    }
    int valid = errno == 0 && end != NULL && end != number &&
                (*end == ',' || *end == '}');
    if (valid) *latest_sequence = (uint64_t)parsed;
    ozma_buffer_destroy(response);
    return valid;
}

#if !defined(_WIN32)
static int parse_log_sequence(const ozma_buffer_t *response, uint64_t *sequence) {
    const uint8_t *body = ozma_buffer_data(response);
    size_t body_len = ozma_buffer_len(response);
    static const char marker[] = "\"sequence\":";
    if (body == NULL || body_len == 0 || body_len >= DASHBOARD_RESPONSE_MAX) return 0;
    char json[DASHBOARD_RESPONSE_MAX];
    memcpy(json, body, body_len);
    json[body_len] = '\0';
    const char *number = strstr(json, marker);
    if (number == NULL) return 0;
    number += sizeof(marker) - 1;
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(number, &end, 10);
    while (end != NULL && (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')) ++end;
    if (errno != 0 || end == NULL || end == number || (*end != ',' && *end != '}')) return 0;
    *sequence = (uint64_t)parsed;
    return 1;
}

static int run_unix_sequenced_log_probe(ozma_client_t *client) {
    static const uint8_t stream[] = "dashboard";
    static const uint8_t payload[] = "dashboard-sequenced-log";
    uint64_t head = 0;
    if (!read_latest_log_sequence(client, stream, sizeof(stream) - 1, &head)) {
        puts("log-sequenced-append: unavailable (optional grant)");
        return 0;
    }
    if (head == UINT64_MAX) {
        fprintf(stderr, "log sequence exhausted\n");
        return 1;
    }
    ozma_buffer_t *response = NULL;
    ozma_status_t status = ozma_ozmalog_append_sequenced(
        client, stream, sizeof(stream) - 1, head, payload, sizeof(payload) - 1, &response);
    if (status == OZMA_STATUS_DENIED || status == OZMA_STATUS_UNAVAILABLE ||
        status == OZMA_STATUS_UNSUPPORTED_OPERATION) {
        ozma_buffer_destroy(response);
        puts("log-sequenced-append: unavailable (optional grant)");
        return 0;
    }
    uint64_t committed_sequence = 0;
    if (status != OZMA_STATUS_OK || response == NULL ||
        !parse_log_sequence(response, &committed_sequence) || committed_sequence != head + 1) {
        fprintf(stderr, "sequenced log append failed with status %d\n", (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }
    printf("log-sequenced-append: sequence=%llu replayed=false\n",
           (unsigned long long)committed_sequence);
    ozma_buffer_destroy(response);
    return 0;
}
#endif

static int print_response(
    ozma_client_t *client,
    ozma_operation_t operation,
    const uint8_t *request,
    size_t request_len,
    const char *label,
    int allow_missing) {
    ozma_buffer_t *response = NULL;
    const ozma_status_t status = ozma_client_exchange_json(
        client, (uint32_t)operation, request, request_len, &response);
    if (status == OZMA_STATUS_NOT_FOUND && allow_missing) {
        puts("dashboard.view: (not set)");
        return 0;
    }
    if (status != OZMA_STATUS_OK) {
        fprintf(stderr, "%s failed with broker status %d\n", label, (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }

    const uint8_t *body = ozma_buffer_data(response);
    const size_t length = ozma_buffer_len(response);
    if (body == NULL || length == 0 || length > DASHBOARD_RESPONSE_MAX) {
        fprintf(stderr, "%s response is empty or exceeds %u bytes\n",
                label, DASHBOARD_RESPONSE_MAX);
        ozma_buffer_destroy(response);
        return 1;
    }

    printf("%s: ", label);
    if (fwrite(body, 1, length, stdout) != length || putchar('\n') == EOF) {
        ozma_buffer_destroy(response);
        return 1;
    }
    ozma_buffer_destroy(response);
    return 0;
}

static int run_dashboard(ozma_client_t *client) {
    puts("OzmaOS Core Dashboard (development terminal client)");
    if (print_response(client, OZMA_OPERATION_STATUS_READ,
                       status_request, sizeof(status_request) - 1,
                       "status", 0)) return 1;
#if defined(_WIN32)
    ozma_buffer_t *workload_response = NULL;
    if (ozma_client_exchange_json(client, OZMA_OPERATION_WORKLOAD_GET,
            workload_request, sizeof(workload_request) - 1,
            &workload_response) != OZMA_STATUS_OK || !workload_response) {
        fprintf(stderr, "SCM Dashboard WorkloadGet failed or was unavailable\n");
        ozma_buffer_destroy(workload_response);
        return 1;
    }
    const uint8_t *workload_body = ozma_buffer_data(workload_response);
    const size_t workload_length = ozma_buffer_len(workload_response);
    static const char self_id[] = "\"id\":\"dashboard-self\"";
    static const char running[] = "\"phase\":\"running\"";
    static const char applied[] = "\"applied_revision\":1";
    static const char no_failure[] = "\"failure\":null";
    static const char digest_prefix[] = "\"artifact_digest\":\"";
    int digest_valid = 0;
    if (workload_body && workload_length < DASHBOARD_RESPONSE_MAX &&
        bytes_contain(workload_body, workload_length, self_id, sizeof(self_id) - 1) &&
        bytes_contain(workload_body, workload_length, running, sizeof(running) - 1) &&
        bytes_contain(workload_body, workload_length, applied, sizeof(applied) - 1) &&
        bytes_contain(workload_body, workload_length, no_failure, sizeof(no_failure) - 1)) {
        for (size_t i = 0; i + sizeof(digest_prefix) - 1 + 64 <= workload_length; ++i) {
            if (memcmp(workload_body + i, digest_prefix, sizeof(digest_prefix) - 1) != 0) continue;
            digest_valid = 1;
            for (size_t j = 0; j < 64; ++j) {
                const uint8_t c = workload_body[i + sizeof(digest_prefix) - 1 + j];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) digest_valid = 0;
            }
            if (workload_body[i + sizeof(digest_prefix) - 1 + 64] != '"') digest_valid = 0;
            break;
        }
    }
    if (!digest_valid ||
        bytes_contain(workload_body, workload_length, "\"pid\"", 5) ||
        bytes_contain(workload_body, workload_length, "\"path\"", 6) ||
        bytes_contain(workload_body, workload_length, "\"command\"", 9)) {
        fprintf(stderr, "WorkloadGet did not return the observed-only server-owned Dashboard identity\n");
        ozma_buffer_destroy(workload_response);
        return 1;
    }
    printf("dashboard.process: ");
    if (fwrite(workload_body, 1, workload_length, stdout) != workload_length || putchar('\n') == EOF) {
        ozma_buffer_destroy(workload_response);
        return 1;
    }
    ozma_buffer_destroy(workload_response);

    ozma_buffer_t *response = NULL;
    ozma_status_t status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_PUT, settings_put_request,
        sizeof(settings_put_request) - 1, &response);
    if (status != OZMA_STATUS_UNAVAILABLE || response != NULL) {
        fprintf(stderr, "first settings commit did not expose the lost reply: %d\n", (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_PUT, settings_put_request,
        sizeof(settings_put_request) - 1, &response);
    if (status != OZMA_STATUS_OK || response == NULL) {
        fprintf(stderr, "exact settings retry failed with status %d\n", (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }
    const uint8_t *receipt = ozma_buffer_data(response);
    size_t receipt_len = ozma_buffer_len(response);
    if (receipt == NULL || receipt_len == 0 ||
        fwrite("settings-retry: ", 1, sizeof("settings-retry: ") - 1, stdout) !=
            sizeof("settings-retry: ") - 1 || fwrite(receipt, 1, receipt_len, stdout) != receipt_len ||
        putchar('\n') == EOF) {
        ozma_buffer_destroy(response);
        return 1;
    }
    ozma_buffer_destroy(response);

    if (print_response(client, OZMA_OPERATION_SETTINGS_GET,
                       settings_request, sizeof(settings_request) - 1,
                       "dashboard.view", 0)) return 1;

    uint8_t first_log[700], second_log[700];
    memset(first_log, 0x41, sizeof(first_log));
    memset(second_log, 0x42, sizeof(second_log));
    static const uint8_t stream[] = "dashboard";
    uint64_t log_head = 0;
    if (!read_latest_log_sequence(client, stream, sizeof(stream) - 1, &log_head) ||
        log_head == UINT64_MAX) {
        fprintf(stderr, "append-authorized log head lookup failed\n");
        return 1;
    }
    ozma_status_t first_status = ozma_ozmalog_append_sequenced(
        client, stream, sizeof(stream) - 1, log_head,
        first_log, sizeof(first_log), &response);
    if (first_status != OZMA_STATUS_OK || response == NULL) {
        fprintf(stderr, "first bounded log append failed with status %d\n", (int)first_status);
        ozma_buffer_destroy(response);
        return 1;
    }
    ozma_buffer_destroy(response);
    response = NULL;
    ozma_status_t second_status = ozma_ozmalog_append_sequenced(
        client, stream, sizeof(stream) - 1, log_head + 1,
        second_log, sizeof(second_log), &response);
    if (second_status != OZMA_STATUS_OK || response == NULL) {
        fprintf(stderr, "second bounded log append failed with status %d\n", (int)second_status);
        ozma_buffer_destroy(response);
        return 1;
    }
    const uint8_t *log_receipt = ozma_buffer_data(response);
    size_t log_receipt_len = ozma_buffer_len(response);
    char log_json[1024];
    if (log_receipt == NULL || log_receipt_len >= sizeof(log_json)) {
        ozma_buffer_destroy(response);
        return 1;
    }
    memcpy(log_json, log_receipt, log_receipt_len);
    log_json[log_receipt_len] = 0;
    if (strstr(log_json, "\"accepted_bytes\":324") == NULL ||
        strstr(log_json, "\"dropped_bytes\":376") == NULL) {
        fprintf(stderr, "bounded log drop report was not enforced: %s\n", log_json);
        ozma_buffer_destroy(response);
        return 1;
    }
    printf("log-drop-report: accepted=324 dropped=376 quota=1024\n");
    ozma_buffer_destroy(response);

    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_OZMALOG_EXPORT, denied_log_read_request,
        sizeof(denied_log_read_request) - 1, &response);
    if (status != OZMA_STATUS_DENIED || response != NULL) {
        fprintf(stderr, "optional log-read denial was not typed: %d\n", (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }
    puts("typed-denial: denied");
    return 0;
#else
    if (print_response(client, OZMA_OPERATION_SETTINGS_GET,
                       settings_request, sizeof(settings_request) - 1,
                       "dashboard.view", 1)) return 1;
    return run_unix_sequenced_log_probe(client);
#endif
}

#if defined(_WIN32)
static int verify_scm_status_snapshot(ozma_client_t *client, unsigned long long expected_timestamp) {
    ozma_buffer_t *response = NULL;
    static const char generation_marker[] = "\"generation\":7";
    static const char sequence_marker[] = "\"sequence\":11";
    static const char profile_marker[] = "\"profile\":\"org.ozma.indicators/1\"";
    static const char online_marker[] = "\"online\":true";
    static const char muted_marker[] = "\"muted\":false";
    static const char charging_marker[] = "\"charging\":true";
    if (ozma_client_exchange_json(client, OZMA_OPERATION_STATUS_READ,
            status_request, sizeof(status_request) - 1, &response) != OZMA_STATUS_OK || !response) {
        fprintf(stderr, "SCM Dashboard StatusRead failed or was unavailable\n");
        ozma_buffer_destroy(response);
        return 1;
    }
    const uint8_t *body = ozma_buffer_data(response);
    const size_t length = ozma_buffer_len(response);
    if (!body || length == 0 || length >= DASHBOARD_RESPONSE_MAX ||
        !bytes_contain(body, length, profile_marker, sizeof(profile_marker) - 1) ||
        !bytes_contain(body, length, generation_marker, sizeof(generation_marker) - 1) ||
        !bytes_contain(body, length, sequence_marker, sizeof(sequence_marker) - 1) ||
        !bytes_contain(body, length, online_marker, sizeof(online_marker) - 1) ||
        !bytes_contain(body, length, muted_marker, sizeof(muted_marker) - 1) ||
        !bytes_contain(body, length, charging_marker, sizeof(charging_marker) - 1)) {
        fprintf(stderr, "SCM Dashboard StatusRead returned an unexpected snapshot\n");
        ozma_buffer_destroy(response);
        return 1;
    }
    char json[DASHBOARD_RESPONSE_MAX];
    memcpy(json, body, length);
    json[length] = '\0';
    const char *timestamp = strstr(json, "\"captured_at_ms\":");
    if (!timestamp) {
        fprintf(stderr, "SCM Dashboard StatusRead omitted captured_at_ms\n");
        ozma_buffer_destroy(response);
        return 1;
    }
    timestamp += sizeof("\"captured_at_ms\":") - 1;
    errno = 0;
    char *end = NULL;
    unsigned long long captured_at_ms = strtoull(timestamp, &end, 10);
    if (errno || end == timestamp || captured_at_ms == 0 || (*end != ',' && *end != '}') ||
        captured_at_ms != expected_timestamp) {
        fprintf(stderr, "SCM Dashboard StatusRead returned an invalid capture timestamp\n");
        ozma_buffer_destroy(response);
        return 1;
    }
    printf("status-read: profile=org.ozma.indicators/1 generation=7 sequence=11 captured_at_ms=%llu flags_v1=5\n",
           captured_at_ms);
    ozma_buffer_destroy(response);
    return 0;
}

static int has_json_text(const ozma_buffer_t *response, const char *text) {
    return response != NULL && bytes_contain(ozma_buffer_data(response),
        ozma_buffer_len(response), text, strlen(text));
}

static int verify_entry_page(ozma_buffer_t *response, const char *path,
                             const char *item, unsigned sequence,
                             int feed, const char *owner) {
    char path_field[256], item_field[256], sequence_field[64], owner_field[384];
    if (snprintf(path_field, sizeof(path_field), "\"path\":\"%s\"", path) < 0 ||
        snprintf(item_field, sizeof(item_field), "\"item\":\"%s\"", item) < 0 ||
        snprintf(sequence_field, sizeof(sequence_field), feed ?
                 "\"sequence\":%u" : "\"item_revision\":%u", sequence) < 0 ||
        (owner != NULL && snprintf(owner_field, sizeof(owner_field),
                                    "\"owner\":\"%s\"", owner) < 0))
        return 0;
    return has_json_text(response, path_field) && has_json_text(response, item_field) &&
           (feed ? has_json_text(response, sequence_field) : 1) &&
           (owner == NULL || has_json_text(response, owner_field));
}

static int run_windows_file_entry_smoke(ozma_client_t *client, const char *owner,
                                        int expect_replay) {
    static const uint8_t path_a[] = "/dashboard/a";
    static const uint8_t path_foreign[] = "/dashboard/foreign";
    static const uint8_t wrong_owner[] = "windows-dashboard-foreign-owner";
    ozma_buffer_t *response = NULL;
    ozma_status_t status = ozma_ozmafs_entry_lookup(
        client, path_a, sizeof(path_a) - 1, &response);
    if (status != OZMA_STATUS_OK || !has_json_text(response, "\"path\":\"/dashboard/a\"") ||
        !has_json_text(response, "\"item\":\"dashboard-file-a\"")) {
        fprintf(stderr, "SCM file-entry lookup for /dashboard/a failed with status %d\n", (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }
    ozma_buffer_destroy(response);
    response = NULL;
    status = ozma_ozmafs_entry_lookup(client, path_foreign,
        sizeof(path_foreign) - 1, &response);
    if (status != OZMA_STATUS_NOT_FOUND || response != NULL) {
        fprintf(stderr, "SCM foreign file-entry lookup was not hidden: %d\n", (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }

    ozma_file_entry_cursor_t feed_cursor = {
        (const uint8_t *)owner, strlen(owner), 2, 1
    };
    ozma_file_entry_snapshot_cursor_t snapshot_cursor = {
        (const uint8_t *)owner, strlen(owner), 2, 3,
        path_a, sizeof(path_a) - 1
    };
    if (!expect_replay) {
        status = ozma_ozmafs_entry_feed(client, NULL, 1, &response);
        if (status != OZMA_STATUS_OK || !has_json_text(response, "\"watermark\":2") ||
            !has_json_text(response, "\"after_sequence\":1") ||
            !verify_entry_page(response, "/dashboard/a", "dashboard-file-a", 1, 1, owner)) {
            fprintf(stderr, "SCM first file-entry feed page failed with status %d\n", (int)status);
            ozma_buffer_destroy(response);
            return 1;
        }
        ozma_buffer_destroy(response);
        response = NULL;
        status = ozma_ozmafs_entry_snapshot(client, NULL, 1, &response);
        const int snapshot_entry_sequence_ok = has_json_text(response, "\"entry_sequence\":2");
        const int snapshot_content_sequence_ok = has_json_text(response, "\"content_sequence\":3");
        const int snapshot_after_path_ok = has_json_text(response, "\"after_path\":\"/dashboard/a\"");
        const int snapshot_entry_ok = verify_entry_page(
            response, "/dashboard/a", "dashboard-file-a", 1, 0, owner);
        if (status != OZMA_STATUS_OK || !snapshot_entry_sequence_ok ||
            !snapshot_content_sequence_ok || !snapshot_after_path_ok || !snapshot_entry_ok) {
            const uint8_t *snapshot_body = response ? ozma_buffer_data(response) : NULL;
            const size_t snapshot_body_len = response ? ozma_buffer_len(response) : 0;
            fprintf(stderr,
                "SCM first file-entry snapshot page failed: status=%d entry_sequence_ok=%d content_sequence_ok=%d after_path_ok=%d entry_ok=%d body_len=%lu body=%.*s\n",
                (int)status, snapshot_entry_sequence_ok, snapshot_content_sequence_ok,
                snapshot_after_path_ok, snapshot_entry_ok, (unsigned long)snapshot_body_len,
                snapshot_body_len > (size_t)INT_MAX ? INT_MAX : (int)snapshot_body_len,
                snapshot_body ? (const char *)snapshot_body : "(null)");
            ozma_buffer_destroy(response);
            return 1;
        }
        ozma_buffer_destroy(response);
        response = NULL;
    }
    ozma_file_entry_cursor_t foreign_feed_cursor = {
        wrong_owner, sizeof(wrong_owner) - 1, 2, 1
    };
    status = ozma_ozmafs_entry_feed(client, &foreign_feed_cursor, 1, &response);
    if (status != OZMA_STATUS_INVALID_ARGUMENT || response != NULL) {
        fprintf(stderr, "SCM foreign-owner feed cursor was not rejected: %d\n", (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }
    ozma_file_entry_snapshot_cursor_t foreign_snapshot_cursor = {
        wrong_owner, sizeof(wrong_owner) - 1, 2, 2,
        path_a, sizeof(path_a) - 1
    };
    status = ozma_ozmafs_entry_snapshot(client, &foreign_snapshot_cursor, 1, &response);
    if (status != OZMA_STATUS_INVALID_ARGUMENT || response != NULL) {
        fprintf(stderr, "SCM foreign-owner snapshot cursor was not rejected: %d\n", (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }
    status = ozma_ozmafs_entry_feed(client, &feed_cursor, 1, &response);
    if (status != OZMA_STATUS_OK || !has_json_text(response, "\"watermark\":2") ||
        !has_json_text(response, "\"next\":null") ||
        !verify_entry_page(response, "/dashboard/b", "dashboard-file-b", 2, 1, NULL)) {
        fprintf(stderr, "SCM resumed file-entry feed page failed with status %d\n", (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }
    ozma_buffer_destroy(response);
    response = NULL;
    status = ozma_ozmafs_entry_snapshot(client, &snapshot_cursor, 1, &response);
    if (status != OZMA_STATUS_OK || !has_json_text(response, "\"entry_sequence\":2") ||
        !has_json_text(response, "\"content_sequence\":3") ||
        !has_json_text(response, "\"next\":null") || !verify_entry_page(response,
            "/dashboard/b", "dashboard-file-b", 2, 0, NULL)) {
        fprintf(stderr, "SCM resumed file-entry snapshot page failed with status %d\n", (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }
    ozma_buffer_destroy(response);
    puts(expect_replay ? "file-entry-read: replay pages and owner-bound cursors passed" :
                         "file-entry-read: lookup, paging, and owner-bound cursors passed");
    return 0;
}

static int run_windows_scm_service_smoke(const uint8_t *pipe_name,
                                        size_t pipe_name_len,
                                        const char *runtime_manifest_path,
                                        const char *owner,
                                        int expect_replay,
                                        unsigned long long expected_status_timestamp) {
    static const uint8_t settings_put[] =
        "{\"key\":\"dashboard.scm-service\",\"value\":\"manifest-session\",\"expected_revision\":0}";
    static const uint8_t settings_get[] =
        "{\"key\":\"dashboard.scm-service\"}";
    static const uint8_t log_stream[] = "dashboard-scm";
    static const uint8_t log_payload[] = "manifest-session";
    FILE *runtime_manifest = NULL;
    if (fopen_s(&runtime_manifest, runtime_manifest_path, "rb") != 0 ||
        !runtime_manifest) {
        fprintf(stderr, "SCM dashboard runtime manifest open failed\n");
        return 1;
    }
    const int manifest_first_byte = fgetc(runtime_manifest);
    fclose(runtime_manifest);
    if (manifest_first_byte == EOF) {
        fprintf(stderr, "SCM dashboard runtime manifest was empty\n");
        return 1;
    }
    ozma_windows_pipe_provider_t *transport = NULL;
    ozma_status_t status = ozma_windows_pipe_provider_create(
        pipe_name, pipe_name_len, 5000, &transport);
    if (status != OZMA_STATUS_OK || transport == NULL) {
        fprintf(stderr, "SCM dashboard pipe connect failed with status %d\n", (int)status);
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }
    ozma_client_t *client = NULL;
    status = ozma_client_create(ozma_windows_pipe_provider_descriptor(transport), &client);
    if (status != OZMA_STATUS_OK || client == NULL) {
        fprintf(stderr, "SCM dashboard client creation failed with status %d\n", (int)status);
        ozma_client_destroy(client);
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }

    ozma_buffer_t *response = NULL;
    if (verify_scm_status_snapshot(client, expected_status_timestamp) != 0) {
        ozma_client_destroy(client);
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }
    if (run_windows_file_entry_smoke(client, owner, expect_replay) != 0) {
        ozma_client_destroy(client);
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_PUT,
        settings_put, sizeof(settings_put) - 1, &response);
    if (status != OZMA_STATUS_OK || response == NULL ||
        !bytes_contain(ozma_buffer_data(response), ozma_buffer_len(response),
                       "\"request_id\":\"e14fabf962f5b4693adb43bd353deb35fca76001432442e17c5a29f32c5b5712\"",
                       sizeof("\"request_id\":\"e14fabf962f5b4693adb43bd353deb35fca76001432442e17c5a29f32c5b5712\"") - 1) ||
        !bytes_contain(ozma_buffer_data(response), ozma_buffer_len(response),
                       "\"revision\":1", sizeof("\"revision\":1") - 1)) {
        fprintf(stderr, "SCM dashboard settings put failed with status %d\n", (int)status);
        ozma_buffer_destroy(response);
        ozma_client_destroy(client);
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }
    ozma_buffer_destroy(response);
    response = NULL;

    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_GET,
        settings_get, sizeof(settings_get) - 1, &response);
    if (status != OZMA_STATUS_OK || response == NULL ||
        !bytes_contain(ozma_buffer_data(response), ozma_buffer_len(response),
                       "\"value\":\"manifest-session\"",
                       sizeof("\"value\":\"manifest-session\"") - 1)) {
        fprintf(stderr, "SCM dashboard settings get failed with status %d\n", (int)status);
        ozma_buffer_destroy(response);
        ozma_client_destroy(client);
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }
    ozma_buffer_destroy(response);
    response = NULL;

    status = ozma_ozmalog_append(
        client, log_stream, sizeof(log_stream) - 1,
        log_payload, sizeof(log_payload) - 1, &response);
    if (status != OZMA_STATUS_OK || response == NULL) {
        fprintf(stderr, "SCM dashboard optional log append failed with status %d\n", (int)status);
        ozma_buffer_destroy(response);
        ozma_client_destroy(client);
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }
    const char *replay_field = expect_replay ? "\"replayed\":true" : "\"replayed\":false";
    if (!bytes_contain(ozma_buffer_data(response), ozma_buffer_len(response),
                       replay_field, strlen(replay_field))) {
        fprintf(stderr, "SCM dashboard log append replay state did not match mode\n");
        ozma_buffer_destroy(response);
        ozma_client_destroy(client);
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }
    ozma_buffer_destroy(response);
    ozma_client_destroy(client);
    ozma_windows_pipe_provider_destroy(transport);
    puts(expect_replay
        ? "SCM dashboard service session: replayed settings put/get and log append passed"
        : "SCM dashboard service session: settings put/get and optional log append passed");
    return 0;
}

static int run_windows_session_revocation_probe(const uint8_t *pipe_name,
                                                size_t pipe_name_len) {
    static const uint8_t probe_settings_request[] = "{\"key\":\"dashboard.view\"}";
    ozma_windows_pipe_provider_t *transport = NULL;
    ozma_status_t status = ozma_windows_pipe_provider_create(
        pipe_name, pipe_name_len, 5000, &transport);
    if (status != OZMA_STATUS_OK) return 1;
    ozma_client_t *client = NULL;
    status = ozma_client_create(ozma_windows_pipe_provider_descriptor(transport), &client);
    if (status != OZMA_STATUS_OK) {
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }
    ozma_buffer_t *response = NULL;
    status = ozma_client_exchange_json(client, OZMA_OPERATION_SETTINGS_GET,
        probe_settings_request, sizeof(probe_settings_request) - 1, &response);
    int revoked = status == OZMA_STATUS_UNAVAILABLE && response == NULL;
    ozma_buffer_destroy(response);
    ozma_client_destroy(client);
    ozma_windows_pipe_provider_destroy(transport);
    if (revoked) puts("session-revocation-probe: unavailable-without-payload");
    return revoked ? 0 : 1;
}

static int run_windows_settings_probe(const uint8_t *pipe_name,
                                     size_t pipe_name_len, int probe_mode) {
    ozma_windows_pipe_provider_t *transport = NULL;
    ozma_status_t status = ozma_windows_pipe_provider_create(
        pipe_name, pipe_name_len, 5000, &transport);
    if (status != OZMA_STATUS_OK) return 1;
    ozma_client_t *client = NULL;
    status = ozma_client_create(ozma_windows_pipe_provider_descriptor(transport), &client);
    if (status != OZMA_STATUS_OK) {
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }
    ozma_buffer_t *response = NULL;
    status = ozma_client_exchange_json(client, OZMA_OPERATION_SETTINGS_PUT,
        settings_put_request, sizeof(settings_put_request) - 1, &response);
    int valid = 0;
    if (probe_mode == 2) {
        if (status == OZMA_STATUS_OK && response != NULL) {
            const uint8_t *body = ozma_buffer_data(response);
            size_t length = ozma_buffer_len(response);
            valid = body != NULL && length != 0 &&
                bytes_contain(body, length, "request_id", sizeof("request_id") - 1);
        }
    } else {
        valid = probe_mode == 1 ? status == OZMA_STATUS_DENIED :
                                  status == OZMA_STATUS_UNAVAILABLE;
        valid = valid && response == NULL;
    }
    ozma_buffer_destroy(response);
    ozma_client_destroy(client);
    ozma_windows_pipe_provider_destroy(transport);
    if (valid) puts(probe_mode == 2 ?
        "settings-continuity-probe: exact-receipt-replayed" :
        probe_mode == 1 ? "settings-cross-instance-probe: denied-without-receipt" :
                          "settings-lost-reply-probe: unavailable-without-receipt");
    return valid ? 0 : 1;
}
#endif

int main(int argc, char **argv) {
#if defined(__linux__) || defined(__APPLE__)
    static const uint8_t default_socket[] = "/run/ozma/broker.sock";
    const uint8_t *socket_path = default_socket;
    size_t socket_path_len = sizeof(default_socket) - 1;
    if (argc > 2) {
        fprintf(stderr, "usage: %s [broker-socket]\n", argv[0]);
        return 2;
    }
    if (argc == 2) {
        socket_path = (const uint8_t *)argv[1];
        socket_path_len = strlen(argv[1]);
    }

    ozma_unix_provider_t *transport = NULL;
    ozma_status_t status = ozma_unix_provider_create(
        socket_path, socket_path_len, 5000, &transport);
    if (status != OZMA_STATUS_OK) {
        fprintf(stderr, "broker connection failed with status %d\n", (int)status);
        return 1;
    }

    ozma_client_t *client = NULL;
    status = ozma_client_create(ozma_unix_provider_descriptor(transport), &client);
    if (status != OZMA_STATUS_OK) {
        fprintf(stderr, "client creation failed with status %d\n", (int)status);
        ozma_unix_provider_destroy(transport);
        return 1;
    }

    const int failed = run_dashboard(client);
    ozma_client_destroy(client);
    ozma_unix_provider_destroy(transport);
    return failed ? 1 : 0;
#elif defined(_WIN32)
    if ((argc == 6 || argc == 7) && strcmp(argv[1], "--scm-service-smoke") == 0) {
        const uint8_t *service_pipe = (const uint8_t *)argv[2];
        errno = 0;
        char *timestamp_end = NULL;
        unsigned long long expected_timestamp = strtoull(argv[4], &timestamp_end, 10);
        if (errno || timestamp_end == argv[4] || *timestamp_end != '\0' || expected_timestamp == 0) return 2;
        const char *owner = argv[5];
        if (owner[0] == '\0' || strlen(owner) > 255) return 2;
        const int expect_replay = argc == 7 && strcmp(argv[6], "--expect-replay") == 0;
        if (argc == 7 && !expect_replay) return 2;
        return run_windows_scm_service_smoke(service_pipe, strlen(argv[2]), argv[3],
            owner, expect_replay, expected_timestamp);
    }
    if (argc == 3 && strcmp(argv[1], "--session-revocation-probe") == 0) {
        const uint8_t *probe_pipe = (const uint8_t *)argv[2];
        return run_windows_session_revocation_probe(probe_pipe, strlen(argv[2]));
    }
    if (argc == 3 && strcmp(argv[1], "--settings-lost-reply-probe") == 0)
        return run_windows_settings_probe((const uint8_t *)argv[2], strlen(argv[2]), 0);
    if (argc == 3 && strcmp(argv[1], "--settings-cross-instance-probe") == 0)
        return run_windows_settings_probe((const uint8_t *)argv[2], strlen(argv[2]), 1);
    if (argc == 3 && strcmp(argv[1], "--settings-continuity-probe") == 0)
        return run_windows_settings_probe((const uint8_t *)argv[2], strlen(argv[2]), 2);
    static const uint8_t default_pipe[] = "\\\\.\\pipe\\ozma-broker";
    const uint8_t *pipe_name = default_pipe;
    size_t pipe_name_len = sizeof(default_pipe) - 1;
    if (argc > 2) {
        fprintf(stderr, "usage: %s [broker-pipe-name]\n", argv[0]);
        return 2;
    }
    if (argc == 2) {
        pipe_name = (const uint8_t *)argv[1];
        pipe_name_len = strlen(argv[1]);
    }

    ozma_windows_pipe_provider_t *transport = NULL;
    ozma_status_t status = ozma_windows_pipe_provider_create(
        pipe_name, pipe_name_len, 5000, &transport);
    if (status != OZMA_STATUS_OK) {
        fprintf(stderr, "broker pipe connection failed with status %d\n", (int)status);
        return 1;
    }

    ozma_client_t *client = NULL;
    status = ozma_client_create(
        ozma_windows_pipe_provider_descriptor(transport), &client);
    if (status != OZMA_STATUS_OK) {
        fprintf(stderr, "client creation failed with status %d\n", (int)status);
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }

    const int failed = run_dashboard(client);
    ozma_client_destroy(client);
    ozma_windows_pipe_provider_destroy(transport);
    return failed ? 1 : 0;
#else
    (void)argc;
    (void)argv;
    fputs("core-dashboard-cli requires a supported C ABI transport\n", stderr);
    return 2;
#endif
}
