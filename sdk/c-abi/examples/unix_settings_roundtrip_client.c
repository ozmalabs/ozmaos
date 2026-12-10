/* Signed-app QEMU client for scoped settings through the C ABI Unix provider. */
#include "ozmaos_sdk.h"

#include <stdio.h>
#include <string.h>

static const uint8_t socket_path[] = "/run/ozma/broker.sock";

static int fail(int code, ozma_status_t status) {
    FILE *failure = fopen("/tmp/ozmaos-cabi-settings-failed", "w");
    if (failure != NULL) {
        fprintf(failure, "code=%d status=%d\n", code, status);
        fclose(failure);
    }
    return code;
}

static int contains(const ozma_buffer_t *buffer, const char *needle) {
    const size_t length = ozma_buffer_len(buffer);
    const uint8_t *data = ozma_buffer_data(buffer);
    if (data == NULL || length == 0 || length > 4096) return 0;
    char bounded[4097];
    memcpy(bounded, data, length);
    bounded[length] = '\0';
    return strstr(bounded, needle) != NULL;
}

int main(void) {
    ozma_unix_provider_t *transport = NULL;
    ozma_status_t status = ozma_unix_provider_create(
        socket_path, sizeof(socket_path) - 1, 5000, &transport);
    if (status != OZMA_STATUS_OK) return fail(10, status);

    ozma_client_t *client = NULL;
    status = ozma_client_create(ozma_unix_provider_descriptor(transport), &client);
    if (status != OZMA_STATUS_OK) {
        ozma_unix_provider_destroy(transport);
        return fail(11, status);
    }

    static const uint8_t put[] =
        "{\"key\":\"shared-key\",\"value\":\"cabi-private-value\",\"expected_revision\":0}";
    ozma_buffer_t *first = NULL;
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_PUT, put, sizeof(put) - 1, &first);
    if (status != OZMA_STATUS_OK || !contains(first, "\"revision\":1")) {
        fprintf(stderr, "ozmaos-cabi-settings: first put failed status=%d\n", status);
        ozma_buffer_destroy(first);
        ozma_client_destroy(client);
        ozma_unix_provider_destroy(transport);
        return fail(12, status);
    }

    /* Content-derived request IDs make an exact retry replay the same receipt. */
    ozma_buffer_t *replay = NULL;
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_PUT, put, sizeof(put) - 1, &replay);
    const int exact_replay = status == OZMA_STATUS_OK &&
        ozma_buffer_len(first) == ozma_buffer_len(replay) &&
        memcmp(ozma_buffer_data(first), ozma_buffer_data(replay), ozma_buffer_len(first)) == 0;
    ozma_buffer_destroy(first);
    ozma_buffer_destroy(replay);
    if (!exact_replay) {
        fprintf(stderr, "ozmaos-cabi-settings: exact receipt retry failed status=%d\n", status);
        ozma_client_destroy(client);
        ozma_unix_provider_destroy(transport);
        return fail(13, status);
    }

    static const uint8_t get[] = "{\"key\":\"shared-key\"}";
    ozma_buffer_t *readback = NULL;
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_GET, get, sizeof(get) - 1, &readback);
    const int read_ok = status == OZMA_STATUS_OK &&
        contains(readback, "\"revision\":1") &&
        contains(readback, "\"value\":\"cabi-private-value\"");
    ozma_buffer_destroy(readback);
    if (!read_ok) {
        fprintf(stderr, "ozmaos-cabi-settings: readback failed status=%d\n", status);
        ozma_client_destroy(client);
        ozma_unix_provider_destroy(transport);
        return fail(14, status);
    }

    /* Namespace is bound by the signed manifest/session, never by request JSON. */
    static const uint8_t forged[] =
        "{\"key\":\"shared-key\",\"namespace\":\"forged.namespace\"}";
    ozma_buffer_t *forged_response = NULL;
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_GET, forged, sizeof(forged) - 1,
        &forged_response);
    ozma_buffer_destroy(forged_response);
    ozma_client_destroy(client);
    ozma_unix_provider_destroy(transport);
    if (status != OZMA_STATUS_INVALID_ARGUMENT) {
        fprintf(stderr, "ozmaos-cabi-settings: expected namespace override rejection, received status=%d\n", status);
        return fail(15, status);
    }

    FILE *marker = fopen("/tmp/ozmaos-cabi-settings-passed", "w");
    if (marker == NULL) return fail(16, status);
    fputs("passed\n", marker);
    fclose(marker);
    puts("ozmaos-cabi-settings: scoped put/get, exact receipt replay, and namespace override denial passed");
    return 0;
}
