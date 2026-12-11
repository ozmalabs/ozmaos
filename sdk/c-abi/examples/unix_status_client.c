/* Signed-app QEMU client for status_read through the C ABI Unix provider. */
#include "ozmaos_sdk.h"

#include <stdio.h>
#include <string.h>

static int fail(int code, ozma_status_t status) {
    FILE *failure = fopen("/tmp/ozmaos-cabi-status-failed", "w");
    if (failure != NULL) {
        fprintf(failure, "code=%d status=%d\n", code, status);
        fclose(failure);
    }
    return code;
}

int main(void) {
    static const uint8_t socket_path[] = "/run/ozma/broker.sock";
    static const uint8_t request[] = "{\"profile\":\"org.ozma.indicators/1\"}";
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

    ozma_buffer_t *response = NULL;
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_STATUS_READ, request, sizeof(request) - 1,
        &response);
    if (status != OZMA_STATUS_OK) {
        ozma_client_destroy(client);
        ozma_unix_provider_destroy(transport);
        return fail(12, status);
    }
    const size_t length = ozma_buffer_len(response);
    const char *body = (const char *)ozma_buffer_data(response);
    char bounded_body[2048];
    const int valid = length < sizeof(bounded_body) && body != NULL;
    if (valid) {
        memcpy(bounded_body, body, length);
        bounded_body[length] = '\0';
    }
    #if defined(OZMA_2B_STATUS_CANDIDATE)
    const int generation_sequence_match = valid &&
        strstr(bounded_body, "\"generation\":7") != NULL &&
        strstr(bounded_body, "\"sequence\":19") != NULL;
    #else
    const int generation_sequence_match = valid &&
        strstr(bounded_body, "\"generation\":4") != NULL &&
        strstr(bounded_body, "\"sequence\":9") != NULL;
    #endif
    const int matching_snapshot = valid &&
        strstr(bounded_body, "\"profile\":\"org.ozma.indicators/1\"") != NULL &&
        generation_sequence_match &&
        strstr(bounded_body, "\"online\":true") != NULL &&
        strstr(bounded_body, "\"muted\":false") != NULL &&
        strstr(bounded_body, "\"charging\":true") != NULL;
    ozma_buffer_destroy(response);
    if (!matching_snapshot) {
        ozma_client_destroy(client);
        ozma_unix_provider_destroy(transport);
        return fail(13, status);
    }

    /* This status-only app has no private-settings grant or route binding. */
    static const uint8_t settings_request[] = "{\"key\":\"shared-key\"}";
    response = NULL;
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_GET, settings_request,
        sizeof(settings_request) - 1, &response);
    ozma_buffer_destroy(response);
    ozma_client_destroy(client);
    ozma_unix_provider_destroy(transport);
    if (status != OZMA_STATUS_DENIED) {
        fprintf(stderr, "ozmaos-cabi-status: expected settings denial, received status=%d\n", status);
        return fail(14, status);
    }
    FILE *marker = fopen("/tmp/ozmaos-cabi-status-passed", "w");
    if (marker == NULL) return fail(15, status);
    fputs("passed\n", marker);
    fclose(marker);
    puts("ozmaos-cabi-status: operation 30 passed and ungranted private-settings read denied");
    return 0;
}
