/* E2E client for fake_unix_broker.rs. The fixture validates protocol only;
 * production broker peer/session authorization remains server-side policy. */
#include "ozmaos_sdk.h"

#include <stdio.h>
#include <string.h>

static ozma_status_t get_theme(ozma_client_t *client, const char **body) {
    static const uint8_t request[] = "{\"key\":\"theme\"}";
    ozma_buffer_t *response = NULL;
    const ozma_status_t status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_GET, request, sizeof(request) - 1,
        &response);
    if (status == OZMA_STATUS_OK) {
        /* Static response buffer is only needed until the caller's next call. */
        static char value[128];
        const size_t length = ozma_buffer_len(response);
        if (length >= sizeof(value)) {
            ozma_buffer_destroy(response);
            return OZMA_STATUS_PROVIDER_ERROR;
        }
        memcpy(value, ozma_buffer_data(response), length);
        value[length] = '\0';
        *body = value;
        ozma_buffer_destroy(response);
    }
    return status;
}

int main(int argc, char **argv) {
    if (argc != 2) return OZMA_STATUS_INVALID_ARGUMENT;
    ozma_unix_provider_t *transport = NULL;
    ozma_status_t status = ozma_unix_provider_create(
        (const uint8_t *)argv[1], strlen(argv[1]), 2000, &transport);
    if (status != OZMA_STATUS_OK) return status;
    ozma_client_t *client = NULL;
    status = ozma_client_create(ozma_unix_provider_descriptor(transport), &client);
    if (status != OZMA_STATUS_OK) {
        ozma_unix_provider_destroy(transport);
        return status;
    }

    const char *body = NULL;
    if (get_theme(client, &body) != OZMA_STATUS_OK ||
        strcmp(body, "{\"value\":\"dark\"}") != 0) return 20;
    if (get_theme(client, &body) != OZMA_STATUS_DENIED) return 21;
    if (get_theme(client, &body) != OZMA_STATUS_CONFLICT) return 22;
    if (get_theme(client, &body) != OZMA_STATUS_UNAVAILABLE) return 23;
    if (get_theme(client, &body) != OZMA_STATUS_OK ||
        strcmp(body, "{\"value\":\"replayed\"}") != 0) return 24;

    ozma_client_destroy(client);
    ozma_unix_provider_destroy(transport);
    puts("unix-provider-e2e=passed");
    return 0;
}
