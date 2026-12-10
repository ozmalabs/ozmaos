/* Connect to an already configured OzmaOS broker socket. The server still
 * authenticates this process and decides whether its session may read data. */
#include "ozmaos_sdk.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s BROKER_SOCKET_PATH\n", argv[0]);
        return OZMA_STATUS_INVALID_ARGUMENT;
    }
    ozma_unix_provider_t *transport = NULL;
    ozma_status_t status = ozma_unix_provider_create(
        (const uint8_t *)argv[1], strlen(argv[1]), 3000, &transport);
    if (status != OZMA_STATUS_OK) return status;

    ozma_client_t *client = NULL;
    status = ozma_client_create(ozma_unix_provider_descriptor(transport), &client);
    if (status == OZMA_STATUS_OK) {
        static const uint8_t request[] = "{\"key\":\"theme\"}";
        ozma_buffer_t *response = NULL;
        status = ozma_client_exchange_json(client, OZMA_OPERATION_SETTINGS_GET,
                                           request, sizeof(request) - 1, &response);
        if (status == OZMA_STATUS_OK) {
            (void)fwrite(ozma_buffer_data(response), 1, ozma_buffer_len(response), stdout);
            (void)fputc('\n', stdout);
            ozma_buffer_destroy(response);
        }
    }
    /* Clients must be destroyed before their provider callback context. */
    ozma_client_destroy(client);
    ozma_unix_provider_destroy(transport);
    return status;
}
