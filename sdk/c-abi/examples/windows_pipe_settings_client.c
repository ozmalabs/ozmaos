/* Example Windows consumer for an already configured local broker pipe.
 * The server authenticates this process and enforces app/session policy. */
#include "ozmaos_sdk.h"

#include <stdio.h>
#include <string.h>

#if !defined(_WIN32)
#error This example is for Windows named pipes.
#endif

int main(int argc, char **argv) {
    if (argc != 2) return OZMA_STATUS_INVALID_ARGUMENT;
    ozma_windows_pipe_provider_t *transport = NULL;
    ozma_status_t status = ozma_windows_pipe_provider_create(
        (const uint8_t *)argv[1], strlen(argv[1]), 3000, &transport);
    if (status != OZMA_STATUS_OK) return status;

    ozma_client_t *client = NULL;
    status = ozma_client_create(
        ozma_windows_pipe_provider_descriptor(transport), &client);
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
    ozma_client_destroy(client);
    ozma_windows_pipe_provider_destroy(transport);
    return status;
}
