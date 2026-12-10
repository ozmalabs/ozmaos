/* Minimal consumer example. The fake provider stands in for a host-owned,
 * authenticated broker transport; production apps do not get identity from
 * this callback and must use a platform provider supplied by the host. */
#include "ozmaos_sdk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int32_t fake_exchange(void *user_data, uint32_t operation,
                             const uint8_t *request, size_t request_len,
                             uint8_t **response, size_t *response_len) {
    (void)user_data;
    if (operation != OZMA_OPERATION_SETTINGS_GET ||
        request_len != strlen("{\"key\":\"theme\"}") ||
        memcmp(request, "{\"key\":\"theme\"}", request_len) != 0) {
        return OZMA_STATUS_INVALID_ARGUMENT;
    }
    static const uint8_t reply[] = "{\"value\":\"dark\"}";
    *response = (uint8_t *)malloc(sizeof(reply) - 1);
    if (*response == NULL) return OZMA_STATUS_PROVIDER_ERROR;
    memcpy(*response, reply, sizeof(reply) - 1);
    *response_len = sizeof(reply) - 1;
    return OZMA_STATUS_OK;
}

static void fake_release(void *user_data, uint8_t *response, size_t response_len) {
    (void)user_data;
    (void)response_len;
    free(response);
}

int main(void) {
    uint32_t supported_version = 0;
    if (ozma_sdk_negotiate_abi(OZMA_SDK_ABI_VERSION, &supported_version) !=
            OZMA_STATUS_OK ||
        supported_version != OZMA_SDK_ABI_VERSION) {
        return OZMA_STATUS_ABI_MISMATCH;
    }
    const ozma_provider_v1_t provider = {
        supported_version, (uint32_t)sizeof(ozma_provider_v1_t), NULL,
        fake_exchange, fake_release};
    ozma_client_t *client = NULL;
    ozma_status_t status = ozma_client_create(&provider, &client);
    if (status != OZMA_STATUS_OK) return status;

    static const uint8_t request[] = "{\"key\":\"theme\"}";
    ozma_buffer_t *response = NULL;
    status = ozma_client_exchange_json(client, OZMA_OPERATION_SETTINGS_GET,
                                       request, sizeof(request) - 1, &response);
    if (status == OZMA_STATUS_OK) {
        (void)fwrite(ozma_buffer_data(response), 1, ozma_buffer_len(response), stdout);
        (void)fputc('\n', stdout);
        ozma_buffer_destroy(response);
    }
    ozma_client_destroy(client);
    return status;
}
