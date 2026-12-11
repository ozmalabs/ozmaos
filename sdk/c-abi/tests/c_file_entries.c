#include "ozmaos_sdk.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

struct fake_state {
    uint32_t expected_operation;
    const char *expected_request;
    int32_t status;
    unsigned calls;
    unsigned releases;
};

static int32_t fake_exchange(void *user_data, uint32_t operation,
                             const uint8_t *request, size_t request_len,
                             uint8_t **response, size_t *response_len) {
    struct fake_state *state = (struct fake_state *)user_data;
    assert(operation == state->expected_operation);
    assert(request_len == strlen(state->expected_request));
    assert(memcmp(request, state->expected_request, request_len) == 0);
    ++state->calls;
    static const char body[] = "{\"entries\":[],\"next\":null,\"watermark\":0}";
    *response = (uint8_t *)malloc(sizeof(body) - 1);
    assert(*response != NULL);
    memcpy(*response, body, sizeof(body) - 1);
    *response_len = sizeof(body) - 1;
    return state->status;
}

static void fake_release(void *user_data, uint8_t *response, size_t response_len) {
    struct fake_state *state = (struct fake_state *)user_data;
    (void)response_len;
    ++state->releases;
    free(response);
}

int main(void) {
    struct fake_state state = {0};
    const ozma_provider_v1_t provider = {
        UINT32_C(0x0001000c), (uint32_t)sizeof(ozma_provider_v1_t), &state,
        fake_exchange, fake_release};
    ozma_client_t *client = NULL;
    assert(ozma_client_create(&provider, &client) == OZMA_STATUS_OK);
    ozma_buffer_t *response = NULL;

    static const uint8_t path[] = "/docs/readme.md";
    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_LOOKUP;
    state.expected_request = "{\"path\":\"/docs/readme.md\"}";
    assert(ozma_ozmafs_entry_lookup(client, path, sizeof(path) - 1, &response) ==
           OZMA_STATUS_OK);
    assert(response != NULL);
    ozma_buffer_destroy(response);
    assert(state.calls == 1 && state.releases == 1);

    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_FEED;
    state.expected_request = "{\"cursor\":null,\"limit\":16}";
    assert(ozma_ozmafs_entry_feed(client, NULL, 16, &response) == OZMA_STATUS_OK);
    assert(response != NULL);
    ozma_buffer_destroy(response);

    static const uint8_t owner[] = "alice";
    const ozma_file_entry_cursor_t cursor = {
        owner, sizeof(owner) - 1, 7, 12};
    state.expected_request =
        "{\"cursor\":{\"after_sequence\":12,\"owner\":\"alice\",\"watermark\":7},\"limit\":4}";
    assert(ozma_ozmafs_entry_feed(client, &cursor, 4, &response) == OZMA_STATUS_OK);
    assert(response != NULL);
    ozma_buffer_destroy(response);

    assert(ozma_ozmafs_entry_feed(client, NULL, 129, &response) ==
           OZMA_STATUS_INVALID_ARGUMENT);
    assert(response == NULL && state.calls == 3 && state.releases == 3);
    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_LOOKUP;
    state.expected_request = "{\"path\":\"/docs/readme.md\"}";
    state.status = OZMA_STATUS_DENIED;
    assert(ozma_ozmafs_entry_lookup(client, path, sizeof(path) - 1, &response) ==
           OZMA_STATUS_DENIED);
    assert(response == NULL && state.calls == 4 && state.releases == 4);
    ozma_client_destroy(client);
    return 0;
}
