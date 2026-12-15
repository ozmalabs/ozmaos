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
        UINT32_C(0x00010011), (uint32_t)sizeof(ozma_provider_v1_t), &state,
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
    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_SNAPSHOT;
    state.expected_request = "{\"cursor\":null,\"limit\":16}";
    assert(ozma_ozmafs_entry_snapshot(client, NULL, 16, &response) == OZMA_STATUS_OK);
    assert(response != NULL);
    ozma_buffer_destroy(response);

    static const uint8_t snapshot_owner[] = "alice";
    static const uint8_t after_path[] = "/docs/a.txt";
    const ozma_file_entry_snapshot_cursor_t snapshot_cursor = {
        snapshot_owner, sizeof(snapshot_owner) - 1, 9, 14,
        after_path, sizeof(after_path) - 1};
    state.expected_request =
        "{\"cursor\":{\"after_path\":\"/docs/a.txt\",\"content_sequence\":14,\"entry_sequence\":9,\"owner\":\"alice\"},\"limit\":4}";
    assert(ozma_ozmafs_entry_snapshot(client, &snapshot_cursor, 4, &response) ==
           OZMA_STATUS_OK);
    assert(response != NULL);
    ozma_buffer_destroy(response);
    assert(ozma_ozmafs_entry_snapshot(client, NULL, 0, &response) ==
           OZMA_STATUS_INVALID_ARGUMENT);
    assert(response == NULL && state.calls == 5 && state.releases == 5);

    const ozma_provider_v1_t abi_114_provider = {
        UINT32_C(0x0001000e), (uint32_t)sizeof(ozma_provider_v1_t), &state,
        fake_exchange, fake_release};
    ozma_client_t *abi_114_client = NULL;
    assert(ozma_client_create(&abi_114_provider, &abi_114_client) == OZMA_STATUS_OK);
    assert(ozma_ozmafs_entry_snapshot(abi_114_client, NULL, 1, &response) ==
           OZMA_STATUS_UNSUPPORTED_OPERATION);
    assert(response == NULL && state.calls == 5 && state.releases == 5);
    ozma_client_destroy(abi_114_client);

    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_CREATE;
    state.expected_request =
        "{\"item\":\"readme\",\"path\":\"/docs/readme.md\",\"replace\":false}";
    static const uint8_t item[] = "readme";
    assert(ozma_ozmafs_entry_create(client, item, sizeof(item) - 1, path,
                                    sizeof(path) - 1, 0, &response) == OZMA_STATUS_OK);
    assert(response != NULL);
    ozma_buffer_destroy(response);

    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_MOVE;
    state.expected_request =
        "{\"from\":\"/docs/old.md\",\"replace\":true,\"to\":\"/docs/new.md\"}";
    static const uint8_t from[] = "/docs/old.md";
    static const uint8_t to[] = "/docs/new.md";
    assert(ozma_ozmafs_entry_move(client, from, sizeof(from) - 1, to,
                                  sizeof(to) - 1, 1, &response) == OZMA_STATUS_OK);
    assert(response != NULL);
    ozma_buffer_destroy(response);
    assert(ozma_ozmafs_entry_move(client, from, sizeof(from) - 1, to,
                                  sizeof(to) - 1, 2, &response) ==
           OZMA_STATUS_INVALID_ARGUMENT);
    assert(response == NULL && state.calls == 7 && state.releases == 7);

    const ozma_provider_v1_t abi_116_provider = {
        UINT32_C(0x00010010), (uint32_t)sizeof(ozma_provider_v1_t), &state,
        fake_exchange, fake_release};
    ozma_client_t *abi_116_client = NULL;
    assert(ozma_client_create(&abi_116_provider, &abi_116_client) == OZMA_STATUS_OK);
    assert(ozma_ozmafs_entry_create(abi_116_client, item, sizeof(item) - 1, path,
                                    sizeof(path) - 1, 0, &response) ==
           OZMA_STATUS_UNSUPPORTED_OPERATION);
    assert(response == NULL && state.calls == 7 && state.releases == 7);
    ozma_client_destroy(abi_116_client);

    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_LOOKUP;
    state.expected_request = "{\"path\":\"/docs/readme.md\"}";
    state.status = OZMA_STATUS_DENIED;
    assert(ozma_ozmafs_entry_lookup(client, path, sizeof(path) - 1, &response) ==
           OZMA_STATUS_DENIED);
    assert(response == NULL && state.calls == 8 && state.releases == 8);
    ozma_client_destroy(client);
    return 0;
}
