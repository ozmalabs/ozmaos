#include "ozmaos_sdk.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

struct fake_state {
    uint32_t expected_operation;
    const char *expected_request;
    int deny;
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
    *response = NULL;
    *response_len = 0;
    if (state->deny) return OZMA_STATUS_DENIED;
    static const char body[] = "{\"ok\":true}";
    *response = (uint8_t *)malloc(sizeof(body) - 1);
    assert(*response != NULL);
    memcpy(*response, body, sizeof(body) - 1);
    *response_len = sizeof(body) - 1;
    return OZMA_STATUS_OK;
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
        OZMA_SDK_ABI_VERSION, (uint32_t)sizeof(ozma_provider_v1_t), &state,
        fake_exchange, fake_release};
    ozma_client_t *client = NULL;
    assert(ozma_client_create(&provider, &client) == OZMA_STATUS_OK);
    ozma_buffer_t *response = NULL;

    static const uint8_t item[] = "doc/alpha";
    state.expected_operation = OZMA_OPERATION_OZMAFS_SESSION_OPEN;
    state.expected_request =
        "{\"coordination\":\"arbitrated\",\"item\":\"doc/alpha\",\"ttl_ms\":5000}";
    assert(ozma_ozmafs_session_open(client, item, sizeof(item) - 1,
                                    OZMA_COLLABORATION_ARBITRATED, 5000,
                                    &response) == OZMA_STATUS_OK);
    assert(response != NULL);
    ozma_buffer_destroy(response);
    assert(state.calls == 1 && state.releases == 1);

    static const uint8_t token_id[] = "session-1";
    static const uint8_t incarnation[] = "boot-1";
    const ozma_collaboration_token_t token = {
        token_id, sizeof(token_id) - 1, incarnation, sizeof(incarnation) - 1};
    state.expected_operation = OZMA_OPERATION_OZMAFS_SESSION_JOIN;
    state.expected_request =
        "{\"role\":\"editor\",\"token\":{\"id\":\"session-1\",\"incarnation\":\"boot-1\"}}";
    state.deny = 1;
    assert(ozma_ozmafs_session_join(client, &token, OZMA_COLLABORATION_EDITOR,
                                    &response) == OZMA_STATUS_DENIED);
    assert(response == NULL && state.calls == 2 && state.releases == 1);

    state.deny = 0;
    assert(ozma_ozmafs_session_observe(client, &token, 0, 129, &response) ==
           OZMA_STATUS_INVALID_ARGUMENT);
    assert(response == NULL && state.calls == 2);
    ozma_client_destroy(client);
    return 0;
}
