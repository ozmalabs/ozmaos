#include "ozmaos_sdk.h"
#include "ozmaos_wire_vectors_v1.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

struct fake_provider {
    int deny;
    int error_with_response;
    int empty_response;
    int duplicate_response;
    unsigned calls;
    unsigned releases;
    uint32_t expected_operation;
    const char *expected_payload;
};

static int32_t fake_exchange(
    void *user_data,
    uint32_t operation,
    const uint8_t *request_json,
    size_t request_len,
    uint8_t **response_json,
    size_t *response_len) {
    struct fake_provider *provider = (struct fake_provider *)user_data;
    provider->calls++;
    uint32_t expected_operation = provider->expected_operation ? provider->expected_operation : OZMA_VECTOR_OPERATION_CODE;
    const char *expected_payload = provider->expected_payload ? provider->expected_payload : OZMA_VECTOR_PAYLOAD_JSON;
    assert(operation == expected_operation);
    assert(request_len == strlen(expected_payload));
    assert(memcmp(request_json, expected_payload, request_len) == 0);
    *response_json = NULL;
    *response_len = 0;
    if (provider->deny) {
        return OZMA_STATUS_DENIED;
    }
    if (provider->error_with_response) {
        static const uint8_t error_body[] = "{\"error\":\"unavailable\"}";
        uint8_t *copy = (uint8_t *)malloc(sizeof(error_body) - 1);
        assert(copy != NULL);
        memcpy(copy, error_body, sizeof(error_body) - 1);
        *response_json = copy;
        *response_len = sizeof(error_body) - 1;
        return OZMA_STATUS_UNAVAILABLE;
    }
    if (provider->empty_response) {
        *response_json = (uint8_t *)malloc(1);
        assert(*response_json != NULL);
        *response_len = 0;
        return OZMA_STATUS_OK;
    }
    if (provider->duplicate_response) {
        static const uint8_t duplicate[] = "{\"outer\":{\"x\":1,\"x\":2}}";
        uint8_t *copy = (uint8_t *)malloc(sizeof(duplicate) - 1);
        assert(copy != NULL);
        memcpy(copy, duplicate, sizeof(duplicate) - 1);
        *response_json = copy;
        *response_len = sizeof(duplicate) - 1;
        return OZMA_STATUS_OK;
    }
    static const uint8_t response[] = "{\"value\":\"dark\"}";
    uint8_t *copy = (uint8_t *)malloc(sizeof(response) - 1);
    assert(copy != NULL);
    memcpy(copy, response, sizeof(response) - 1);
    *response_json = copy;
    *response_len = sizeof(response) - 1;
    return OZMA_STATUS_OK;
}

static void fake_release(void *user_data, uint8_t *response_json, size_t response_len) {
    struct fake_provider *provider = (struct fake_provider *)user_data;
    (void)response_len;
    provider->releases++;
    free(response_json);
}

int main(void) {
    assert(OZMA_OPERATION_OZMAFS_GET == 7);
    assert(OZMA_OPERATION_OZMAFS_PUT == 8);
    assert(OZMA_OPERATION_OZMAFS_OPEN == 9);
    assert(OZMA_OPERATION_OZMAFS_READ == 10);
    assert(OZMA_OPERATION_OZMAFS_RENEW == 11);
    assert(OZMA_OPERATION_OZMAFS_RELEASE == 12);
    assert(OZMA_OPERATION_OZMAFS_SNAPSHOT == 13);
    assert(OZMA_OPERATION_OZMAFS_COMMITTED_FEED == 14);
    assert(OZMA_OPERATION_OZMAFS_INDEX_QUERY == 15);
    assert(OZMA_OPERATION_OZMAFS_OBSERVE == 16);
    assert(OZMA_OPERATION_OZMAFS_WARM == 17);
    assert(OZMA_OPERATION_OZMAFS_RESIDENCY_READ == 18);
    assert(OZMA_OPERATION_OZMAFS_RESIDENCY_RELEASE == 19);
    assert(OZMA_OPERATION_OZMAFS_RESIDENCY_RENEW == 32);
    assert(OZMA_OPERATION_OZMAFS_RESIDENCY_RENEW ==
           OZMA_VECTOR_OPERATION_OZMAFS_RESIDENCY_RENEW);
    assert(OZMA_OPERATION_OZMAFS_HTTP_OPEN ==
           OZMA_VECTOR_OPERATION_OZMAFS_HTTP_OPEN);
    assert(OZMA_OPERATION_OZMAFS_HTTP_SEARCH ==
           OZMA_VECTOR_OPERATION_OZMAFS_HTTP_SEARCH);
    assert(OZMA_OPERATION_OZMAFS_ENTRY_LOOKUP == 35);
    assert(OZMA_OPERATION_OZMAFS_ENTRY_LOOKUP ==
           OZMA_VECTOR_OPERATION_OZMAFS_ENTRY_LOOKUP);
    assert(OZMA_OPERATION_OZMAFS_ENTRY_FEED == 36);
    assert(OZMA_OPERATION_OZMAFS_ENTRY_FEED ==
           OZMA_VECTOR_OPERATION_OZMAFS_ENTRY_FEED);
    assert(OZMA_OPERATION_OZMALOG_APPEND == 20);
    assert(OZMA_OPERATION_OZMALOG_TAIL == 21);
    assert(OZMA_OPERATION_OZMALOG_EXPORT == 22);
    assert(OZMA_OPERATION_OZMALOG_APPEND_SEQUENCED == 44);
    assert(OZMA_OPERATION_OZMALOG_APPEND_SEQUENCED ==
           OZMA_VECTOR_OPERATION_OZMALOG_APPEND_SEQUENCED);
    assert(OZMA_OPERATION_OZMALOG_HEAD == 45);
    assert(OZMA_OPERATION_OZMALOG_HEAD == OZMA_VECTOR_OPERATION_OZMALOG_HEAD);
    assert(OZMA_OPERATION_OZMAFS_ENTRY_CREATE == 46);
    assert(OZMA_OPERATION_OZMAFS_ENTRY_CREATE ==
           OZMA_VECTOR_OPERATION_OZMAFS_ENTRY_CREATE);
    assert(OZMA_OPERATION_OZMAFS_ENTRY_MOVE == 47);
    assert(OZMA_OPERATION_OZMAFS_ENTRY_MOVE == OZMA_VECTOR_OPERATION_OZMAFS_ENTRY_MOVE);
    assert(OZMA_OPERATION_OZMAFS_SESSION_OPEN == 23);
    assert(OZMA_OPERATION_OZMAFS_SESSION_JOIN == 24);
    assert(OZMA_OPERATION_OZMAFS_SESSION_PROPOSE == 25);
    assert(OZMA_OPERATION_OZMAFS_SESSION_OBSERVE == 26);
    assert(OZMA_OPERATION_OZMAFS_SESSION_REVOKE == 27);
    assert(OZMA_OPERATION_OZMAFS_SESSION_CLOSE == 28);
    assert(OZMA_OPERATION_OZMAFS_SESSION_OBSERVE_PAYLOADS == 29);
    assert(OZMA_OPERATION_STATUS_READ == 30);
    assert(OZMA_OPERATION_STATUS_READ == OZMA_VECTOR_OPERATION_STATUS_READ);
    assert(OZMA_OPERATION_MAPPING_BOOTSTRAP == OZMA_VECTOR_OPERATION_MAPPING_BOOTSTRAP);
    assert(OZMA_OPERATION_SETTINGS_GET == OZMA_VECTOR_OPERATION_CODE);
    assert(strcmp(OZMA_VECTOR_OPERATION_NAME, "settings_get") == 0);
    assert(strcmp(OZMA_VECTOR_REQUEST_JSON,
                  "{\"protocol_version\":1,\"request_id\":\""
                  "9ba5a08dba9c9e39e881b717b2152dc68ff4c12f6b059ae09ef388f9beb6e755"
                  "\",\"operation\":\"settings_get\",\"payload\":{\"key\":\"theme\"}}") == 0);
    assert(strcmp(OZMA_VECTOR_SUCCESS_RESPONSE_JSON,
                  "{\"protocol_version\":1,\"request_id\":\""
                  "9ba5a08dba9c9e39e881b717b2152dc68ff4c12f6b059ae09ef388f9beb6e755"
                  "\",\"result\":{\"Ok\":{\"value\":\"dark\"}}}") == 0);
    assert(strcmp(OZMA_VECTOR_DENIED_RESPONSE_JSON,
                  "{\"protocol_version\":1,\"request_id\":\""
                  "9ba5a08dba9c9e39e881b717b2152dc68ff4c12f6b059ae09ef388f9beb6e755"
                  "\",\"result\":{\"Err\":\"denied\"}}") == 0);
    assert(strcmp(OZMA_VECTOR_STATUS_PROFILE, "org.ozma.indicators/1") == 0);
    assert(OZMA_VECTOR_STATUS_GENERATION == 4);
    assert(OZMA_VECTOR_STATUS_SEQUENCE == 9);
    assert(OZMA_VECTOR_STATUS_CAPTURED_AT_MS == 900);
    assert(OZMA_VECTOR_STATUS_FLAGS_V1 == UINT8_C(0x05));
    assert((OZMA_VECTOR_STATUS_FLAGS_V1 & UINT8_C(0x01)) != 0);
    assert((OZMA_VECTOR_STATUS_FLAGS_V1 & UINT8_C(0x02)) == 0);
    assert((OZMA_VECTOR_STATUS_FLAGS_V1 & UINT8_C(0x04)) != 0);
    assert((OZMA_VECTOR_STATUS_INVALID_RESERVED & UINT8_C(0xf8)) != 0);
    assert(ozma_sdk_abi_version() == OZMA_VECTOR_ABI_CURRENT);
    assert(OZMA_SDK_ABI_VERSION == OZMA_VECTOR_ABI_CURRENT);
    uint32_t negotiated_version = 0;
    assert(ozma_sdk_negotiate_abi(OZMA_VECTOR_ABI_CURRENT,
                                  &negotiated_version) == OZMA_STATUS_OK);
    assert(negotiated_version == OZMA_VECTOR_ABI_CURRENT);
    assert(ozma_sdk_negotiate_abi(OZMA_VECTOR_ABI_OLDEST_SUPPORTED,
                                  &negotiated_version) == OZMA_STATUS_OK);
    assert(negotiated_version == OZMA_VECTOR_ABI_CURRENT);
    assert(ozma_sdk_negotiate_abi(OZMA_VECTOR_ABI_PREVIOUS_MINOR,
                                  &negotiated_version) == OZMA_STATUS_OK);
    assert(negotiated_version == OZMA_VECTOR_ABI_CURRENT);
    assert(ozma_sdk_negotiate_abi(OZMA_VECTOR_ABI_NEWER_MINOR,
                                  &negotiated_version) == OZMA_STATUS_ABI_MISMATCH);
    assert(negotiated_version == 0);
    assert(ozma_sdk_negotiate_abi(OZMA_VECTOR_ABI_NEWER_MAJOR,
                                  &negotiated_version) == OZMA_STATUS_ABI_MISMATCH);
    assert(negotiated_version == 0);
    assert(ozma_sdk_negotiate_abi(OZMA_SDK_ABI_VERSION, NULL) ==
           OZMA_STATUS_INVALID_ARGUMENT);

    struct fake_provider fake = {0};
    const ozma_provider_v1_t provider = {
        OZMA_SDK_ABI_VERSION,
        (uint32_t)sizeof(ozma_provider_v1_t),
        &fake,
        fake_exchange,
        fake_release};
    ozma_client_t *client = NULL;
    assert(ozma_client_create(&provider, &client) == OZMA_STATUS_OK);
    assert(client != NULL);

    static const uint8_t request[] = "{\"key\":\"theme\"}";
    ozma_buffer_t *response = NULL;
    assert(ozma_client_exchange_json(
               client,
               OZMA_OPERATION_SETTINGS_GET,
               request,
               sizeof(request) - 1,
               &response) == OZMA_STATUS_OK);
    static const char expected[] = "{\"value\":\"dark\"}";
    assert(ozma_buffer_len(response) == sizeof(expected) - 1);
    assert(memcmp(ozma_buffer_data(response), expected, sizeof(expected) - 1) == 0);
    ozma_buffer_destroy(response);
    assert(fake.calls == 1);
    assert(fake.releases == 1);

    fake.expected_operation = OZMA_OPERATION_OZMAFS_WARM;
    fake.expected_payload = "{\"items\":[{\"item\":\"doc/a\",\"revision\":7},{\"item\":\"doc/b\"}],\"request_byte_limit\":4096,\"ttl_ms\":5000}";
    static const uint8_t item_a[] = "doc/a";
    static const uint8_t item_b[] = "doc/b";
    const ozma_residency_warm_item_t warm_items[] = {
        {item_a, sizeof(item_a) - 1, 1, 7},
        {item_b, sizeof(item_b) - 1, 0, 0}};
    assert(ozma_ozmafs_residency_warm(client, warm_items, 2, 5000, 4096,
                                      &response) == OZMA_STATUS_OK);
    ozma_buffer_destroy(response);
    assert(fake.calls == 2 && fake.releases == 2);

    fake.expected_operation = OZMA_OPERATION_OZMAFS_RESIDENCY_READ;
    fake.expected_payload = "{\"item\":\"doc/a\",\"token\":{\"id\":\"lease-1\",\"incarnation\":\"epoch-1\"}}";
    static const uint8_t token_id[] = "lease-1";
    static const uint8_t incarnation[] = "epoch-1";
    assert(ozma_ozmafs_residency_read(client, token_id, sizeof(token_id) - 1,
                                      incarnation, sizeof(incarnation) - 1,
                                      item_a, sizeof(item_a) - 1,
                                      &response) == OZMA_STATUS_OK);
    ozma_buffer_destroy(response);
    assert(fake.calls == 3 && fake.releases == 3);

    fake.expected_operation = OZMA_OPERATION_OZMAFS_RESIDENCY_RELEASE;
    fake.expected_payload = "{\"token\":{\"id\":\"lease-1\",\"incarnation\":\"epoch-1\"}}";
    assert(ozma_ozmafs_residency_release(client, token_id, sizeof(token_id) - 1,
                                         incarnation, sizeof(incarnation) - 1,
                                         &response) == OZMA_STATUS_OK);
    ozma_buffer_destroy(response);
    assert(fake.calls == 4 && fake.releases == 4);

    static const uint8_t log_stream[] = "app";
    static const uint8_t log_payload[] = {0, 255, 10};
    fake.expected_operation = OZMA_OPERATION_OZMALOG_APPEND;
    fake.expected_payload = "{\"payload\":[0,255,10],\"stream\":\"app\"}";
    assert(ozma_ozmalog_append(client, log_stream, sizeof(log_stream) - 1,
                              log_payload, sizeof(log_payload), &response) ==
           OZMA_STATUS_OK);
    ozma_buffer_destroy(response);
    assert(fake.calls == 5 && fake.releases == 5);

    fake.expected_operation = OZMA_OPERATION_OZMALOG_TAIL;
    fake.expected_payload = "{\"after_sequence\":4,\"limit\":8,\"stream\":\"app\"}";
    assert(ozma_ozmalog_tail(client, log_stream, sizeof(log_stream) - 1, 4, 8,
                            &response) == OZMA_STATUS_OK);
    ozma_buffer_destroy(response);
    assert(fake.calls == 6 && fake.releases == 6);

    fake.expected_operation = OZMA_OPERATION_OZMALOG_EXPORT;
    assert(ozma_ozmalog_export(client, log_stream, sizeof(log_stream) - 1, 4, 8,
                              &response) == OZMA_STATUS_OK);
    ozma_buffer_destroy(response);
    assert(fake.calls == 7 && fake.releases == 7);

    fake.expected_operation = OZMA_OPERATION_OZMALOG_APPEND_SEQUENCED;
    fake.expected_payload = "{\"expected_previous_sequence\":7,\"payload\":[0,255,10],\"stream\":\"app\"}";
    assert(ozma_ozmalog_append_sequenced(
               client, log_stream, sizeof(log_stream) - 1, 7,
               log_payload, sizeof(log_payload), &response) == OZMA_STATUS_OK);
    ozma_buffer_destroy(response);
    assert(fake.calls == 8 && fake.releases == 8);

    fake.expected_operation = OZMA_OPERATION_OZMALOG_HEAD;
    fake.expected_payload = "{\"stream\":\"app\"}";
    assert(ozma_ozmalog_head(client, log_stream, sizeof(log_stream) - 1,
                             &response) == OZMA_STATUS_OK);
    ozma_buffer_destroy(response);
    assert(fake.calls == 9 && fake.releases == 9);

    static const uint8_t invalid_stream[] = "bad stream";
    assert(ozma_ozmalog_tail(client, invalid_stream, sizeof(invalid_stream) - 1,
                            0, 1, &response) == OZMA_STATUS_INVALID_ARGUMENT);
    assert(response == NULL && fake.calls == 9);
    assert(ozma_ozmalog_export(client, log_stream, sizeof(log_stream) - 1, 0,
                              0, &response) == OZMA_STATUS_INVALID_ARGUMENT);
    assert(response == NULL && fake.calls == 9);
    assert(ozma_ozmalog_append(client, log_stream, sizeof(log_stream) - 1,
                              log_payload, OZMA_LOG_MAX_RECORD_BYTES + 1,
                              &response) == OZMA_STATUS_RESOURCE_EXHAUSTED);
    assert(response == NULL && fake.calls == 9);

    fake.expected_operation = 0;
    fake.expected_payload = NULL;

    fake.error_with_response = 1;
    assert(ozma_client_exchange_json(
               client,
               OZMA_OPERATION_SETTINGS_GET,
               request,
               sizeof(request) - 1,
               &response) == OZMA_STATUS_UNAVAILABLE);
    assert(response == NULL);
    assert(fake.calls == 10);
    assert(fake.releases == 10);

    fake.error_with_response = 0;
    fake.deny = 1;
    assert(ozma_client_exchange_json(
               client,
               OZMA_OPERATION_SETTINGS_GET,
               request,
               sizeof(request) - 1,
               &response) == OZMA_STATUS_DENIED);
    assert(response == NULL);
    assert(fake.calls == 11);

    fake.deny = 0;
    fake.empty_response = 1;
    assert(ozma_client_exchange_json(
               client,
               OZMA_OPERATION_SETTINGS_GET,
               request,
               sizeof(request) - 1,
               &response) == OZMA_STATUS_PROVIDER_ERROR);
    assert(response == NULL);
    assert(fake.releases == 11);

    assert(ozma_client_exchange_json(client, UINT32_C(999), request,
                                     sizeof(request) - 1, &response) ==
           OZMA_STATUS_UNSUPPORTED_OPERATION);
    static const uint8_t invalid_json[] = "{";
    assert(ozma_client_exchange_json(client, OZMA_OPERATION_SETTINGS_GET,
                                     invalid_json, sizeof(invalid_json) - 1,
                                     &response) == OZMA_STATUS_INVALID_JSON);
    static const uint8_t duplicate_request[] = "{\"outer\":{\"x\":1,\"x\":2}}";
    assert(ozma_client_exchange_json(client, OZMA_OPERATION_SETTINGS_GET,
                                     duplicate_request,
                                     sizeof(duplicate_request) - 1,
                                     &response) == OZMA_STATUS_INVALID_JSON);

    fake.empty_response = 0;
    fake.duplicate_response = 1;
    assert(ozma_client_exchange_json(client, OZMA_OPERATION_SETTINGS_GET,
                                     request, sizeof(request) - 1,
                                     &response) == OZMA_STATUS_INVALID_JSON);
    assert(response == NULL);
    assert(fake.releases == 12);

    ozma_client_destroy(client);
    return 0;
}
