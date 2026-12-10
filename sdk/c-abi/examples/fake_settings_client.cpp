// Minimal C++17 RAII consumer over the stable C ABI. This uses a fake provider;
// it demonstrates ownership and transport only, not host authentication.
#include "ozmaos_sdk.hpp"

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

static int32_t fake_exchange(void *, uint32_t operation, const uint8_t *request,
                             size_t request_len, uint8_t **response,
                             size_t *response_len) {
    constexpr char expected[] = "{\"key\":\"theme\"}";
    if (operation != OZMA_OPERATION_SETTINGS_GET || request_len != sizeof(expected) - 1 ||
        std::memcmp(request, expected, sizeof(expected) - 1) != 0) {
        return OZMA_STATUS_INVALID_ARGUMENT;
    }
    constexpr char reply[] = "{\"value\":\"dark\"}";
    *response = static_cast<uint8_t *>(std::malloc(sizeof(reply) - 1));
    if (*response == nullptr) return OZMA_STATUS_PROVIDER_ERROR;
    std::memcpy(*response, reply, sizeof(reply) - 1);
    *response_len = sizeof(reply) - 1;
    return OZMA_STATUS_OK;
}

static void fake_release(void *, uint8_t *response, size_t) { std::free(response); }

int main() {
    uint32_t negotiated = 0;
    if (ozma_sdk_negotiate_abi(OZMA_SDK_ABI_VERSION, &negotiated) != OZMA_STATUS_OK) return 2;
    const ozma_provider_v1_t provider{negotiated, sizeof(ozma_provider_v1_t), nullptr,
                                      fake_exchange, fake_release};
    ozma_status_t status = OZMA_STATUS_INTERNAL;
    ozmaos::client client(provider, status);
    if (status != OZMA_STATUS_OK) return status;
    const auto response = client.exchange_json(OZMA_OPERATION_SETTINGS_GET,
                                                "{\"key\":\"theme\"}", status);
    if (status != OZMA_STATUS_OK) return status;
    std::cout << response.as_string() << '\n';
    return 0;
}
