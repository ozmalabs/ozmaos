#include "ozmaos_sdk.hpp"

#include <cassert>
#include <cstdlib>
#include <cstring>
#include <string>

struct fake_state final {
    std::uint32_t expected_operation = 0;
    std::string expected_request;
    unsigned calls = 0;
    unsigned releases = 0;
};

static int32_t fake_exchange(void *user_data, std::uint32_t operation,
                             const std::uint8_t *request, std::size_t request_len,
                             std::uint8_t **response, std::size_t *response_len) {
    auto *state = static_cast<fake_state *>(user_data);
    assert(operation == state->expected_operation);
    assert(request_len == state->expected_request.size());
    assert(std::memcmp(request, state->expected_request.data(), request_len) == 0);
    ++state->calls;
    static constexpr char body[] = "{\"ok\":true}";
    *response = static_cast<std::uint8_t *>(std::malloc(sizeof(body) - 1));
    assert(*response != nullptr);
    std::memcpy(*response, body, sizeof(body) - 1);
    *response_len = sizeof(body) - 1;
    return OZMA_STATUS_OK;
}

static void fake_release(void *user_data, std::uint8_t *response, std::size_t) {
    auto *state = static_cast<fake_state *>(user_data);
    ++state->releases;
    std::free(response);
}

int main() {
    fake_state state;
    const ozma_provider_v1_t provider{
        OZMA_SDK_ABI_VERSION,
        static_cast<std::uint32_t>(sizeof(ozma_provider_v1_t)),
        &state,
        fake_exchange,
        fake_release,
    };
    ozma_status_t status = OZMA_STATUS_INTERNAL;
    ozmaos::client client(provider, status);
    assert(status == OZMA_STATUS_OK);

    state.expected_operation = OZMA_OPERATION_OZMAFS_WARM;
    state.expected_request =
        "{\"items\":[{\"item\":\"doc/a\",\"revision\":7},{\"item\":\"doc/b\"}],"
        "\"request_byte_limit\":4096,\"ttl_ms\":5000}";
    {
        auto result = client.ozmafs_residency_warm(
            {{"doc/a", true, 7}, {"doc/b", false, 0}}, 5000, 4096, status);
        assert(status == OZMA_STATUS_OK);
        assert(result.as_string() == "{\"ok\":true}");
    }
    assert(state.calls == 1 && state.releases == 1);

    state.expected_operation = OZMA_OPERATION_OZMAFS_RESIDENCY_READ;
    state.expected_request =
        "{\"item\":\"doc/a\",\"token\":{\"id\":\"lease-1\",\"incarnation\":\"epoch-1\"}}";
    {
        auto result = client.ozmafs_residency_read("lease-1", "epoch-1", "doc/a", status);
        assert(status == OZMA_STATUS_OK);
        assert(result.as_string() == "{\"ok\":true}");
    }
    assert(state.calls == 2 && state.releases == 2);

    state.expected_operation = OZMA_OPERATION_OZMAFS_RESIDENCY_RELEASE;
    state.expected_request = "{\"token\":{\"id\":\"lease-1\",\"incarnation\":\"epoch-1\"}}";
    {
        auto result = client.ozmafs_residency_release("lease-1", "epoch-1", status);
        assert(status == OZMA_STATUS_OK);
        assert(result.as_string() == "{\"ok\":true}");
    }
    assert(state.calls == 3 && state.releases == 3);

    state.expected_operation = OZMA_OPERATION_OZMAFS_RESIDENCY_RENEW;
    state.expected_request =
        "{\"token\":{\"id\":\"lease-1\",\"incarnation\":\"epoch-1\"},"
        "\"ttl_ms\":20000}";
    {
        auto result = client.ozmafs_residency_renew("lease-1", "epoch-1", 20000, status);
        assert(status == OZMA_STATUS_OK);
        assert(result.as_string() == "{\"ok\":true}");
    }
    assert(state.calls == 4 && state.releases == 4);
}
