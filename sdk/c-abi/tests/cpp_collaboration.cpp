#include "ozmaos_sdk.hpp"

#include <cassert>
#include <cstdlib>
#include <cstring>
#include <string>

struct fake_state final {
    std::uint32_t expected_operation = 0;
    std::string expected_request;
    std::uint32_t calls = 0;
    std::uint32_t releases = 0;
    std::int32_t status = OZMA_STATUS_OK;
};

static int32_t fake_exchange(void *user_data, std::uint32_t operation,
                             const std::uint8_t *request, std::size_t request_len,
                             std::uint8_t **response, std::size_t *response_len) {
    auto *state = static_cast<fake_state *>(user_data);
    assert(operation == state->expected_operation);
    assert(request_len == state->expected_request.size());
    assert(std::memcmp(request, state->expected_request.data(), request_len) == 0);
    ++state->calls;
    static constexpr char body[] = "{\"accepted\":true}";
    *response = static_cast<std::uint8_t *>(std::malloc(sizeof(body) - 1));
    assert(*response != nullptr);
    std::memcpy(*response, body, sizeof(body) - 1);
    *response_len = sizeof(body) - 1;
    return state->status;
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
    const ozmaos::collaboration_token token{"session-1", "boot-1"};

    state.expected_operation = OZMA_OPERATION_OZMAFS_SESSION_OPEN;
    state.expected_request =
        "{\"coordination\":\"direct\",\"item\":\"doc/alpha\",\"ttl_ms\":5000}";
    {
        auto response = client.ozmafs_session_open(
            "doc/alpha", ozmaos::collaboration_coordination::direct, 5000, status);
        assert(status == OZMA_STATUS_OK && response.as_string() == "{\"accepted\":true}");
    }

    state.expected_operation = OZMA_OPERATION_OZMAFS_SESSION_JOIN;
    state.expected_request =
        "{\"role\":\"observer\",\"token\":{\"id\":\"session-1\",\"incarnation\":\"boot-1\"}}";
    {
        auto response = client.ozmafs_session_join(
            token, ozmaos::collaboration_role::observer, status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }

    state.expected_operation = OZMA_OPERATION_OZMAFS_SESSION_PROPOSE;
    state.expected_request =
        "{\"bytes\":[0,255,10],\"token\":{\"id\":\"session-1\",\"incarnation\":\"boot-1\"}}";
    {
        const ozmaos::collaboration_bytes edit{0, 255, 10};
        auto response = client.ozmafs_session_propose(token, edit, status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }

    state.expected_operation = OZMA_OPERATION_OZMAFS_SESSION_OBSERVE;
    state.expected_request =
        "{\"after_sequence\":7,\"limit\":8,\"token\":{\"id\":\"session-1\",\"incarnation\":\"boot-1\"}}";
    {
        auto response = client.ozmafs_session_observe(token, 7, 8, status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }

    state.expected_operation = OZMA_OPERATION_OZMAFS_SESSION_OBSERVE_PAYLOADS;
    {
        auto response = client.ozmafs_session_observe_payloads(token, 7, 8, status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }

    state.expected_operation = OZMA_OPERATION_OZMAFS_SESSION_REVOKE;
    state.expected_request =
        "{\"participant\":\"peer-2\",\"token\":{\"id\":\"session-1\",\"incarnation\":\"boot-1\"}}";
    {
        auto response = client.ozmafs_session_revoke(token, "peer-2", status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }

    state.expected_operation = OZMA_OPERATION_OZMAFS_SESSION_CLOSE;
    state.expected_request =
        "{\"token\":{\"id\":\"session-1\",\"incarnation\":\"boot-1\"}}";
    {
        auto response = client.ozmafs_session_close(token, status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }

    state.expected_operation = OZMA_OPERATION_OZMAFS_SESSION_JOIN;
    state.expected_request =
        "{\"role\":\"observer\",\"token\":{\"id\":\"session-1\",\"incarnation\":\"boot-1\"}}";
    state.status = OZMA_STATUS_DENIED;
    {
        auto denied = client.ozmafs_session_join(
            token, ozmaos::collaboration_role::observer, status);
        assert(status == OZMA_STATUS_DENIED);
        assert(denied.data() == nullptr && denied.size() == 0);
    }
    assert(state.calls == 8 && state.releases == 8);
}
