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
    static constexpr char body[] = "{\"receipt\":true}";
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

    const ozmaos::log_bytes event{0, 255, 10};
    state.expected_operation = OZMA_OPERATION_OZMALOG_APPEND;
    state.expected_request = "{\"payload\":[0,255,10],\"stream\":\"app\"}";
    {
        auto receipt = client.ozmalog_append("app", event, status);
        assert(status == OZMA_STATUS_OK);
        assert(receipt.as_string() == "{\"receipt\":true}");
    }
    assert(state.calls == 1 && state.releases == 1);

    state.expected_operation = OZMA_OPERATION_OZMALOG_APPEND_SEQUENCED;
    state.expected_request =
        "{\"expected_previous_sequence\":7,\"payload\":[0,255,10],\"stream\":\"app\"}";
    {
        auto receipt = client.ozmalog_append_sequenced("app", 7, event, status);
        assert(status == OZMA_STATUS_OK);
        assert(receipt.as_string() == "{\"receipt\":true}");
    }
    assert(state.calls == 2 && state.releases == 2);

    state.expected_operation = OZMA_OPERATION_OZMALOG_HEAD;
    state.expected_request = "{\"stream\":\"app\"}";
    {
        auto head = client.ozmalog_head("app", status);
        assert(status == OZMA_STATUS_OK);
        assert(head.as_string() == "{\"receipt\":true}");
    }
    assert(state.calls == 3 && state.releases == 3);

    state.expected_operation = OZMA_OPERATION_OZMALOG_TAIL;
    state.expected_request = "{\"after_sequence\":4,\"limit\":8,\"stream\":\"app\"}";
    {
        auto page = client.ozmalog_tail("app", 4, 8, status);
        assert(status == OZMA_STATUS_OK);
        assert(page.as_string() == "{\"receipt\":true}");
    }
    assert(state.calls == 4 && state.releases == 4);

    state.expected_operation = OZMA_OPERATION_OZMALOG_EXPORT;
    state.expected_request = "{\"after_sequence\":4,\"limit\":8,\"stream\":\"app\"}";
    {
        auto exported = client.ozmalog_export("app", 4, 8, status);
        assert(status == OZMA_STATUS_OK);
        assert(exported.as_string() == "{\"receipt\":true}");
    }
    assert(state.calls == 5 && state.releases == 5);

    state.expected_operation = OZMA_OPERATION_OZMALOG_TAIL;
    state.status = OZMA_STATUS_DENIED;
    {
        auto denied = client.ozmalog_tail("app", 4, 8, status);
        assert(status == OZMA_STATUS_DENIED);
        assert(denied.data() == nullptr && denied.size() == 0);
    }
    assert(state.calls == 6 && state.releases == 6);
}
