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
};

static int32_t fake_exchange(void *user_data, std::uint32_t operation,
                             const std::uint8_t *request, std::size_t request_len,
                             std::uint8_t **response, std::size_t *response_len) {
    auto *state = static_cast<fake_state *>(user_data);
    assert(operation == state->expected_operation);
    assert(request_len == state->expected_request.size());
    assert(std::memcmp(request, state->expected_request.data(), request_len) == 0);
    ++state->calls;
    static constexpr char body[] = "{\"entries\":[],\"next\":null,\"watermark\":0}";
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
        UINT32_C(0x00010011),
        static_cast<std::uint32_t>(sizeof(ozma_provider_v1_t)),
        &state,
        fake_exchange,
        fake_release,
    };
    ozma_status_t status = OZMA_STATUS_INTERNAL;
    ozmaos::client client(provider, status);
    assert(status == OZMA_STATUS_OK);

    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_LOOKUP;
    state.expected_request = "{\"path\":\"/docs/readme.md\"}";
    {
        auto response = client.ozmafs_entry_lookup("/docs/readme.md", status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }

    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_FEED;
    state.expected_request = "{\"cursor\":null,\"limit\":16}";
    {
        auto response = client.ozmafs_entry_feed(nullptr, 16, status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }

    const ozmaos::file_entry_cursor cursor{"alice", 7, 12};
    state.expected_request =
        "{\"cursor\":{\"after_sequence\":12,\"owner\":\"alice\",\"watermark\":7},\"limit\":4}";
    {
        auto response = client.ozmafs_entry_feed(&cursor, 4, status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }
    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_SNAPSHOT;
    state.expected_request = "{\"cursor\":null,\"limit\":16}";
    {
        auto response = client.ozmafs_entry_snapshot(nullptr, 16, status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }
    const ozmaos::file_entry_snapshot_cursor snapshot_cursor{
        "alice", 9, 14, "/docs/a.txt"};
    state.expected_request =
        "{\"cursor\":{\"after_path\":\"/docs/a.txt\",\"content_sequence\":14,\"entry_sequence\":9,\"owner\":\"alice\"},\"limit\":4}";
    {
        auto response = client.ozmafs_entry_snapshot(&snapshot_cursor, 4, status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }
    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_CREATE;
    state.expected_request =
        "{\"item\":\"readme\",\"path\":\"/docs/readme.md\",\"replace\":false}";
    {
        auto response = client.ozmafs_entry_create("readme", "/docs/readme.md", false, status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }
    state.expected_operation = OZMA_OPERATION_OZMAFS_ENTRY_MOVE;
    state.expected_request =
        "{\"from\":\"/docs/old.md\",\"replace\":true,\"to\":\"/docs/new.md\"}";
    {
        auto response = client.ozmafs_entry_move("/docs/old.md", "/docs/new.md", true, status);
        assert(status == OZMA_STATUS_OK && response.size() != 0);
    }
    assert(state.calls == 7 && state.releases == 7);
}
