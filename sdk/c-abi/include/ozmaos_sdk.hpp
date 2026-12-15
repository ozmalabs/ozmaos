#ifndef OZMAOS_SDK_HPP
#define OZMAOS_SDK_HPP

#include "ozmaos_sdk.h"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace ozmaos {

struct residency_item final {
    std::string item;
    bool has_revision = false;
    std::uint64_t revision = 0;
};

using log_bytes = std::vector<std::uint8_t>;
using collaboration_bytes = std::vector<std::uint8_t>;

enum class collaboration_coordination : std::uint32_t { direct = 0, arbitrated = 1 };
enum class collaboration_role : std::uint32_t { editor = 0, observer = 1 };

struct collaboration_token final {
    std::string id;
    std::string incarnation;
};

struct file_entry_cursor final {
    std::string owner;
    std::uint64_t watermark = 0;
    std::uint64_t after_sequence = 0;
};

struct file_entry_snapshot_cursor final {
    std::string owner;
    std::uint64_t entry_sequence = 0;
    std::uint64_t content_sequence = 0;
    std::string after_path;
};

class response final {
public:
    response() = default;
    explicit response(ozma_buffer_t *buffer) noexcept : buffer_(buffer) {}
    ~response() { ozma_buffer_destroy(buffer_); }

    response(const response &) = delete;
    response &operator=(const response &) = delete;
    response(response &&other) noexcept : buffer_(std::exchange(other.buffer_, nullptr)) {}
    response &operator=(response &&other) noexcept {
        if (this != &other) {
            ozma_buffer_destroy(buffer_);
            buffer_ = std::exchange(other.buffer_, nullptr);
        }
        return *this;
    }

    const std::uint8_t *data() const noexcept { return ozma_buffer_data(buffer_); }
    std::size_t size() const noexcept { return ozma_buffer_len(buffer_); }
    std::string as_string() const {
        const auto *bytes = data();
        return bytes == nullptr ? std::string{} : std::string(reinterpret_cast<const char *>(bytes), size());
    }

private:
    ozma_buffer_t *buffer_ = nullptr;
};

class client final {
public:
    explicit client(const ozma_provider_v1_t &provider, ozma_status_t &status) noexcept {
        status = ozma_client_create(&provider, &client_);
    }
    ~client() { ozma_client_destroy(client_); }

    client(const client &) = delete;
    client &operator=(const client &) = delete;
    client(client &&other) noexcept : client_(std::exchange(other.client_, nullptr)) {}
    client &operator=(client &&other) noexcept {
        if (this != &other) {
            ozma_client_destroy(client_);
            client_ = std::exchange(other.client_, nullptr);
        }
        return *this;
    }

    response exchange_json(std::uint32_t operation, const std::string &request,
                           ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_client_exchange_json(client_, operation,
            reinterpret_cast<const std::uint8_t *>(request.data()), request.size(), &buffer);
        return response(buffer);
    }

    response ozmafs_residency_warm(const std::vector<residency_item> &items,
                                   std::uint64_t ttl_ms,
                                   std::uint64_t request_byte_limit,
                                   ozma_status_t &status) const {
        std::vector<ozma_residency_warm_item_t> encoded;
        encoded.reserve(items.size());
        for (const auto &item : items) {
            encoded.push_back({
                reinterpret_cast<const std::uint8_t *>(item.item.data()),
                item.item.size(),
                item.has_revision ? 1U : 0U,
                item.revision,
            });
        }
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_residency_warm(
            client_, encoded.data(), encoded.size(), ttl_ms, request_byte_limit, &buffer);
        return response(buffer);
    }

    response ozmafs_residency_read(const std::string &token_id,
                                   const std::string &incarnation,
                                   const std::string &item,
                                   ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_residency_read(
            client_,
            reinterpret_cast<const std::uint8_t *>(token_id.data()), token_id.size(),
            reinterpret_cast<const std::uint8_t *>(incarnation.data()), incarnation.size(),
            reinterpret_cast<const std::uint8_t *>(item.data()), item.size(), &buffer);
        return response(buffer);
    }

    response ozmafs_residency_release(const std::string &token_id,
                                      const std::string &incarnation,
                                      ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_residency_release(
            client_,
            reinterpret_cast<const std::uint8_t *>(token_id.data()), token_id.size(),
            reinterpret_cast<const std::uint8_t *>(incarnation.data()), incarnation.size(),
            &buffer);
        return response(buffer);
    }

    response ozmafs_residency_renew(const std::string &token_id,
                                    const std::string &incarnation,
                                    std::uint64_t ttl_ms,
                                    ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_residency_renew(
            client_,
            reinterpret_cast<const std::uint8_t *>(token_id.data()), token_id.size(),
            reinterpret_cast<const std::uint8_t *>(incarnation.data()), incarnation.size(),
            ttl_ms, &buffer);
        return response(buffer);
    }

    response ozmalog_append(const std::string &stream, const log_bytes &payload,
                            ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmalog_append(
            client_, reinterpret_cast<const std::uint8_t *>(stream.data()), stream.size(),
            payload.data(), payload.size(), &buffer);
        return response(buffer);
    }

    response ozmalog_append_sequenced(const std::string &stream,
                                      std::uint64_t expected_previous_sequence,
                                      const log_bytes &payload,
                                      ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmalog_append_sequenced(
            client_, reinterpret_cast<const std::uint8_t *>(stream.data()), stream.size(),
            expected_previous_sequence, payload.data(), payload.size(), &buffer);
        return response(buffer);
    }

    response ozmalog_head(const std::string &stream,
                          ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmalog_head(
            client_, reinterpret_cast<const std::uint8_t *>(stream.data()), stream.size(),
            &buffer);
        return response(buffer);
    }

    response ozmalog_tail(const std::string &stream, std::uint64_t after_sequence,
                          std::uint32_t limit, ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmalog_tail(
            client_, reinterpret_cast<const std::uint8_t *>(stream.data()), stream.size(),
            after_sequence, limit, &buffer);
        return response(buffer);
    }

    response ozmalog_export(const std::string &stream, std::uint64_t after_sequence,
                            std::uint32_t limit, ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmalog_export(
            client_, reinterpret_cast<const std::uint8_t *>(stream.data()), stream.size(),
            after_sequence, limit, &buffer);
        return response(buffer);
    }

    response ozmafs_session_open(const std::string &item,
                                 collaboration_coordination coordination,
                                 std::uint64_t ttl_ms,
                                 ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_session_open(
            client_, reinterpret_cast<const std::uint8_t *>(item.data()), item.size(),
            static_cast<std::uint32_t>(coordination), ttl_ms, &buffer);
        return response(buffer);
    }

    response ozmafs_session_join(const collaboration_token &token,
                                 collaboration_role role,
                                 ozma_status_t &status) const noexcept {
        ozma_collaboration_token_t encoded{
            reinterpret_cast<const std::uint8_t *>(token.id.data()), token.id.size(),
            reinterpret_cast<const std::uint8_t *>(token.incarnation.data()),
            token.incarnation.size(),
        };
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_session_join(
            client_, &encoded, static_cast<std::uint32_t>(role), &buffer);
        return response(buffer);
    }

    response ozmafs_session_propose(const collaboration_token &token,
                                    const collaboration_bytes &bytes,
                                    ozma_status_t &status) const noexcept {
        ozma_collaboration_token_t encoded{
            reinterpret_cast<const std::uint8_t *>(token.id.data()), token.id.size(),
            reinterpret_cast<const std::uint8_t *>(token.incarnation.data()),
            token.incarnation.size(),
        };
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_session_propose(
            client_, &encoded, bytes.data(), bytes.size(), &buffer);
        return response(buffer);
    }

    response ozmafs_session_observe(const collaboration_token &token,
                                    std::uint64_t after_sequence,
                                    std::uint32_t limit,
                                    ozma_status_t &status) const noexcept {
        ozma_collaboration_token_t encoded{
            reinterpret_cast<const std::uint8_t *>(token.id.data()), token.id.size(),
            reinterpret_cast<const std::uint8_t *>(token.incarnation.data()),
            token.incarnation.size(),
        };
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_session_observe(
            client_, &encoded, after_sequence, limit, &buffer);
        return response(buffer);
    }

    response ozmafs_session_revoke(const collaboration_token &token,
                                   const std::string &participant,
                                   ozma_status_t &status) const noexcept {
        ozma_collaboration_token_t encoded{
            reinterpret_cast<const std::uint8_t *>(token.id.data()), token.id.size(),
            reinterpret_cast<const std::uint8_t *>(token.incarnation.data()),
            token.incarnation.size(),
        };
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_session_revoke(
            client_, &encoded,
            reinterpret_cast<const std::uint8_t *>(participant.data()), participant.size(),
            &buffer);
        return response(buffer);
    }

    response ozmafs_session_close(const collaboration_token &token,
                                  ozma_status_t &status) const noexcept {
        ozma_collaboration_token_t encoded{
            reinterpret_cast<const std::uint8_t *>(token.id.data()), token.id.size(),
            reinterpret_cast<const std::uint8_t *>(token.incarnation.data()),
            token.incarnation.size(),
        };
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_session_close(client_, &encoded, &buffer);
        return response(buffer);
    }

    response ozmafs_session_observe_payloads(const collaboration_token &token,
                                             std::uint64_t after_sequence,
                                             std::uint32_t limit,
                                             ozma_status_t &status) const noexcept {
        ozma_collaboration_token_t encoded{
            reinterpret_cast<const std::uint8_t *>(token.id.data()), token.id.size(),
            reinterpret_cast<const std::uint8_t *>(token.incarnation.data()),
            token.incarnation.size(),
        };
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_session_observe_payloads(
            client_, &encoded, after_sequence, limit, &buffer);
        return response(buffer);
    }

    response ozmafs_entry_lookup(const std::string &path,
                                 ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_entry_lookup(
            client_, reinterpret_cast<const std::uint8_t *>(path.data()), path.size(),
            &buffer);
        return response(buffer);
    }

    response ozmafs_entry_feed(const file_entry_cursor *cursor, std::uint32_t limit,
                               ozma_status_t &status) const noexcept {
        ozma_file_entry_cursor_t encoded{};
        const ozma_file_entry_cursor_t *encoded_ptr = nullptr;
        if (cursor != nullptr) {
            encoded.owner = reinterpret_cast<const std::uint8_t *>(cursor->owner.data());
            encoded.owner_len = cursor->owner.size();
            encoded.watermark = cursor->watermark;
            encoded.after_sequence = cursor->after_sequence;
            encoded_ptr = &encoded;
        }
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_entry_feed(client_, encoded_ptr, limit, &buffer);
        return response(buffer);
    }

    response ozmafs_entry_snapshot(const file_entry_snapshot_cursor *cursor,
                                   std::uint32_t limit,
                                   ozma_status_t &status) const noexcept {
        ozma_file_entry_snapshot_cursor_t encoded{};
        const ozma_file_entry_snapshot_cursor_t *encoded_ptr = nullptr;
        if (cursor != nullptr) {
            encoded.owner = reinterpret_cast<const std::uint8_t *>(cursor->owner.data());
            encoded.owner_len = cursor->owner.size();
            encoded.entry_sequence = cursor->entry_sequence;
            encoded.content_sequence = cursor->content_sequence;
            encoded.after_path = reinterpret_cast<const std::uint8_t *>(cursor->after_path.data());
            encoded.after_path_len = cursor->after_path.size();
            encoded_ptr = &encoded;
        }
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_entry_snapshot(client_, encoded_ptr, limit, &buffer);
        return response(buffer);
    }

    // Exact retries of these mutation calls use the same operation/payload
    // digest and therefore the same broker request ID. Change a payload field
    // to express a distinct mutation. The server must separately implement
    // operations 46 and 47.
    response ozmafs_entry_create(const std::string &item, const std::string &path,
                                 bool replace, ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_entry_create(
            client_, reinterpret_cast<const std::uint8_t *>(item.data()), item.size(),
            reinterpret_cast<const std::uint8_t *>(path.data()), path.size(),
            replace ? 1U : 0U, &buffer);
        return response(buffer);
    }

    response ozmafs_entry_move(const std::string &from, const std::string &to,
                               bool replace, ozma_status_t &status) const noexcept {
        ozma_buffer_t *buffer = nullptr;
        status = ozma_ozmafs_entry_move(
            client_, reinterpret_cast<const std::uint8_t *>(from.data()), from.size(),
            reinterpret_cast<const std::uint8_t *>(to.data()), to.size(),
            replace ? 1U : 0U, &buffer);
        return response(buffer);
    }

private:
    ozma_client_t *client_ = nullptr;
};

} // namespace ozmaos

#endif // OZMAOS_SDK_HPP
