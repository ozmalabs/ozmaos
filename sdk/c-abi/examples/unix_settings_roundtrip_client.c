/* Signed-app QEMU client for scoped settings through the C ABI Unix provider. */
#define _POSIX_C_SOURCE 200809L
#include "ozmaos_sdk.h"

#include <stdio.h>
#include <stdint.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static const uint8_t socket_path[] = "/run/ozma/broker.sock";

static int fail(int code, ozma_status_t status) {
    FILE *failure = fopen("/tmp/ozmaos-cabi-settings-failed", "w");
    if (failure != NULL) {
        fprintf(failure, "code=%d status=%d\n", code, status);
        fclose(failure);
    }
    return code;
}

static int contains(const ozma_buffer_t *buffer, const char *needle) {
    const size_t length = ozma_buffer_len(buffer);
    const uint8_t *data = ozma_buffer_data(buffer);
    if (data == NULL || length == 0 || length > 4096) return 0;
    char bounded[4097];
    memcpy(bounded, data, length);
    bounded[length] = '\0';
    return strstr(bounded, needle) != NULL;
}

static int write_all(int fd, const void *data, size_t length) {
    const uint8_t *bytes = data;
    while (length != 0) {
        ssize_t written = write(fd, bytes, length);
        if (written <= 0) return 0;
        bytes += (size_t)written;
        length -= (size_t)written;
    }
    return 1;
}

static int read_all(int fd, void *data, size_t length) {
    uint8_t *bytes = data;
    while (length != 0) {
        ssize_t received = read(fd, bytes, length);
        if (received <= 0) return 0;
        bytes += (size_t)received;
        length -= (size_t)received;
    }
    return 1;
}

static int send_put_without_reading_reply(int read_reply, char *response, size_t capacity) {
    static const char request[] =
        "{\"protocol_version\":1,\"request_id\":\"303530dfb64de20b5901fbfb3ceb65cd481dc6d2c1787bb9eae5124f5b61b1e5\","
        "\"operation\":\"settings_put\",\"payload\":{\"expected_revision\":0,\"key\":\"shared-key\",\"value\":\"cabi-private-value\"}}";
    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, socket_path, sizeof(socket_path));
    int fd = -1;
    for (unsigned int attempt = 0; attempt < 500; ++attempt) {
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0) break;
        int error = errno;
        close(fd);
        fd = -1;
        if (error != ENOENT && error != ECONNREFUSED) return -2;
        struct timespec delay = {0, 10000000};
        (void)nanosleep(&delay, NULL);
    }
    if (fd < 0) return -2;
    uint32_t length = (uint32_t)(sizeof(request) - 1);
    uint8_t prefix[4] = {
        (uint8_t)(length >> 24), (uint8_t)(length >> 16),
        (uint8_t)(length >> 8), (uint8_t)length
    };
    int ok = write_all(fd, prefix, sizeof(prefix)) && write_all(fd, request, length);
    if (ok && read_reply) {
        uint8_t reply_prefix[4];
        ok = read_all(fd, reply_prefix, sizeof(reply_prefix));
        uint32_t reply_length = 0;
        if (ok) {
            reply_length = ((uint32_t)reply_prefix[0] << 24) |
                ((uint32_t)reply_prefix[1] << 16) | ((uint32_t)reply_prefix[2] << 8) |
                reply_prefix[3];
        }
        if (ok && reply_length > 0 && reply_length < capacity) {
            ok = read_all(fd, response, reply_length);
            response[reply_length] = '\0';
        } else {
            ok = 0;
        }
    }
    close(fd);
    return ok ? 1 : -3;
}

int main(void) {
    ozma_unix_provider_t *transport = NULL;
    ozma_status_t status = ozma_unix_provider_create(
        socket_path, sizeof(socket_path) - 1, 5000, &transport);
    if (status != OZMA_STATUS_OK) return fail(10, status);

    ozma_client_t *client = NULL;
    status = ozma_client_create(ozma_unix_provider_descriptor(transport), &client);
    if (status != OZMA_STATUS_OK) {
        ozma_unix_provider_destroy(transport);
        return fail(11, status);
    }

    /* Commit once, then deliberately abandon the socket without consuming its reply. */
    int send_result = send_put_without_reading_reply(0, NULL, 0);
    if (send_result != 1) {
        fprintf(stderr, "ozmaos-cabi-settings: lost-reply put send failed\n");
        ozma_client_destroy(client);
        ozma_unix_provider_destroy(transport);
        return fail(12, OZMA_STATUS_PROVIDER_ERROR);
    }

    static const uint8_t get[] = "{\"key\":\"shared-key\"}";
    ozma_buffer_t *before_replay = NULL;
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_GET, get, sizeof(get) - 1, &before_replay);
    const int committed = status == OZMA_STATUS_OK &&
        contains(before_replay, "\"revision\":1") &&
        contains(before_replay, "\"value\":\"cabi-private-value\"");
    ozma_buffer_destroy(before_replay);
    if (!committed) {
        fprintf(stderr, "ozmaos-cabi-settings: committed state after lost reply missing status=%d\n", status);
        ozma_client_destroy(client);
        ozma_unix_provider_destroy(transport);
        return fail(12, status);
    }

    char receipt[4096];
    if (!send_put_without_reading_reply(1, receipt, sizeof(receipt)) ||
        strstr(receipt, "\"revision\":1") == NULL) {
        fprintf(stderr, "ozmaos-cabi-settings: lost-reply replay receipt failed\n");
        ozma_client_destroy(client);
        ozma_unix_provider_destroy(transport);
        return fail(13, OZMA_STATUS_PROVIDER_ERROR);
    }

    static const uint8_t put[] =
        "{\"key\":\"shared-key\",\"value\":\"cabi-private-value\",\"expected_revision\":0}";
    ozma_buffer_t *first = NULL;
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_PUT, put, sizeof(put) - 1, &first);
    if (status != OZMA_STATUS_OK || !contains(first, "\"revision\":1")) {
        fprintf(stderr, "ozmaos-cabi-settings: C ABI retry receipt failed status=%d\n", status);
        ozma_buffer_destroy(first);
        ozma_client_destroy(client);
        ozma_unix_provider_destroy(transport);
        return fail(13, status);
    }

    /* Content-derived request IDs make an exact retry replay the same receipt. */
    ozma_buffer_t *replay = NULL;
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_PUT, put, sizeof(put) - 1, &replay);
    const int exact_replay = status == OZMA_STATUS_OK &&
        ozma_buffer_len(first) == ozma_buffer_len(replay) &&
        memcmp(ozma_buffer_data(first), ozma_buffer_data(replay), ozma_buffer_len(first)) == 0;
    ozma_buffer_destroy(first);
    ozma_buffer_destroy(replay);
    if (!exact_replay) {
        fprintf(stderr, "ozmaos-cabi-settings: exact receipt retry failed status=%d\n", status);
        ozma_client_destroy(client);
        ozma_unix_provider_destroy(transport);
        return fail(13, status);
    }

    ozma_buffer_t *readback = NULL;
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_GET, get, sizeof(get) - 1, &readback);
    const int read_ok = status == OZMA_STATUS_OK &&
        contains(readback, "\"revision\":1") &&
        contains(readback, "\"value\":\"cabi-private-value\"");
    ozma_buffer_destroy(readback);
    if (!read_ok) {
        fprintf(stderr, "ozmaos-cabi-settings: readback failed status=%d\n", status);
        ozma_client_destroy(client);
        ozma_unix_provider_destroy(transport);
        return fail(14, status);
    }

    /* Namespace is bound by the signed manifest/session, never by request JSON. */
    static const uint8_t forged[] =
        "{\"key\":\"shared-key\",\"namespace\":\"forged.namespace\"}";
    ozma_buffer_t *forged_response = NULL;
    status = ozma_client_exchange_json(
        client, OZMA_OPERATION_SETTINGS_GET, forged, sizeof(forged) - 1,
        &forged_response);
    ozma_buffer_destroy(forged_response);
    ozma_client_destroy(client);
    ozma_unix_provider_destroy(transport);
    if (status != OZMA_STATUS_INVALID_ARGUMENT) {
        fprintf(stderr, "ozmaos-cabi-settings: expected namespace override rejection, received status=%d\n", status);
        return fail(15, status);
    }

    FILE *marker = fopen("/tmp/ozmaos-cabi-settings-passed", "w");
    if (marker == NULL) return fail(16, status);
    fputs("passed\n", marker);
    fclose(marker);
    puts("ozmaos-cabi-settings: scoped put/get, exact receipt replay, and namespace override denial passed");
    return 0;
}
