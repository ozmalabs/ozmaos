/* Named Pipe protocol fixture; it does not authenticate a Windows process. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FRAME_MAX (64u * 1024u)

static int read_exact(HANDLE pipe, unsigned char *buffer, DWORD length) {
    DWORD offset = 0;
    while (offset < length) {
        DWORD received = 0;
        if (!ReadFile(pipe, buffer + offset, length - offset, &received, NULL) ||
            received == 0) {
            return 0;
        }
        offset += received;
    }
    return 1;
}

static int write_all(HANDLE pipe, const unsigned char *buffer, DWORD length) {
    DWORD offset = 0;
    while (offset < length) {
        DWORD written = 0;
        if (!WriteFile(pipe, buffer + offset, length - offset, &written, NULL) ||
            written == 0) {
            return 0;
        }
        offset += written;
    }
    return 1;
}

static int serve_one(const wchar_t *pipe_name, const char *operation,
                     const char *payload, const char *result) {
    HANDLE pipe = CreateNamedPipeW(
        pipe_name, PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        PIPE_UNLIMITED_INSTANCES, FRAME_MAX, FRAME_MAX, 0, NULL);
    if (pipe == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "CreateNamedPipeW failed: %lu\n", GetLastError());
        return 1;
    }
    puts("ready");
    fflush(stdout);

    BOOL connected = ConnectNamedPipe(pipe, NULL);
    if (!connected && GetLastError() != ERROR_PIPE_CONNECTED) {
        fprintf(stderr, "ConnectNamedPipe failed: %lu\n", GetLastError());
        CloseHandle(pipe);
        return 1;
    }

    unsigned char prefix[4];
    if (!read_exact(pipe, prefix, sizeof(prefix))) {
        fprintf(stderr, "short request prefix\n");
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return 1;
    }
    DWORD body_len = ((DWORD)prefix[0] << 24) | ((DWORD)prefix[1] << 16) |
                     ((DWORD)prefix[2] << 8) | (DWORD)prefix[3];
    if (body_len == 0 || body_len > FRAME_MAX) {
        fprintf(stderr, "request frame out of bounds\n");
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return 1;
    }
    char *body = (char *)calloc((size_t)body_len + 1u, 1u);
    if (body == NULL || !read_exact(pipe, (unsigned char *)body, body_len)) {
        fprintf(stderr, "short request body\n");
        free(body);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return 1;
    }
    if (strstr(body, operation) == NULL || strstr(body, payload) == NULL) {
        fprintf(stderr, "unexpected request: %s\n", body);
        free(body);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return 1;
    }
    const char *id_key = "\"request_id\":\"";
    char *id_start = strstr(body, id_key);
    if (id_start == NULL) {
        fprintf(stderr, "missing request id\n");
        free(body);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return 1;
    }
    id_start += strlen(id_key);
    char *id_end = strchr(id_start, '"');
    if (id_end == NULL || (size_t)(id_end - id_start) != 64u) {
        fprintf(stderr, "invalid request id\n");
        free(body);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return 1;
    }
    char request_id[65];
    memcpy(request_id, id_start, 64u);
    request_id[64] = '\0';

    char response[FRAME_MAX];
    int response_len = snprintf(
        response, sizeof(response),
        "{\"protocol_version\":1,\"request_id\":\"%s\",\"result\":{\"Ok\":%s}}",
        request_id, result);
    free(body);
    if (response_len <= 0 || (size_t)response_len >= sizeof(response)) {
        fprintf(stderr, "response frame overflow\n");
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return 1;
    }
    DWORD wire_len = (DWORD)response_len;
    unsigned char response_prefix[4] = {
        (unsigned char)(wire_len >> 24), (unsigned char)(wire_len >> 16),
        (unsigned char)(wire_len >> 8), (unsigned char)wire_len};
    int failed = !write_all(pipe, response_prefix, sizeof(response_prefix)) ||
                 !write_all(pipe, (const unsigned char *)response, wire_len);
    if (!failed && !FlushFileBuffers(pipe)) {
        fprintf(stderr, "FlushFileBuffers failed: %lu\n", GetLastError());
        failed = 1;
    }
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    return failed;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s \\\\.\\pipe\\name\n", argv[0]);
        return 2;
    }
    int path_len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, argv[1], -1,
                                       NULL, 0);
    if (path_len <= 0) {
        fprintf(stderr, "pipe name is not valid UTF-8: %lu\n", GetLastError());
        return 2;
    }
    wchar_t *pipe_name = (wchar_t *)calloc((size_t)path_len, sizeof(wchar_t));
    if (pipe_name == NULL ||
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, argv[1], -1,
                            pipe_name, path_len) != path_len) {
        fprintf(stderr, "cannot decode pipe name: %lu\n", GetLastError());
        free(pipe_name);
        return 2;
    }
    if (serve_one(pipe_name, "status_read",
                  "org.ozma.indicators/1",
                  "{\"profile\":\"org.ozma.indicators/1\",\"generation\":4,\"sequence\":9,\"captured_at_ms\":1000,\"flags\":{\"online\":true,\"muted\":false,\"charging\":true}}")) {
        free(pipe_name);
        return 1;
    }
    if (serve_one(pipe_name, "settings_get", "dashboard.view",
                  "{\"revision\":3,\"value\":{\"density\":\"compact\"}}")) {
        free(pipe_name);
        return 1;
    }
    free(pipe_name);
    return 0;
}
