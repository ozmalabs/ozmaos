/* Development-only Windows broker for the bounded portable-app fixture. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define FRAME_MAX (64u * 1024u)
#define SETTINGS_MAX_VALUE 4096u
#define LOG_QUOTA_BYTES 1024u

typedef struct {
    HANDLE pipe;
    unsigned char *body;
    DWORD length;
    char request_id[65];
    const char *operation;
} Request;

static int read_exact(HANDLE h, unsigned char *p, DWORD n) {
    DWORD done = 0;
    while (done < n) {
        DWORD got = 0;
        if (!ReadFile(h, p + done, n - done, &got, NULL) || got == 0) return 0;
        done += got;
    }
    return 1;
}

static int write_all(HANDLE h, const unsigned char *p, DWORD n) {
    DWORD done = 0;
    while (done < n) {
        DWORD put = 0;
        if (!WriteFile(h, p + done, n - done, &put, NULL) || put == 0) return 0;
        done += put;
    }
    return 1;
}

static PSID token_sid(HANDLE process) {
    HANDLE token = NULL;
    DWORD size = 0;
    TOKEN_USER *user = NULL;
    PSID result = NULL;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) return NULL;
    (void)GetTokenInformation(token, TokenUser, NULL, 0, &size);
    user = (TOKEN_USER *)malloc(size);
    if (user && GetTokenInformation(token, TokenUser, user, size, &size)) {
        DWORD sid_size = GetLengthSid(user->User.Sid);
        result = malloc(sid_size);
        if (result && !CopySid(sid_size, result, user->User.Sid)) {
            free(result);
            result = NULL;
        }
    }
    free(user);
    CloseHandle(token);
    return result;
}

static int array_has(const char *json, const char *array_name, const char *value) {
    char marker[96];
    int marker_len = snprintf(marker, sizeof(marker), "\"%s\"", array_name);
    if (marker_len <= 0 || (size_t)marker_len >= sizeof(marker)) return 0;
    const char *p = strstr(json, marker);
    if (!p) return 0;
    p = strchr(p + marker_len, ':');
    if (!p || !(p = strchr(p + 1, '['))) return 0;
    const char *end = strchr(p, ']');
    if (!end) return 0;
    char quoted[192];
    int quoted_len = snprintf(quoted, sizeof(quoted), "\"%s\"", value);
    if (quoted_len <= 0 || (size_t)quoted_len >= sizeof(quoted)) return 0;
    const char *found = strstr(p, quoted);
    return found && found < end;
}

static int required_capabilities_supported(const char *json) {
    const char *p = strstr(json, "\"required_capabilities\"");
    if (!p || !(p = strchr(p, ':')) || !(p = strchr(p + 1, '['))) return 0;
    ++p;
    for (;;) {
        while (*p == ' ' || *p == '\r' || *p == '\n' || *p == '\t' || *p == ',') ++p;
        if (*p == ']') return 1;
        if (*p != '\"') return 0;
        const char *begin = ++p;
        const char *end = strchr(begin, '\"');
        if (!end) return 0;
        size_t length = (size_t)(end - begin);
        int supported =
            (length == strlen("org.ozma.status.read") && strncmp(begin, "org.ozma.status.read", length) == 0) ||
            (length == strlen("org.ozma.app.settings.private") && strncmp(begin, "org.ozma.app.settings.private", length) == 0) ||
            (length == strlen("org.ozma.fs.read") && strncmp(begin, "org.ozma.fs.read", length) == 0) ||
            (length == strlen("org.ozma.log.append") && strncmp(begin, "org.ozma.log.append", length) == 0);
        if (!supported) return 0;
        p = end + 1;
        while (*p == ' ' || *p == '\r' || *p == '\n' || *p == '\t') ++p;
        if (*p != ',' && *p != ']') return 0;
    }
}

static char *read_text_file(const wchar_t *path, DWORD max_bytes) {
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return NULL;
    DWORD size = GetFileSize(file, NULL);
    if (size == INVALID_FILE_SIZE || size > max_bytes) {
        CloseHandle(file);
        return NULL;
    }
    char *bytes = calloc((size_t)size + 1u, 1u);
    DWORD read = 0;
    int ok = bytes && ReadFile(file, bytes, size, &read, NULL) && read == size;
    CloseHandle(file);
    if (!ok) { free(bytes); return NULL; }
    return bytes;
}

static int write_text_file(const wchar_t *path, const char *text) {
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    DWORD length = (DWORD)strlen(text), written = 0;
    int ok = WriteFile(file, text, length, &written, NULL) && written == length &&
        FlushFileBuffers(file);
    CloseHandle(file);
    return ok;
}

static size_t json_value_length(const char *p) {
    if (!p) return SIZE_MAX;
    while (*p == ' ' || *p == '\r' || *p == '\n' || *p == '\t') ++p;
    const char *start = p;
    size_t depth = 0;
    int quoted = 0, escaped = 0;
    for (; *p; ++p) {
        if (quoted) {
            if (escaped) escaped = 0;
            else if (*p == '\\') escaped = 1;
            else if (*p == '\"') quoted = 0;
            continue;
        }
        if (*p == '\"') { quoted = 1; continue; }
        if (*p == '{' || *p == '[') { ++depth; continue; }
        if (*p == '}' || *p == ']') {
            if (depth == 0) return SIZE_MAX;
            --depth;
            if (depth == 0) return (size_t)(p - start) + 1u;
            continue;
        }
        if (*p == ',' && depth == 0) return (size_t)(p - start);
    }
    return SIZE_MAX;
}

static void close_request(Request *request) {
    free(request->body);
    request->body = NULL;
    if (request->pipe != INVALID_HANDLE_VALUE) {
        printf("fixture-request-disconnect=%s\n", request->operation ? request->operation : "unknown");
        fflush(stdout);
        DisconnectNamedPipe(request->pipe);
        CloseHandle(request->pipe);
        request->pipe = INVALID_HANDLE_VALUE;
        printf("fixture-request-closed=%s\n", request->operation ? request->operation : "unknown");
        fflush(stdout);
    }
}

static int begin_request(const wchar_t *pipe_name, HANDLE child, PSID expected_sid,
                         const char *operation, Request *request,
                         int *revoked_after_child_exit) {
    if (revoked_after_child_exit) *revoked_after_child_exit = 0;
    memset(request, 0, sizeof(*request));
    request->pipe = INVALID_HANDLE_VALUE;
    HANDLE pipe = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        PIPE_UNLIMITED_INSTANCES, FRAME_MAX, FRAME_MAX, 0, NULL);
    if (pipe == INVALID_HANDLE_VALUE) return 0;
    request->pipe = pipe;
    BOOL connected = ConnectNamedPipe(pipe, NULL);
    if (!connected && GetLastError() != ERROR_PIPE_CONNECTED) {
        close_request(request);
        return 0;
    }

    ULONG client_pid = 0;
    DWORD child_pid = GetProcessId(child);
    BOOL child_active = WaitForSingleObject(child, 0) == WAIT_TIMEOUT;
    BOOL peer_pid_available = GetNamedPipeClientProcessId(pipe, &client_pid);
    BOOL peer_pid_matches = peer_pid_available && client_pid == child_pid;
    HANDLE caller = NULL;
    PSID caller_sid = NULL;
    int authorized = child_active && peer_pid_matches;
    if (authorized) {
        caller = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, client_pid);
        caller_sid = caller ? token_sid(caller) : NULL;
        authorized = caller_sid && EqualSid(expected_sid, caller_sid);
    }
    free(caller_sid);
    if (caller) CloseHandle(caller);
    if (!authorized) {
        int revoked = !child_active && peer_pid_available && !peer_pid_matches;
        if (revoked_after_child_exit) *revoked_after_child_exit = revoked;
        if (revoked) {
            printf("session-revocation-denied child_exited=true peer_pid=%lu bound_child_pid=%lu\n",
                   (unsigned long)client_pid, (unsigned long)child_pid);
        } else {
            printf("fixture-request-denied=inactive-session peer_pid=%lu bound_child_pid=%lu\n",
                   (unsigned long)client_pid, (unsigned long)child_pid);
        }
        fflush(stdout);
        close_request(request);
        return 0;
    }

    unsigned char prefix[4];
    if (!read_exact(pipe, prefix, 4)) { close_request(request); return 0; }
    request->length = ((DWORD)prefix[0] << 24) | ((DWORD)prefix[1] << 16) |
        ((DWORD)prefix[2] << 8) | prefix[3];
    if (!request->length || request->length > FRAME_MAX) {
        close_request(request); return 0;
    }
    request->body = calloc((size_t)request->length + 1u, 1u);
    if (!request->body || !read_exact(pipe, request->body, request->length)) {
        close_request(request); return 0;
    }
    char *id = strstr((char *)request->body, "\"request_id\":\"");
    if (!id) { close_request(request); return 0; }
    id += strlen("\"request_id\":\"");
    char *id_end = strchr(id, '\"');
    if (!id_end || id_end - id != 64 || strstr((char *)request->body, operation) == NULL) {
        close_request(request); return 0;
    }
    for (size_t i = 0; i < 64; ++i) {
        if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f'))) {
            close_request(request); return 0;
        }
    }
    memcpy(request->request_id, id, 64);
    request->request_id[64] = 0;
    request->operation = operation;
    printf("fixture-request-received=%s pid=%lu\n", operation, (unsigned long)client_pid);
    fflush(stdout);
    return 1;
}

static int respond(Request *request, const char *result_json) {
    char response[FRAME_MAX];
    int n = snprintf(response, sizeof(response),
        "{\"protocol_version\":1,\"request_id\":\"%s\",\"result\":%s}",
        request->request_id, result_json);
    if (n <= 0 || (size_t)n >= sizeof(response)) return 0;
    DWORD length = (DWORD)n;
    unsigned char prefix[4] = {(unsigned char)(length >> 24),
        (unsigned char)(length >> 16), (unsigned char)(length >> 8),
        (unsigned char)length};
    int ok = write_all(request->pipe, prefix, 4) &&
        write_all(request->pipe, (const unsigned char *)response, length);
    printf("fixture-response=%s result=%s\n", request->operation ? request->operation : "unknown", ok ? "written" : "failed");
    fflush(stdout);
    return ok;
}

static int serve_status(const wchar_t *pipe, HANDLE child, PSID sid) {
    Request req;
    if (!begin_request(pipe, child, sid, "status_read", &req, NULL)) return 0;
    int ok = strstr((char *)req.body, "org.ozma.indicators/1") != NULL &&
        respond(&req, "{\"Ok\":{\"profile\":\"org.ozma.indicators/1\",\"generation\":4,\"sequence\":9,\"captured_at_ms\":1000,\"flags\":{\"online\":true,\"muted\":false,\"charging\":true}}}");
    close_request(&req);
    return ok;
}

static int serve_workload_get(const wchar_t *pipe, HANDLE child, PSID sid,
                              const char *artifact_digest) {
    Request req;
    if (!begin_request(pipe, child, sid, "workload_get", &req, NULL)) return 0;
    const char *body = (const char *)req.body;
    if (!strstr(body, "\"workload_id\":\"dashboard-self\"") ||
        strstr(body, "\"pid\"") || strstr(body, "\"path\"") ||
        strstr(body, "\"command\"") || WaitForSingleObject(child, 0) != WAIT_TIMEOUT) {
        close_request(&req);
        return 0;
    }
    char result[1024];
    int n = snprintf(result, sizeof(result),
        "{\"Ok\":{\"store_revision\":1,\"desired\":{\"id\":\"dashboard-self\",\"revision\":1,\"backend\":\"native_process\",\"phase\":\"running\",\"artifact_digest\":\"%s\",\"requirements\":{\"version\":1,\"require_hard\":[]},\"admission_reservation_id\":null},\"observed\":{\"phase\":\"running\",\"applied_revision\":1,\"failure\":null}}}",
        artifact_digest);
    int ok = n > 0 && (size_t)n < sizeof(result) && respond(&req, result);
    printf("server-owned-workload-get result=%s enforcement=observed_only\n",
           ok ? "running" : "failed");
    fflush(stdout);
    close_request(&req);
    return ok;
}

static int request_settings_put(const wchar_t *pipe, HANDLE child, PSID sid,
                                const wchar_t *state_path, int *replayed,
                                const char *instance_id,
                                int authorize_continuity) {
    Request req;
    if (!begin_request(pipe, child, sid, "settings_put", &req, NULL)) return 0;
    const char *body = (const char *)req.body;
    int shape_ok = strstr(body, "dashboard.view") && strstr(body, "compact") &&
        strstr(body, "expected_revision") && strstr(body, "\"value\"") &&
        strstr(body, "namespace") == NULL && strstr(body, "app_id") == NULL;
    const char *value = strstr(body, "\"value\":");
    size_t value_bytes = value ? json_value_length(value + strlen("\"value\":")) : SIZE_MAX;
    char *state = read_text_file(state_path, SETTINGS_MAX_VALUE + 256u);
    int ok = 0;
    if (!shape_ok) {
        printf("fixture-settings-put=invalid-request\n"); fflush(stdout);
        ok = respond(&req, "{\"Err\":\"denied\"}");
    } else if (value_bytes > SETTINGS_MAX_VALUE) {
        printf("fixture-settings-put=oversized\n"); fflush(stdout);
        ok = respond(&req, "{\"Err\":\"resource_exhausted\"}");
    } else if (!state) {
        char record[512];
        int n = snprintf(record, sizeof(record),
            "instance_id=%s\ncontinuity=%s\nrequest_id=%s\nrevision=1\nkey=dashboard.view\nvalue={\"density\":\"compact\"}\n",
            instance_id ? instance_id : "same-instance",
            authorize_continuity ? "authorized" : "disabled", req.request_id);
        ok = n > 0 && (size_t)n < sizeof(record) && write_text_file(state_path, record);
        printf("fixture-settings-put=commit-lost-reply result=%s request_id=%s error=%lu\n", ok ? "committed" : "failed", req.request_id, (unsigned long)GetLastError());
        fflush(stdout);
        /* Deliberately drop the committed reply for the receipt-recovery probes. */
        *replayed = 0;
    } else {
        char expected[96];
        int n = snprintf(expected, sizeof(expected), "request_id=%s\n", req.request_id);
        char instance_line[96];
        int m = snprintf(instance_line, sizeof(instance_line), "instance_id=%s\n",
                         instance_id ? instance_id : "same-instance");
        if (n > 0 && m > 0 && (size_t)n < sizeof(expected) &&
            (size_t)m < sizeof(instance_line) &&
            strncmp(state, instance_line, (size_t)m) != 0 &&
            strstr(state, expected)) {
            ok = respond(&req, "{\"Err\":\"denied\"}");
            printf("fixture-settings-put=cross-instance-receipt-denied request_id=%s\n", req.request_id);
            fflush(stdout);
        } else if (n > 0 && (size_t)n < sizeof(expected) && strstr(state, expected)) {
            char result[256];
            n = snprintf(result, sizeof(result),
                "{\"Ok\":{\"request_id\":\"%s\",\"revision\":1}}", req.request_id);
            ok = n > 0 && (size_t)n < sizeof(result) && respond(&req, result);
            printf("fixture-settings-put=receipt-replay result=%s request_id=%s\n",
                   ok ? "replied" : "failed", req.request_id);
            fflush(stdout);
            *replayed = 1;
        } else {
            ok = respond(&req, "{\"Err\":\"conflict\"}");
        }
    }
    free(state);
    close_request(&req);
    return ok;
}

static int recover_authorized_instance(const wchar_t *state_path, char instance_id[65]) {
    char *state = read_text_file(state_path, SETTINGS_MAX_VALUE + 256u);
    if (!state || !strstr(state, "continuity=authorized\n")) {
        free(state);
        return 0;
    }
    const char *field = strstr(state, "instance_id=");
    if (!field) { free(state); return 0; }
    field += sizeof("instance_id=") - 1;
    for (size_t i = 0; i < 64; ++i) {
        char c = field[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            free(state);
            return 0;
        }
        instance_id[i] = c;
    }
    instance_id[64] = 0;
    int valid = field[64] == '\n';
    free(state);
    return valid;
}

static int serve_settings_get(const wchar_t *pipe, HANDLE child, PSID sid,
                              const wchar_t *state_path) {
    Request req;
    if (!begin_request(pipe, child, sid, "settings_get", &req, NULL)) return 0;
    char *state = read_text_file(state_path, SETTINGS_MAX_VALUE + 256u);
    int ok;
    if (strstr((char *)req.body, "dashboard.view") && state &&
        strstr(state, "key=dashboard.view")) {
        ok = respond(&req, "{\"Ok\":{\"revision\":1,\"value\":{\"density\":\"compact\"}}}");
    } else {
        ok = respond(&req, "{\"Err\":\"not_found\"}");
    }
    free(state);
    close_request(&req);
    return ok;
}

static DWORD json_array_decode(const char *body, unsigned char *output,
                              DWORD output_capacity) {
    const char *p = strstr(body, "\"payload\":[");
    if (!p) return 0;
    p += strlen("\"payload\":[");
    DWORD count = 0;
    while (*p == ' ' || *p == '\r' || *p == '\n' || *p == '\t') ++p;
    while (*p && *p != ']') {
        if (*p < '0' || *p > '9') return 0;
        unsigned long value = 0;
        do {
            value = value * 10u + (unsigned long)(*p - '0');
            if (value > 255u) return 0;
            ++p;
        } while (*p >= '0' && *p <= '9');
        if (count < output_capacity) output[count] = (unsigned char)value;
        ++count;
        while (*p == ' ' || *p == '\r' || *p == '\n' || *p == '\t') ++p;
        if (*p == ',') {
            ++p;
            while (*p == ' ' || *p == '\r' || *p == '\n' || *p == '\t') ++p;
        } else if (*p != ']') {
            return 0;
        }
    }
    return *p == ']' ? count : 0;
}

static int serve_log(const wchar_t *pipe, HANDLE child, PSID sid,
                     unsigned char *storage, DWORD *used, DWORD expected_bytes,
                     unsigned char expected_byte,
                     unsigned long long expected_previous_sequence,
                     DWORD *accepted, DWORD *dropped) {
    Request req;
    if (!begin_request(pipe, child, sid, "ozma_log_append_sequenced", &req, NULL)) return 0;
    char sequence_field[96];
    snprintf(sequence_field, sizeof(sequence_field),
             "\"expected_previous_sequence\":%llu", expected_previous_sequence);
    if (strstr((char *)req.body, "\"stream\":\"dashboard\"") == NULL ||
        strstr((char *)req.body, sequence_field) == NULL) {
        close_request(&req); return 0;
    }
    unsigned char payload[8192];
    DWORD length = json_array_decode((char *)req.body, payload, sizeof(payload));
    if (length != expected_bytes || length > sizeof(payload)) { close_request(&req); return 0; }
    for (DWORD i = 0; i < length; ++i) {
        if (payload[i] != expected_byte) { close_request(&req); return 0; }
    }
    DWORD remaining = *used < LOG_QUOTA_BYTES ? LOG_QUOTA_BYTES - *used : 0;
    *accepted = length < remaining ? length : remaining;
    *dropped = length - *accepted;
    memcpy(storage + *used, payload, *accepted);
    *used += *accepted;
    char result[256];
    int n = snprintf(result, sizeof(result),
        "{\"Ok\":{\"sequence\":%llu,\"digest\":\"development-fixture\",\"replayed\":false,\"accepted_bytes\":%lu,\"dropped_bytes\":%lu}}",
        expected_previous_sequence + 1,
        (unsigned long)*accepted, (unsigned long)*dropped);
    int ok = n > 0 && (size_t)n < sizeof(result) && respond(&req, result);
    close_request(&req);
    return ok;
}

static int serve_log_head(const wchar_t *pipe, HANDLE child, PSID sid) {
    Request req;
    if (!begin_request(pipe, child, sid, "ozma_log_head", &req, NULL)) return 0;
    if (strstr((char *)req.body, "\"stream\":\"dashboard\"") == NULL) {
        close_request(&req);
        return 0;
    }
    int ok = respond(&req, "{\"Ok\":{\"latest_sequence\":0}}");
    close_request(&req);
    return ok;
}

static int serve_typed_denial(const wchar_t *pipe, HANDLE child, PSID sid) {
    Request req;
    if (!begin_request(pipe, child, sid, "ozma_log_export", &req, NULL)) return 0;
    int ok = respond(&req, "{\"Err\":\"denied\"}");
    close_request(&req);
    return ok;
}

static int confirm_child_exit_revokes_pipe(const wchar_t *pipe, HANDLE child,
                                           PSID sid) {
    Request request;
    int revoked = 0;
    int handled = begin_request(pipe, child, sid, "settings_get", &request,
                                &revoked);
    if (handled) close_request(&request);
    return !handled && revoked;
}

static int launch_revocation_probe(const wchar_t *dashboard,
                                   const wchar_t *pipe,
                                   PROCESS_INFORMATION *process) {
    wchar_t command[32768];
    int n = _snwprintf_s(command, sizeof(command) / sizeof(command[0]), _TRUNCATE,
        L"\"%s\" --session-revocation-probe \"%s\"", dashboard, pipe);
    if (n <= 0) return 0;
    STARTUPINFOW startup = {0};
    startup.cb = (DWORD)sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    memset(process, 0, sizeof(*process));
    if (!CreateProcessW(dashboard, command, NULL, NULL, TRUE, 0, NULL, NULL,
                        &startup, process)) return 0;
    CloseHandle(process->hThread);
    printf("session-revocation-probe-launched pid=%lu\n",
           (unsigned long)process->dwProcessId);
    fflush(stdout);
    return 1;
}

int wmain(int argc, wchar_t **argv) {
    if (argc != 6 && argc != 7) return 2; /* optional receipt-scope mode */
    const wchar_t *pipe_name = argv[1];
    const wchar_t *manifest_path = argv[3];
    const wchar_t *settings_path = argv[4];
    char *manifest = read_text_file(manifest_path, 64u * 1024u);
    if (!manifest) { fwprintf(stderr, L"cannot read fixture manifest\n"); return 1; }
    const int required_ok = required_capabilities_supported(manifest) &&
        array_has(manifest, "required_capabilities", "org.ozma.status.read") &&
        array_has(manifest, "required_capabilities", "org.ozma.app.settings.private");
    const int optional_log_append = array_has(manifest, "optional_capabilities", "org.ozma.log.append");
    const int optional_log_read = array_has(manifest, "optional_capabilities", "org.ozma.log.read");
    const int identity_ok = strstr(manifest, "\"app_id\": \"org.ozma.core-dashboard-cli\"") != NULL;
    const int limits_ok = strstr(manifest, "org.ozma.core-dashboard-cli.private") &&
        strstr(manifest, "\"max_value_bytes\": 4096") && strstr(manifest, "\"max_log_bytes\": 1024");
    if (!required_ok) {
        fwprintf(stderr, L"capability-negotiation denied: missing required capability\n");
        free(manifest); return 3;
    }
    const int optional_workload_get = array_has(manifest, "optional_capabilities", "org.ozma.workload.get");
    const int omission_probe = argc == 7 && wcscmp(argv[6], L"--optional-omission") == 0;
    if (!identity_ok || (!omission_probe && !optional_log_append) || !optional_log_read ||
        !optional_workload_get || !limits_ok) {
        fwprintf(stderr, L"development manifest negotiation failed\n"); free(manifest); return 1;
    }
    if (omission_probe) {
        if (optional_log_append) { free(manifest); return 1; }
        puts("optional-omission capability=org.ozma.app.logging.write host_capability=org.ozma.log.append mapped=false result=denied-before-launch");
        free(manifest);
        return 0;
    }
    free(manifest);

    char artifact_digest[65];
    if (wcslen(argv[5]) != 64) return 1;
    for (size_t i = 0; i < 64; ++i) {
        wchar_t c = argv[5][i];
        if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return 1;
        artifact_digest[i] = (char)c;
    }
    artifact_digest[64] = 0;

    const wchar_t *probe_arg = NULL;
    char instance_id_storage[65] = {0};
    char process_instance_id[65] = {0};
    const char *instance_id = NULL;
    int cross_instance = 0;
    int lost_reply = 0;
    int continuity_seed = 0;
    int continuity_replay = 0;
    if (argc == 7) {
        if (wcscmp(argv[6], L"--settings-lost-reply") == 0) lost_reply = 1;
        else if (wcscmp(argv[6], L"--settings-cross-instance-replay") == 0) cross_instance = 1;
        else if (wcscmp(argv[6], L"--settings-lost-reply-authorized-continuity") == 0) {
            lost_reply = 1; continuity_seed = 1;
        } else if (wcscmp(argv[6], L"--settings-same-instance-replay") == 0) {
            continuity_replay = 1;
        }
        else return 2;
        unsigned long long tick = (unsigned long long)GetTickCount64();
        unsigned long pid = (unsigned long)GetCurrentProcessId();
        int id_len = snprintf(instance_id_storage, sizeof(instance_id_storage),
            "%016llx%016llx%016llx%016llx", tick, (unsigned long long)pid,
            tick ^ 0x9e3779b97f4a7c15ULL, (unsigned long long)pid ^ tick);
        if (id_len != 64) return 2;
        memcpy(process_instance_id, instance_id_storage, sizeof(process_instance_id));
        instance_id = instance_id_storage;
        if (continuity_replay) {
            if (!recover_authorized_instance(settings_path, instance_id_storage)) {
                fwprintf(stderr, L"continuity denied: no persisted host authorization\n");
                return 4;
            }
        }
        instance_id = instance_id_storage;
        printf("broker-process-instance-id=%s\n", process_instance_id);
        printf("broker-instance-id=%s\n", instance_id);
        if (continuity_seed) puts("broker-continuity-policy=authorized-and-persisted");
        if (continuity_replay) puts("broker-continuity-policy=recovered-from-host-record");
        fflush(stdout);
        probe_arg = continuity_replay ? L"--settings-continuity-probe" :
            lost_reply ? L"--settings-lost-reply-probe" :
                         L"--settings-cross-instance-probe";
    }
    size_t cmd_size = wcslen(argv[2]) + wcslen(pipe_name) + 96;
    wchar_t *command = calloc(cmd_size, sizeof(wchar_t));
    if (!command) return 2;
    if (probe_arg)
        _snwprintf_s(command, cmd_size, _TRUNCATE, L"\"%s\" %s \"%s\"", argv[2], probe_arg, pipe_name);
    else
        _snwprintf_s(command, cmd_size, _TRUNCATE, L"\"%s\" \"%s\"", argv[2], pipe_name);
    STARTUPINFOW si = {0}; PROCESS_INFORMATION pi = {0};
    si.cb = (DWORD)sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    if (!CreateProcessW(argv[2], command, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        fwprintf(stderr, L"CreateProcessW failed: %lu\n", GetLastError());
        free(command); return 1;
    }
    free(command); CloseHandle(pi.hThread);
    PSID sid = token_sid(pi.hProcess);
    if (!sid) { TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hProcess); return 1; }
    printf("child-launched pid=%lu app=org.ozma.core-dashboard-cli grants=status.read,settings.private,fs.read,log.append\n",
           (unsigned long)pi.dwProcessId);
    printf("capability-negotiation required=3 optional_available=org.ozma.log.append optional_unavailable=org.ozma.log.read log_limit=%u settings_value_limit=%u\n",
           LOG_QUOTA_BYTES, SETTINGS_MAX_VALUE);
    printf("capability-negotiation optional_available=org.ozma.workload.get\n");
    fflush(stdout);

    int ok = 1;
    if (argc == 7) {
        int replay = 0;
        ok = request_settings_put(pipe_name, pi.hProcess, sid, settings_path,
                                  &replay, instance_id, continuity_seed);
        if (ok && lost_reply) ok = !replay;
        if (ok && continuity_replay) ok = replay;
        if (ok && cross_instance) ok = WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0;
        if (ok && lost_reply) ok = WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0;
        if (ok && continuity_replay) ok = WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0;
        if (ok) {
            DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
            ok = code == 0;
        }
        free(sid); CloseHandle(pi.hProcess);
        return ok ? 0 : 1;
    }
    ok = serve_status(pipe_name, pi.hProcess, sid);
    if (ok) ok = serve_workload_get(pipe_name, pi.hProcess, sid, artifact_digest);
    int replayed = 0;
    if (ok) ok = request_settings_put(pipe_name, pi.hProcess, sid, settings_path, &replayed, NULL, 0);
    if (ok) ok = request_settings_put(pipe_name, pi.hProcess, sid, settings_path, &replayed, NULL, 0);
    if (ok) ok = replayed && serve_settings_get(pipe_name, pi.hProcess, sid, settings_path);
    unsigned char log_storage[LOG_QUOTA_BYTES] = {0};
    DWORD used = 0, accepted1 = 0, dropped1 = 0, accepted2 = 0, dropped2 = 0;
    if (ok) ok = serve_log_head(pipe_name, pi.hProcess, sid);
    if (ok) ok = serve_log(pipe_name, pi.hProcess, sid, log_storage, &used, 700, 0x41, 0, &accepted1, &dropped1);
    if (ok) ok = serve_log(pipe_name, pi.hProcess, sid, log_storage, &used, 700, 0x42, 1, &accepted2, &dropped2);
    if (ok) ok = accepted1 == 700 && dropped1 == 0 && accepted2 == 324 && dropped2 == 376;
    if (ok) {
        for (DWORD i = 0; i < 700; ++i) ok = ok && log_storage[i] == 0x41;
        for (DWORD i = 700; i < LOG_QUOTA_BYTES; ++i) ok = ok && log_storage[i] == 0x42;
    }
    if (ok) ok = serve_typed_denial(pipe_name, pi.hProcess, sid);
    DWORD child_wait = WaitForSingleObject(pi.hProcess, 5000);
    DWORD exit_code = 1; GetExitCodeProcess(pi.hProcess, &exit_code);
    if (ok && child_wait == WAIT_OBJECT_0 && exit_code == 0) {
        printf("app-session-revoked child-exited pid=%lu\n", (unsigned long)pi.dwProcessId);
        fflush(stdout);
        PROCESS_INFORMATION probe = {0};
        ok = launch_revocation_probe(argv[2], pipe_name, &probe);
        if (ok) ok = confirm_child_exit_revokes_pipe(pipe_name, pi.hProcess, sid);
        if (ok) ok = WaitForSingleObject(probe.hProcess, 10000) == WAIT_OBJECT_0;
        DWORD probe_exit = 1;
        if (probe.hProcess) GetExitCodeProcess(probe.hProcess, &probe_exit);
        if (probe.hProcess) CloseHandle(probe.hProcess);
        if (ok) ok = probe_exit == 0;
    } else {
        ok = 0;
    }
    free(sid); CloseHandle(pi.hProcess);
    return ok ? 0 : 1;
}
