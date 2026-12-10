/* Development terminal dashboard for the existing local C ABI operations. */
#include "ozmaos_sdk.h"

#include <stdio.h>
#include <string.h>

#define DASHBOARD_RESPONSE_MAX 4096u

static const uint8_t status_request[] =
    "{\"profile\":\"org.ozma.indicators/1\"}";
static const uint8_t settings_request[] = "{\"key\":\"dashboard.view\"}";

static int print_response(
    ozma_client_t *client,
    ozma_operation_t operation,
    const uint8_t *request,
    size_t request_len,
    const char *label,
    int allow_missing) {
    ozma_buffer_t *response = NULL;
    const ozma_status_t status = ozma_client_exchange_json(
        client, (uint32_t)operation, request, request_len, &response);
    if (status == OZMA_STATUS_NOT_FOUND && allow_missing) {
        puts("dashboard.view: (not set)");
        return 0;
    }
    if (status != OZMA_STATUS_OK) {
        fprintf(stderr, "%s failed with broker status %d\n", label, (int)status);
        ozma_buffer_destroy(response);
        return 1;
    }

    const uint8_t *body = ozma_buffer_data(response);
    const size_t length = ozma_buffer_len(response);
    if (body == NULL || length == 0 || length > DASHBOARD_RESPONSE_MAX) {
        fprintf(stderr, "%s response is empty or exceeds %u bytes\n",
                label, DASHBOARD_RESPONSE_MAX);
        ozma_buffer_destroy(response);
        return 1;
    }

    printf("%s: ", label);
    if (fwrite(body, 1, length, stdout) != length || putchar('\n') == EOF) {
        ozma_buffer_destroy(response);
        return 1;
    }
    ozma_buffer_destroy(response);
    return 0;
}

static int run_dashboard(ozma_client_t *client) {
    puts("OzmaOS Core Dashboard (development terminal client)");
    const int failed =
        print_response(client, OZMA_OPERATION_STATUS_READ,
                       status_request, sizeof(status_request) - 1,
                       "status", 0) ||
        print_response(client, OZMA_OPERATION_SETTINGS_GET,
                       settings_request, sizeof(settings_request) - 1,
                       "dashboard.view", 1);
    return failed ? 1 : 0;
}

int main(int argc, char **argv) {
#if defined(__linux__) || defined(__APPLE__)
    static const uint8_t default_socket[] = "/run/ozma/broker.sock";
    const uint8_t *socket_path = default_socket;
    size_t socket_path_len = sizeof(default_socket) - 1;
    if (argc > 2) {
        fprintf(stderr, "usage: %s [broker-socket]\n", argv[0]);
        return 2;
    }
    if (argc == 2) {
        socket_path = (const uint8_t *)argv[1];
        socket_path_len = strlen(argv[1]);
    }

    ozma_unix_provider_t *transport = NULL;
    ozma_status_t status = ozma_unix_provider_create(
        socket_path, socket_path_len, 5000, &transport);
    if (status != OZMA_STATUS_OK) {
        fprintf(stderr, "broker connection failed with status %d\n", (int)status);
        return 1;
    }

    ozma_client_t *client = NULL;
    status = ozma_client_create(ozma_unix_provider_descriptor(transport), &client);
    if (status != OZMA_STATUS_OK) {
        fprintf(stderr, "client creation failed with status %d\n", (int)status);
        ozma_unix_provider_destroy(transport);
        return 1;
    }

    const int failed = run_dashboard(client);
    ozma_client_destroy(client);
    ozma_unix_provider_destroy(transport);
    return failed ? 1 : 0;
#elif defined(_WIN32)
    static const uint8_t default_pipe[] = "\\\\.\\pipe\\ozma-broker";
    const uint8_t *pipe_name = default_pipe;
    size_t pipe_name_len = sizeof(default_pipe) - 1;
    if (argc > 2) {
        fprintf(stderr, "usage: %s [broker-pipe-name]\n", argv[0]);
        return 2;
    }
    if (argc == 2) {
        pipe_name = (const uint8_t *)argv[1];
        pipe_name_len = strlen(argv[1]);
    }

    ozma_windows_pipe_provider_t *transport = NULL;
    ozma_status_t status = ozma_windows_pipe_provider_create(
        pipe_name, pipe_name_len, 5000, &transport);
    if (status != OZMA_STATUS_OK) {
        fprintf(stderr, "broker pipe connection failed with status %d\n", (int)status);
        return 1;
    }

    ozma_client_t *client = NULL;
    status = ozma_client_create(
        ozma_windows_pipe_provider_descriptor(transport), &client);
    if (status != OZMA_STATUS_OK) {
        fprintf(stderr, "client creation failed with status %d\n", (int)status);
        ozma_windows_pipe_provider_destroy(transport);
        return 1;
    }

    const int failed = run_dashboard(client);
    ozma_client_destroy(client);
    ozma_windows_pipe_provider_destroy(transport);
    return failed ? 1 : 0;
#else
    (void)argc;
    (void)argv;
    fputs("core-dashboard-cli requires a supported C ABI transport\n", stderr);
    return 2;
#endif
}
