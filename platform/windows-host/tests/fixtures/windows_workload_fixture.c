#include <windows.h>

typedef long NTSTATUS;
typedef unsigned char BOOLEAN;

__declspec(dllimport) NTSTATUS __stdcall NtDelayExecution(
    BOOLEAN alertable,
    const LARGE_INTEGER *delay_interval
);

static wchar_t workload_image[32768];
static wchar_t workload_command[65536];

static int contains_flag(const wchar_t *text, const wchar_t *flag) {
    unsigned long i;
    for (i = 0; text[i] != 0; ++i) {
        unsigned long j = 0;
        while (flag[j] != 0 && text[i + j] == flag[j]) {
            ++j;
        }
        if (flag[j] == 0 && (text[i + j] == 0 || text[i + j] == L' ' ||
                             text[i + j] == L'\t' || text[i + j] == L'"')) {
            return 1;
        }
    }
    return 0;
}

static unsigned long append(wchar_t *target, unsigned long offset, const wchar_t *value) {
    unsigned long i = 0;
    while (value[i] != 0) {
        target[offset++] = value[i++];
    }
    target[offset] = 0;
    return offset;
}

static void spawn_descendant(void) {
    STARTUPINFOW startup;
    PROCESS_INFORMATION child;
    unsigned long length;
    unsigned long offset;

    length = GetModuleFileNameW(NULL, workload_image, 32768);
    if (length == 0 || length >= 32768) {
        ExitProcess(0xc0000001);
    }
    workload_image[length] = 0;
    workload_command[0] = 0;
    offset = append(workload_command, 0, L"\"");
    offset = append(workload_command, offset, workload_image);
    offset = append(workload_command, offset, L"\" --child");

    for (length = 0; length < sizeof(startup) / sizeof(wchar_t); ++length) {
        ((wchar_t *)&startup)[length] = 0;
    }
    startup.cb = sizeof(startup);
    for (length = 0; length < sizeof(child) / sizeof(unsigned long); ++length) {
        ((unsigned long *)&child)[length] = 0;
    }
    if (!CreateProcessW(workload_image, workload_command, NULL, NULL, FALSE, CREATE_NO_WINDOW,
                        NULL, NULL, &startup, &child)) {
        ExitProcess(0xc0000002);
    }
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
}

__declspec(noreturn) void workload_entry(void) {
    LARGE_INTEGER interval;
    interval.QuadPart = -10000000LL;
    const wchar_t *command_line = GetCommandLineW();
    if (contains_flag(command_line, L"--spawn-descendant") &&
        !contains_flag(command_line, L"--child")) {
        spawn_descendant();
    }
    for (;;) {
        (void)NtDelayExecution(0, &interval);
    }
}
