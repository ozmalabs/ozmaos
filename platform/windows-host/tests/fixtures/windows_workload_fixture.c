#include <windows.h>

typedef long NTSTATUS;
typedef unsigned char BOOLEAN;

__declspec(dllimport) NTSTATUS __stdcall NtDelayExecution(
    BOOLEAN alertable,
    const LARGE_INTEGER *delay_interval
);

static wchar_t workload_image[32768];
static wchar_t workload_command[65536];
static wchar_t child_environment_block[32768];
static const wchar_t child_environment_name[] = L"OZMAOS_WORKLOAD_FIXTURE_CHILD";
static const wchar_t child_environment_entry[] = L"OZMAOS_WORKLOAD_FIXTURE_CHILD=1";

static int is_child_process(void) {
    wchar_t value[2];
    unsigned long length = GetEnvironmentVariableW(child_environment_name, value, 2);
    if (length == 0) {
        return GetLastError() == ERROR_ENVVAR_NOT_FOUND ? 0 : -1;
    }
    return length == 1 && value[0] == L'1' && value[1] == 0 ? 1 : -1;
}

static unsigned long environment_name_length(const wchar_t *entry) {
    unsigned long index = entry[0] == L'=' ? 1 : 0;
    while (entry[index] != 0 && entry[index] != L'=') {
        ++index;
    }
    return index;
}

static int append_environment_entry(unsigned long *offset, const wchar_t *entry,
                                    unsigned long length) {
    unsigned long index;
    volatile wchar_t *target;
    if (*offset + length + 2 >= sizeof(child_environment_block) / sizeof(wchar_t)) {
        SetLastError(ERROR_BUFFER_OVERFLOW);
        return 0;
    }
    target = child_environment_block + *offset;
    for (index = 0; index < length; ++index) {
        target[index] = entry[index];
    }
    *offset += length;
    child_environment_block[(*offset)++] = 0;
    return 1;
}

static int build_child_environment(void) {
    wchar_t *environment = GetEnvironmentStringsW();
    wchar_t *source = environment;
    unsigned long offset = 0;
    int marker_inserted = 0;
    if (environment == NULL) {
        return 0;
    }

    while (*source != 0) {
        unsigned long length = 0;
        unsigned long name_length;
        int compare;
        while (source[length] != 0) {
            ++length;
        }
        name_length = environment_name_length(source);
        compare = CompareStringOrdinal(source, (int)name_length, child_environment_name,
                                       (int)(sizeof(child_environment_name) / sizeof(wchar_t) - 1),
                                       TRUE);
        if (compare == 0) {
            FreeEnvironmentStringsW(environment);
            return 0;
        }
        if (!marker_inserted && compare == CSTR_GREATER_THAN) {
            if (!append_environment_entry(
                    &offset, child_environment_entry,
                    (unsigned long)(sizeof(child_environment_entry) / sizeof(wchar_t) - 1))) {
                FreeEnvironmentStringsW(environment);
                return 0;
            }
            marker_inserted = 1;
        }
        if (compare == CSTR_EQUAL) {
            if (!marker_inserted &&
                !append_environment_entry(
                    &offset, child_environment_entry,
                    (unsigned long)(sizeof(child_environment_entry) / sizeof(wchar_t) - 1))) {
                FreeEnvironmentStringsW(environment);
                return 0;
            }
            marker_inserted = 1;
        } else if (!append_environment_entry(&offset, source, length)) {
            FreeEnvironmentStringsW(environment);
            return 0;
        }
        source += length + 1;
    }
    if (!marker_inserted &&
        !append_environment_entry(
            &offset, child_environment_entry,
            (unsigned long)(sizeof(child_environment_entry) / sizeof(wchar_t) - 1))) {
        FreeEnvironmentStringsW(environment);
        return 0;
    }
    if (offset >= sizeof(child_environment_block) / sizeof(wchar_t)) {
        FreeEnvironmentStringsW(environment);
        return 0;
    }
    child_environment_block[offset] = 0;
    FreeEnvironmentStringsW(environment);
    return 1;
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
    offset = append(workload_command, offset, L"\"");

    for (length = 0; length < sizeof(startup) / sizeof(wchar_t); ++length) {
        ((wchar_t *)&startup)[length] = 0;
    }
    startup.cb = sizeof(startup);
    for (length = 0; length < sizeof(child) / sizeof(unsigned long); ++length) {
        ((unsigned long *)&child)[length] = 0;
    }
    if (!build_child_environment()) {
        unsigned long error = GetLastError();
        ExitProcess(0xe1000000 | (error & 0xffff));
    }
    if (!CreateProcessW(workload_image, workload_command, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, child_environment_block,
                        NULL, &startup, &child)) {
        unsigned long error = GetLastError();
        ExitProcess(0xe2000000 | (error & 0xffff));
    }
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
}

__declspec(noreturn) void workload_entry(void) {
    LARGE_INTEGER interval;
    interval.QuadPart = -10000000LL;
    int child_mode = is_child_process();
    if (child_mode < 0) {
        ExitProcess(0xe3000000);
    }
    if (child_mode == 0) {
        spawn_descendant();
    }
    for (;;) {
        (void)NtDelayExecution(0, &interval);
    }
}
