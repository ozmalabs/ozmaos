#include <windows.h>

typedef long NTSTATUS;
typedef unsigned char BOOLEAN;

__declspec(dllimport) NTSTATUS __stdcall NtDelayExecution(
    BOOLEAN alertable,
    const LARGE_INTEGER *delay_interval
);

static wchar_t workload_image[32768];
static wchar_t workload_command[65536];

/* Copy the inherited environment into a bounded, explicit Unicode block.
 * Keeping the destination writes volatile avoids an optimized CRT memcpy
 * dependency in this freestanding fixture. */
static wchar_t *copy_environment_block(void) {
    LPWCH source = GetEnvironmentStringsW();
    SIZE_T length;
    wchar_t *copy;
    volatile wchar_t *destination;

    if (source == NULL) {
        return NULL;
    }
    for (length = 0; length + 1 < 32767; ++length) {
        if (source[length] == 0 && source[length + 1] == 0) {
            ++length;
            break;
        }
    }
    if (length + 1 >= 32767) {
        FreeEnvironmentStringsW(source);
        return NULL;
    }
    copy = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (length + 1) * sizeof(wchar_t));
    if (copy == NULL) {
        FreeEnvironmentStringsW(source);
        return NULL;
    }
    destination = (volatile wchar_t *)copy;
    for (SIZE_T index = 0; index <= length; ++index) {
        destination[index] = source[index];
    }
    FreeEnvironmentStringsW(source);
    return copy;
}

static void compare_argument_character(wchar_t value, const wchar_t *expected,
                                       unsigned long *index, int *matches) {
    if (expected[*index] == 0 || expected[*index] != value) {
        *matches = 0;
    }
    if (expected[*index] != 0) {
        ++*index;
    }
}

/* Parse one Windows command-line argument without depending on an inherited
 * environment or the CRT. Backslashes before a quote follow CreateProcess'
 * standard argv convention: pairs escape backslashes; an odd remainder makes
 * the quote literal, and an even run toggles quoting. */
static int next_argument_matches(const wchar_t **cursor, const wchar_t *expected) {
    const wchar_t *text = *cursor;
    unsigned long expected_index = 0;
    int matches = 1;
    int in_quotes = 0;

    while (*text == L' ' || *text == L'\t') {
        ++text;
    }
    if (*text == 0) {
        *cursor = text;
        return 0;
    }

    while (*text != 0 && (in_quotes || (*text != L' ' && *text != L'\t'))) {
        if (*text == L'\\') {
            unsigned long slashes = 0;
            while (text[slashes] == L'\\') {
                ++slashes;
            }
            if (text[slashes] == L'"') {
                unsigned long index;
                for (index = 0; index < slashes / 2; ++index) {
                    compare_argument_character(L'\\', expected, &expected_index, &matches);
                }
                text += slashes;
                if ((slashes & 1) != 0) {
                    compare_argument_character(L'"', expected, &expected_index, &matches);
                    ++text;
                } else {
                    in_quotes = !in_quotes;
                    ++text;
                }
            } else {
                unsigned long index;
                for (index = 0; index < slashes; ++index) {
                    compare_argument_character(L'\\', expected, &expected_index, &matches);
                }
                text += slashes;
            }
            continue;
        }
        if (*text == L'"') {
            in_quotes = !in_quotes;
            ++text;
            continue;
        }
        compare_argument_character(*text++, expected, &expected_index, &matches);
    }
    if (in_quotes) {
        return -1;
    }
    *cursor = text;
    return matches && expected[expected_index] == 0 ? 1 : 0;
}

static int is_child_process(void) {
    const wchar_t *command_line = GetCommandLineW();
    int argument_index = 0;
    if (command_line == NULL) {
        return -1;
    }
    for (;;) {
        int matches = next_argument_matches(&command_line, L"--child");
        if (matches < 0) {
            return -1;
        }
        if (matches == 0 && *command_line == 0) {
            return 0;
        }
        if (matches == 1 && argument_index > 0) {
            return 1;
        }
        ++argument_index;
    }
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
    wchar_t *environment;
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
    environment = copy_environment_block();
    if (environment == NULL) {
        ExitProcess(0xe1000000);
    }
    if (!CreateProcessW(workload_image, workload_command, NULL, NULL, FALSE,
                        CREATE_UNICODE_ENVIRONMENT, environment, NULL, &startup, &child)) {
        unsigned long error = GetLastError();
        HeapFree(GetProcessHeap(), 0, environment);
        ExitProcess(0xe2000000 | (error & 0xffff));
    }
    HeapFree(GetProcessHeap(), 0, environment);
    {
        DWORD wait = WaitForSingleObject(child.hProcess, 250);
        if (wait == WAIT_OBJECT_0) {
            DWORD exit_code = 0;
            if (!GetExitCodeProcess(child.hProcess, &exit_code)) {
                unsigned long error = GetLastError();
                ExitProcess(0xe3000000 | (error & 0xffff));
            }
            ExitProcess(0xe4000000 | (exit_code & 0xffff));
        }
        if (wait == WAIT_FAILED) {
            unsigned long error = GetLastError();
            ExitProcess(0xe5000000 | (error & 0xffff));
        }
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
