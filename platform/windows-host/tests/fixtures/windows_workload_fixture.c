typedef long NTSTATUS;
typedef unsigned char BOOLEAN;
typedef struct LARGE_INTEGER {
    long long QuadPart;
} LARGE_INTEGER;

__declspec(dllimport) NTSTATUS __stdcall NtDelayExecution(
    BOOLEAN alertable,
    const LARGE_INTEGER *delay_interval
);

__declspec(noreturn) void workload_entry(void) {
    const LARGE_INTEGER interval = {-10000000LL};
    for (;;) {
        (void)NtDelayExecution(0, &interval);
    }
}
