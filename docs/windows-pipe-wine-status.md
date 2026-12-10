# Windows named-pipe test under Wine

## Result

The Windows named-pipe integration tests pass under Wine after the fake broker
waits for the client to consume its response before disconnecting the pipe.
This is Wine-simulated evidence only; it does not qualify native Windows
behavior.

The initial Wine run failed at the provider's overlapped response read with
Windows error 233 (`ERROR_PIPE_NOT_CONNECTED`). The client had connected,
changed pipe mode, sent the complete request, and the fake server had received
and parsed it. The fake server wrote the response and immediately called
`DisconnectNamedPipe`; it had not waited for the client to consume buffered
response bytes. Calling `FlushFileBuffers` before disconnect makes the server
wait for consumption and fixes both round-trip and typed-denial cases. The
provider implementation is unchanged.

## Reproduced run

The temporary MinGW-w64 toolchain was downloaded as Ubuntu Noble packages and
extracted under `/tmp/ozmaos-mingw-wine/root`; no system packages were
installed. Package versions and SHA-256 hashes:

| Package | Version | SHA-256 |
| --- | --- | --- |
| `binutils-mingw-w64-x86-64` | `2.41.90.20240122-1ubuntu1+11.4` | `28bfabbf64a68813a56360bca056072af9ff71ef4090a4b8a8a085afcda3e4dd` |
| `gcc-mingw-w64-base` | `13.2.0-6ubuntu1+26.1` | `a30c07e807e9874ea93909448c5d6d37f9569ebe60ad32de8e490aad198538a3` |
| `gcc-mingw-w64-x86-64-posix-runtime` | `13.2.0-6ubuntu1+26.1` | `aca6b438e0b55b11cedcf1170a1ee26e7979e34192e34f6e6389e560908a5bfc` |
| `gcc-mingw-w64-x86-64-posix` | `13.2.0-6ubuntu1+26.1` | `0855fa1d4a618550faac3a3e4352aa3226833b28184ad3c3b496a68a22c4eda2` |
| `mingw-w64-x86-64-dev` | `11.0.1-3build1` | `018480a62907fcca19c6bf2975ae01f5c92c23dee8c3cf7a8355c10bf7d42c6f` |

The tests were run with:

```sh
PATH=/tmp/ozmaos-mingw-wine/bin:/tmp/ozmaos-mingw-wine/root/usr/bin:$PATH \
  scripts/windows-pipe-wine-smoke.sh
```

Both tests passed: response round-trip and typed broker denial. The retained
report is `/tmp/ozmaos-windows-pipe-wine-report.json`; its test log SHA-256 is
`8ebb5cd279f11b14adf1a7e2fa38a56891a9a1c9c697afc5ee9dde12f3db0ca7`.
Wine emitted warnings that wine32 and a display driver are unavailable; the
x86_64 tests nevertheless executed and passed.

Run the smoke test explicitly with `scripts/windows-pipe-wine-smoke.sh`. It is
not part of the default check script. The runner writes a JSON report marked
`wine-simulated`, records the log hash, and skips when Wine or MinGW-w64 GCC is
missing. No native Windows qualification is claimed. The initial integration
run covered response round-trip and typed denial; the follow-up below adds a
stalled-response deadline case.

## Stalled-response deadline regression

The live fixture now also has a server that reads the complete request and
keeps the pipe open without sending a response. With a 250 ms provider timeout,
the C ABI call returns `Unavailable`, leaves the response pointer null, and
finishes inside the two-second upper bound. The test then releases and joins
the server thread, covering cleanup after timeout. All four live fixture tests
passed under Wine on 2026-12-10; this does not establish native Windows
behavior. Retained report `/tmp/ozmaos-windows-pipe-deadline-report.json`
records `evidence_level=wine-simulated`,
`native_windows_qualification=false`, and log SHA-256
`7763eeb5bea34a532bccc71558d2284c0a7d0777015dc92fd4b082329922c8be`.
