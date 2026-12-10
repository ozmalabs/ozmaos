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

The refreshed six-test run passed: response round-trip, typed broker denial,
exact settings retry, stalled-response timeout, invalid construction, and
duplicate-key response rejection. Report
`/tmp/ozmaos-windows-pipe-wine-2026-12-11-report.json` has SHA-256
`3f5b216debbb4e6bf96c1b2a6921de56f994d48ff409d88a5ed17ed5c1296185`; its
test log has SHA-256
`0324facebc02eea9c192970538ef2cd1ca42da320d7bee20a9258e713cd05b8f`.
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

## Live malformed-response rejection

The Rust Windows Named Pipe fixture now sends a response containing a duplicate
`protocol_version` key over a live pipe. The C ABI returns `InvalidJson` and
leaves the output buffer null. All six `windows_live_named_pipe` tests passed
under Wine using the existing MinGW-w64 toolchain. This is additional
`wine-simulated` protocol evidence only; native Windows behavior and
authenticated broker authority remain unqualified.
