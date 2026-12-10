# Core Dashboard CLI scaffold

This is a small non-graphical development client for the existing OzmaOS C
transport ABI. It reads the `org.ozma.indicators/1` status profile and the
app-private `dashboard.view` setting through the existing `status_read`
(operation 30) and `settings_get` (operation 5) requests. Responses are
displayed as bounded JSON (4 KiB per response); a missing setting is shown as
`(not set)`.

The client does not establish app identity, grant permissions, or configure a
broker. A host must authenticate and authorize its process, including the
`org.ozma.status.read` and private-settings grants, before returning data. The
sample manifest declares those required capabilities but is not a production
signature or launch policy. This is a terminal scaffold, not a graphical
dashboard or qualified build family.

Build the Linux/macOS client with `./build.sh`. Run `./test.sh` to compile and
exercise it against a local Unix-socket protocol fixture.

The same client also has a Windows build using the existing Named Pipe C ABI
provider. `build-windows.sh` cross-builds the C ABI DLL and client for
`x86_64-pc-windows-gnu`; the DLL must remain beside `ozma-dashboard.exe`.
`test-windows-wine.sh` runs that client against a local fake Named Pipe broker
under Wine and verifies the status and private-setting requests and responses.
The default pipe is `\\.\pipe\ozma-broker`; one optional argument overrides
it. The Unix build instead defaults to `/run/ozma/broker.sock`.

On a Windows developer shell with MSVC available, run
`pwsh -NoProfile -File test-windows-native.ps1` to build the MSVC client and
exercise the same fixture through native Named Pipes. The `windows-latest` CI
job is configured for this smoke; hosted execution evidence is pending.

Both fixtures check protocol framing, operation names and exact payloads, but
do not qualify broker authorization or host identity. Wine evidence is
simulated and does not qualify native Windows behavior. The sample manifest
and client do not grant permissions or establish a production signing policy.
