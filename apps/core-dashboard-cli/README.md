# Core Dashboard CLI scaffold

This is a small non-graphical development client for the existing OzmaOS C
transport ABI. It reads the `org.ozma.indicators/1` status profile and
optionally reads the app-private `dashboard.view` setting. The Windows build
also exercises settings retry and bounded logging, and observes the one
server-owned `dashboard-self` workload. That observation is read-only; it does
not expose PIDs, paths, commands, process-tree control, or arbitrary workload
selection. Responses are displayed as bounded JSON (4 KiB per response); a
missing setting is shown as `(not set)`.

The client does not establish app identity, grant permissions, or configure a
broker. A host must authenticate and authorize its process, including the
`org.ozma.status.read` and private-settings grants, before returning data. The
public [manifest](app-manifest.json) requires private settings and file read.
The [deployment](deployment-v1.json) adds required status read. Try the
[offline manifest-to-result walkthrough](../../docs/dashboard-manifest-walkthrough.md)
before building. This is a terminal scaffold, not a graphical
dashboard or qualified build family.

Build the Linux/macOS client with `./build.sh`. Run `./test.sh` to compile and
exercise status, settings and sequenced logging against a local Unix-socket
fixture. Expect `core-dashboard-cli fixture=passed`. This test does not install
the app. For the independent development release test see [OzmaPack Dashboard](../../docs/ozmapack-dashboard.md).

The same client also has a Windows build using the existing Named Pipe C ABI
provider. `build-windows.sh` cross-builds the C ABI DLL and client for
`x86_64-pc-windows-gnu`; the DLL must remain beside `ozma-dashboard.exe`.
`test-windows-wine.sh` runs that client against a local fake Named Pipe broker
under Wine and verifies status, read-only workload observation, private
settings, log drop reporting, and typed denial. The Linux fake broker verifies
the status and optional-setting read path; the Windows-specific calls are
limited to the Windows fixtures.
The default pipe is `\\.\pipe\ozma-broker`; one optional argument overrides
it. The Unix build instead defaults to `/run/ozma/broker.sock`.

On a Windows developer shell with MSVC available, run
`pwsh -NoProfile -File test-windows-native.ps1` to build the MSVC client and
exercise it through the development authenticated broker. The broker launches
the dashboard itself, obtains the child process token SID, checks each pipe
client PID against the retained child process handle, and compares the caller's
token SID before serving status/settings. Its app identity and grants are
server-owned; payload claims do not grant authority. The fixture reports a
limited `workload_get` capability for the single broker-launched dashboard. Its
observed-only backend reads the child process handle and has no command, path,
submit, stop, or process-tree operation. After the dashboard exits, a distinct
process probes the same pipe; the broker denies the reconnect and the probe
receives `unavailable` with no payload. The runner writes a JSON report and
explicitly records remaining contract cases.

The authenticated fixture is a development-only process/SID binding example,
not a production broker, isolation boundary, or complete portable-app host. It
performs host-side required/optional capability intersection, binds settings to
the server-owned app namespace, commits a setting to a private test file, loses
the first reply, reopens the file and recovers the exact receipt on retry. It
also enforces the manifest's 1,024-byte log quota with a drop count and returns
typed denial for the unavailable optional log-read capability. The settings
report names the backend and crash boundary. General storage, process mutation
and tree containment, broker-restart and power-loss settings recovery, and
compact transport remain open. A Windows run is development evidence only;
Wine evidence is simulated and does not qualify native Windows behavior. The
sample manifest and client do not establish a production signing policy.
