# Local status-profile read through the QEMU app broker

The development QEMU app-broker smoke exercises optional `status_read`
through both a signed Rust sample app and a signed native C ABI client. Both use
the local Unix broker listener and app-session authority. The root-owned,
bounded `/etc/ozma/status-profile.json` config opts in one synthetic
`org.ozma.indicators/1` snapshot. The Rust app requires
`org.ozma.status.read`, receives the `status_read` session operation only when
the provider config validates, and checks generation 4, sequence 9, and the
`flags-v1` payload `0x05` (`online=true`, `muted=false`, `charging=true`). The
C ABI client issues operation 30 through the Unix provider, checks the same
snapshot fields using a length-bounded response buffer, and writes a guest
completion marker only after the response matches.

The separately signed peer app has no status capability or operation grant. It
attempts the same request and must receive `denied` before the status handler is
called. It writes a guest marker only after observing that denial; the host app
waits for that marker before the smoke reports success. With the status config
absent or invalid, the runtime does not advertise the status capability to the
app catalog policy and no status handler is attached.

The retained run used QEMU 8.2.2 TCG and provisional Linux kernel SHA-256
`83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`. The
static Core SHA-256 is
`4536f3dd7875265d6a87282218b768888100dcefcf9f01bf1e5ac4e0a489e224`, the app
SHA-256 is
`cf75122119b0f2f3176392c7c62c80800c1e430e0fc2809bc2b8bcda21d54901`, and the
guest log SHA-256 is
`9e17a1554ecb3706d411b2913e9f30786b1856b8162dcab3c4ad95c860112d84`. The
report is
`/tmp/ozmaos-status-app-qemu-final/runtime-app-broker-e2e-report.json` with
SHA-256
`0e5c9ce035d11abc6e9398558880997cf2acf9264fac2c094a9ffa65dd7784ca`.
The report also pins the initramfs and QEMU binary digests.

This is guest-tested local broker evidence only. It does not exercise dashboard
mapping bootstrap, a remote or kernel QUIC carrier, transport peer identity
beyond the local app-session binding, a real status sensor, production signer
policy, or the complete 3B recovery sequence. It does not qualify the kernel,
image, or hardware.
