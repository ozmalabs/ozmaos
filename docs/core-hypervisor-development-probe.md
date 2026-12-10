# Core Hypervisor development scaffold

The `family-core-hypervisor` development work now includes both an external
QEMU lifecycle probe and a separate Rust `QemuGuestManager` library. The Rust
manager starts QEMU as its child, configures a bounded TCG guest, and controls
pause/resume/quit through QMP. Its per-guest single-writer lock and private
checksummed journal bind the guest ID, kernel/initramfs/QEMU digests,
command-line digest, QMP socket, host boot
ID, PID start time, executable path, resources, and observed phase. Lifecycle
intent is written before QMP effects; a fresh manager process reconciles an
interrupted transition against QMP state before continuing.

The two-process smoke starts and pauses the guest in one manager process, then
lets that process exit while QEMU remains alive. A second process verifies the
recorded process identity, adopts the paused guest, resumes it, and stops it.
The guest emits a serial marker. The closed report binds the source files,
provisional inputs, profile, capabilities, family matrix, journal, and logs;
it validates after relocation.

Report:
`/tmp/ozmaos-ozmad-guest-manager-final4/qemu-ozmad-guest-manager-report.json`

SHA-256:
`2b617b4a134bd74e9a658c3062967a5f86bbafd1956aca0c2c903b3f0a7fdc0c`.

The smoke used QEMU 8.2.2 with TCG and arbitrary provisional kernel and
initramfs inputs. These inputs only gate the lifecycle exercise and do not
qualify a kernel, image, boot chain, KVM acceleration, or hardware. The paired
capability manifest marks the development library manager
`supported_with_limits` with `observed_only` enforcement. The actual Supervisor
VM workload backend remains explicitly unsupported.

The manager does not provide QMP arbitration with a soft node, workload
admission, cgroup resource enforcement, guest filesystem/network isolation,
guest capability discovery, device leases, or passthrough. A crash after QEMU
spawn but before the first durable process-identity record is not recovered.
The journal and QEMU child manager are development scaffolding, not a production
hypervisor or power-loss-qualified service.

Before the full process integration, a separate qemu-smoke harness exercised the `QemuVmWorkloadBackend`
through `LocalWorkloadStore::reconcile_system_owned_once`: one process commits
and starts a system-owned VM record, exits, and another process reopens the
store/backend, adopts the same QEMU child, and applies Stopped. The QEMU child
was launched with TCG and provisional Linux kernel/initramfs inputs. Logs are
`/tmp/svm2-start.log` (SHA-256
`6010cac0af9842bb06453b61d92ce9a89279d5a217443c2c83158d5772dfffb2`) and
`/tmp/svm2-adopt-stop.log` (SHA-256
`792927b3822e890a1dda3ed06b8d4a9d0b31433b2d7cc7fc1951a83e3ba6d28a`); final
backend journal SHA-256
`515c3f18b670d8712f7803ee096ae52e9f71f29fa968b46a8221ead481b5bbdb`. This
exercises the same system-owned store reconciliation API and selected backend
implementation, but does not boot the full `ozmad` Supervisor process or prove
host resource enforcement, guest isolation, QMP arbitration, or production
hypervisor support.

The qemu-smoke Supervisor was then exercised as a real standalone host process
with an isolated root-owned config/state tree. Generation 1 started the
system-owned VM; after SIGKILL, generation 2 reopened state and adopted the
same QEMU PID; after another SIGKILL and a durable Stopped request, generation
3 stopped the VM. The final backend journal records revision 2, phase stopped,
and guest ID `w-5c59016489b6fd4428f2fb03f805caca2a2bb236`; no matching QEMU
process remained. Logs `/tmp/ozsvm2-start.log` (SHA-256
`add2027f771c76b9fee74133f09410b0a816a9bf266c70d1fed4f48ca8fda535`),
`/tmp/ozsvm2-adopt.log` (SHA-256
`043a5ca627b30db214a3378faecf721e686068da40dd5375910a24d5730ab89f`), and
`/tmp/ozsvm2-stop.log` (SHA-256
`91c836fd9b5b063dc56701a4d202053efe2899240dbaf2ff08b06e1564d962c3`). The
final backend journal `/var/lib/ozsvm2/vm-state/workloads-v1.json` has SHA-256
`07279ac621132c2defdd0abf546ab8ea5a05f9e7dafbf3eb8bf8296696be3885`. This
proves the configured qemu-smoke Supervisor's process-restart lifecycle on one
host. It does not qualify independent power failure, guest isolation, resource
enforcement, QMP arbitration with another service, or production hypervisor
support.

The generic external-QEMU probe remains separate evidence:
`/tmp/ozmaos-qemu-vm-lifecycle-final-matrix-2026-12-10/qemu-vm-lifecycle-report.json`
(SHA-256
`2498e6c78a5628112b09fdaa5ca5d0bf484f932dc339e29157ee1396fd6e4d62`). It
boots and pauses/resumes a guest but is launched by the probe itself, not by
`ozmad`.

CI runs and uploads both development bundles. Hosted CI evidence is pending.
Neither report qualifies the Core Hypervisor family or a hardware platform.
