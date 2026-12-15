# Controller B1 conventional-host supervisor evidence

This note pins the controller-side supervisor evidence referenced by the
OzmaOS O1/P2 ledger. The source is the `ozma` worktree on branch
`controller-migration/b1-capability`, commit
`ab753a4e573cb60482300fcdb1721760aafb4f3d`. The source file was
`ozma-capability-workload/README.md`, SHA-256
`ec08d4db90ef424f36b302eb631aeba22f7f556fdb26e873561395161544bce3`.

The development supervisor implements the B1 workload trait's
`capabilities`, `inspect`, `apply`, and `prepare_launch` operations. Workload
records select only a locally registered artifact digest; executable,
arguments, working directory, environment, user, and limits come from trusted
local launch configuration. It verifies the configured artifact before each
start. The launch socket and generation handle are delivered through the
`OZMA_CAPABILITY_SOCKET` and `OZMA_CAPABILITY_LAUNCH_HANDLE` environment
variables, never through argv.

Its journal records one owner per capability instance. Start holds the child
before exec until PID and process start time are journaled and containment is
established. On controller restart it checks PID, start time, boot ID, process
group and cgroup state before readmitting the recorded generation. Failed
adoption fences and confirms the old worker is gone before replacement.
Readiness requires the worker's authenticated hello, registration, health,
and serve sequence. Enforcement reporting distinguishes hard, best-effort,
and unsupported modes.

This is controller host-supervisor development evidence. It does not qualify
the OzmaOS provider, its authenticated O1 transport, the joined P2 lifecycle,
or production containment. OzmaOS keeps the provider implementation and the
controller lead keeps the adapter implementation as separate work.
