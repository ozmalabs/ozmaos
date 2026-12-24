# B6.2 · Browser teardown on a Linux host

From `apps/ozma-browser/teardown`, as an ordinary user:

```sh
python3 -B -m unittest -v
python3 -B run.py > evidence.json
```

Use the existing `../target/release/ozma-browser` and its normal sandboxed
runtime. Requires Python 3.9+, writable `/tmp`, Xvfb, xvfb-run,
xauth, libX11, libXtst, dbus-run-session, fusermount3 for portal cleanup,
procfs, unified cgroup v2 with `cgroup.kill`, and a running systemd user
manager permitting transient services and delegation. No root fallback.
Check the command exit status and top-level `passed`. The JSON records the
binary SHA-256 and per-run process identities; these vary between runs.

The harness creates a bounded transient user service, clears the desktop
environment, and starts a private temporary home, Xvfb without TCP, and
session bus. It uses `../tests/fixture.py` and `../tests/xdriver.py`.
Each launcher writes **itself** into a new empty child cgroup before exec.
The probe checks the browser, WebKit network and web processes, loopback
DOM/Promise/fetch callback and the browser PID on the resulting window.

1. Send `WM_DELETE_WINDOW` to that window and require exit 0.
2. Launch afresh. Simulate revocation by writing `1` to that browser's
   `cgroup.kill` and require termination by SIGKILL (Python status −9).

In both arms a separate sleep child in the parent cgroup must retain its
PID and `/proc` start ticks. The harness then retires its own sentinel.
It samples cgroup members by PID and start ticks, reaps adopted helpers as
a subreaper, requires all sampled identities gone and the recursive
`cgroup.events` populated flag clear, then removes the leaf. Sampling can
miss short-lived helpers. The recursive check covers remaining live tasks
even if parentage changes. No process is signaled by name or sampled PID.

Readiness, drain and fallback drain limits are 20, 8 and 4 seconds per arm.
The service has a 90-second runtime limit and 5-second stop timeout; the
outer command waits at most 105 seconds for systemd-run. On this host the
private portal can leave a disconnected FUSE mount. Cleanup targets only
`fuse.portal` at the generated home's `doc` path before removing that home.
Child output is discarded; the report omits environment, command lines,
URLs, display credentials, bus addresses and arbitrary process names.

The retained run observed eight identities per arm, both expected exits,
empty subtrees and a surviving sentinel. This is **test orchestration**.
It does not exercise OzmaOS Supervisor, broker grant withdrawal, actual
logout, hostile cgroup escape, hardware or a bootable image. The fixture
uses loopback; this test does not enforce network isolation.
