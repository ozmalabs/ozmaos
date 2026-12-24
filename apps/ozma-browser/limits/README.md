# Wave 3, step 1: constrained Linux tab exercise

From this directory, with the existing executable in `../target/release/`,
Python 3, the tab test's Xvfb/D-Bus dependencies, readable procfs and a user
systemd manager with cgroup v2 memory accounting and `memory.peak`:

```sh
python3 -B test_run.py
python3 -IB run.py new-results
```

Use a fresh output directory each time. The first command checks the saved
records and negative cases without opening a display. The second runs four
sequential scopes with swap capped at zero. Each worker waits for verification
of its unique scope, `memory.max`, the minimum of that and all visible ancestor
limits, and `memory.swap.max`. A zero local swap cap also sets the effective
swap cap to zero. The unchanged `tests/tabs.py` supplies the isolated home,
loopback pages, private Xvfb and D-Bus session, and software rendering.

An observer outside the scope reads `cgroup.procs` roughly every 100 ms.
Joint observations require the release executable (inode check), WebKit web
and network processes (Linux truncated comm names) in the same enumeration.
These are sampled observations; short-lived helpers may be missed. The worker
holds the scope open after the exercise for final counters. The 90 s private
session timeout is backed by a 105 s observer deadline and a 120 s systemd
runtime limit. A failed arm returns an overall failure even if later arms pass;
the harness stops if it cannot confirm scope removal. An abrupt loss of the
worker can leave only the last observed counters, insufficient to certify a pass.

## Saved run

`results/` contains aggregate measurements, fixed test labels and SHA-256
digests of the two inputs. Scope charges include the worker, test infrastructure
and browser. `joint_current_bytes` is the largest sampled `memory.current`
during joint observations. `after.current_bytes` is residual usage before the
worker exits. `after.peak_bytes` is the kernel high-water mark through that
reading. Browser-tree PSS apportions shared mappings; RSS can count them
repeatedly. Neither measures cgroup charges directly.

| Effective MiB | Joint observations | Largest joint current (bytes) | Peak (bytes) | Final current (bytes) | Three-tab PSS (KiB) | Result |
|---:|---:|---:|---:|---:|---:|:---|
| 4096 | 91 | 230293504 | 230322176 | 9977856 | 287952 | Pass |
| 2048 | 91 | 225095680 | 228909056 | 8187904 | 288096 | Pass |
| 1024 | 92 | 228679680 | 229179392 | 8056832 | 222773 | Pass |
| 512 | 92 | 226177024 | 228864000 | 8024064 | 213877 | Pass |

All four arms had zero `max`, `oom`, `oom_kill` and `oom_group_kill` events,
five complete rollup samples each (1 → 2 → 3 → 2 → 1), zero missing rollups,
and successful Ctrl+Q, test and scope exits. Each scope disappeared before
the next arm. `gui_passed` requires advancing JS ticks on the original visits,
independent Back navigation in alpha and beta (refetch allowed), and closing
and reopening gamma with a new visit. These checks are inherited from the
unchanged test. One short run per cap on this host establishes no physical
device qualification, pressure threshold, long-run stability or real-site cost.
