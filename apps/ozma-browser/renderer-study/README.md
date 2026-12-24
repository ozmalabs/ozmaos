# WebKit process memory pressure experiment

The [lab-only patch](experiment.patch) sets the WebKit context's construct-only
[memory-pressure-settings](https://webkitgtk.org/reference/webkit2gtk/stable/property.WebContext.memory-pressure-settings.html)
with a 64 MB reference limit and a two-second polling interval. The WebKit
kill threshold stays zero. This setting guides WebKit's own pressure response;
it does not impose a cgroup limit or explicitly evict tabs. The experimental
constructor uses an ephemeral data manager and checks the context and sandbox.
The unpatched release does not expose this switch.

Each series used one lab ELF, `--native-home`, the existing live ledger,
three additional seconds before each sample, and default/pressure followed
by pressure/default. All eight sessions passed the 61-event trace, six
memory/renderer probes and cleanup. PSS differences (pressure minus default,
KiB) use whole process trees:

| Tabs | First pair | Reversed | Replay pair | Replay reversed |
|---:|---:|---:|---:|---:|
| 1 | −4368 | −123655 | −807 | −1191 |
| 3 | +50195 | −128383 | −7227 | −8135 |
| 5 | +33339 | −136143 | −13799 | −14502 |
| 8 | −3118 | −19297 | −18328 | −20724 |
| 12 | −66563 | −30638 | −31478 | −31950 |
| 16 | −10508 | −41236 | −41362 | −44483 |

The initial series shared the host with other browser studies and shows
large variation even at one tab. The clean rebuild replay reproduced the
ELF and showed 2.9–3.1% lower PSS at sixteen tabs. No specific GC or cache
event was observed. Polling, energy use, responsiveness and interactions
with page history remain unqualified. Keep this experimental.

From the app directory, `python3 -B renderer-study/run.py` checks both
archives. Add a fresh output directory as an argument to build the isolated
copy and run four new arms. Requires the [scaling prerequisites](../scaling/README.md),
GNU patch, offline Cargo dependencies and a matching compiler and target.
The lab uses the scaling harness's digest input in its scratch directory;
the lab binary has no admission grant. No source or archive is overwritten.
