# B6 · Linux host admission checks

**Graphical admission is blocked.** The positive result covers a synthetic
`org.ozma.browser` liveness identity. No browser process is launched or granted
authority. The tests link the existing `ozmad` library in a separate Cargo
workspace. No trust catalog, daemon, system policy or browser default changes.

## Reproduce

From this directory on Linux with `/proc`, Rust, the AWS-LC build prerequisites,
cached locked dependencies, Python 3 and an existing browser release ELF:

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo fmt --check
cargo clippy --locked --offline --tests --no-deps -- -D warnings
B6_BROWSER=../target/release/ozma-browser cargo test --locked --offline --tests
python3 -B report.py ../target/release/ozma-browser | diff -u report.json -
```

`report.py` runs the tests itself. Supply the intended release build as its
argument; ELF format alone cannot establish provenance. Compare the recorded
SHA-256 with the accepted artifact separately. A different build changes the
digest. For a new reviewed build, capture stdout to a new JSON file. Cargo
diagnostics go to stderr. The report requires all five named successes and
omits credentials, keys, signatures, paths, PIDs and logs. Plain `cargo test`
without `B6_BROWSER` uses synthetic bytes for development only.

## Evidence boundaries

* **Host libraries:** fresh in-memory ML-DSA-65 keys sign reusable v3 metadata
  over the input digest. A fixture pins the public key and uses an in-memory
  replay guard with a fixed test challenge. Tests reject changed signatures,
  digest mismatches, another signer, wrong app policy, replay, empty host
  session, missing required capabilities and withheld operations. The names
  `org.ozma.desktop.session` and `org.ozma.display.connect` are synthetic probes.
  Even advertising either in the fixture yields no permitted required operation
  under Health-only policy. There is no corresponding grant in the current
  manifest operation map.
* **Session authority:** the test process supplies a real Linux process lifetime
  to an isolated `SessionRegistry`. The test acts as trusted binder. Only
  `Health` survives negotiation; optional workload submission and unrequested
  status access cannot widen it. A second authority handle sees denial before
  binding and after PID or session revocation. Unrelated logout leaves access
  intact. This checks authorization, without broker transport or desktop login.
* **Modeled workload teardown:** the real local admission controller, workload
  store and `DesktopSessionWorkloadStopper` use disposable files under the Cargo
  target. The test supervisor supplies synthetic owners, policy, clock, capacity,
  digest and backend observations. Failed stop retains 80 units; retry observes
  the exact stopped revision and leaves 40 reserved for the other running owner.
  Backend security capabilities are simulated. Session revocation and workload
  stop are exercised separately; no launcher orchestration or OS cleanup proven.

## Display and session boundary

Run these from the application directory with `xauth`, `xdpyinfo`, Xvfb,
XTest and D-Bus installed. No active desktop or system credentials are used.

```sh
rustc --edition=2021 --test admission/display_model.rs -o target/display-model
./target/display-model
python3 -B admission/display.py target/release/ozma-browser
```

The [model](display_model.rs) checks the proposed intersection of host
support, signed request, local policy, isolated compositor, accepted binary,
instance and exact session identity. A reused display with a new generation
requires a new binding. The positive test uses hypothetical grants only.

The [live display test](display.json) starts two private X servers without
TCP listeners. Matching cookies worked; absent and crossed cookies failed
in both directions. The release browser refused the mismatched endpoint and
opened Home on its own display. The other server remained usable after quit.
This measures X server authentication. Same-UID clients can potentially
read each other's files, and X11 clients sharing a display are not isolated.
The probe does not establish an authenticated desktop session or a production
compositor boundary. The browser still has no graphical Supervisor grant.

## Remaining gates

* **B7:** independent hardware and matched browser workload evidence remains open.
* **B8:** require supported session/display grants, compositor isolation and
  sandbox evidence, trusted launch of the accepted artifact, logout revocation
  and observed process-tree cleanup on the image, plus boot/update/rollback
  checks. Health authorization cannot clear these gates.
