# Workload lifecycle conformance runner

[`scripts/run-workload-lifecycle-conformance.py`](../scripts/run-workload-lifecycle-conformance.py)
runs focused selectors for the shared fake and test-only native-process
adapters, restart uncertainty, desired-state convergence, owner-scoped stop,
admitted exact replay, and reservation release after an observed stopped
revision. It fails on Cargo errors, failed tests, and selectors that match zero
tests. An optional `--report PATH` records commands, tool versions, source
hashes, test counts, coverage, and limitations as JSON.

The admitted service also covers process-reopen recovery for an app-owned
workload: an authenticated exact Submit retry reuses the durable reservation
link and resumes one backend reconciliation pass. The retry fingerprint binds
the workload intent and trusted policy, while the admission CAS revision is
still checked when creating the original reservation and is excluded from the
replay identity because it changes during recovery. This remains local
process-crash coverage; it does not prove physical power-loss recovery or
production app authority.

The development checks do not qualify the native-process backend's production
containment: its shared lifecycle fixture uses the test-only uncontained launch
bypass. They also do not exercise OCI, VM, WASM, hardware, continuous
reconciliation, or cross-platform lifecycle providers.

The current workload contract has no separate readiness or cancellation
operation. The report marks both uncovered. In particular, a stopped desired
state is not described as cancellation, and observed `Running` is not treated
as an application-readiness signal.
