# Controller P1 grid pilot evidence

This retained summary records the P1 joined-slice result reported by the Rust
controller migration team. The source report is in the separate controller
worktree at `ozma-p1/ozma-controller/gate/P1-RESULTS.md`, branch
`controller-migration/p1-grid`, commit `733d4ab04568f1ca392f78565805e6a3d64242f5`.
The release gate was run from commit
`4859c9dbf4b19d142531102035b89e87ecea71f5`; source report SHA-256 is
`14d608555e57f4964511b899cf4e2ebfab3d3289ca11da44ae046fab3215366c`.

## Result

The same Rust controller edge served the grid capability from the legacy
Python controller, a Python worker, and a Rust worker. All 42 HTTP fixture
steps were identical. Denied-access and node-registration compatibility
passed. The rollback rehearsal moved Rust → Python → legacy while under load:

- 4,813 requests were exercised.
- All 1,288 committed claims were retained.
- Sampling found one live owner at every sample.
- Grid unavailability was 1.3–1.7 seconds per switch.

The gate also passed build, Clippy, and tests for `ozma-grid` and
`ozma-controller`. It is controller migration and rollback evidence; it does
not exercise an Ozmad workload backend. The split-worker path used a core-local
legacy JWT shim and `legacy:<sub>` principal, so it does not validate qualified
mesh identity or production peer authority.

## P2 boundary

P1 does not establish manifest → dispatch template → instance → lease mapping,
Ozmad launch delivery, application readiness, process restart readmission,
provider revocation cleanup, or workload stop/drain. Those remain in the A4/P2
ledger entry and require the separate joined controller-to-Ozmad pilot.

## Conventional-host supervisor baseline for P2

The B1 conventional-host supervisor documentation is in the separate
`ozma-b1/ozma-capability-workload/README.md` worktree on branch
`controller-migration/b1-capability`; that worktree currently points to
`ab753a4e5`. The supplied `54a346847` commit is a revert/test commit in that
branch's history, not the supervisor's implementation commit. The branch
implementation documents a journaled single owner, held-before-exec spawn,
readiness through hello/register/health/serve, fencing before restart,
readmission after controller restart, and honest enforcement reporting.
Its evidence is Linux native-host development only; it does not qualify an
Ozmad backend or prove the joined P2 lifecycle.
