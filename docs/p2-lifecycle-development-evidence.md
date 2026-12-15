# P2 capability lifecycle development evidence

Status: **OzmaOS side partial; joined P2 gate remains open.**

- Shared candidate fixture: `docs/test-vectors/capability-worker-lifecycle-v1.json`
- Fixture SHA-256: `e9af0784cba805531ccea53c3698aeec421bf5f740bcbc8d76edcc8903033b69`
- OzmaOS test: `cargo test -p ozmad p2_shared_fixture_runs_through_recovery_revoke_stop_and_cleanup -- --nocapture`
- Result: passed on the development in-process `CapabilityWorkerControl` composition with synthetic membership/provider authority and a fake backend.

The test reads the fixture's qualified identities, dispatch lease, request IDs, grant sets, and lifecycle sequence. It prepares once, starts once, and delivers the one-use launch secret to a test child process. The child authenticates over the Unix worker socket; peer policy binds its kernel PID to the exact child and checks dispatch, generation, workload and SDK lease. The authenticated worker channel supplies readiness. The test discards the committed readiness reply, reopens both provider and dispatch journals, replays readiness exactly, and inspects the recovery marker. Because this provider has no safe same-owner readmission protocol, the test records that path as unsupported and reconciles by trusted revocation and fence/drain. It then calls stop idempotently and checks cleanup.

Verified in this development test:

- maximum concurrent fake owners: 1;
- unique committed start effects: 1 despite exact retry;
- fixture effective operation set equals the intersection of controller and provider test grants;
- SDK service-dispatch lease and Ozmad resource lease remain distinct;
- the resource reservation remains held until the exact newer drain acknowledgement;
- late readiness evidence is rejected after revocation; and
- stop after revocation is idempotent and does not fence twice.

Unsupported or not established:

- controller `NativeProcessBackend` has not run this fixture;
- no authenticated provider-grant signature or production broker endpoint is exercised (the worker socket is test-only);
- same-owner process readmission remains unsupported: after journal reopen, the persisted dispatch/workload tuple and process observation cannot restore the volatile authenticated worker session; the fixture now asserts that the exact dispatch/revision/generation start attempt returns `RecoveryRequired` without a second start or owner;
- controller adapter and production O1 workload backend are not composed, so this does not establish the joined P2 gate; and
- the fixture is a development candidate, not an SDK wire contract. A44 identity and provider-grant proposals remain pending joint review.
