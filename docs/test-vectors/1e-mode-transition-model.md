# Task 1E: mode-transition and data-duty model vectors

**Status:** local synthetic model vectors are exercised by
`core/ozmad/src/model/transition_model.rs` through `cargo test -p ozmad
transition_model`. The model mirrors the transition consistency rules in the
pinned SDK `tools/boot_integrity.py` (SHA-256
`91d5e7bfbea937526078e5304542097502d91855029fb84e0cb9a485e12d1e35`). It does
not execute Control, authenticate receipts, verify evidence, or appraise a
generation.

## Transition oracle

The test fixture uses the SDK claim fields `transitions[]`, `from`, `to`,
`base`, `status`, `requester`, `approval`, `decision`, `policies`, `receipts`,
and `duties`. A mode change and an image activation are distinct transition
kinds. A transition must change state, use the prior generation as `base`, be
recorded no later than the observation, and require a different approver from
the requester. A verified data duty needs evidence; all duties must be verified
before application; a blocked duty must leave the transition denied or held;
and verified status requires an enforcement receipt. The latest verified
transition must match the claimed mode and active generation, and that claim
must be appraised.

The local model additionally joins verified rollback/transition records to the
durable `GenerationManager` receipt provider. Joined validation accepts only a
committed `cutover` reconcile receipt whose caller-scoped request ID and plan
match the transition and whose resulting numeric generation matches its
target generation. Missing, unresolved/uncertain, wrong-generation, and
wrong-plan receipts cannot validate as verified. The manager counter is a
local synthetic generation number; it does not identify or attest an image.

Returning to protected mode requires fresh appraisal evidence for the target
generation. Data policy is explicit per transition: retain data, reseal it, or
deny the mode change. No policy implicitly wipes global data.

## Deterministic vectors

| ID | Steps | Required result |
|---|---|---|
| V1 mode change | Transition A/flexible → A/development with an independent approver, verified duty evidence, and enforcement receipt. Exercise a policy both with and without a local-mode-change requirement. | Accept only when the configured local requirement is met; active generation remains A. |
| V2 image activation | Transition A/flexible → B/flexible with base A. | Accept as activation; keep it distinct from mode change. |
| V3 no-op, stale base, self-authorization | In separate fixtures, use equal from/to, base older than `from.generation`, or requester equal to approver. | Reject each. |
| V4 blocked/pending duties | Try to apply a transition with a blocked or pending duty. | Blocked may only deny/hold; pending cannot be applied or verified. |
| V5 evidence and receipt | Mark a duty verified without evidence, or mark the transition verified without an enforcement receipt. | Reject each record. |
| V6 claimed state mismatch | Make the latest verified `to` differ from claim mode or active generation, or remove appraisal. | Reject the claim. |
| V7 data policy | Exercise retain, reseal, and deny policy outcomes. | Retain and reseal are explicit allowed model policies; deny leaves the transition denied. Never perform an implicit global wipe. |
| V8 return to protected | Change from development to protected for generation B with current appraisal; then test stale appraisal and appraisal for generation A. | Accept only fresh appraisal for B; reject stale or wrong-generation evidence. |
| V9 protected active-generation change | Activate generation A → B while remaining in protected mode; report claim active generation B with an appraisal for A, then with stale appraisal for B. | Reject both claims. Every protected claim, including protected-to-protected activation, requires fresh appraisal coverage for the claimed active generation. |

Passing these vectors is `model-tested` only. The SDK structural checker is not
Control enforcement or a cryptographic verifier. The joined local receipt
provider does not perform cutover or qualify external generation management.
