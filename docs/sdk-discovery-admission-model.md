# SDK discovery and local admission model

`core/ozmad/src/sdk_discovery_admission.rs` joins provider capability,
local operation policy, and manifest operation grants before it returns an SDK
discovery result or reserves resources. Requests contain provider/workload
intent and resource claims; caller and owner identifiers, operation grants,
claim ceilings, and lease TTL limits come from the `SdkAdmissionPolicy`
implementation supplied by trusted host code.

Admission delegates to the existing `LocalAdmissionController`, preserving
its capacity freshness, enforcement strength, revision, replay, and receipt
rules. Unknown capacity can produce a denial receipt but never a reservation.
Release also requires the trusted policy/backend observer to confirm that the
exact reservation's workload is stopped. A request cannot assert that fact.

The shared discovery vector checks the intersection of provider, local, and
manifest operations. Four focused integration tests cover that vector,
denial-before-mutation, policy-derived caller/owner with exact admission
replay, unknown-capacity denial, and stop-gated release.

This is a typed local facade, not a broker route, C ABI operation, remote mesh
authority, or production admission service. The host must supply a correct
trusted policy and stopped-workload observer. No cross-platform SDK adapter,
authenticated discovery transport, or production policy source is integrated.
