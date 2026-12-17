//! Development-only broker adapter for the durable admission/workload saga.
//!
//! The request carries workload intent only. Owner, resource claims, TTL, and
//! admission CAS revision are supplied by policy from authenticated context.
//! The runtime handler selects this adapter only when it has trusted admission
//! state; its default remains deny-only. The Supervisor attaches its
//! configured native backend only when backend and capacity policy are ready,
//! then runs one durable reconciliation pass after Submit or Stop. An
//! authenticated exact Submit retry can reconcile committed desired state
//! after reopen.

use crate::admission::{
    LocalAdmissionController, MonotonicClock, ResourceClaim, ResourceDimension,
};
use crate::admitted_workload::{
    AdmittedWorkloadCoordinator, AdmittedWorkloadSubmit, WorkloadStorageScopeResolver,
};
use crate::broker::{BrokerFault, BrokerRequest, Operation, RequestHandler};
use crate::workload::{
    reconcile_workload, BackendKind, DesiredPhase, LocalWorkloadStore, ObservedPhase,
    WorkloadBackend, WorkloadId, WorkloadOwnerId, WorkloadRequirements, WorkloadStopMutation,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct TrustedAdmissionPolicy {
    pub requirements: WorkloadRequirements,
    /// `None` binds the CAS to the controller's current revision immediately
    /// before admission. Supply `Some` only when policy intentionally pins a
    /// previously observed revision.
    pub expected_admission_revision: Option<u64>,
    pub lease_ttl_ms: u64,
    pub claims: BTreeMap<ResourceDimension, ResourceClaim>,
}

/// Every field returned here must come from authenticated/local policy state.
pub trait AdmittedWorkloadPolicy<C> {
    fn owner(&self, context: &C) -> Result<WorkloadOwnerId, BrokerFault>;
    fn for_submit(
        &self,
        context: &C,
        backend: BackendKind,
        artifact_digest: &str,
    ) -> Result<TrustedAdmissionPolicy, BrokerFault>;
    fn authorize_existing(&self, context: &C, owner: &WorkloadOwnerId) -> Result<(), BrokerFault>;
}

pub struct AdmittedWorkloadService<'a, K, P> {
    admission: Option<&'a mut LocalAdmissionController<K>>,
    workloads: &'a mut LocalWorkloadStore,
    backend: Option<&'a mut dyn WorkloadBackend>,
    policy: P,
    storage_scope_resolver: Option<&'a dyn WorkloadStorageScopeResolver>,
}

impl<'a, K: MonotonicClock, P> AdmittedWorkloadService<'a, K, P> {
    pub fn new(
        admission: Option<&'a mut LocalAdmissionController<K>>,
        workloads: &'a mut LocalWorkloadStore,
        policy: P,
    ) -> Self {
        Self {
            admission,
            workloads,
            backend: None,
            policy,
            storage_scope_resolver: None,
        }
    }

    pub fn with_storage_scope_resolver(
        mut self,
        resolver: &'a dyn WorkloadStorageScopeResolver,
    ) -> Self {
        self.storage_scope_resolver = Some(resolver);
        self
    }

    /// Attach a trusted execution backend. The backend runs only after the
    /// admission reservation and desired mutation have been durably committed.
    /// Without a backend, Submit and Stop remain durable intent and report
    /// execution as pending.
    pub fn with_backend(mut self, backend: &'a mut dyn WorkloadBackend) -> Self {
        self.backend = Some(backend);
        self
    }

    /// Borrow the exact workload store already owned by this admitted service
    /// for one serialized runtime operation. O1 composition can use this to
    /// build an operation-scoped adapter without opening a second writer for
    /// the same path. This does not confer authorization or expose a backend.
    pub(crate) fn with_workload_store<R>(
        &mut self,
        operation: impl FnOnce(&mut LocalWorkloadStore) -> R,
    ) -> R {
        operation(self.workloads)
    }

    /// Return enforcement declarations from the already selected backend.
    /// This is read-only metadata and does not admit work or execute effects.
    pub(crate) fn backend_capabilities(&self) -> Option<crate::workload::BackendCapabilities> {
        self.backend.as_deref().map(WorkloadBackend::capabilities)
    }

    /// Called only by a trusted backend observer after it has durably recorded
    /// the exact stopped desired revision as observed stopped.
    pub fn confirm_observed_stopped(
        &mut self,
        owner: &WorkloadOwnerId,
        id: &WorkloadId,
    ) -> Result<bool, BrokerFault> {
        let Some(admission) = self.admission.as_deref_mut() else {
            return Err(BrokerFault::Denied);
        };
        AdmittedWorkloadCoordinator::new(admission, self.workloads)
            .release_after_observed_stop(owner, id)
            .map_err(map_error)
    }

    /// Reconcile durable desired state after a mutation. Backend errors leave
    /// the reservation held and are represented by the observed workload
    /// state; only an exact durable stopped observation can release capacity.
    fn reconcile_mutation(
        &mut self,
        owner: &WorkloadOwnerId,
        id: &WorkloadId,
    ) -> Result<(bool, bool), BrokerFault> {
        let backend_converged = if let Some(backend) = self.backend.as_deref_mut() {
            // A failed pass may still have durably observed this workload
            // before another workload failed. Inspect the target's journal
            // state below; never infer release from the backend return value.
            reconcile_workload(self.workloads, backend, id).is_ok()
        } else {
            false
        };
        let snapshot = self.workloads.snapshot();
        let stopped_revision_observed = matches!(
            (snapshot.desired(id), snapshot.observed(id)),
            (Some(desired), Some(observed))
                if desired.phase == DesiredPhase::Stopped
                    && observed.phase == ObservedPhase::Stopped
                    && observed.applied_revision == Some(desired.revision)
        );
        if stopped_revision_observed {
            self.confirm_observed_stopped(owner, id)
                .map(|released| (released, backend_converged))
        } else {
            Ok((false, backend_converged))
        }
    }

    fn execution_state(&self, id: &WorkloadId) -> &'static str {
        let snapshot = self.workloads.snapshot();
        let Some(desired) = snapshot.desired(id) else {
            return "pending";
        };
        let Some(observed) = snapshot.observed(id) else {
            return "pending";
        };
        if desired.phase == DesiredPhase::Prepared && observed.satisfies(desired) {
            return "prepared";
        }
        if observed.applied_revision != Some(desired.revision) {
            return "pending";
        }
        match (desired.phase, observed.phase) {
            (DesiredPhase::Running, ObservedPhase::Running) => "running",
            (DesiredPhase::Prepared, ObservedPhase::Absent | ObservedPhase::Stopped) => "prepared",
            (DesiredPhase::Stopped, ObservedPhase::Stopped) => "stopped",
            (_, ObservedPhase::Failed) => "failed",
            (_, ObservedPhase::Lost) => "uncertain",
            _ => "pending",
        }
    }

    /// Stop every workload currently owned by a trusted local session owner.
    /// The owner is supplied by `TrustedAppLauncher`'s logout plan, never by a
    /// broker request. Stop intents are persisted before reconciliation and
    /// this method returns success only after the exact desired stopped
    /// revision is durably observed. Uncertainty leaves the reservation held.
    pub fn stop_owned_workloads_and_wait(
        &mut self,
        owner: &WorkloadOwnerId,
        timeout: Duration,
    ) -> Result<(), BrokerFault> {
        let snapshot = self.workloads.snapshot();
        let ids = snapshot
            .iter()
            .filter_map(|(id, _, _)| (snapshot.owner(id) == Some(owner)).then_some(id.clone()))
            .collect::<Vec<_>>();

        let started = Instant::now();
        for id in ids {
            let snapshot = self.workloads.snapshot();
            if snapshot.owner(&id) != Some(owner) {
                return Err(BrokerFault::Conflict);
            }
            let desired = snapshot
                .desired(&id)
                .ok_or(BrokerFault::Unavailable)?
                .clone();
            if desired.phase != DesiredPhase::Stopped {
                let canonical = serde_json::to_vec(&(
                    "desktop_session_logout",
                    owner.as_str(),
                    id.as_str(),
                    desired.revision,
                ))
                .map_err(|_| BrokerFault::Unavailable)?;
                let digest = hex(&Sha256::digest(&canonical));
                let request_id = format!("desktop-logout-{}", &digest[..32]);
                self.workloads
                    .stop_idempotent(WorkloadStopMutation {
                        owner: owner.clone(),
                        request_id,
                        request_digest: digest,
                        id: id.clone(),
                        expected_workload_revision: desired.revision,
                    })
                    .map_err(map_error)?;
            }

            loop {
                self.reconcile_mutation(owner, &id)?;
                let snapshot = self.workloads.snapshot();
                let stopped = matches!(
                    (snapshot.desired(&id), snapshot.observed(&id)),
                    (Some(desired), Some(observed))
                        if desired.phase == DesiredPhase::Stopped
                            && observed.phase == ObservedPhase::Stopped
                            && observed.applied_revision == Some(desired.revision)
                );
                if stopped {
                    break;
                }
                let elapsed = started.elapsed();
                if elapsed >= timeout {
                    return Err(BrokerFault::Unavailable);
                }
                std::thread::sleep(Duration::from_millis(10).min(timeout - elapsed));
            }
        }
        Ok(())
    }
}

impl<K: MonotonicClock, P> crate::trusted_launcher::DesktopSessionWorkloadStopper
    for AdmittedWorkloadService<'_, K, P>
{
    fn stop_owned_workloads(&mut self, owner: &str, timeout: Duration) -> io::Result<()> {
        let owner = WorkloadOwnerId::parse(owner.to_owned())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid workload owner"))?;
        self.stop_owned_workloads_and_wait(&owner, timeout)
            .map_err(|fault| io::Error::other(format!("desktop workload stop failed: {fault:?}")))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    workload_id: String,
    expected_store_revision: u64,
    backend: BackendKind,
    artifact_digest: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stop {
    workload_id: String,
    expected_workload_revision: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Get {
    workload_id: String,
}

impl<K: MonotonicClock, X, P: AdmittedWorkloadPolicy<X>> RequestHandler<X>
    for AdmittedWorkloadService<'_, K, P>
{
    fn handle(&mut self, context: &X, request: &BrokerRequest) -> Result<Value, BrokerFault> {
        // An absent controller/policy is a hard deny; there is no fallback to
        // the unadmitted desired-state service.
        if self.admission.is_none() {
            return Err(BrokerFault::Denied);
        }
        match request.operation {
            Operation::WorkloadSubmit => {
                let body: Submit = serde_json::from_value(request.payload.0.clone())
                    .map_err(|_| BrokerFault::InvalidRequest)?;
                let id = WorkloadId::parse(body.workload_id.clone()).map_err(map_error)?;
                let owner = self.policy.owner(context)?;
                if let Some(existing) = self.workloads.snapshot().owner(&id) {
                    self.policy
                        .authorize_existing(context, existing)
                        .map_err(mask_owner)?;
                }
                let mut trusted =
                    self.policy
                        .for_submit(context, body.backend, &body.artifact_digest)?;
                if let Some(resolver) = self.storage_scope_resolver {
                    if let Some(storage_claim_bytes) =
                        resolver.configured_storage_claim_bytes(&owner, &id)
                    {
                        if resolver.resolve(&owner, &id).is_none() {
                            return Err(BrokerFault::Denied);
                        }
                        let maximum = resolver
                            .maximum_storage_claim_bytes(&owner, &id)
                            .filter(|maximum| *maximum > 0)
                            .ok_or(BrokerFault::Denied)?;
                        if storage_claim_bytes == 0 || storage_claim_bytes > maximum {
                            return Err(BrokerFault::Denied);
                        }
                        trusted.claims.insert(
                            ResourceDimension::StorageBytes,
                            ResourceClaim {
                                units: storage_claim_bytes,
                                minimum_enforcement:
                                    crate::admission::MinimumEnforcement::ObserveOnly,
                            },
                        );
                    }
                }
                let admission = self.admission.as_deref_mut().ok_or(BrokerFault::Denied)?;
                let expected_admission_revision = match trusted.expected_admission_revision {
                    Some(revision) => revision,
                    None => admission.snapshot().map_err(map_error)?.revision,
                };
                let coordinator = AdmittedWorkloadCoordinator::new(admission, self.workloads);
                let mut coordinator = if let Some(resolver) = self.storage_scope_resolver {
                    coordinator.with_storage_scope_resolver(resolver)
                } else {
                    coordinator
                };
                let reply = coordinator
                    .submit(AdmittedWorkloadSubmit {
                        owner: owner.clone(),
                        request_id: request.request_id.clone(),
                        expected_store_revision: body.expected_store_revision,
                        workload_id: id.clone(),
                        backend: body.backend,
                        phase: DesiredPhase::Running,
                        artifact_digest: body.artifact_digest,
                        requirements: trusted.requirements,
                        expected_admission_revision,
                        lease_ttl_ms: trusted.lease_ttl_ms,
                        claims: trusted.claims,
                    })
                    .map_err(map_error)?;
                let execution = if reply.workload.as_ref().is_some_and(|workload| {
                    workload.result.disposition
                        == crate::workload::MutationDisposition::DesiredCommitted
                }) {
                    // Reconciliation is best effort after the desired record
                    // is durable. The GET route exposes observed state if the
                    // backend cannot converge during this pass.
                    let (_, backend_converged) = self.reconcile_mutation(&owner, &id)?;
                    if backend_converged {
                        self.execution_state(&id)
                    } else {
                        "pending"
                    }
                } else {
                    "pending"
                };
                Ok(
                    json!({"admission": reply.admission, "reservation_id": reply.reservation_id,
                    "workload": reply.workload.map(|w| json!({"disposition":w.result.disposition,"store_revision":w.result.store_revision,"workload_revision":w.result.workload_revision,"replayed":w.replayed})),
                    "execution": execution}),
                )
            }
            Operation::WorkloadStop => {
                let body: Stop = serde_json::from_value(request.payload.0.clone())
                    .map_err(|_| BrokerFault::InvalidRequest)?;
                let id = WorkloadId::parse(body.workload_id.clone()).map_err(map_error)?;
                let stored_owner = self
                    .workloads
                    .snapshot()
                    .owner(&id)
                    .ok_or(BrokerFault::NotFound)?;
                self.policy
                    .authorize_existing(context, stored_owner)
                    .map_err(mask_owner)?;
                let owner = self.policy.owner(context)?;
                if &owner != stored_owner {
                    return Err(BrokerFault::NotFound);
                }
                let canonical = serde_json::to_vec(&(
                    request.protocol_version,
                    &request.request_id,
                    "workload_stop",
                    &body,
                ))
                .map_err(|_| BrokerFault::InvalidRequest)?;
                let digest = hex(&Sha256::digest(canonical));
                let reply = self
                    .workloads
                    .stop_idempotent(WorkloadStopMutation {
                        owner: owner.clone(),
                        request_id: request.request_id.clone(),
                        request_digest: digest,
                        id: id.clone(),
                        expected_workload_revision: body.expected_workload_revision,
                    })
                    .map_err(map_error)?;
                let (released, execution) = if reply.result.disposition
                    == crate::workload::MutationDisposition::DesiredCommitted
                {
                    let (released, backend_converged) = self.reconcile_mutation(&owner, &id)?;
                    let execution = if backend_converged {
                        self.execution_state(&id)
                    } else {
                        "pending"
                    };
                    (released, execution)
                } else {
                    (false, self.execution_state(&id))
                };
                Ok(
                    json!({"disposition":reply.result.disposition,"store_revision":reply.result.store_revision,"workload_revision":reply.result.workload_revision,"execution":execution,"capacity":if released {"released"} else {"held_until_observed_stopped"},"replayed":reply.replayed}),
                )
            }
            Operation::WorkloadGet => {
                let body: Get = serde_json::from_value(request.payload.0.clone())
                    .map_err(|_| BrokerFault::InvalidRequest)?;
                let id = WorkloadId::parse(body.workload_id).map_err(map_error)?;
                let owner = self
                    .workloads
                    .snapshot()
                    .owner(&id)
                    .ok_or(BrokerFault::NotFound)?;
                self.policy
                    .authorize_existing(context, owner)
                    .map_err(mask_owner)?;
                let snapshot = self.workloads.snapshot();
                Ok(
                    json!({"store_revision":snapshot.revision(), "desired":snapshot.desired(&id), "observed":snapshot.observed(&id)}),
                )
            }
            _ => Err(BrokerFault::Unsupported),
        }
    }
}

fn mask_owner(error: BrokerFault) -> BrokerFault {
    if error == BrokerFault::Denied {
        BrokerFault::NotFound
    } else {
        error
    }
}
fn map_error(error: impl std::fmt::Display) -> BrokerFault {
    let s = error.to_string();
    if s.contains("invalid") {
        BrokerFault::InvalidRequest
    } else if s.contains("not found") || s.contains("access denied") {
        BrokerFault::NotFound
    } else if s.contains("capacity") || s.contains("resource exhausted") {
        BrokerFault::ResourceExhausted
    } else if s.contains("conflict") || s.contains("reused") {
        BrokerFault::Conflict
    } else {
        BrokerFault::Unavailable
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::UnknownCapacityReason;
    use crate::broker::{
        serve_one, PeerCredentials, RequestAuthorizer, StrictJson, PROTOCOL_VERSION,
    };
    use crate::workload::{BackendCapabilities, EnforcementLevel, WorkloadError, WorkloadObserved};
    use serde_json::json;
    use std::{
        cell::Cell,
        fs,
        io::{Read, Write},
        os::unix::{fs::PermissionsExt, net::UnixStream},
        path::PathBuf,
        rc::Rc,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Clock(Rc<Cell<u64>>);
    impl MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            self.0.get()
        }
    }
    struct Auth(WorkloadOwnerId);
    impl RequestAuthorizer for Auth {
        type Context = WorkloadOwnerId;
        fn authorize(
            &mut self,
            _: PeerCredentials,
            _: &BrokerRequest,
        ) -> Result<Self::Context, BrokerFault> {
            Ok(self.0.clone())
        }
    }
    struct Policy;
    impl AdmittedWorkloadPolicy<WorkloadOwnerId> for Policy {
        fn owner(&self, context: &WorkloadOwnerId) -> Result<WorkloadOwnerId, BrokerFault> {
            Ok(context.clone())
        }
        fn for_submit(
            &self,
            _: &WorkloadOwnerId,
            _: BackendKind,
            _: &str,
        ) -> Result<TrustedAdmissionPolicy, BrokerFault> {
            Ok(TrustedAdmissionPolicy {
                requirements: WorkloadRequirements::default(),
                expected_admission_revision: None,
                lease_ttl_ms: 100,
                claims: BTreeMap::from([(
                    ResourceDimension::MemoryBytes,
                    ResourceClaim {
                        units: 40,
                        minimum_enforcement: crate::admission::MinimumEnforcement::Hard,
                    },
                )]),
            })
        }
        fn authorize_existing(
            &self,
            context: &WorkloadOwnerId,
            owner: &WorkloadOwnerId,
        ) -> Result<(), BrokerFault> {
            if context == owner {
                Ok(())
            } else {
                Err(BrokerFault::Denied)
            }
        }
    }

    struct StoragePolicy;
    impl AdmittedWorkloadPolicy<WorkloadOwnerId> for StoragePolicy {
        fn owner(&self, context: &WorkloadOwnerId) -> Result<WorkloadOwnerId, BrokerFault> {
            Ok(context.clone())
        }
        fn for_submit(
            &self,
            _: &WorkloadOwnerId,
            _: BackendKind,
            _: &str,
        ) -> Result<TrustedAdmissionPolicy, BrokerFault> {
            Ok(TrustedAdmissionPolicy {
                requirements: WorkloadRequirements::default(),
                expected_admission_revision: None,
                lease_ttl_ms: 100,
                claims: BTreeMap::from([(
                    ResourceDimension::StorageBytes,
                    ResourceClaim {
                        units: 20,
                        minimum_enforcement: crate::admission::MinimumEnforcement::Hard,
                    },
                )]),
            })
        }
        fn authorize_existing(
            &self,
            context: &WorkloadOwnerId,
            owner: &WorkloadOwnerId,
        ) -> Result<(), BrokerFault> {
            if context == owner {
                Ok(())
            } else {
                Err(BrokerFault::Denied)
            }
        }
    }

    struct TestStorageScope;
    impl WorkloadStorageScopeResolver for TestStorageScope {
        fn resolve(
            &self,
            _: &WorkloadOwnerId,
            _: &WorkloadId,
        ) -> Option<crate::admission::StorageReservationScope> {
            Some(crate::admission::StorageReservationScope {
                accounting_pool_id: "root-pool".into(),
                volume_id: "dashboard-data".into(),
                exclusive: true,
            })
        }

        fn maximum_storage_claim_bytes(&self, _: &WorkloadOwnerId, _: &WorkloadId) -> Option<u64> {
            Some(4096)
        }
    }

    #[derive(Default)]
    struct FakeBackend {
        observed: BTreeMap<WorkloadId, WorkloadObserved>,
        fail_stop: Rc<Cell<bool>>,
    }

    impl WorkloadBackend for FakeBackend {
        fn capabilities(&self) -> BackendCapabilities {
            let mut capabilities = BackendCapabilities::default();
            capabilities.declare(
                crate::workload::WorkloadCapability::TrustedArtifactVerification,
                EnforcementLevel::Hard,
            );
            capabilities.declare(
                crate::workload::WorkloadCapability::ProcessTreeContainment,
                EnforcementLevel::Hard,
            );
            capabilities
        }

        fn inspect(&mut self, id: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
            Ok(self
                .observed
                .get(id)
                .cloned()
                .unwrap_or_else(WorkloadObserved::absent))
        }

        fn apply(
            &mut self,
            desired: &crate::workload::WorkloadDesired,
        ) -> Result<(), WorkloadError> {
            if desired.phase == DesiredPhase::Stopped && self.fail_stop.get() {
                return Err(WorkloadError::Backend("simulated stop failure".into()));
            }
            let phase = match desired.phase {
                DesiredPhase::Prepared => return Err(WorkloadError::Lost),
                DesiredPhase::Running => ObservedPhase::Running,
                DesiredPhase::Stopped => ObservedPhase::Stopped,
            };
            self.observed.insert(
                desired.id.clone(),
                WorkloadObserved {
                    phase,
                    applied_revision: Some(desired.revision),
                    failure: None,
                },
            );
            Ok(())
        }
    }

    #[test]
    fn backend_reconciliation_reports_pending_and_holds_until_exact_stop_revision() {
        let dir = temp_dir("reconcile-stop");
        {
            let mut admission = open_admission(&dir.join("admission.json"), 100);
            let mut store = LocalWorkloadStore::open(dir.join("workload.json")).unwrap();
            let mut backend = FakeBackend::default();
            let fail_stop = backend.fail_stop.clone();
            let owner = WorkloadOwnerId::parse("app.alice").unwrap();
            let id = WorkloadId::parse("demo").unwrap();
            let mut service =
                AdmittedWorkloadService::new(Some(&mut admission), &mut store, Policy)
                    .with_backend(&mut backend);

            let submitted = service
                .handle(
                    &owner,
                    &request(
                        "reconcile-submit",
                        Operation::WorkloadSubmit,
                        json!({
                            "workload_id":"demo",
                            "expected_store_revision":0,
                            "backend":"native_process",
                            "artifact_digest":DIGEST
                        }),
                    ),
                )
                .unwrap();
            assert_eq!(submitted["execution"], "running");
            assert_eq!(
                service
                    .admission
                    .as_deref_mut()
                    .unwrap()
                    .snapshot()
                    .unwrap()
                    .reserved[&ResourceDimension::MemoryBytes],
                40
            );

            fail_stop.set(true);
            let pending_stop = service
                .handle(
                    &owner,
                    &request(
                        "reconcile-stop",
                        Operation::WorkloadStop,
                        json!({
                            "workload_id":"demo",
                            "expected_workload_revision":1
                        }),
                    ),
                )
                .unwrap();
            assert_eq!(pending_stop["execution"], "pending");
            assert_eq!(pending_stop["capacity"], "held_until_observed_stopped");
            assert_eq!(
                service
                    .admission
                    .as_deref_mut()
                    .unwrap()
                    .snapshot()
                    .unwrap()
                    .reserved[&ResourceDimension::MemoryBytes],
                40
            );

            fail_stop.set(false);
            assert_eq!(
                service.reconcile_mutation(&owner, &id).unwrap(),
                (true, true)
            );
            assert_eq!(service.execution_state(&id), "stopped");
            assert_eq!(
                service
                    .admission
                    .as_deref_mut()
                    .unwrap()
                    .snapshot()
                    .unwrap()
                    .reserved[&ResourceDimension::MemoryBytes],
                0
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn desktop_logout_waits_for_exact_stop_and_keeps_other_owner_running() {
        let dir = temp_dir("desktop-logout-stop");
        let mut admission = open_admission(&dir.join("admission.json"), 100);
        let mut store = LocalWorkloadStore::open(dir.join("workload.json")).unwrap();
        let mut backend = FakeBackend::default();
        let fail_stop = backend.fail_stop.clone();
        let alice = WorkloadOwnerId::parse("app.alice").unwrap();
        let bob = WorkloadOwnerId::parse("app.bob").unwrap();
        {
            let mut service =
                AdmittedWorkloadService::new(Some(&mut admission), &mut store, Policy)
                    .with_backend(&mut backend);

            service
                .handle(
                    &alice,
                    &request(
                        "alice-submit",
                        Operation::WorkloadSubmit,
                        json!({
                            "workload_id":"alice-work",
                            "expected_store_revision":0,
                            "backend":"native_process",
                            "artifact_digest":DIGEST
                        }),
                    ),
                )
                .unwrap();
            service
                .handle(
                    &bob,
                    &request(
                        "bob-submit",
                        Operation::WorkloadSubmit,
                        json!({
                            "workload_id":"bob-work",
                            "expected_store_revision":1,
                            "backend":"native_process",
                            "artifact_digest":DIGEST
                        }),
                    ),
                )
                .unwrap();

            fail_stop.set(true);
            assert_eq!(
                service.stop_owned_workloads_and_wait(&alice, Duration::from_millis(20)),
                Err(BrokerFault::Unavailable)
            );
            let alice_id = WorkloadId::parse("alice-work").unwrap();
            let bob_id = WorkloadId::parse("bob-work").unwrap();
            let pending = service.workloads.snapshot();
            assert_eq!(
                pending.desired(&alice_id).unwrap().phase,
                DesiredPhase::Stopped
            );
            assert_ne!(
                pending.observed(&alice_id).unwrap().phase,
                ObservedPhase::Stopped
            );
            assert_eq!(
                pending.desired(&bob_id).unwrap().phase,
                DesiredPhase::Running
            );
            assert_eq!(
                service
                    .admission
                    .as_deref_mut()
                    .unwrap()
                    .snapshot()
                    .unwrap()
                    .reserved[&ResourceDimension::MemoryBytes],
                80
            );

            fail_stop.set(false);
            crate::trusted_launcher::DesktopSessionWorkloadStopper::stop_owned_workloads(
                &mut service,
                alice.as_str(),
                Duration::from_secs(1),
            )
            .unwrap();
            let converged = service.workloads.snapshot();
            let stopped = converged.desired(&alice_id).unwrap();
            let observed = converged.observed(&alice_id).unwrap();
            assert_eq!(stopped.phase, DesiredPhase::Stopped);
            assert_eq!(observed.phase, ObservedPhase::Stopped);
            assert_eq!(observed.applied_revision, Some(stopped.revision));
            assert_eq!(
                converged.desired(&bob_id).unwrap().phase,
                DesiredPhase::Running
            );
            assert_eq!(
                service
                    .admission
                    .as_deref_mut()
                    .unwrap()
                    .snapshot()
                    .unwrap()
                    .reserved[&ResourceDimension::MemoryBytes],
                40
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn authenticated_exact_submit_retry_reconciles_after_journal_reopen() {
        use crate::admission::EnforcementStrength;

        let dir = temp_dir("retry-reopen");
        let admission_path = dir.join("admission.json");
        let workload_path = dir.join("workload.json");
        let owner = WorkloadOwnerId::parse("app.alice").unwrap();
        let submit = || {
            request(
                "resume-submit",
                Operation::WorkloadSubmit,
                json!({
                    "workload_id":"demo",
                    "expected_store_revision":0,
                    "backend":"native_process",
                    "artifact_digest":DIGEST
                }),
            )
        };
        let reservation_id;
        {
            let mut admission = open_admission(&admission_path, 100);
            let mut store = LocalWorkloadStore::open(&workload_path).unwrap();
            // The first process durably commits the reservation and desired
            // record, then exits before attaching an execution backend.
            let mut service =
                AdmittedWorkloadService::new(Some(&mut admission), &mut store, Policy);
            let pending = service.handle(&owner, &submit()).unwrap();
            assert_eq!(pending["execution"], "pending");
            reservation_id = pending["reservation_id"].as_str().unwrap().to_owned();
        }

        {
            let mut admission = LocalAdmissionController::open_persistent(
                &admission_path,
                Clock(Rc::new(Cell::new(10))),
                BTreeMap::from([(ResourceDimension::MemoryBytes, EnforcementStrength::Hard)]),
            )
            .unwrap();
            // Supervisor startup refreshes local observations, advancing the
            // admission CAS revision before an app can retry its receipt.
            let revision = admission.revision();
            admission
                .update_observations(revision, observations(100))
                .unwrap();
            let mut store = LocalWorkloadStore::open(&workload_path).unwrap();
            let mut backend = FakeBackend::default();
            {
                let mut service =
                    AdmittedWorkloadService::new(Some(&mut admission), &mut store, Policy)
                        .with_backend(&mut backend);

                // Startup's observation refresh changed the controller revision,
                // but the authenticated request and durable reservation link are exact.
                // Recovery must reconcile once without admitting a second lease.
                let resumed = service.handle(&owner, &submit()).unwrap();
                assert_eq!(resumed["execution"], "running");
                assert_eq!(resumed["reservation_id"], reservation_id);
                assert_eq!(resumed["workload"]["replayed"], true);
            }
            assert_eq!(store.snapshot().revision(), 1);
            assert_eq!(
                store
                    .snapshot()
                    .observed(&WorkloadId::parse("demo").unwrap())
                    .unwrap()
                    .phase,
                ObservedPhase::Running
            );
            assert_eq!(
                admission.snapshot().unwrap().reserved[&ResourceDimension::MemoryBytes],
                40
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn framed_fake_broker_denies_when_controller_is_missing_without_mutation() {
        let dir = std::env::temp_dir().join(format!(
            "ozma-admitted-no-controller-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path: PathBuf = dir.join("workload.json");
        let mut store = LocalWorkloadStore::open(&path).unwrap();
        let request = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: "s1".into(),
            operation: Operation::WorkloadSubmit,
            payload: StrictJson(
                json!({"workload_id":"demo","expected_store_revision":0,"backend":"native_process","artifact_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            ),
        };
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let bytes = serde_json::to_vec(&request).unwrap();
        client
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&bytes).unwrap();
        let missing: Option<&mut LocalAdmissionController<Clock>> = None;
        let mut handler = AdmittedWorkloadService::new(missing, &mut store, Policy);
        serve_one(
            &mut server,
            &mut Auth(WorkloadOwnerId::parse("app.bound").unwrap()),
            &mut handler,
        )
        .unwrap();
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut body = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut body).unwrap();
        let response: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(response["result"]["Err"], "denied");
        assert_eq!(store.snapshot().revision(), 0);
        drop(store);
        let _ = fs::remove_dir_all(dir);
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ozma-admitted-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }
    fn open_admission(path: &PathBuf, capacity: u64) -> LocalAdmissionController<Clock> {
        use crate::admission::EnforcementStrength;
        let mut admission = LocalAdmissionController::open_persistent(
            path,
            Clock(Rc::new(Cell::new(10))),
            BTreeMap::from([(ResourceDimension::MemoryBytes, EnforcementStrength::Hard)]),
        )
        .unwrap();
        admission
            .update_observations(0, observations(capacity))
            .unwrap();
        admission
    }
    fn observations(
        capacity: u64,
    ) -> BTreeMap<ResourceDimension, crate::admission::CapacityObservation> {
        use crate::admission::CapacityObservation as C;
        BTreeMap::from([
            (
                ResourceDimension::CpuMillis,
                C::Unknown(UnknownCapacityReason::NotObserved),
            ),
            (ResourceDimension::MemoryBytes, C::Known(capacity)),
            (
                ResourceDimension::ProcessCount,
                C::Unknown(UnknownCapacityReason::NotObserved),
            ),
            (
                ResourceDimension::StorageBytes,
                C::Unknown(UnknownCapacityReason::NotObserved),
            ),
        ])
    }
    fn rpc(
        admission: Option<&mut LocalAdmissionController<Clock>>,
        store: &mut LocalWorkloadStore,
        owner: &str,
        request: BrokerRequest,
    ) -> Value {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let frame = serde_json::to_vec(&request).unwrap();
        client
            .write_all(&(frame.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&frame).unwrap();
        let mut handler = AdmittedWorkloadService::new(admission, store, Policy);
        serve_one(
            &mut server,
            &mut Auth(WorkloadOwnerId::parse(owner).unwrap()),
            &mut handler,
        )
        .unwrap();
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut bytes = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut bytes).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
    fn request(id: &str, operation: Operation, payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: id.into(),
            operation,
            payload: StrictJson(payload),
        }
    }
    const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn framed_submit_admits_and_get_is_owner_scoped() {
        let dir = temp_dir("success");
        let mut admission = open_admission(&dir.join("admission.json"), 100);
        let mut store = LocalWorkloadStore::open(dir.join("workload.json")).unwrap();
        let created = rpc(
            Some(&mut admission),
            &mut store,
            "app.alice",
            request(
                "s1",
                Operation::WorkloadSubmit,
                json!({"workload_id":"demo","expected_store_revision":0,"backend":"native_process","artifact_digest":DIGEST}),
            ),
        );
        assert_eq!(created["result"]["Ok"]["workload"]["store_revision"], 1);
        assert_eq!(
            created["result"]["Ok"]["admission"]["disposition"]["kind"],
            "granted"
        );
        let get = request("g1", Operation::WorkloadGet, json!({"workload_id":"demo"}));
        assert_eq!(
            rpc(Some(&mut admission), &mut store, "app.alice", get.clone())["result"]["Ok"]
                ["desired"]["phase"],
            "running"
        );
        assert_eq!(
            rpc(Some(&mut admission), &mut store, "app.mallory", get)["result"]["Err"],
            "not_found"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn server_side_storage_resolver_supplies_scope_to_trusted_claim() {
        use crate::admission::{EnforcementStrength, StoragePoolObservation};
        let dir = temp_dir("trusted-storage-scope");
        let mut admission = LocalAdmissionController::new(
            Clock(Rc::new(Cell::new(10))),
            BTreeMap::from([(ResourceDimension::StorageBytes, EnforcementStrength::Hard)]),
        );
        admission.update_observations(0, observations(100)).unwrap();
        admission
            .update_storage_pool(
                1,
                StoragePoolObservation {
                    accounting_pool_id: "root-pool".into(),
                    capacity_bytes: 100,
                    reserved_headroom_bytes: 10,
                    observed_at_ms: 10,
                    max_age_ms: 100,
                },
            )
            .unwrap();
        let mut store = LocalWorkloadStore::open(dir.join("workload.json")).unwrap();
        let owner = WorkloadOwnerId::parse("user:alice").unwrap();
        let request = request(
            "server-storage",
            Operation::WorkloadSubmit,
            json!({
                "workload_id":"dashboard",
                "expected_store_revision":0,
                "backend":"native_process",
                "artifact_digest":DIGEST
            }),
        );
        {
            let mut service =
                AdmittedWorkloadService::new(Some(&mut admission), &mut store, StoragePolicy)
                    .with_storage_scope_resolver(&TestStorageScope);
            let reply = service.handle(&owner, &request).unwrap();
            assert_eq!(reply["admission"]["disposition"]["kind"], "granted");
            let snapshot = service
                .admission
                .as_deref_mut()
                .unwrap()
                .snapshot()
                .unwrap();
            assert_eq!(
                snapshot.reservations[0].storage.as_ref().unwrap().volume_id,
                "dashboard-data"
            );
            assert_eq!(snapshot.reserved[&ResourceDimension::StorageBytes], 20);
        }
        drop(store);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn framed_capacity_denial_has_no_workload_mutation_and_current_revision_advances() {
        let dir = temp_dir("denied");
        let mut admission = open_admission(&dir.join("admission.json"), 0);
        let mut store = LocalWorkloadStore::open(dir.join("workload.json")).unwrap();
        let response = rpc(
            Some(&mut admission),
            &mut store,
            "app.alice",
            request(
                "s1",
                Operation::WorkloadSubmit,
                json!({"workload_id":"demo","expected_store_revision":0,"backend":"native_process","artifact_digest":DIGEST}),
            ),
        );
        assert!(response["result"]["Ok"]["reservation_id"].is_null());
        assert!(response["result"]["Ok"]["workload"].is_null());
        assert_eq!(store.snapshot().revision(), 0);
        admission.update_observations(2, observations(100)).unwrap();
        let second = rpc(
            Some(&mut admission),
            &mut store,
            "app.alice",
            request(
                "s2",
                Operation::WorkloadSubmit,
                json!({"workload_id":"demo","expected_store_revision":0,"backend":"native_process","artifact_digest":DIGEST}),
            ),
        );
        assert_eq!(second["result"]["Ok"]["workload"]["store_revision"], 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn framed_stop_owner_mismatch_is_masked_and_cannot_change_desired_state() {
        let dir = temp_dir("owner-mismatch");
        let mut admission = open_admission(&dir.join("admission.json"), 100);
        let mut store = LocalWorkloadStore::open(dir.join("workload.json")).unwrap();
        let _ = rpc(
            Some(&mut admission),
            &mut store,
            "app.alice",
            request(
                "s1",
                Operation::WorkloadSubmit,
                json!({"workload_id":"demo","expected_store_revision":0,"backend":"native_process","artifact_digest":DIGEST}),
            ),
        );
        let stop = rpc(
            Some(&mut admission),
            &mut store,
            "app.mallory",
            request(
                "stop1",
                Operation::WorkloadStop,
                json!({"workload_id":"demo","expected_workload_revision":1}),
            ),
        );
        assert_eq!(stop["result"]["Err"], "not_found");
        assert_eq!(store.snapshot().revision(), 1);
        let _ = fs::remove_dir_all(dir);
    }
}
