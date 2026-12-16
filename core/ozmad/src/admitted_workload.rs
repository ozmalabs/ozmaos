//! Fail-closed coordinator for local admission and workload desired state.
//!
//! The two journals are not transactionally atomic. This coordinator writes a
//! reservation first, promotes it to a persistent hold, then commits a linked
//! workload desired record. Any crash or workload-store failure in between
//! leaves capacity held. A hold is released only after the linked stopped
//! revision is observed stopped. This is a local saga scaffold, not kernel
//! enforcement or a distributed lease.

use crate::admission::{
    AdmissionDisposition, AdmissionError, AdmissionReceipt, LocalAdmissionController,
    LocalAdmissionRequest, LocalReservation, MonotonicClock, ReservationState, ResourceClaim,
    ResourceDimension, StorageReservationScope,
};
use crate::workload::{
    BackendKind, DesiredPhase, LocalWorkloadStore, MutationDisposition, ObservedPhase,
    WorkloadCapability, WorkloadDesired, WorkloadError, WorkloadId, WorkloadMutationReply,
    WorkloadOwnerId, WorkloadRequirements, WorkloadSubmitMutation,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug)]
pub enum AdmittedWorkloadError {
    Admission(AdmissionError),
    Workload(WorkloadError),
    ReservationMismatch,
    StorageScopeUnavailable,
    StorageClaimExceedsPolicy,
}

impl fmt::Display for AdmittedWorkloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(error) => write!(f, "workload admission failed: {error}"),
            Self::Workload(error) => write!(f, "workload desired-state commit failed: {error}"),
            Self::ReservationMismatch => write!(f, "admission reservation does not match workload"),
            Self::StorageScopeUnavailable => write!(f, "trusted storage scope is unavailable"),
            Self::StorageClaimExceedsPolicy => {
                write!(f, "storage-byte claim exceeds root policy")
            }
        }
    }
}

impl std::error::Error for AdmittedWorkloadError {}

impl From<AdmissionError> for AdmittedWorkloadError {
    fn from(value: AdmissionError) -> Self {
        Self::Admission(value)
    }
}

impl From<WorkloadError> for AdmittedWorkloadError {
    fn from(value: WorkloadError) -> Self {
        Self::Workload(value)
    }
}

/// Caller and owner are supplied by trusted broker policy, never request JSON.
#[derive(Debug, Clone)]
pub struct AdmittedWorkloadSubmit {
    pub owner: WorkloadOwnerId,
    pub request_id: String,
    pub expected_store_revision: u64,
    pub workload_id: WorkloadId,
    pub backend: BackendKind,
    pub phase: DesiredPhase,
    pub artifact_digest: String,
    pub requirements: WorkloadRequirements,
    pub expected_admission_revision: u64,
    pub lease_ttl_ms: u64,
    pub claims: BTreeMap<ResourceDimension, ResourceClaim>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedWorkloadReply {
    pub admission: AdmissionReceipt,
    pub reservation_id: Option<String>,
    /// `None` means admission denied; no workload journal mutation occurred.
    pub workload: Option<WorkloadMutationReply>,
}

/// Trusted server-side mapping from a workload request to its canonical local
/// storage accounting identity. Client request fields are never passed through.
pub trait WorkloadStorageScopeResolver {
    fn resolve(
        &self,
        owner: &WorkloadOwnerId,
        workload_id: &WorkloadId,
    ) -> Option<StorageReservationScope>;

    /// Maximum byte claim authorized by trusted policy for this workload.
    /// The scope itself is only an accounting identity; this cap does not
    /// imply that the backend enforces a filesystem quota.
    fn maximum_storage_claim_bytes(
        &self,
        owner: &WorkloadOwnerId,
        workload_id: &WorkloadId,
    ) -> Option<u64>;

    /// Optional fixed storage claim selected by trusted policy for this
    /// owner/workload pair. Requests cannot choose the amount or scope.
    fn configured_storage_claim_bytes(
        &self,
        _owner: &WorkloadOwnerId,
        _workload_id: &WorkloadId,
    ) -> Option<u64> {
        None
    }
}

#[derive(Serialize)]
struct Intent<'a> {
    owner: &'a str,
    request_id: &'a str,
    expected_store_revision: u64,
    workload_id: &'a str,
    backend: BackendKind,
    phase: DesiredPhase,
    artifact_digest: &'a str,
    requirements: &'a WorkloadRequirements,
    lease_ttl_ms: u64,
    claims: &'a BTreeMap<ResourceDimension, ResourceClaim>,
    storage_scope: Option<&'a StorageReservationScope>,
    maximum_storage_claim_bytes: Option<u64>,
}

/// Coordinates two independent single-writer journals. The API deliberately
/// keeps the admission request derived from trusted owner/workload fields so
/// a caller cannot submit a different admission identity than workload owner.
pub struct AdmittedWorkloadCoordinator<'a, C> {
    admission: &'a mut LocalAdmissionController<C>,
    workloads: &'a mut LocalWorkloadStore,
    storage_scope_resolver: Option<&'a dyn WorkloadStorageScopeResolver>,
}

impl<'a, C: MonotonicClock> AdmittedWorkloadCoordinator<'a, C> {
    pub fn new(
        admission: &'a mut LocalAdmissionController<C>,
        workloads: &'a mut LocalWorkloadStore,
    ) -> Self {
        Self {
            admission,
            workloads,
            storage_scope_resolver: None,
        }
    }

    /// Attach a trusted root-owned resolver. Without it, storage claims fail
    /// closed and callers cannot provide pool or volume IDs themselves.
    pub fn with_storage_scope_resolver(
        mut self,
        resolver: &'a dyn WorkloadStorageScopeResolver,
    ) -> Self {
        self.storage_scope_resolver = Some(resolver);
        self
    }

    /// Reserve, persist a non-expiring hold, then commit desired state with the
    /// reservation ID. Exact retries replay both journals. If workload
    /// persistence fails after the hold is committed, the caller receives an
    /// error and capacity remains held for a retry or operator recovery.
    pub fn submit(
        &mut self,
        mut request: AdmittedWorkloadSubmit,
    ) -> Result<AdmittedWorkloadReply, AdmittedWorkloadError> {
        request
            .requirements
            .require_hard
            .insert(WorkloadCapability::TrustedArtifactVerification);
        if request.backend == BackendKind::NativeProcess {
            request
                .requirements
                .require_hard
                .insert(WorkloadCapability::ProcessTreeContainment);
        }
        validate_submit(&request)?;
        let has_storage_claim = request
            .claims
            .contains_key(&ResourceDimension::StorageBytes);
        let mut storage_claim_limit = None;
        let storage_scope = if has_storage_claim {
            let resolver = self
                .storage_scope_resolver
                .ok_or(AdmittedWorkloadError::StorageScopeUnavailable)?;
            let scope = resolver
                .resolve(&request.owner, &request.workload_id)
                .ok_or(AdmittedWorkloadError::StorageScopeUnavailable)?;
            let maximum = resolver
                .maximum_storage_claim_bytes(&request.owner, &request.workload_id)
                .filter(|maximum| *maximum > 0)
                .ok_or(AdmittedWorkloadError::StorageScopeUnavailable)?;
            if request.claims[&ResourceDimension::StorageBytes].units > maximum {
                return Err(AdmittedWorkloadError::StorageClaimExceedsPolicy);
            }
            storage_claim_limit = Some(maximum);
            Some(scope)
        } else {
            None
        };
        let caller_id = caller_id(&request.owner);
        let intent = Intent {
            owner: request.owner.as_str(),
            request_id: &request.request_id,
            expected_store_revision: request.expected_store_revision,
            workload_id: request.workload_id.as_str(),
            backend: request.backend,
            phase: request.phase,
            artifact_digest: &request.artifact_digest,
            requirements: &request.requirements,
            lease_ttl_ms: request.lease_ttl_ms,
            claims: &request.claims,
            storage_scope: storage_scope.as_ref(),
            maximum_storage_claim_bytes: storage_claim_limit,
        };
        let intent_bytes = serde_json::to_vec(&intent).map_err(|_| {
            AdmittedWorkloadError::Workload(WorkloadError::Invalid("admitted submit encoding"))
        })?;
        let admission_request_id = hex(&Sha256::digest(&intent_bytes));
        let admission_request = LocalAdmissionRequest {
            request_id: admission_request_id,
            workload_id: request.workload_id.as_str().to_owned(),
            expected_revision: request.expected_admission_revision,
            lease_ttl_ms: request.lease_ttl_ms,
            claims: request.claims.clone(),
            storage: storage_scope.clone(),
        };

        // A linked reservation cannot be replaced while its previous workload
        // may still be running. Allow an exact request replay; otherwise require
        // confirmed stop and release before creating another reservation.
        let mut exact_replay_reservation = None;
        let mut prepared_transition_reservation: Option<LocalReservation> = None;
        if let Some(existing) = self.workloads.snapshot().desired(&request.workload_id) {
            if let Some(existing_id) = existing.admission_reservation_id.as_deref() {
                let prior_digest = submit_digest(&intent_bytes, existing_id);
                let exact_replay = self
                    .workloads
                    .snapshot()
                    .mutation_receipt_digest(&request.owner, &request.request_id)
                    == Some(prior_digest.as_str());
                if exact_replay {
                    exact_replay_reservation = Some(existing_id.to_owned());
                } else if existing.phase == DesiredPhase::Prepared
                    && request.phase == DesiredPhase::Running
                    && existing.backend == request.backend
                    && existing.artifact_digest == request.artifact_digest
                    && existing.requirements == request.requirements
                    && self.workloads.snapshot().owner(&request.workload_id) == Some(&request.owner)
                {
                    let reservation = self
                        .admission
                        .snapshot()?
                        .reservations
                        .into_iter()
                        .find(|reservation| reservation.reservation_id == existing_id)
                        .ok_or(AdmissionError::ReservationNotFound)?;
                    if reservation.caller_id != caller_id
                        || reservation.workload_id != request.workload_id.as_str()
                        || reservation.claims != request.claims
                        || reservation.storage != storage_scope
                        || reservation.state != ReservationState::Committed
                    {
                        return Err(AdmittedWorkloadError::ReservationMismatch);
                    }
                    prepared_transition_reservation = Some(reservation);
                } else if !self.release_after_observed_stop(&request.owner, &request.workload_id)? {
                    return Err(WorkloadError::AdmissionReservationRequired.into());
                }
            }
        }

        // The admission CAS revision is a local concurrency guard, not part
        // of the caller's idempotency identity. Reopen and startup observation
        // refresh can advance this revision. Reuse the exact reservation
        // linked by the durable workload receipt so an authenticated retry
        // can resume reconciliation without attempting a second admission
        // against a stale/new revision.
        let admission = if let Some(reservation_id) = exact_replay_reservation.as_deref() {
            let snapshot = self.admission.snapshot()?;
            let reservation = snapshot
                .reservations
                .into_iter()
                .find(|reservation| reservation.reservation_id == reservation_id)
                .ok_or(AdmissionError::ReservationNotFound)?;
            AdmissionReceipt {
                caller_id: caller_id.clone(),
                request_id: admission_request.request_id,
                revision: reservation.revision,
                disposition: AdmissionDisposition::Granted(reservation),
            }
        } else if let Some(reservation) = prepared_transition_reservation.as_ref() {
            AdmissionReceipt {
                caller_id: caller_id.clone(),
                request_id: reservation.request_id.clone(),
                revision: reservation.revision,
                disposition: AdmissionDisposition::Granted(reservation.clone()),
            }
        } else {
            self.admission.admit(&caller_id, admission_request)?
        };
        let reservation = match &admission.disposition {
            AdmissionDisposition::Granted(reservation) => reservation.clone(),
            AdmissionDisposition::Denied(_) => {
                return Ok(AdmittedWorkloadReply {
                    admission,
                    reservation_id: None,
                    workload: None,
                });
            }
        };
        if reservation.caller_id != caller_id
            || reservation.workload_id != request.workload_id.as_str()
            || (prepared_transition_reservation.is_none()
                && reservation.request_id != hex(&Sha256::digest(&intent_bytes)))
            || reservation.storage != storage_scope
            || exact_replay_reservation
                .as_deref()
                .is_some_and(|expected| expected != reservation.reservation_id)
        {
            return Err(AdmittedWorkloadError::ReservationMismatch);
        }
        let request_digest = submit_digest(&intent_bytes, &reservation.reservation_id);
        let receipt_replay = self
            .workloads
            .snapshot()
            .mutation_receipt_digest(&request.owner, &request.request_id)
            == Some(request_digest.as_str());
        if exact_replay_reservation.is_none() && !receipt_replay {
            self.admission
                .commit_reservation(&caller_id, &reservation.reservation_id)?;
        }

        let mutation = WorkloadSubmitMutation {
            owner: request.owner,
            request_id: request.request_id,
            request_digest,
            expected_store_revision: request.expected_store_revision,
            id: request.workload_id,
            backend: request.backend,
            phase: request.phase,
            artifact_digest: request.artifact_digest,
            requirements: request.requirements,
            admission_reservation_id: Some(reservation.reservation_id.clone()),
        };
        let reply = self.workloads.submit_idempotent(mutation)?;
        if reply.result.disposition == MutationDisposition::Conflict {
            // The desired-state journal has durably recorded the conflict, so
            // this reservation is not associated with a running workload.
            self.release_reservation(&caller_id, &reservation.reservation_id)?;
        }
        Ok(AdmittedWorkloadReply {
            admission,
            reservation_id: Some(reservation.reservation_id),
            workload: Some(reply),
        })
    }

    /// Release a linked reservation only after the stopped desired revision is
    /// present in the observed state. Desired stop alone never releases it.
    pub fn release_after_observed_stop(
        &mut self,
        owner: &WorkloadOwnerId,
        workload_id: &WorkloadId,
    ) -> Result<bool, AdmittedWorkloadError> {
        let snapshot = self.workloads.snapshot();
        if snapshot.owner(workload_id) != Some(owner) {
            return Err(WorkloadError::AccessDenied.into());
        }
        let (Some(desired), Some(observed)) = (
            snapshot.desired(workload_id),
            snapshot.observed(workload_id),
        ) else {
            return Ok(false);
        };
        let Some(reservation_id) = desired.admission_reservation_id.as_deref() else {
            return Ok(false);
        };
        if desired.phase != DesiredPhase::Stopped
            || observed.phase != ObservedPhase::Stopped
            || observed.applied_revision != Some(desired.revision)
        {
            return Ok(false);
        }
        let caller_id = caller_id(owner);
        let admission_snapshot = self.admission.snapshot()?;
        let reservation = admission_snapshot
            .reservations
            .iter()
            .find(|reservation| reservation.reservation_id == reservation_id)
            .ok_or(AdmissionError::ReservationNotFound)?;
        if reservation.caller_id != caller_id || reservation.workload_id != workload_id.as_str() {
            return Err(AdmittedWorkloadError::ReservationMismatch);
        }
        self.admission
            .release(&caller_id, admission_snapshot.revision, reservation_id)?;
        Ok(true)
    }

    fn release_reservation(
        &mut self,
        caller_id: &str,
        reservation_id: &str,
    ) -> Result<(), AdmissionError> {
        let snapshot = self.admission.snapshot()?;
        self.admission
            .release(caller_id, snapshot.revision, reservation_id)?;
        Ok(())
    }
}

fn validate_submit(request: &AdmittedWorkloadSubmit) -> Result<(), WorkloadError> {
    if request.request_id.is_empty()
        || request.request_id.len() > 128
        || !request
            .request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(WorkloadError::Invalid("mutation request ID"));
    }
    WorkloadDesired {
        id: request.workload_id.clone(),
        revision: 1,
        backend: request.backend,
        phase: request.phase,
        artifact_digest: request.artifact_digest.clone(),
        requirements: request.requirements.clone(),
        admission_reservation_id: (request.phase == DesiredPhase::Prepared)
            .then(|| "pending-reservation".into()),
    }
    .validate()
}

fn caller_id(owner: &WorkloadOwnerId) -> String {
    format!("owner-{}", hex(&Sha256::digest(owner.as_str().as_bytes())))
}

fn submit_digest(intent_bytes: &[u8], reservation_id: &str) -> String {
    let mut digest = Sha256::new();
    digest.update((intent_bytes.len() as u64).to_be_bytes());
    digest.update(intent_bytes);
    digest.update((reservation_id.len() as u64).to_be_bytes());
    digest.update(reservation_id.as_bytes());
    hex(&digest.finalize())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::{
        CapacityObservation, EnforcementStrength, MinimumEnforcement, ReservationState,
        ResourceClaim, ResourceDimension, StoragePoolObservation, StorageReservationScope,
        UnknownCapacityReason,
    };
    use crate::workload::{
        reconcile_once, BackendCapabilities, EnforcementLevel, WorkloadBackend, WorkloadObserved,
    };
    use std::cell::Cell;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[derive(Clone)]
    struct Clock(Rc<Cell<u64>>);
    impl MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            self.0.get()
        }
    }

    fn dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ozma-admitted-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn enforcement() -> BTreeMap<ResourceDimension, EnforcementStrength> {
        BTreeMap::from([
            (ResourceDimension::MemoryBytes, EnforcementStrength::Hard),
            (ResourceDimension::StorageBytes, EnforcementStrength::Hard),
        ])
    }

    fn observations() -> BTreeMap<ResourceDimension, CapacityObservation> {
        BTreeMap::from([
            (
                ResourceDimension::CpuMillis,
                CapacityObservation::Unknown(UnknownCapacityReason::NotObserved),
            ),
            (
                ResourceDimension::MemoryBytes,
                CapacityObservation::Known(100),
            ),
            (
                ResourceDimension::ProcessCount,
                CapacityObservation::Unknown(UnknownCapacityReason::NotObserved),
            ),
            (
                ResourceDimension::StorageBytes,
                CapacityObservation::Unknown(UnknownCapacityReason::NotObserved),
            ),
        ])
    }

    fn submit_request(expected_admission_revision: u64) -> AdmittedWorkloadSubmit {
        AdmittedWorkloadSubmit {
            owner: WorkloadOwnerId::parse("user:alice").unwrap(),
            request_id: "submit-1".into(),
            expected_store_revision: 0,
            workload_id: WorkloadId::parse("dashboard").unwrap(),
            backend: BackendKind::NativeProcess,
            phase: DesiredPhase::Running,
            artifact_digest: DIGEST.into(),
            requirements: WorkloadRequirements::default(),
            expected_admission_revision,
            lease_ttl_ms: 100,
            claims: BTreeMap::from([(
                ResourceDimension::MemoryBytes,
                ResourceClaim {
                    units: 40,
                    minimum_enforcement: MinimumEnforcement::Hard,
                },
            )]),
        }
    }

    fn storage_submit_request(expected_admission_revision: u64) -> AdmittedWorkloadSubmit {
        let mut request = submit_request(expected_admission_revision);
        request.claims = BTreeMap::from([(
            ResourceDimension::StorageBytes,
            ResourceClaim {
                units: 20,
                minimum_enforcement: MinimumEnforcement::Hard,
            },
        )]);
        request
    }

    struct FixedStorageScope {
        pool: &'static str,
        volume: &'static str,
        maximum_claim_bytes: u64,
    }
    impl WorkloadStorageScopeResolver for FixedStorageScope {
        fn resolve(&self, _: &WorkloadOwnerId, _: &WorkloadId) -> Option<StorageReservationScope> {
            Some(StorageReservationScope {
                accounting_pool_id: self.pool.into(),
                volume_id: self.volume.into(),
                exclusive: true,
            })
        }

        fn maximum_storage_claim_bytes(&self, _: &WorkloadOwnerId, _: &WorkloadId) -> Option<u64> {
            Some(self.maximum_claim_bytes)
        }
    }

    fn observe_storage_pool(admission: &mut LocalAdmissionController<Clock>) {
        admission
            .update_storage_pool(
                admission.revision(),
                StoragePoolObservation {
                    accounting_pool_id: "root-pool-a".into(),
                    capacity_bytes: 1_000,
                    reserved_headroom_bytes: 100,
                    observed_at_ms: 10,
                    max_age_ms: 10_000,
                },
            )
            .unwrap();
    }

    fn open_admission(path: &PathBuf, clock: Clock) -> LocalAdmissionController<Clock> {
        crate::test_support::retry_fork_inherited_lock(
            || LocalAdmissionController::open_persistent(path, clock.clone(), enforcement()),
            |error| matches!(error, AdmissionError::Persistence(message) if message.contains("another admission controller holds the journal lock")),
        )
        .unwrap()
    }

    fn ready_controller(controller: &mut LocalAdmissionController<Clock>) {
        controller.update_observations(0, observations()).unwrap();
    }

    #[derive(Default)]
    struct PreparedTestBackend {
        states: BTreeMap<WorkloadId, WorkloadObserved>,
        applies: usize,
    }

    impl WorkloadBackend for PreparedTestBackend {
        fn capabilities(&self) -> BackendCapabilities {
            let mut capabilities = BackendCapabilities::default();
            capabilities.declare(
                WorkloadCapability::TrustedArtifactVerification,
                EnforcementLevel::Hard,
            );
            capabilities.declare(
                WorkloadCapability::ProcessTreeContainment,
                EnforcementLevel::Hard,
            );
            capabilities
        }

        fn inspect(&mut self, id: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
            Ok(self
                .states
                .get(id)
                .cloned()
                .unwrap_or_else(WorkloadObserved::absent))
        }

        fn apply(&mut self, desired: &WorkloadDesired) -> Result<(), WorkloadError> {
            if desired.phase == DesiredPhase::Prepared {
                return Err(WorkloadError::Lost);
            }
            self.applies += 1;
            let phase = match desired.phase {
                DesiredPhase::Prepared => return Err(WorkloadError::Lost),
                DesiredPhase::Running => ObservedPhase::Running,
                DesiredPhase::Stopped => ObservedPhase::Stopped,
            };
            self.states.insert(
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
    fn prepared_admission_does_not_apply_until_running_transition() {
        let dir = dir("prepared-then-start");
        let clock = Clock(Rc::new(Cell::new(10)));
        let mut admission = open_admission(&dir.join("admission.json"), clock);
        ready_controller(&mut admission);
        let mut workloads = LocalWorkloadStore::open(dir.join("workload.json")).unwrap();
        let mut backend = PreparedTestBackend::default();
        let mut prepare = submit_request(admission.revision());
        prepare.phase = DesiredPhase::Prepared;
        prepare.request_id = "prepare-once".into();
        let prepared = {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            coordinator.submit(prepare.clone()).unwrap()
        };
        let reservation_id = prepared.reservation_id.unwrap();
        assert_eq!(
            workloads
                .snapshot()
                .desired(&prepare.workload_id)
                .unwrap()
                .phase,
            DesiredPhase::Prepared
        );
        assert_eq!(
            workloads
                .snapshot()
                .desired(&prepare.workload_id)
                .unwrap()
                .admission_reservation_id
                .as_deref(),
            Some(reservation_id.as_str())
        );
        crate::workload::reconcile_workload(&mut workloads, &mut backend, &prepare.workload_id)
            .unwrap();
        assert_eq!(backend.applies, 0);
        assert_eq!(
            workloads
                .snapshot()
                .observed(&prepare.workload_id)
                .unwrap()
                .phase,
            ObservedPhase::Absent
        );

        let mut start = prepare.clone();
        start.phase = DesiredPhase::Running;
        start.request_id = "start-once".into();
        start.expected_store_revision = workloads.snapshot().revision();
        start.expected_admission_revision = admission.revision();
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            let started = coordinator.submit(start.clone()).unwrap();
            assert_eq!(
                started.reservation_id.as_deref(),
                Some(reservation_id.as_str())
            );
        }
        assert_eq!(
            workloads
                .snapshot()
                .desired(&start.workload_id)
                .unwrap()
                .phase,
            DesiredPhase::Running
        );
        crate::workload::reconcile_workload(&mut workloads, &mut backend, &start.workload_id)
            .unwrap();
        assert_eq!(backend.applies, 1);
        assert_eq!(
            workloads
                .snapshot()
                .observed(&start.workload_id)
                .unwrap()
                .phase,
            ObservedPhase::Running
        );
    }

    #[test]
    fn prepared_phase_fails_closed_on_live_observation_and_cannot_start() {
        let dir = dir("prepared-live-owner");
        let clock = Clock(Rc::new(Cell::new(10)));
        let mut admission = open_admission(&dir.join("admission.json"), clock);
        ready_controller(&mut admission);
        let mut workloads = LocalWorkloadStore::open(dir.join("workload.json")).unwrap();
        let mut backend = PreparedTestBackend::default();
        let mut prepare = submit_request(admission.revision());
        prepare.phase = DesiredPhase::Prepared;
        prepare.request_id = "prepare-live".into();
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            coordinator.submit(prepare.clone()).unwrap();
        }
        backend.states.insert(
            prepare.workload_id.clone(),
            WorkloadObserved {
                phase: ObservedPhase::Running,
                applied_revision: Some(1),
                failure: None,
            },
        );
        assert!(matches!(
            crate::workload::reconcile_workload(&mut workloads, &mut backend, &prepare.workload_id),
            Err(WorkloadError::Lost)
        ));
        assert_eq!(backend.applies, 0);
        assert_eq!(
            workloads
                .snapshot()
                .observed(&prepare.workload_id)
                .unwrap()
                .phase,
            ObservedPhase::Lost
        );

        let mut start = prepare.clone();
        start.phase = DesiredPhase::Running;
        start.request_id = "start-live".into();
        start.expected_store_revision = workloads.snapshot().revision();
        start.expected_admission_revision = admission.revision();
        let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
        assert!(matches!(
            coordinator.submit(start),
            Err(AdmittedWorkloadError::Workload(WorkloadError::Lost))
        ));
        assert_eq!(backend.applies, 0);
    }

    #[test]
    fn commit_links_reservation_and_exact_retry_reuses_both_receipts() {
        let root = dir("retry");
        let admission_dir = root.join("admission");
        let workload_dir = root.join("workloads");
        fs::create_dir(&admission_dir).unwrap();
        fs::create_dir(&workload_dir).unwrap();
        fs::set_permissions(&admission_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&workload_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let clock = Clock(Rc::new(Cell::new(10)));
        let mut admission = open_admission(&admission_dir.join("journal.json"), clock.clone());
        ready_controller(&mut admission);
        let mut workloads = LocalWorkloadStore::open(workload_dir.join("state.json")).unwrap();
        let reservation_id = {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            let first = coordinator.submit(submit_request(1)).unwrap();
            let reservation_id = first.reservation_id.unwrap();
            assert!(!first.workload.unwrap().replayed);
            reservation_id
        };
        assert_eq!(
            workloads
                .snapshot()
                .desired(&WorkloadId::parse("dashboard").unwrap())
                .unwrap()
                .admission_reservation_id
                .as_deref(),
            Some(reservation_id.as_str())
        );
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            let second = coordinator.submit(submit_request(1)).unwrap();
            assert_eq!(
                second.reservation_id.as_deref(),
                Some(reservation_id.as_str())
            );
            assert!(second.workload.unwrap().replayed);
            assert_eq!(
                admission
                    .snapshot()
                    .unwrap()
                    .reservations
                    .iter()
                    .find(|entry| entry.reservation_id == reservation_id)
                    .unwrap()
                    .state,
                ReservationState::Committed
            );
        }
        assert!(matches!(
            workloads.submit_idempotent(WorkloadSubmitMutation {
                owner: WorkloadOwnerId::parse("user:alice").unwrap(),
                request_id: "unadmitted-replacement".into(),
                request_digest: "c".repeat(64),
                expected_store_revision: 1,
                id: WorkloadId::parse("dashboard").unwrap(),
                backend: BackendKind::NativeProcess,
                phase: DesiredPhase::Running,
                artifact_digest: DIGEST.into(),
                requirements: WorkloadRequirements::default(),
                admission_reservation_id: None,
            }),
            Err(WorkloadError::AdmissionReservationRequired)
        ));
        drop(admission);
        drop(workloads);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn interrupted_workload_commit_keeps_committed_capacity_then_retry_links_it() {
        let root = dir("interrupt");
        let admission_dir = root.join("admission");
        let workload_dir = root.join("workloads");
        fs::create_dir(&admission_dir).unwrap();
        fs::create_dir(&workload_dir).unwrap();
        fs::set_permissions(&admission_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&workload_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let admission_path = admission_dir.join("journal.json");
        let workload_path = workload_dir.join("state.json");
        let clock = Clock(Rc::new(Cell::new(10)));
        let mut admission = open_admission(&admission_path, clock.clone());
        ready_controller(&mut admission);
        let mut workloads = LocalWorkloadStore::open(&workload_path).unwrap();
        fs::set_permissions(&workload_dir, fs::Permissions::from_mode(0o500)).unwrap();
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            assert!(matches!(
                coordinator.submit(submit_request(1)),
                Err(AdmittedWorkloadError::Workload(WorkloadError::Io(_)))
            ));
        }
        let held = admission.snapshot().unwrap();
        assert_eq!(held.reserved[&ResourceDimension::MemoryBytes], 40);
        assert_eq!(held.reservations[0].state, ReservationState::Committed);
        drop(admission);
        drop(workloads);

        fs::set_permissions(&workload_dir, fs::Permissions::from_mode(0o700)).unwrap();
        clock.0.set(1_000);
        let mut admission = open_admission(&admission_path, clock);
        let mut workloads = LocalWorkloadStore::open(&workload_path).unwrap();
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            let retry = coordinator.submit(submit_request(1)).unwrap();
            assert!(
                retry.workload.unwrap().result.disposition == MutationDisposition::DesiredCommitted
            );
        }
        assert_eq!(
            workloads
                .snapshot()
                .desired(&WorkloadId::parse("dashboard").unwrap())
                .unwrap()
                .admission_reservation_id
                .as_deref(),
            Some("local-1")
        );
        assert_eq!(
            admission.snapshot().unwrap().reserved[&ResourceDimension::MemoryBytes],
            40
        );
        drop(admission);
        drop(workloads);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn malformed_workload_input_is_rejected_before_reservation() {
        let root = dir("invalid");
        let admission_dir = root.join("admission");
        let workload_dir = root.join("workloads");
        fs::create_dir(&admission_dir).unwrap();
        fs::create_dir(&workload_dir).unwrap();
        fs::set_permissions(&admission_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&workload_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut admission = open_admission(
            &admission_dir.join("journal.json"),
            Clock(Rc::new(Cell::new(10))),
        );
        ready_controller(&mut admission);
        let mut workloads = LocalWorkloadStore::open(workload_dir.join("state.json")).unwrap();
        let mut request = submit_request(1);
        request.artifact_digest = "../../untrusted".into();
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            assert!(matches!(
                coordinator.submit(request),
                Err(AdmittedWorkloadError::Workload(WorkloadError::Invalid(_)))
            ));
        }
        assert!(admission.snapshot().unwrap().reservations.is_empty());
        assert!(workloads
            .snapshot()
            .desired(&WorkloadId::parse("dashboard").unwrap())
            .is_none());
        drop(admission);
        drop(workloads);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn workload_conflict_releases_capacity_and_exact_retry_replays_receipt() {
        let root = dir("conflict");
        let admission_dir = root.join("admission");
        let workload_dir = root.join("workloads");
        fs::create_dir(&admission_dir).unwrap();
        fs::create_dir(&workload_dir).unwrap();
        fs::set_permissions(&admission_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&workload_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut admission = open_admission(
            &admission_dir.join("journal.json"),
            Clock(Rc::new(Cell::new(10))),
        );
        ready_controller(&mut admission);
        let mut workloads = LocalWorkloadStore::open(workload_dir.join("state.json")).unwrap();
        let mut request = submit_request(1);
        request.expected_store_revision = 9;
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            let first = coordinator.submit(request.clone()).unwrap();
            assert_eq!(
                first.workload.unwrap().result.disposition,
                MutationDisposition::Conflict
            );
        }
        assert_eq!(
            admission.snapshot().unwrap().reserved[&ResourceDimension::MemoryBytes],
            0
        );
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            let retry = coordinator.submit(request).unwrap();
            assert!(retry.workload.unwrap().replayed);
        }
        drop(admission);
        drop(workloads);
        fs::remove_dir_all(root).unwrap();
    }

    struct StoppedBackend;
    impl WorkloadBackend for StoppedBackend {
        fn capabilities(&self) -> BackendCapabilities {
            let mut caps = BackendCapabilities::default();
            caps.declare(
                crate::workload::WorkloadCapability::TrustedArtifactVerification,
                EnforcementLevel::Hard,
            );
            caps
        }
        fn inspect(&mut self, _: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
            Ok(WorkloadObserved {
                phase: ObservedPhase::Stopped,
                applied_revision: Some(2),
                failure: None,
            })
        }
        fn apply(&mut self, _: &crate::workload::WorkloadDesired) -> Result<(), WorkloadError> {
            Ok(())
        }
    }

    #[test]
    fn reservation_releases_only_after_observed_stopped_revision() {
        let root = dir("stop");
        let admission_dir = root.join("admission");
        let workload_dir = root.join("workloads");
        fs::create_dir(&admission_dir).unwrap();
        fs::create_dir(&workload_dir).unwrap();
        fs::set_permissions(&admission_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&workload_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut admission = open_admission(
            &admission_dir.join("journal.json"),
            Clock(Rc::new(Cell::new(10))),
        );
        ready_controller(&mut admission);
        let mut workloads = LocalWorkloadStore::open(workload_dir.join("state.json")).unwrap();
        let owner = submit_request(1).owner;
        let workload_id = WorkloadId::parse("dashboard").unwrap();
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            let reply = coordinator.submit(submit_request(1)).unwrap();
            assert!(reply.reservation_id.is_some());
        }
        workloads
            .stop_idempotent(crate::workload::WorkloadStopMutation {
                owner: owner.clone(),
                request_id: "stop-1".into(),
                request_digest: "b".repeat(64),
                id: workload_id.clone(),
                expected_workload_revision: 1,
            })
            .unwrap();
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            assert!(!coordinator
                .release_after_observed_stop(&owner, &workload_id)
                .unwrap());
            assert_eq!(
                admission.snapshot().unwrap().reserved[&ResourceDimension::MemoryBytes],
                40
            );
        }
        reconcile_once(&mut workloads, &mut StoppedBackend).unwrap();
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            assert!(coordinator
                .release_after_observed_stop(&owner, &workload_id)
                .unwrap());
        }
        let snapshot = admission.snapshot().unwrap();
        assert_eq!(snapshot.reserved[&ResourceDimension::MemoryBytes], 0);
        assert_eq!(snapshot.reservations[0].state, ReservationState::Released);
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            let replay = coordinator.submit(submit_request(1)).unwrap();
            assert!(replay.workload.unwrap().replayed);
            assert_eq!(snapshot.reserved[&ResourceDimension::MemoryBytes], 0);
        }
        drop(admission);
        drop(workloads);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restart_keeps_stopped_workload_reservation_until_exact_revision_is_observed() {
        let root = dir("restart-stop");
        let admission_dir = root.join("admission");
        let workload_dir = root.join("workloads");
        fs::create_dir(&admission_dir).unwrap();
        fs::create_dir(&workload_dir).unwrap();
        fs::set_permissions(&admission_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&workload_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let admission_path = admission_dir.join("journal.json");
        let workload_path = workload_dir.join("state.json");
        let clock = Clock(Rc::new(Cell::new(10)));
        let mut admission = open_admission(&admission_path, clock.clone());
        ready_controller(&mut admission);
        let mut workloads = LocalWorkloadStore::open(&workload_path).unwrap();
        let owner = submit_request(1).owner;
        let workload_id = WorkloadId::parse("dashboard").unwrap();
        let reservation_id = {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            coordinator
                .submit(submit_request(1))
                .unwrap()
                .reservation_id
                .unwrap()
        };
        workloads
            .stop_idempotent(crate::workload::WorkloadStopMutation {
                owner: owner.clone(),
                request_id: "stop-after-submit".into(),
                request_digest: "d".repeat(64),
                id: workload_id.clone(),
                expected_workload_revision: 1,
            })
            .unwrap();
        assert_eq!(
            workloads.snapshot().desired(&workload_id).unwrap().revision,
            2
        );
        // Simulate process termination after desired stop is durable but before
        // the backend's exact stopped revision has been durably observed.
        drop(admission);
        drop(workloads);

        clock.0.set(1_000);
        let mut admission = open_admission(&admission_path, clock);
        let mut workloads = LocalWorkloadStore::open(&workload_path).unwrap();
        assert_eq!(
            admission
                .snapshot()
                .unwrap()
                .reservations
                .iter()
                .find(|entry| entry.reservation_id == reservation_id)
                .unwrap()
                .state,
            ReservationState::Committed
        );
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            assert!(!coordinator
                .release_after_observed_stop(&owner, &workload_id)
                .unwrap());
        }
        assert_eq!(
            admission.snapshot().unwrap().reserved[&ResourceDimension::MemoryBytes],
            40
        );

        // The fake backend reports the exact desired stop revision (2). Only
        // after that observation is persisted may the hold be released.
        reconcile_once(&mut workloads, &mut StoppedBackend).unwrap();
        assert_eq!(
            workloads
                .snapshot()
                .observed(&workload_id)
                .unwrap()
                .applied_revision,
            Some(2)
        );
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            assert!(coordinator
                .release_after_observed_stop(&owner, &workload_id)
                .unwrap());
        }
        let snapshot = admission.snapshot().unwrap();
        assert_eq!(snapshot.reserved[&ResourceDimension::MemoryBytes], 0);
        assert_eq!(
            snapshot
                .reservations
                .iter()
                .find(|entry| entry.reservation_id == reservation_id)
                .unwrap()
                .state,
            ReservationState::Released
        );
        drop(admission);
        drop(workloads);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn trusted_storage_scope_is_receipt_bound_and_held_across_replay_and_stop_uncertainty() {
        let root = dir("storage-scope-lifecycle");
        let admission_dir = root.join("admission");
        let workload_dir = root.join("workloads");
        fs::create_dir(&admission_dir).unwrap();
        fs::create_dir(&workload_dir).unwrap();
        fs::set_permissions(&admission_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&workload_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let admission_path = admission_dir.join("journal.json");
        let workload_path = workload_dir.join("state.json");
        let clock = Clock(Rc::new(Cell::new(10)));
        let mut admission = open_admission(&admission_path, clock.clone());
        ready_controller(&mut admission);
        observe_storage_pool(&mut admission);
        let mut workloads = LocalWorkloadStore::open(&workload_path).unwrap();
        let request = storage_submit_request(admission.revision());
        let owner = request.owner.clone();
        let workload_id = request.workload_id.clone();

        // The unchanged client path cannot nominate storage identities and
        // fails closed until trusted server configuration provides a resolver.
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            assert!(matches!(
                coordinator.submit(request.clone()),
                Err(AdmittedWorkloadError::StorageScopeUnavailable)
            ));
        }
        assert!(admission.snapshot().unwrap().reservations.is_empty());

        let reservation_id = {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads)
                .with_storage_scope_resolver(&FixedStorageScope {
                    pool: "root-pool-a",
                    volume: "volume-dashboard",
                    maximum_claim_bytes: 20,
                });
            coordinator
                .submit(request.clone())
                .unwrap()
                .reservation_id
                .unwrap()
        };
        let desired = workloads.snapshot().desired(&workload_id).unwrap().clone();
        assert_eq!(
            desired.admission_reservation_id.as_deref(),
            Some(reservation_id.as_str())
        );
        let linked = admission
            .snapshot()
            .unwrap()
            .reservations
            .into_iter()
            .find(|r| r.reservation_id == reservation_id)
            .unwrap();
        assert_eq!(
            linked.storage,
            Some(StorageReservationScope {
                accounting_pool_id: "root-pool-a".into(),
                volume_id: "volume-dashboard".into(),
                exclusive: true,
            })
        );
        assert_eq!(linked.workload_id, workload_id.as_str());
        let mut intent_requirements = request.requirements.clone();
        intent_requirements
            .require_hard
            .insert(WorkloadCapability::TrustedArtifactVerification);
        intent_requirements
            .require_hard
            .insert(WorkloadCapability::ProcessTreeContainment);
        let intent = Intent {
            owner: owner.as_str(),
            request_id: &request.request_id,
            expected_store_revision: request.expected_store_revision,
            workload_id: workload_id.as_str(),
            backend: request.backend,
            phase: request.phase,
            artifact_digest: &request.artifact_digest,
            requirements: &intent_requirements,
            lease_ttl_ms: request.lease_ttl_ms,
            claims: &request.claims,
            storage_scope: linked.storage.as_ref(),
            maximum_storage_claim_bytes: Some(20),
        };
        let intent_bytes = serde_json::to_vec(&intent).unwrap();
        assert_eq!(
            workloads
                .snapshot()
                .mutation_receipt_digest(&owner, &request.request_id),
            Some(submit_digest(&intent_bytes, &reservation_id).as_str())
        );

        // A changed trusted mapping changes the intent digest; it cannot replay
        // the receipt or replace the live reservation.
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads)
                .with_storage_scope_resolver(&FixedStorageScope {
                    pool: "root-pool-b",
                    volume: "volume-dashboard",
                    maximum_claim_bytes: 20,
                });
            assert!(matches!(
                coordinator.submit(request.clone()),
                Err(AdmittedWorkloadError::Workload(
                    WorkloadError::AdmissionReservationRequired
                ))
            ));
        }

        workloads
            .stop_idempotent(crate::workload::WorkloadStopMutation {
                owner: owner.clone(),
                request_id: "storage-stop".into(),
                request_digest: "e".repeat(64),
                id: workload_id.clone(),
                expected_workload_revision: 1,
            })
            .unwrap();
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads)
                .with_storage_scope_resolver(&FixedStorageScope {
                    pool: "root-pool-a",
                    volume: "volume-dashboard",
                    maximum_claim_bytes: 20,
                });
            assert!(!coordinator
                .release_after_observed_stop(&owner, &workload_id)
                .unwrap());
        }
        drop(admission);
        drop(workloads);

        // Reopen recovers the committed claim and retains its scope. Replay
        // links to that exact reservation; desired stop without exact observed
        // stop acknowledgement still cannot release the hold.
        clock.0.set(100);
        let mut admission = open_admission(&admission_path, clock);
        let mut workloads = LocalWorkloadStore::open(&workload_path).unwrap();
        let recovered = admission.snapshot().unwrap();
        let recovered_reservation = recovered
            .reservations
            .iter()
            .find(|r| r.reservation_id == reservation_id)
            .unwrap();
        assert_eq!(recovered_reservation.state, ReservationState::Committed);
        assert_eq!(
            recovered_reservation.storage.as_ref().unwrap().volume_id,
            "volume-dashboard"
        );
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads)
                .with_storage_scope_resolver(&FixedStorageScope {
                    pool: "root-pool-a",
                    volume: "volume-dashboard",
                    maximum_claim_bytes: 20,
                });
            let replay = coordinator.submit(request).unwrap();
            assert_eq!(
                replay.reservation_id.as_deref(),
                Some(reservation_id.as_str())
            );
            assert!(replay.workload.unwrap().replayed);
            assert!(!coordinator
                .release_after_observed_stop(&owner, &workload_id)
                .unwrap());
        }
        let final_snapshot = admission.snapshot().unwrap();
        assert_eq!(
            final_snapshot.reserved[&ResourceDimension::StorageBytes],
            20
        );
        assert_eq!(
            final_snapshot
                .reservations
                .iter()
                .find(|r| r.reservation_id == reservation_id)
                .unwrap()
                .state,
            ReservationState::Committed
        );
        drop(admission);
        drop(workloads);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn root_storage_claim_limit_denies_before_reserving_capacity() {
        let root = dir("storage-claim-limit");
        let admission_dir = root.join("admission");
        let workload_dir = root.join("workloads");
        fs::create_dir(&admission_dir).unwrap();
        fs::create_dir(&workload_dir).unwrap();
        fs::set_permissions(&admission_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&workload_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let clock = Clock(Rc::new(Cell::new(10)));
        let mut admission = open_admission(&admission_dir.join("journal.json"), clock);
        ready_controller(&mut admission);
        observe_storage_pool(&mut admission);
        let mut workloads = LocalWorkloadStore::open(workload_dir.join("state.json")).unwrap();
        let request = storage_submit_request(admission.revision());
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads)
                .with_storage_scope_resolver(&FixedStorageScope {
                    pool: "root-pool-a",
                    volume: "volume-dashboard",
                    maximum_claim_bytes: 19,
                });
            assert!(matches!(
                coordinator.submit(request),
                Err(AdmittedWorkloadError::StorageClaimExceedsPolicy)
            ));
        }
        assert!(admission.snapshot().unwrap().reservations.is_empty());
        assert!(workloads
            .snapshot()
            .desired(&WorkloadId::parse("dashboard").unwrap())
            .is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn immutable_workload_security_floor_is_added_before_admission_and_persisted() {
        let root = dir("security-floor");
        let admission_dir = root.join("admission");
        let workload_dir = root.join("workloads");
        fs::create_dir(&admission_dir).unwrap();
        fs::create_dir(&workload_dir).unwrap();
        fs::set_permissions(&admission_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&workload_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut admission = open_admission(
            &admission_dir.join("journal.json"),
            Clock(Rc::new(Cell::new(10))),
        );
        ready_controller(&mut admission);
        let mut workloads = LocalWorkloadStore::open(workload_dir.join("state.json")).unwrap();
        {
            let mut coordinator = AdmittedWorkloadCoordinator::new(&mut admission, &mut workloads);
            coordinator.submit(submit_request(1)).unwrap();
        }
        let desired = workloads
            .snapshot()
            .desired(&WorkloadId::parse("dashboard").unwrap())
            .unwrap();
        assert!(desired
            .requirements
            .require_hard
            .contains(&WorkloadCapability::TrustedArtifactVerification));
        assert!(desired
            .requirements
            .require_hard
            .contains(&WorkloadCapability::ProcessTreeContainment));
        drop(admission);
        drop(workloads);
        fs::remove_dir_all(root).unwrap();
    }
}
