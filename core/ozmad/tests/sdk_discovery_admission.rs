#[path = "../src/sdk_discovery_admission.rs"]
mod sdk_discovery_admission;

mod admission {
    pub use ozmad::admission::*;
}

use crate::sdk_discovery_admission::{
    SdkAdmissionError, SdkAdmissionPolicy, SdkDiscoverRequest, SdkDiscoveryAdmission,
    SdkLeaseRequest, SdkOperation, SdkProvider, SdkReleaseRequest, TrustedSdkAccess,
};
use ozmad::admission::{
    AdmissionDisposition, CapacityObservation, EnforcementStrength, LocalAdmissionController,
    MinimumEnforcement, MonotonicClock, ReservationState, ResourceClaim, ResourceDimension,
    UnknownCapacityReason,
};
use serde::Deserialize;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

struct Context {
    caller: String,
    owner: String,
}

struct Policy {
    local: BTreeSet<SdkOperation>,
    manifest: BTreeSet<SdkOperation>,
    stopped: Rc<Cell<bool>>,
}

impl SdkAdmissionPolicy<Context> for Policy {
    fn trusted_access(
        &self,
        context: &Context,
        _provider_id: &str,
    ) -> Result<TrustedSdkAccess, SdkAdmissionError> {
        Ok(TrustedSdkAccess {
            caller_id: context.caller.clone(),
            owner_id: context.owner.clone(),
            local_operations: self.local.clone(),
            manifest_operations: self.manifest.clone(),
            maximum_claim_units: BTreeMap::from([(ResourceDimension::MemoryBytes, 1024)]),
            maximum_lease_ttl_ms: 1000,
        })
    }

    fn confirm_stopped(
        &self,
        context: &Context,
        _provider_id: &str,
        reservation: &ozmad::admission::LocalReservation,
    ) -> Result<bool, SdkAdmissionError> {
        Ok(self.stopped.get() && reservation.caller_id == context.caller)
    }
}

#[derive(Clone)]
struct Clock(Rc<Cell<u64>>);
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
}

fn operations(values: &[SdkOperation]) -> BTreeSet<SdkOperation> {
    values.iter().copied().collect()
}

fn provider() -> SdkProvider {
    SdkProvider {
        provider_id: "items".into(),
        capabilities: operations(&[
            SdkOperation::Read,
            SdkOperation::Search,
            SdkOperation::Lease,
            SdkOperation::Release,
        ]),
    }
}

fn policy(local: &[SdkOperation], manifest: &[SdkOperation]) -> Policy {
    Policy {
        local: operations(local),
        manifest: operations(manifest),
        stopped: Rc::new(Cell::new(false)),
    }
}

fn controller(observed: bool) -> LocalAdmissionController<Clock> {
    let clock = Clock(Rc::new(Cell::new(100)));
    let dimensions = [
        ResourceDimension::CpuMillis,
        ResourceDimension::MemoryBytes,
        ResourceDimension::ProcessCount,
        ResourceDimension::StorageBytes,
    ];
    let enforcement = dimensions
        .into_iter()
        .map(|dimension| (dimension, EnforcementStrength::Hard))
        .collect();
    let mut controller = LocalAdmissionController::new(clock, enforcement);
    if observed {
        controller
            .update_observations(
                0,
                dimensions
                    .into_iter()
                    .map(|dimension| (dimension, CapacityObservation::Known(10_000)))
                    .collect(),
            )
            .unwrap();
    }
    controller
}

fn request(expected_revision: u64, request_id: &str) -> SdkLeaseRequest {
    SdkLeaseRequest {
        provider_id: "items".into(),
        request_id: request_id.into(),
        workload_id: "work-1".into(),
        expected_admission_revision: expected_revision,
        lease_ttl_ms: 500,
        claims: BTreeMap::from([(
            ResourceDimension::MemoryBytes,
            ResourceClaim {
                units: 512,
                minimum_enforcement: MinimumEnforcement::Hard,
            },
        )]),
        requested_operations: operations(&[SdkOperation::Lease]),
    }
}

#[derive(Deserialize)]
struct DiscoveryVector {
    vector_version: u8,
    provider_id: String,
    provider_capabilities: BTreeSet<SdkOperation>,
    local_operations: BTreeSet<SdkOperation>,
    manifest_operations: BTreeSet<SdkOperation>,
    requested_operations: BTreeSet<SdkOperation>,
    authorized_operations: BTreeSet<SdkOperation>,
}

#[test]
fn shared_vector_intersects_provider_local_and_manifest_grants() {
    let vector: DiscoveryVector = serde_json::from_str(include_str!(
        "../../../docs/test-vectors/sdk-discovery-admission-v1.json"
    ))
    .unwrap();
    assert_eq!(vector.vector_version, 1);
    let service = SdkDiscoveryAdmission::new(
        [SdkProvider {
            provider_id: vector.provider_id.clone(),
            capabilities: vector.provider_capabilities,
        }],
        Policy {
            local: vector.local_operations,
            manifest: vector.manifest_operations,
            stopped: Rc::new(Cell::new(false)),
        },
    )
    .unwrap();
    let result = service
        .discover(
            &Context {
                caller: "trusted-caller".into(),
                owner: "trusted-owner".into(),
            },
            SdkDiscoverRequest {
                provider_id: vector.provider_id,
                requested_operations: vector.requested_operations,
            },
        )
        .unwrap();
    assert_eq!(result.authorized_operations, vector.authorized_operations);
}

#[test]
fn missing_manifest_lease_grant_denies_before_admission_side_effects() {
    let service = SdkDiscoveryAdmission::new(
        [provider()],
        policy(&[SdkOperation::Lease], &[SdkOperation::Read]),
    )
    .unwrap();
    let context = Context {
        caller: "caller-from-session".into(),
        owner: "owner-from-session".into(),
    };
    let mut admission = controller(true);
    let before = admission.revision();
    assert_eq!(
        service.admit(&context, &mut admission, request(before, "req-denied")),
        Err(SdkAdmissionError::Denied)
    );
    assert_eq!(admission.revision(), before);
    assert!(admission.snapshot().unwrap().reservations.is_empty());
}

#[test]
fn caller_and_owner_are_policy_derived_and_exact_admission_retry_replays() {
    let service = SdkDiscoveryAdmission::new(
        [provider()],
        policy(
            &[SdkOperation::Lease, SdkOperation::Release],
            &[SdkOperation::Lease, SdkOperation::Release],
        ),
    )
    .unwrap();
    let context = Context {
        caller: "trusted-instance-7".into(),
        owner: "trusted-owner-3".into(),
    };
    let mut admission = controller(true);
    let req = request(admission.revision(), "req-grant");
    let first = service
        .admit(&context, &mut admission, req.clone())
        .unwrap();
    assert_eq!(first.owner_id, "trusted-owner-3");
    assert_eq!(first.receipt.caller_id, "trusted-instance-7");
    let replay = service.admit(&context, &mut admission, req).unwrap();
    assert_eq!(replay.receipt, first.receipt);
    assert!(matches!(
        first.receipt.disposition,
        AdmissionDisposition::Granted(_)
    ));
}

#[test]
fn unknown_capacity_denies_and_unconfirmed_stop_cannot_release_reservation() {
    let initial_policy = policy(
        &[SdkOperation::Lease, SdkOperation::Release],
        &[SdkOperation::Lease, SdkOperation::Release],
    );
    let service = SdkDiscoveryAdmission::new([provider()], initial_policy).unwrap();
    let context = Context {
        caller: "trusted-instance".into(),
        owner: "trusted-owner".into(),
    };
    let mut unknown = controller(false);
    let denial = service
        .admit(&context, &mut unknown, request(0, "req-unknown"))
        .unwrap();
    assert!(matches!(
        denial.receipt.disposition,
        AdmissionDisposition::Denied(ozmad::admission::AdmissionDenial::CapacityUnknown {
            reason: UnknownCapacityReason::NotObserved,
            ..
        })
    ));
    assert!(unknown.snapshot().unwrap().reservations.is_empty());

    let stopped = Rc::new(Cell::new(false));
    let mut configured = policy(
        &[SdkOperation::Lease, SdkOperation::Release],
        &[SdkOperation::Lease, SdkOperation::Release],
    );
    configured.stopped = stopped.clone();
    let service = SdkDiscoveryAdmission::new([provider()], configured).unwrap();
    let mut admission = controller(true);
    let expected_revision = admission.revision();
    let granted = service
        .admit(
            &context,
            &mut admission,
            request(expected_revision, "req-release"),
        )
        .unwrap();
    let reservation = match &granted.receipt.disposition {
        AdmissionDisposition::Granted(reservation) => reservation.clone(),
        _ => panic!("expected grant"),
    };
    let before = admission.revision();
    assert_eq!(
        service.release(
            &context,
            &mut admission,
            SdkReleaseRequest {
                provider_id: "items".into(),
                reservation_id: reservation.reservation_id.clone(),
                expected_admission_revision: before,
            },
        ),
        Err(SdkAdmissionError::Denied)
    );
    assert_eq!(admission.revision(), before);
    assert_eq!(
        admission.snapshot().unwrap().reservations[0].state,
        ReservationState::Active
    );

    stopped.set(true);
    let released = service
        .release(
            &context,
            &mut admission,
            SdkReleaseRequest {
                provider_id: "items".into(),
                reservation_id: reservation.reservation_id,
                expected_admission_revision: before,
            },
        )
        .unwrap();
    assert_eq!(released.state, ReservationState::Released);
}
