use ozmad::admission::*;
use ozmad::admitted_workload_service::*;
use ozmad::broker::{
    BrokerFault, BrokerRequest, Operation, RequestHandler, StrictJson, PROTOCOL_VERSION,
};
use ozmad::trusted_launcher::DesktopSessionWorkloadStopper;
use ozmad::workload::*;
use std::{collections::BTreeMap, fs, os::unix::fs::DirBuilderExt, path::PathBuf, time::Duration};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Clock;
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        10
    }
}

// This is the trusted test supervisor's workload policy, independent of the browser's Health scope.
struct Supervisor;
impl AdmittedWorkloadPolicy<WorkloadOwnerId> for Supervisor {
    fn owner(&self, owner: &WorkloadOwnerId) -> Result<WorkloadOwnerId, BrokerFault> {
        Ok(owner.clone())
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
                    minimum_enforcement: MinimumEnforcement::Hard,
                },
            )]),
        })
    }
    fn authorize_existing(
        &self,
        caller: &WorkloadOwnerId,
        owner: &WorkloadOwnerId,
    ) -> Result<(), BrokerFault> {
        if caller == owner {
            Ok(())
        } else {
            Err(BrokerFault::Denied)
        }
    }
}

#[derive(Default)]
struct Model {
    states: BTreeMap<WorkloadId, WorkloadObserved>,
    refuse_stop: bool,
}
impl WorkloadBackend for Model {
    fn capabilities(&self) -> BackendCapabilities {
        let mut caps = BackendCapabilities::default();
        for cap in [
            WorkloadCapability::TrustedArtifactVerification,
            WorkloadCapability::ProcessTreeContainment,
        ] {
            caps.declare(cap, EnforcementLevel::Hard);
        }
        caps
    }
    fn inspect(&mut self, id: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
        Ok(self
            .states
            .get(id)
            .cloned()
            .unwrap_or_else(WorkloadObserved::absent))
    }
    fn apply(&mut self, desired: &WorkloadDesired) -> Result<(), WorkloadError> {
        let phase = match desired.phase {
            DesiredPhase::Prepared => return Err(WorkloadError::Lost),
            DesiredPhase::Running => ObservedPhase::Running,
            DesiredPhase::Stopped if self.refuse_stop => {
                return Err(WorkloadError::Backend("test stop unavailable".into()))
            }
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
fn modeled_logout_holds_capacity_until_exact_owner_stop() {
    let path =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("logout-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = Scratch(path);
    use ResourceDimension::*;
    let mut admission = LocalAdmissionController::open_persistent(
        dir.0.join("capacity.json"),
        Clock,
        BTreeMap::from([(MemoryBytes, EnforcementStrength::Hard)]),
    )
    .unwrap();
    let unknown = CapacityObservation::Unknown(UnknownCapacityReason::NotObserved);
    admission
        .update_observations(
            0,
            BTreeMap::from([
                (MemoryBytes, CapacityObservation::Known(100)),
                (CpuMillis, unknown),
                (StorageBytes, unknown),
                (ProcessCount, unknown),
            ]),
        )
        .unwrap();
    let mut store = LocalWorkloadStore::open(dir.0.join("workloads.json")).unwrap();
    let mut model = Model {
        refuse_stop: true,
        ..Default::default()
    };
    let browser = WorkloadOwnerId::parse("app.browser").unwrap();
    let other = WorkloadOwnerId::parse("app.other").unwrap();
    let app_id = WorkloadId::parse("browser").unwrap();
    let other_id = WorkloadId::parse("other").unwrap();
    {
        let mut service =
            AdmittedWorkloadService::new(Some(&mut admission), &mut store, Supervisor)
                .with_backend(&mut model);
        for (revision, (owner, id)) in [(&browser, "browser"), (&other, "other")]
            .into_iter()
            .enumerate()
        {
            let request = BrokerRequest {
                protocol_version: PROTOCOL_VERSION,
                request_id: format!("submit-{id}"),
                operation: Operation::WorkloadSubmit,
                payload: StrictJson(
                    serde_json::json!({"workload_id":id,"expected_store_revision":revision,"backend":"native_process","artifact_digest":"a".repeat(64)}),
                ),
            };
            assert_eq!(
                service.handle(owner, &request).unwrap()["execution"],
                "running"
            );
        }
        assert_eq!(
            service.stop_owned_workloads_and_wait(&browser, Duration::ZERO),
            Err(BrokerFault::Unavailable)
        );
    }
    let pending = store.snapshot();
    assert_eq!(
        pending.desired(&app_id).unwrap().phase,
        DesiredPhase::Stopped
    );
    assert_ne!(
        pending.observed(&app_id).unwrap().phase,
        ObservedPhase::Stopped
    );
    assert_eq!(admission.snapshot().unwrap().reserved[&MemoryBytes], 80);
    model.refuse_stop = false;
    AdmittedWorkloadService::new(Some(&mut admission), &mut store, Supervisor)
        .with_backend(&mut model)
        .stop_owned_workloads(browser.as_str(), Duration::from_secs(1))
        .unwrap();
    let done = store.snapshot();
    let observed = done.observed(&app_id).unwrap();
    assert_eq!(observed.phase, ObservedPhase::Stopped);
    assert_eq!(
        observed.applied_revision,
        Some(done.desired(&app_id).unwrap().revision)
    );
    assert_eq!(
        done.desired(&other_id).unwrap().phase,
        DesiredPhase::Running
    );
    assert_eq!(
        done.observed(&other_id).unwrap().phase,
        ObservedPhase::Running
    );
    assert_eq!(admission.snapshot().unwrap().reserved[&MemoryBytes], 40);
}
