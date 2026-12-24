//! Characterize session revocation and owner-wide stop as separate host API calls.
use ozmad::admission::*;
use ozmad::admitted_workload_service::*;
use ozmad::app_session::{AppSessionContext, SessionAuthority, SessionRegistry};
use ozmad::broker::{
    BrokerFault, BrokerRequest, Operation, PeerCredentials, RequestAuthorizer, RequestHandler,
    StrictJson, PROTOCOL_VERSION,
};
use ozmad::trusted_launcher::DesktopSessionWorkloadStopper;
use ozmad::workload::*;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

// Hold a second process lifetime open until all authorization checks finish.
struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        self.0.wait().unwrap();
    }
}

struct Clock;
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        10
    }
}

// Test supervisor submits workloads independently of the two Health-only peers.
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
struct Model(BTreeMap<WorkloadId, WorkloadObserved>);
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
            .0
            .get(id)
            .cloned()
            .unwrap_or_else(WorkloadObserved::absent))
    }
    fn apply(&mut self, desired: &WorkloadDesired) -> Result<(), WorkloadError> {
        let phase = match desired.phase {
            DesiredPhase::Prepared => return Err(WorkloadError::Lost),
            DesiredPhase::Running => ObservedPhase::Running,
            DesiredPhase::Stopped => ObservedPhase::Stopped,
        };
        self.0.insert(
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

fn two_sessions(shared: bool) {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("owner-{}-{shared}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = Scratch(path);
    let child = Peer(
        Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let peers = [std::process::id(), child.0.id()].map(|pid| {
        let meta = fs::metadata(format!("/proc/{pid}")).unwrap();
        PeerCredentials {
            pid,
            uid: meta.uid(),
            gid: meta.gid(),
        }
    });
    let owners = [
        "app.browser",
        if shared { "app.browser" } else { "app.other" },
    ];
    let ids = ["browser-a", "browser-b"];
    let contexts = [0, 1].map(|i| AppSessionContext {
        app_instance: ids[i].into(),
        session: format!("session-{i}"),
        owner: owners[i].into(),
        artifact_sha256: None,
        session_log_limits: None,
        settings: None,
    });
    let authority = SessionAuthority::new(SessionRegistry::default());
    let mut broker = authority.clone();
    let health = BrokerRequest {
        protocol_version: PROTOCOL_VERSION,
        request_id: "health".into(),
        operation: Operation::Health,
        payload: StrictJson(serde_json::json!({})),
    };
    for i in 0..2 {
        authority
            .bind_verified(peers[i], contexts[i].clone(), vec![Operation::Health])
            .unwrap();
    }
    for i in 0..2 {
        assert_eq!(broker.authorize(peers[i], &health), Ok(contexts[i].clone()));
    }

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
    let mut model = Model::default();
    {
        let mut service =
            AdmittedWorkloadService::new(Some(&mut admission), &mut store, Supervisor)
                .with_backend(&mut model);
        for (revision, id) in ids.iter().enumerate() {
            let request = BrokerRequest {
                protocol_version: PROTOCOL_VERSION,
                request_id: format!("submit-{id}"),
                operation: Operation::WorkloadSubmit,
                payload: StrictJson(serde_json::json!({
                    "workload_id": id, "expected_store_revision": revision,
                    "backend": "native_process", "artifact_digest": "a".repeat(64)
                })),
            };
            let owner = WorkloadOwnerId::parse(owners[revision]).unwrap();
            assert_eq!(
                service.handle(&owner, &request).unwrap()["execution"],
                "running"
            );
        }
    }
    assert_eq!(
        authority.revoke_session(&contexts[0].session).unwrap(),
        vec![peers[0].pid]
    );
    let mut check_bindings = || {
        assert_eq!(
            broker.authorize(peers[0], &health),
            Err(BrokerFault::Denied)
        );
        assert_eq!(broker.authorize(peers[1], &health), Ok(contexts[1].clone()));
    };
    check_bindings();
    let before = store.snapshot();
    let revisions = ids.map(|name| {
        let id = WorkloadId::parse(name).unwrap();
        assert_eq!(before.observed(&id).unwrap().phase, ObservedPhase::Running);
        before.desired(&id).unwrap().revision
    });
    assert_eq!(admission.snapshot().unwrap().reserved[&MemoryBytes], 80);

    AdmittedWorkloadService::new(Some(&mut admission), &mut store, Supervisor)
        .with_backend(&mut model)
        .stop_owned_workloads(&contexts[0].owner, Duration::from_secs(1))
        .unwrap();
    check_bindings();
    let after = store.snapshot();
    for (i, name) in ids.into_iter().enumerate() {
        let id = WorkloadId::parse(name).unwrap();
        let desired = after.desired(&id).unwrap();
        let observed = after.observed(&id).unwrap();
        assert_eq!(observed.applied_revision, Some(desired.revision));
        // Shared-owner collateral stop is current behavior, not an isolation guarantee.
        if i == 0 || shared {
            assert_eq!(desired.phase, DesiredPhase::Stopped);
            assert_eq!(observed.phase, ObservedPhase::Stopped);
        } else {
            assert_eq!(desired.phase, DesiredPhase::Running);
            assert_eq!(observed.phase, ObservedPhase::Running);
            assert_eq!(desired.revision, revisions[i]);
        }
    }
    assert_eq!(
        admission
            .snapshot()
            .unwrap()
            .reserved
            .get(&MemoryBytes)
            .copied()
            .unwrap_or(0),
        if shared { 0 } else { 40 }
    );
}

#[test]
#[ignore = "explicit two-session host characterization outside the admission report"]
fn distinct_owners_preserve_second_workload() {
    two_sessions(false);
}

#[test]
#[ignore = "explicit two-session host characterization outside the admission report"]
fn shared_owner_stops_both_workloads_despite_live_second_binding() {
    two_sessions(true);
}
