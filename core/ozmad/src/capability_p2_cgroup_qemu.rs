//! QEMU-only joined P2 lifecycle probe using the hard cgroup-backed process
//! backend. Synthetic membership and revocation keys are development fixtures;
//! this does not provide the controller O1 endpoint or production authority.

use crate::broker::{BrokerFault, PeerCredentials};
use crate::broker_listener::BrokerListener;
use crate::capability_control_authority::{
    AuthorizedCapabilityControl, AuthorizedO1LifecycleHandler, O1ControlGrantVerifier,
    O1LifecycleContextBinding, O1LifecycleContextResolver, O1ResolvedLifecycleContext,
    ResolvedCapabilityDispatch, TrustedCapabilityControlAuthorizer,
};
use crate::capability_control_lifecycle::{
    AuthorizedCapabilityLifecycle, CapabilityLifecycleHandler, VerifiedCapabilityLifecycleContext,
};
use crate::capability_control_protocol::{
    self, CapabilityControlOperation, CapabilityControlRequest, CapabilityControlResponse,
    CapabilityDispatchTarget, CAPABILITY_CONTROL_SCHEMA_VERSION,
    MAX_CAPABILITY_CONTROL_FRAME_BYTES,
};
use crate::capability_control_receipts::{
    o1_receipt_scope_for_fields, O1EndpointReceiptHandler, O1EndpointReceiptJournal,
    O1ReceiptBegin, O1ReceiptDisposition,
};
use crate::capability_dispatch::{
    CapabilityDispatchRecord, DispatchLifecycle, DispatchPhase, QualifiedRef, ReadinessEvidence,
    ReadinessOutcome, SdkLeaseScopeKind, SdkServiceDispatchLease,
};
use crate::capability_launch::{CapabilityLaunchRegistry, CapabilityWorkerSession};
use crate::capability_worker_channel::{
    self, CapabilityWorkerChannelHandler, NativeProcessWorkerPeerPolicy,
};
use crate::capability_worker_control::{
    CapabilityDispatchIntent, CapabilityPrepareRequest, CapabilityWorkerControl,
};
use crate::cgroup_v2::{CgroupManager, Limits, WorkloadUidAllocator};
use crate::controller_peer_policy::{ControllerPeerContext, ControllerPeerPolicy};
use crate::enrollment::{EnrollmentIdentity, NodeId, PublicKeyFingerprint};
use crate::enrollment_revocation::{
    PinnedRevocationVerifier, RevokedIdentity, SignedRevocationSnapshot,
};
use crate::enrollment_revocation_anchor::{RevocationAnchorError, RevocationSequenceAnchor};
use crate::local_lease_coordinator::{LocalLeaseBackend, LocalLeaseCoordinator};
use crate::membership_credential::{PinnedMembershipVerifier, SignedMembershipCredential};
use crate::mesh_local_admission::{
    LocalAdmissionTime, MeshLocalAdmission, MeshWorkloadService, MeshWorkloadSubmit,
    TrustedMeshLeaseContext,
};
use crate::placement_model::ResourceVector;
use crate::resource_graph_lease::{
    DurableResourceGraphLeaseModel, FenceAcknowledgement, FenceCommand, ResourceBudgetObservation,
    ResourceLease,
};
use crate::workload::{
    BackendKind, DesiredPhase, EnforcementLevel, ObservedPhase, WorkloadBackend,
    WorkloadCapability, WorkloadDesired, WorkloadId, WorkloadOwnerId, WorkloadRequirements,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const START_SCOPE: &str = "mesh.lease.start";
const STOP_SCOPE: &str = "mesh.lease.stop";
const UID_START: u32 = 50_000;
const UID_END: u32 = 50_100;

#[cfg(feature = "qemu-smoke")]
#[path = "capability_p2_cgroup_qemu/dev_endpoint.rs"]
pub mod dev_endpoint;

#[derive(Default)]
struct Anchor(BTreeMap<[u8; 32], (u64, [u8; 32])>);

impl RevocationSequenceAnchor for Anchor {
    fn check_and_advance(
        &mut self,
        signer: [u8; 32],
        sequence: u64,
        digest: [u8; 32],
    ) -> Result<(), RevocationAnchorError> {
        match self.0.get(&signer).copied() {
            Some((head, _)) if sequence < head => Err(RevocationAnchorError::SequenceRollback),
            Some((head, current)) if sequence == head && digest != current => {
                Err(RevocationAnchorError::ConflictingHead)
            }
            Some((head, _)) if sequence == head => Ok(()),
            _ => {
                self.0.insert(signer, (sequence, digest));
                Ok(())
            }
        }
    }
}

struct TestAuthority {
    directory: PathBuf,
    membership_key: SigningKey,
    revocation_key: SigningKey,
    identity: EnrollmentIdentity,
    now: SystemTime,
    now_ms: u64,
}

fn signed_credential(
    key: &SigningKey,
    identity: &EnrollmentIdentity,
) -> SignedMembershipCredential {
    let mut credential = SignedMembershipCredential {
        credential_id: "p2-qemu-membership".into(),
        identity: identity.clone(),
        issued_at_unix: 1_800_000_000,
        expires_at_unix: 1_800_000_300,
        scopes: [START_SCOPE.to_owned(), STOP_SCOPE.to_owned()].into(),
        signature: [0; 64],
    };
    credential.signature = key
        .sign(
            &credential
                .canonical_signing_bytes()
                .expect("valid credential"),
        )
        .to_bytes();
    credential
}

fn signed_revocations(
    key: &SigningKey,
    sequence: u64,
    revoked: Vec<RevokedIdentity>,
) -> SignedRevocationSnapshot {
    let mut snapshot = SignedRevocationSnapshot {
        sequence,
        issued_at_unix: 1_800_000_000,
        expires_at_unix: 1_800_000_500,
        revoked,
        signature: [0; 64],
    };
    snapshot.signature = key
        .sign(
            &snapshot
                .canonical_signing_bytes()
                .expect("valid revocation snapshot"),
        )
        .to_bytes();
    snapshot
}

fn trusted_context(identity: EnrollmentIdentity, digest: &str) -> TrustedMeshLeaseContext {
    TrustedMeshLeaseContext {
        request_id: "p2-admit-once".into(),
        identity,
        owner: WorkloadOwnerId::parse("tenant.app").expect("valid owner"),
        workload_digest: digest.to_owned(),
        policy_digest: "b".repeat(64),
        claim: ResourceVector {
            cpu_millis: 400,
            memory_bytes: 512,
            process_count: 4,
        },
        permitted_operations: ["start".to_owned(), "stop".to_owned()].into(),
        ttl_ms: 30_000,
    }
}

fn create_authority(directory: PathBuf) -> TestAuthority {
    let identity = EnrollmentIdentity {
        node_id: NodeId("node-local".into()),
        public_key_fingerprint: PublicKeyFingerprint("sha256:p2-qemu-development-key".into()),
    };
    TestAuthority {
        directory,
        membership_key: SigningKey::from_bytes(&[101; 32]),
        revocation_key: SigningKey::from_bytes(&[102; 32]),
        identity,
        now: UNIX_EPOCH + Duration::from_secs(1_800_000_100),
        now_ms: 1_800_000_100_000,
    }
}

fn workload_service(authority: &TestAuthority, revoked: bool) -> MeshWorkloadService<'static> {
    let owner_uid = unsafe { libc::geteuid() };
    let revocation_verifier =
        PinnedRevocationVerifier::new(authority.revocation_key.verifying_key().to_bytes())
            .expect("valid test revocation key");
    let mut revocations = crate::enrollment_revocation_journal::RevocationJournal::open(
        authority.directory.join("revocations.json"),
        owner_uid,
        &revocation_verifier,
    )
    .expect("open revocation journal");
    let wanted_revoked = if revoked {
        vec![RevokedIdentity {
            node_id: authority.identity.node_id.clone(),
            public_key_fingerprint: authority.identity.public_key_fingerprint.clone(),
        }]
    } else {
        vec![]
    };
    let current = revocations.snapshot().expect("read revocation snapshot");
    let current_revoked = current
        .as_ref()
        .map(|snapshot| snapshot.revoked.clone())
        .unwrap_or_default();
    if current.is_none()
        || current_revoked
            != wanted_revoked
                .iter()
                .map(RevokedIdentity::identity)
                .collect::<Vec<_>>()
    {
        let sequence = revocations
            .sequence()
            .checked_add(1)
            .expect("revocation sequence");
        revocations
            .accept(
                &revocation_verifier,
                &signed_revocations(&authority.revocation_key, sequence, wanted_revoked),
                authority.now,
            )
            .expect("seed empty revocation state");
    }
    let mut revocation_anchor = Anchor::default();
    crate::enrollment_revocation_anchor::anchor_current_revocation_head(
        &revocations,
        &mut revocation_anchor,
    )
    .expect("anchor current revocation head");
    let mut graph =
        DurableResourceGraphLeaseModel::open(authority.directory.join("leases.json"), owner_uid, 8)
            .expect("open resource graph");
    graph
        .observe_node(ResourceBudgetObservation {
            node_id: "node-local".into(),
            budget: ResourceVector {
                cpu_millis: 1_000,
                memory_bytes: 1_024,
                process_count: 10,
            },
            observed_at_ms: authority.now_ms,
            age_ms_at_receipt: None,
        })
        .expect("observe local node");
    graph
        .observe_node(ResourceBudgetObservation {
            node_id: "node-remote".into(),
            budget: ResourceVector {
                cpu_millis: 10_000,
                memory_bytes: 10_240,
                process_count: 100,
            },
            observed_at_ms: authority.now_ms,
            age_ms_at_receipt: None,
        })
        .expect("observe remote node");
    let membership =
        PinnedMembershipVerifier::new(authority.membership_key.verifying_key().to_bytes())
            .expect("valid test membership key");
    let admission = MeshLocalAdmission::new_with_anchor(
        membership,
        revocations,
        LocalLeaseCoordinator::new(graph),
        revocation_anchor,
    );
    let workloads =
        crate::workload::LocalWorkloadStore::open(authority.directory.join("workloads.json"))
            .expect("open workload store");
    MeshWorkloadService::new(admission, workloads)
}

struct NativeLeaseAdapter {
    backend: Arc<Mutex<crate::native_process::NativeProcessBackend>>,
    workload_id: WorkloadId,
    artifact_digest: String,
    workload_backend_kind: BackendKind,
    lease_id: Option<String>,
    starts: u32,
    fences: u32,
    launch_deliveries: u32,
    owners: BTreeSet<String>,
    max_owners: usize,
    allow_uncontained_development: bool,
}

impl LocalLeaseBackend for NativeLeaseAdapter {
    fn capabilities(&self) -> crate::workload::BackendCapabilities {
        self.backend
            .lock()
            .map(|backend| backend.capabilities())
            .unwrap_or_default()
    }

    fn prepare_launch(
        &mut self,
        id: &WorkloadId,
        secret: crate::workload::LaunchSecret,
    ) -> Result<(), String> {
        if id != &self.workload_id {
            return Err("workload identity mismatch".into());
        }
        self.backend
            .lock()
            .map_err(|_| "backend lock poisoned")?
            .prepare_launch(id, secret)
            .map_err(|error| error.to_string())
            .map(|()| {
                self.launch_deliveries = self.launch_deliveries.saturating_add(1);
            })
    }

    fn cancel_launch(&mut self, id: &WorkloadId) -> Result<(), String> {
        self.backend
            .lock()
            .map_err(|_| "backend lock poisoned")?
            .cancel_launch(id)
            .map_err(|error| error.to_string())
    }

    fn bind_adoption_context(
        &mut self,
        id: &WorkloadId,
        dispatch_id: &str,
        generation: u64,
        fencing_epoch: u64,
    ) -> Result<(), String> {
        if id != &self.workload_id {
            return Err("workload identity mismatch".into());
        }
        let mut backend = self.backend.lock().map_err(|_| "backend lock poisoned")?;
        WorkloadBackend::bind_adoption_context(
            &mut *backend,
            id,
            dispatch_id,
            generation,
            fencing_epoch,
        )
        .map_err(|error| error.to_string())
    }

    fn start(&mut self, lease: &ResourceLease) -> Result<(), String> {
        if lease.workload_digest != self.artifact_digest
            || self
                .lease_id
                .as_ref()
                .is_some_and(|existing| existing != &lease.lease_id)
            || self.owners.iter().any(|owner| owner != &lease.lease_id)
        {
            return Err("lease or workload binding mismatch".into());
        }
        if self.owners.contains(&lease.lease_id) {
            let observed = self
                .backend
                .lock()
                .map_err(|_| "backend lock poisoned")?
                .inspect(&self.workload_id)
                .map_err(|error| error.to_string())?;
            if observed.phase == ObservedPhase::Running
                && observed.applied_revision == Some(lease.fencing_token)
            {
                return Ok(());
            }
            return Err("existing owner is not running at committed revision".into());
        }
        self.lease_id = Some(lease.lease_id.clone());
        let desired = WorkloadDesired {
            id: self.workload_id.clone(),
            revision: lease.fencing_token,
            backend: self.workload_backend_kind,
            phase: DesiredPhase::Running,
            artifact_digest: self.artifact_digest.clone(),
            requirements: WorkloadRequirements::default(),
            admission_reservation_id: Some(lease.lease_id.clone()),
        };
        let mut backend = self.backend.lock().map_err(|_| "backend lock poisoned")?;
        if self.allow_uncontained_development {
            backend
                .apply_uncontained_development(&desired)
                .map_err(|error| error.to_string())?;
        } else {
            backend.apply(&desired).map_err(|error| error.to_string())?;
        }
        let observed = backend
            .inspect(&self.workload_id)
            .map_err(|error| error.to_string())?;
        if observed.phase != ObservedPhase::Running
            || observed.applied_revision != Some(desired.revision)
        {
            return Err("native cgroup workload did not reach Running".into());
        }
        self.starts += 1;
        self.owners.insert(lease.lease_id.clone());
        self.max_owners = self.max_owners.max(self.owners.len());
        Ok(())
    }

    fn fence_and_drain(
        &mut self,
        lease: &ResourceLease,
        command: &FenceCommand,
    ) -> Result<Option<FenceAcknowledgement>, String> {
        if self.lease_id.as_deref() != Some(&lease.lease_id)
            || command.lease_id != lease.lease_id
            || command.node_id != lease.node_id
            || command.previous_token != lease.fencing_token
            || command.required_token <= command.previous_token
        {
            return Err("fence does not name the exact P2 resource lease".into());
        }
        let desired = WorkloadDesired {
            id: self.workload_id.clone(),
            revision: command.required_token,
            backend: self.workload_backend_kind,
            phase: DesiredPhase::Stopped,
            artifact_digest: self.artifact_digest.clone(),
            requirements: WorkloadRequirements::default(),
            admission_reservation_id: Some(lease.lease_id.clone()),
        };
        let mut backend = self.backend.lock().map_err(|_| "backend lock poisoned")?;
        backend.apply(&desired).map_err(|error| error.to_string())?;
        let observed = backend
            .inspect(&self.workload_id)
            .map_err(|error| error.to_string())?;
        if observed.phase != ObservedPhase::Stopped
            || observed.applied_revision != Some(command.required_token)
        {
            return Ok(None);
        }
        self.fences += 1;
        self.owners.remove(&lease.lease_id);
        Ok(Some(FenceAcknowledgement {
            node_id: command.node_id.clone(),
            accepted_token: command.required_token,
            outstanding_effects_drained: true,
        }))
    }
}

struct ReadinessHandler {
    control: Option<Arc<Mutex<CapabilityWorkerControl>>>,
    dispatch_path: PathBuf,
    debug_directory: PathBuf,
    control_closed_rx: Mutex<mpsc::Receiver<()>>,
    request_id: String,
    expected_revision: u64,
    expected_uid: u32,
    expected_gid: u32,
    expected_cgroup_leaf: String,
    closed: Arc<AtomicBool>,
    result_tx: mpsc::Sender<(u32, bool, bool, ReadinessEvidence, bool)>,
}

enum ReadinessControl<'a> {
    Shared(std::sync::MutexGuard<'a, CapabilityWorkerControl>),
    Reopened(CapabilityWorkerControl),
}

impl std::ops::Deref for ReadinessControl<'_> {
    type Target = CapabilityWorkerControl;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Shared(control) => control,
            Self::Reopened(control) => control,
        }
    }
}

impl std::ops::DerefMut for ReadinessControl<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Shared(control) => control,
            Self::Reopened(control) => control,
        }
    }
}

impl CapabilityWorkerChannelHandler for ReadinessHandler {
    fn serve(
        &self,
        stream: &mut UnixStream,
        session: &CapabilityWorkerSession,
        registry: Arc<Mutex<CapabilityLaunchRegistry>>,
        shutdown: Arc<AtomicBool>,
    ) {
        if session.was_reconnected() {
            let _ = fs::write(
                self.debug_directory.join("server-stage"),
                "worker_reconnected",
            );
            while !shutdown.load(Ordering::Acquire)
                && !self.closed.load(Ordering::Acquire)
                && registry
                    .lock()
                    .map(|guard| guard.session_is_active(session, session.peer()))
                    .unwrap_or(false)
            {
                thread::sleep(Duration::from_millis(10));
            }
            return;
        }
        if let Err(error) = self
            .control_closed_rx
            .lock()
            .map_err(|_| io::Error::other("control-close signal lock poisoned"))
            .and_then(|receiver| {
                receiver
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("control-close signal: {error}"),
                        )
                    })
            })
        {
            let _ = fs::write(
                self.debug_directory.join("server-error"),
                format!("wait_control_close: {error}"),
            );
            return;
        }
        let _ = fs::write(self.debug_directory.join("server-stage"), "handler_open");
        let mut control = match self.control.as_ref() {
            Some(control) => match control.lock() {
                Ok(value) => ReadinessControl::Shared(value),
                Err(_) => {
                    let _ = fs::write(self.debug_directory.join("server-error"), "control_lock");
                    return;
                }
            },
            None => match CapabilityWorkerControl::open(&self.dispatch_path) {
                Ok(value) => ReadinessControl::Reopened(value),
                Err(error) => {
                    let _ = fs::write(
                        self.debug_directory.join("server-error"),
                        format!("handler_open: {error}"),
                    );
                    return;
                }
            },
        };
        let _ = fs::write(
            self.debug_directory.join("server-stage"),
            "readiness_receive",
        );
        let result = capability_worker_channel::receive_and_ack_readiness(
            stream,
            Duration::from_secs(5),
            capability_worker_channel::ReadinessAcknowledgementContext {
                registry: &registry,
                session,
                expected_desired_revision: self.expected_revision,
                request_id: &self.request_id,
                control: &mut control,
            },
            |acknowledgement| !acknowledgement.replayed,
        );
        let (peer, evidence, mutation, dropped_ack) = match result {
            Ok(value) => value,
            Err(error) => {
                let _ = fs::write(
                    self.debug_directory.join("server-error"),
                    format!("readiness_receive: {error}"),
                );
                return;
            }
        };
        let _ = fs::write(
            self.debug_directory.join("server-stage"),
            "process_status_read",
        );
        let process_status = match read_frame(stream) {
            Ok(value) => value,
            Err(error) => {
                let _ = fs::write(
                    self.debug_directory.join("server-error"),
                    format!("process_status_read: {error}"),
                );
                return;
            }
        };
        let cgroup = process_status["cgroup"].as_str().unwrap_or_default();
        let status_is_valid = process_status["uid"].as_u64() == Some(self.expected_uid as u64)
            && process_status["gid"].as_u64() == Some(self.expected_gid as u64)
            && process_status["no_new_privs"].as_u64() == Some(1)
            && process_status["cap_eff"].as_str() == Some("0000000000000000")
            && process_status["cap_prm"].as_str() == Some("0000000000000000")
            && cgroup.rsplit('/').next() == Some(self.expected_cgroup_leaf.as_str());
        // The journal lock is needed only through the durable readiness
        // mutation. Release it before waiting for revoke so controller-side
        // observation and replay can reopen the dispatch store concurrently.
        drop(control);
        if self
            .result_tx
            .send((
                peer.pid,
                mutation.replayed,
                status_is_valid,
                evidence,
                dropped_ack,
            ))
            .is_err()
        {
            return;
        }
        let _ = fs::write(self.debug_directory.join("server-stage"), "ready_reported");
        while !shutdown.load(Ordering::Acquire)
            && !self.closed.load(Ordering::Acquire)
            && registry
                .lock()
                .map(|guard| guard.session_is_active(session, peer))
                .unwrap_or(false)
        {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

pub fn worker_entrypoint() -> io::Result<()> {
    const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
    if unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if let Ok(directory) = std::env::var("P2_WORKER_DEBUG_DIR") {
        let _ = fs::write(Path::new(&directory).join("worker-started"), "started");
    }
    let result = worker_entrypoint_inner();
    if let Err(error) = &result {
        eprintln!("p2-cgroup-worker-error={error}");
        if let Ok(directory) = std::env::var("P2_WORKER_DEBUG_DIR") {
            let _ = fs::write(
                Path::new(&directory).join("worker-error"),
                error.to_string(),
            );
        }
    }
    result
}

fn worker_entrypoint_inner() -> io::Result<()> {
    worker_stage("read_launch_environment");
    let socket = Zeroizing::new(
        std::env::var(crate::workload::LaunchSecret::SOCKET_ENV)
            .map_err(|_| invalid("launch socket env"))?,
    );
    let handle = Zeroizing::new(
        std::env::var(crate::workload::LaunchSecret::HANDLE_ENV)
            .map_err(|_| invalid("launch handle env"))?,
    );
    let reconnect_handle = std::env::var(crate::workload::LaunchSecret::RECONNECT_HANDLE_ENV)
        .ok()
        .map(Zeroizing::new);
    let evidence = std::env::var("P2_WORKER_READINESS").map_err(|_| invalid("readiness env"))?;
    worker_stage("connect");
    let mut stream =
        UnixStream::connect(socket.as_str()).map_err(|error| stage_error("connect", error))?;
    worker_stage("hello_write");
    write_sensitive_worker_frame(
        &mut stream,
        &json!({"schema_version":crate::capability_worker_channel::CAPABILITY_WORKER_HANDSHAKE_VERSION,"launch_handle":handle.as_str()}),
    )
    .map_err(|error| stage_error("hello_write", error))?;
    worker_stage("hello_reply_read");
    let response =
        read_frame(&mut stream).map_err(|error| stage_error("hello_reply_read", error))?;
    if response["accepted"] != true || response["binding"].is_null() {
        return Err(invalid("worker hello rejected"));
    }
    let accepted_binding = response["binding"].clone();
    let mut evidence: serde_json::Value =
        serde_json::from_str(&evidence).map_err(|_| invalid("readiness JSON"))?;
    let binding = &response["binding"];
    for key in ["dispatch_id", "workload_id", "generation", "sdk_leases"] {
        evidence[key] = binding[key].clone();
    }
    evidence["ozma_resource_lease_id"] = binding["resource_lease_id"].clone();
    evidence["ozma_resource_fencing_epoch"] = binding["resource_fencing_epoch"].clone();
    worker_stage("readiness_write");
    write_frame(&mut stream, &evidence).map_err(|error| stage_error("readiness_write", error))?;
    worker_stage("readiness_ack_read");
    stream.set_read_timeout(Some(Duration::from_millis(300)))?;
    let request_id = std::env::var("P2_WORKER_READINESS_REQUEST_ID")
        .map_err(|_| invalid("readiness request ID env"))?;
    let acknowledgement = match read_frame(&mut stream) {
        Ok(value) => value,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            worker_stage("readiness_retry_write");
            write_frame(&mut stream, &evidence)
                .map_err(|error| stage_error("readiness_retry_write", error))?;
            read_frame(&mut stream)
                .map_err(|error| stage_error("readiness_retry_ack_read", error))?
        }
        Err(error) => return Err(stage_error("readiness_ack_read", error)),
    };
    stream.set_read_timeout(None)?;
    if acknowledgement["schema_version"] != 1
        || acknowledgement["request_id"] != request_id
        || acknowledgement["replayed"] != true
    {
        return Err(invalid("readiness retry acknowledgement mismatch"));
    }
    worker_stage("readiness_ack_replayed");
    let status = fs::read_to_string("/proc/self/status")?;
    let no_new_privs = status_field(&status, "NoNewPrivs:")?
        .parse::<u64>()
        .map_err(|_| invalid("NoNewPrivs"))?;
    let cap_eff = status_field(&status, "CapEff:")?.to_owned();
    let cap_prm = status_field(&status, "CapPrm:")?.to_owned();
    let cgroup = fs::read_to_string("/proc/self/cgroup")?;
    let process_status = json!({
        "uid": unsafe { libc::getuid() },
        "gid": unsafe { libc::getgid() },
        "no_new_privs": no_new_privs,
        "cap_eff": cap_eff,
        "cap_prm": cap_prm,
        "cgroup": cgroup.trim(),
    });
    worker_stage("process_status_write");
    write_frame(&mut stream, &process_status)
        .map_err(|error| stage_error("process_status_write", error))?;
    worker_stage("wait_for_revoke_close");
    wait_for_worker_session_close(
        stream,
        socket.as_str(),
        reconnect_handle.as_deref().map(String::as_str),
        &accepted_binding,
    )
}

fn wait_for_worker_session_close(
    mut stream: UnixStream,
    socket: &str,
    reconnect_handle: Option<&str>,
    accepted_binding: &serde_json::Value,
) -> io::Result<()> {
    loop {
        let mut byte = [0; 1];
        match stream.read(&mut byte) {
            Ok(0) => {}
            Ok(_) => return Err(invalid("unexpected worker session data after readiness")),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::NotConnected
                ) => {}
            Err(error) => return Err(stage_error("worker_session_read", error)),
        }
        let reconnect_handle =
            reconnect_handle.ok_or_else(|| invalid("worker reconnect handle unavailable"))?;
        worker_stage("worker_reconnect_attempt");
        stream = reconnect_worker_session(socket, reconnect_handle, accepted_binding)?;
        worker_stage("worker_reconnected");
    }
}

fn reconnect_worker_session(
    socket: &str,
    reconnect_handle: &str,
    accepted_binding: &serde_json::Value,
) -> io::Result<UnixStream> {
    let mut delay = Duration::from_millis(50);
    loop {
        let mut stream = match UnixStream::connect(socket) {
            Ok(stream) => stream,
            Err(_) => {
                thread::sleep(delay);
                delay = delay.saturating_mul(2).min(Duration::from_secs(2));
                continue;
            }
        };
        let io_timeout = Duration::from_secs(5);
        stream.set_read_timeout(Some(io_timeout))?;
        stream.set_write_timeout(Some(io_timeout))?;
        let hello = json!({
            "schema_version": crate::capability_worker_channel::CAPABILITY_WORKER_HANDSHAKE_VERSION,
            "launch_handle": null,
            "reconnect_handle": reconnect_handle,
        });
        if write_sensitive_worker_frame(&mut stream, &hello).is_err() {
            thread::sleep(delay);
            delay = delay.saturating_mul(2).min(Duration::from_secs(2));
            continue;
        }
        let response = match read_frame(&mut stream) {
            Ok(response) => response,
            Err(_) => {
                // The owner may have committed adoption before its reply was
                // lost. Retry the same token; the durable receipt makes this
                // exact retry idempotent.
                thread::sleep(delay);
                delay = delay.saturating_mul(2).min(Duration::from_secs(2));
                continue;
            }
        };
        if response["accepted"] == true {
            if &response["binding"] != accepted_binding {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "reconnected worker binding changed",
                ));
            }
            stream.set_read_timeout(None)?;
            stream.set_write_timeout(None)?;
            return Ok(stream);
        }
        thread::sleep(delay);
        delay = delay.saturating_mul(2).min(Duration::from_secs(2));
    }
}

fn write_sensitive_worker_frame(
    stream: &mut UnixStream,
    value: &serde_json::Value,
) -> io::Result<()> {
    let body = Zeroizing::new(serde_json::to_vec(value).map_err(io::Error::other)?);
    if body.is_empty() || body.len() > 4096 {
        return Err(invalid("sensitive worker frame bounds"));
    }
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .map_err(|error| stage_error("sensitive_frame_length_write", error))?;
    stream
        .write_all(&body)
        .map_err(|error| stage_error("sensitive_frame_body_write", error))
}

fn write_frame(stream: &mut UnixStream, value: &serde_json::Value) -> io::Result<()> {
    let body = serde_json::to_vec(value).map_err(io::Error::other)?;
    if body.is_empty() || body.len() > 4096 {
        return Err(invalid("worker frame bounds"));
    }
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .map_err(|error| stage_error("frame_length_write", error))?;
    stream
        .write_all(&body)
        .map_err(|error| stage_error("frame_body_write", error))
}

fn stage_error(stage: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{stage}: {error}"))
}

fn worker_stage(stage: &str) {
    if let Ok(directory) = std::env::var("P2_WORKER_DEBUG_DIR") {
        let _ = fs::write(Path::new(&directory).join("worker-stage"), stage);
    }
}

fn read_frame(stream: &mut UnixStream) -> io::Result<serde_json::Value> {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if !(1..=4096).contains(&length) {
        return Err(invalid("worker frame length"));
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(io::Error::other)
}

fn status_field<'a>(status: &'a str, field: &str) -> io::Result<&'a str> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .map(str::trim)
        .ok_or_else(|| invalid("missing process status field"))
}

fn fixture_request(fixture: &serde_json::Value, step: &str) -> String {
    fixture["steps"]
        .as_array()
        .expect("fixture steps")
        .iter()
        .find(|entry| entry["name"] == step)
        .expect("fixture lifecycle step")["requestId"]
        .as_str()
        .expect("fixture request ID")
        .to_owned()
}

struct FixtureDispatchResolver {
    snapshot: ResolvedCapabilityDispatch,
}

impl crate::capability_control_authority::CapabilityDispatchResolver for FixtureDispatchResolver {
    fn resolve(&mut self, dispatch_id: &str) -> Result<ResolvedCapabilityDispatch, BrokerFault> {
        if self.snapshot.record.dispatch_id != dispatch_id {
            return Err(BrokerFault::Denied);
        }
        Ok(self.snapshot.clone())
    }
}

struct FixtureO1GrantVerifier {
    allowed: BTreeMap<String, Vec<CapabilityControlOperation>>,
}

impl O1ControlGrantVerifier for FixtureO1GrantVerifier {
    fn verify(
        &mut self,
        provider: &QualifiedRef,
        token: &str,
        controller: &ControllerPeerContext,
        dispatch: &ResolvedCapabilityDispatch,
        request: &CapabilityControlRequest,
    ) -> Result<(), BrokerFault> {
        if provider.mesh == "ozma-dev"
            && provider.id == "qemu-o1-authority"
            && token == "ozc1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            && controller.controller_id == dispatch.record.controller_id
            && controller.dispatch_id == dispatch.record.dispatch_id
            && self
                .allowed
                .get(&request.request_id)
                .is_some_and(|operations| operations.contains(&request.operation))
        {
            Ok(())
        } else {
            Err(BrokerFault::Denied)
        }
    }
}

struct FixtureLifecycleResolver {
    generation: u64,
    credential: SignedMembershipCredential,
    trusted: TrustedMeshLeaseContext,
    time: LocalAdmissionTime,
    trusted_prepare: Option<CapabilityPrepareRequest>,
}

struct FixtureLifecycleContext {
    lifecycle: AuthorizedCapabilityLifecycle,
    record: CapabilityDispatchRecord,
    controller_id: String,
    operation: CapabilityControlOperation,
    request_id: String,
    generation: Option<u64>,
}

impl O1ResolvedLifecycleContext for FixtureLifecycleContext {
    fn o1_binding(&self) -> O1LifecycleContextBinding<'_> {
        O1LifecycleContextBinding {
            controller_id: &self.controller_id,
            operation: self.operation,
            dispatch_id: &self.record.dispatch_id,
            request_id: &self.request_id,
            manifest_digest: &self.record.manifest_digest,
            template_id: &self.record.template_id,
            principal: &self.record.principal,
            instance: &self.record.instance,
            session: &self.record.session,
            sdk_leases: &self.record.sdk_leases,
            workload_id: &self.record.ozma_workload_id,
            resource_lease_id: &self.record.ozma_resource_lease_id,
            resource_fencing_epoch: self.record.ozma_resource_fencing_epoch,
            generation: self.generation,
        }
    }
}

impl O1LifecycleContextResolver for FixtureLifecycleResolver {
    type Context = FixtureLifecycleContext;

    fn resolve(
        &mut self,
        authorized: &AuthorizedCapabilityControl,
        request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault> {
        let mut trusted = self.trusted.clone();
        trusted.request_id.clone_from(&request.request_id);
        let lifecycle = AuthorizedCapabilityLifecycle::from_verified_policy(
            VerifiedCapabilityLifecycleContext {
                operation: request.operation,
                controller_id: authorized.controller.controller_id.clone(),
                dispatch_id: authorized.dispatch.record.dispatch_id.clone(),
                request_id: request.request_id.clone(),
                generation: self.generation,
                credential: self.credential.clone(),
                trusted,
                time: self.time,
            },
        )?;
        let lifecycle = if request.operation == CapabilityControlOperation::Prepare {
            let mut prepare = self.trusted_prepare.clone().ok_or(BrokerFault::Denied)?;
            prepare.dispatch_request_id.clone_from(&request.request_id);
            lifecycle.with_trusted_prepare_request(prepare)?
        } else {
            lifecycle
        };
        Ok(FixtureLifecycleContext {
            lifecycle,
            record: authorized.dispatch.record.clone(),
            controller_id: authorized.controller.controller_id.clone(),
            operation: request.operation,
            request_id: request.request_id.clone(),
            generation: Some(self.generation),
        })
    }
}

struct FixtureLifecycleEffects<'owner, 'store, B> {
    control: &'owner mut CapabilityWorkerControl,
    service: &'owner mut MeshWorkloadService<'store>,
    backend: &'owner mut B,
    launches: Arc<Mutex<CapabilityLaunchRegistry>>,
}

impl<B: LocalLeaseBackend>
    crate::capability_control_protocol::CapabilityControlHandler<FixtureLifecycleContext>
    for FixtureLifecycleEffects<'_, '_, B>
{
    fn handle(
        &mut self,
        context: &FixtureLifecycleContext,
        request: &CapabilityControlRequest,
    ) -> Result<crate::broker::StrictJson, BrokerFault> {
        let mut launches = self
            .launches
            .lock()
            .map_err(|_| BrokerFault::BackendUnavailable)?;
        CapabilityLifecycleHandler::new(self.control, self.service, self.backend, &mut launches)
            .handle(&context.lifecycle, request)
    }
}

type FixtureReceiptTelemetry = Arc<Mutex<Option<(O1ReceiptDisposition, Option<Vec<u8>>)>>>;

struct FixtureO1ReceiptHandler<H> {
    inner: H,
    journal: O1EndpointReceiptJournal,
    telemetry: FixtureReceiptTelemetry,
}

impl<H> crate::capability_control_protocol::CapabilityControlHandler<AuthorizedCapabilityControl>
    for FixtureO1ReceiptHandler<H>
where
    H: crate::capability_control_protocol::CapabilityControlHandler<AuthorizedCapabilityControl>,
{
    fn handle(
        &mut self,
        context: &AuthorizedCapabilityControl,
        request: &CapabilityControlRequest,
    ) -> Result<crate::broker::StrictJson, BrokerFault> {
        let mut receipt = O1EndpointReceiptHandler::new(&mut self.inner, &mut self.journal);
        let result = receipt.handle(context, request);
        *self
            .telemetry
            .lock()
            .map_err(|_| BrokerFault::BackendUnavailable)? =
            Some((receipt.disposition, receipt.response_bytes.take()));
        result
    }
}

fn fixture_o1_allowlist(
    fixture: &serde_json::Value,
) -> BTreeMap<String, Vec<CapabilityControlOperation>> {
    let mut allowed = BTreeMap::<String, Vec<CapabilityControlOperation>>::new();
    for (request_id, operation) in [
        (
            "p2-capabilities-1".into(),
            CapabilityControlOperation::Capabilities,
        ),
        (
            fixture_request(fixture, "admit_once"),
            CapabilityControlOperation::Prepare,
        ),
        (
            fixture_request(fixture, "start"),
            CapabilityControlOperation::Start,
        ),
        (
            fixture_request(fixture, "start_exact_retry"),
            CapabilityControlOperation::Start,
        ),
        (
            "p2-qemu-observe-ready".into(),
            CapabilityControlOperation::Observe,
        ),
        (
            fixture_request(fixture, "stop"),
            CapabilityControlOperation::Stop,
        ),
        (
            fixture_request(fixture, "reconcile"),
            CapabilityControlOperation::Reconcile,
        ),
        (
            fixture_request(fixture, "revoke"),
            CapabilityControlOperation::Revoke,
        ),
        (
            "p2-qemu-cancel-after-stop".into(),
            CapabilityControlOperation::Cancel,
        ),
        (
            "p2-qemu-o1-receipt-conflict".into(),
            CapabilityControlOperation::Observe,
        ),
        (
            "p2-qemu-o1-receipt-conflict".into(),
            CapabilityControlOperation::Start,
        ),
        (
            "p2-qemu-o1-pending".into(),
            CapabilityControlOperation::Start,
        ),
    ] {
        allowed.entry(request_id).or_default().push(operation);
    }
    allowed
}

struct O1TransportOutcome {
    disposition: O1ReceiptDisposition,
    response: Option<CapabilityControlResponse>,
    receipt_response_bytes: Option<Vec<u8>>,
    received_response_bytes: Option<Vec<u8>>,
}

static O1_OWNER_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

struct P2BrokerDeny;

impl crate::broker::RequestAuthorizer for P2BrokerDeny {
    type Context = ();

    fn authorize(
        &mut self,
        _peer: PeerCredentials,
        _request: &crate::broker::BrokerRequest,
    ) -> Result<Self::Context, BrokerFault> {
        Err(BrokerFault::Denied)
    }
}

struct P2BrokerMustNotRun;

impl crate::broker::RequestHandler<()> for P2BrokerMustNotRun {
    fn handle(
        &mut self,
        _context: &(),
        _request: &crate::broker::BrokerRequest,
    ) -> Result<serde_json::Value, BrokerFault> {
        Err(BrokerFault::Denied)
    }
}

#[allow(clippy::too_many_arguments)] // Fixture wiring keeps every trusted input explicit.
fn invoke_o1_transport<B: LocalLeaseBackend + Send>(
    control: &mut CapabilityWorkerControl,
    service: &mut MeshWorkloadService<'_>,
    backend: &mut B,
    launches: &Arc<Mutex<CapabilityLaunchRegistry>>,
    allowed: &BTreeMap<String, Vec<CapabilityControlOperation>>,
    receipt_path: &Path,
    operation: CapabilityControlOperation,
    dispatch_id: &str,
    request_id: &str,
    generation: u64,
    credential: SignedMembershipCredential,
    trusted: TrustedMeshLeaseContext,
    time: LocalAdmissionTime,
    drop_reply: bool,
) -> io::Result<O1TransportOutcome> {
    invoke_o1_transport_with_prepare(
        control,
        service,
        backend,
        launches,
        allowed,
        receipt_path,
        operation,
        dispatch_id,
        request_id,
        generation,
        credential,
        trusted,
        time,
        None,
        drop_reply,
    )
}

#[allow(clippy::too_many_arguments)] // Fixture wiring keeps every trusted input explicit.
fn invoke_o1_transport_with_prepare<B: LocalLeaseBackend + Send>(
    control: &mut CapabilityWorkerControl,
    service: &mut MeshWorkloadService<'_>,
    backend: &mut B,
    launches: &Arc<Mutex<CapabilityLaunchRegistry>>,
    allowed: &BTreeMap<String, Vec<CapabilityControlOperation>>,
    receipt_path: &Path,
    operation: CapabilityControlOperation,
    dispatch_id: &str,
    request_id: &str,
    generation: u64,
    credential: SignedMembershipCredential,
    trusted: TrustedMeshLeaseContext,
    time: LocalAdmissionTime,
    trusted_prepare: Option<CapabilityPrepareRequest>,
    drop_reply: bool,
) -> io::Result<O1TransportOutcome> {
    let request = CapabilityControlRequest {
        context: crate::capability_control_protocol::CapabilityControlContext {
            ozmad_control_authorization:
                crate::capability_control_protocol::OzmadControlAuthorizationContext {
                    version: 1,
                    grants: vec![
                        crate::capability_control_protocol::OzmadControlAuthorizationEntry {
                            provider: QualifiedRef {
                                mesh: "ozma-dev".into(),
                                id: "qemu-o1-authority".into(),
                            },
                            token: "ozc1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                        },
                    ],
                },
        },
        schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
        request_id: request_id.to_owned(),
        operation,
        payload: CapabilityDispatchTarget {
            dispatch_id: dispatch_id.to_owned(),
        },
    };

    let snapshot = match control.resolved_dispatch(dispatch_id) {
        Some(snapshot) => snapshot,
        None => {
            let prepare = trusted_prepare.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "O1 request has no persisted dispatch or trusted Prepare intent",
                )
            })?;
            // Before first Prepare, only a trusted pending intent exists. The
            // fixture predicts the first lease in its fresh coordinator; every
            // later request resolves the exact committed CapabilityWorkerControl
            // snapshot above.
            ResolvedCapabilityDispatch {
                record: CapabilityDispatchRecord {
                    schema_version: 6,
                    controller_id: prepare.intent.controller_id.clone(),
                    dispatch_id: prepare.intent.dispatch_id.clone(),
                    manifest_digest: prepare.intent.manifest_digest.clone(),
                    template_id: prepare.intent.template_id.clone(),
                    principal: prepare.intent.principal.clone(),
                    instance: prepare.intent.instance.clone(),
                    session: prepare.intent.session.clone(),
                    sdk_leases: prepare.intent.sdk_leases.clone(),
                    ozma_workload_id: prepare.workload.workload_id.as_str().into(),
                    ozma_resource_lease_id: "lease-1".into(),
                    ozma_resource_fencing_epoch: 1,
                },
                lifecycle: DispatchLifecycle {
                    revision: 0,
                    phase: DispatchPhase::Prepared,
                    readiness: None,
                },
                recovery_required: false,
            }
        }
    };
    let peer_uid = unsafe { libc::geteuid() };
    let peer_gid = unsafe { libc::getegid() };
    let authorizer = TrustedCapabilityControlAuthorizer {
        peer_policy: ControllerPeerPolicy::qemu_fixture_policy(
            peer_uid,
            peer_gid,
            &snapshot.record.controller_id,
        ),
        dispatches: FixtureDispatchResolver { snapshot },
        grant_verifier: FixtureO1GrantVerifier {
            allowed: allowed.clone(),
        },
        authorization_provider: QualifiedRef {
            mesh: "ozma-dev".into(),
            id: "qemu-o1-authority".into(),
        },
    };
    let lifecycle_resolver = FixtureLifecycleResolver {
        generation,
        credential,
        trusted,
        time,
        trusted_prepare,
    };
    let effects = FixtureLifecycleEffects {
        control,
        service,
        backend,
        launches: Arc::clone(launches),
    };
    let lifecycle_handler = AuthorizedO1LifecycleHandler {
        context_resolver: lifecycle_resolver,
        effects,
    };
    let receipt_directory = receipt_path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "O1 receipt path has no parent")
    })?;
    let owner_directory = receipt_directory.join(format!(
        ".o1-owner-{}-{}",
        std::process::id(),
        O1_OWNER_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&owner_directory)?;
    fs::set_permissions(&owner_directory, fs::Permissions::from_mode(0o700))?;
    let broker_listener =
        BrokerListener::bind(owner_directory.join("broker.sock"), Duration::from_secs(5))?;
    let control_listener =
        BrokerListener::bind(owner_directory.join("control.sock"), Duration::from_secs(5))?;
    let control_socket = owner_directory.join("control.sock");
    let request_owner = {
        let (forwarder, request_owner) =
            crate::capability_control_protocol::bounded_runtime_forwarder(8)
                .map_err(|error| io::Error::other(format!("build O1 owner queue: {error:?}")))?;
        (forwarder, request_owner)
    };
    let telemetry = Arc::new(Mutex::new(None));
    let receipt_handler = FixtureO1ReceiptHandler {
        inner: lifecycle_handler,
        journal: O1EndpointReceiptJournal::open(receipt_path)
            .map_err(|error| io::Error::other(format!("open O1 receipt journal: {error}")))?,
        telemetry: Arc::clone(&telemetry),
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let owner_result = thread::scope(|scope| -> io::Result<Option<Vec<u8>>> {
        let owner_shutdown = Arc::clone(&shutdown);
        let owner_thread = scope.spawn(move || {
            let mut broker_authorizer = P2BrokerDeny;
            let mut broker_handler = P2BrokerMustNotRun;
            broker_listener.run_with_forwarded_capability_control(
                &owner_shutdown,
                &mut broker_authorizer,
                &mut broker_handler,
                || {
                    ready_tx
                        .send(())
                        .map_err(|_| io::Error::other("O1 owner readiness receiver closed"))
                },
                crate::broker_listener::ForwardedCapabilityControlOwner {
                    listener: control_listener,
                    forwarder: request_owner.0,
                    request_owner: request_owner.1,
                    authorizer,
                    handler: receipt_handler,
                },
            )
        });
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .map_err(|error| io::Error::other(format!("O1 owner did not become ready: {error}")))?;

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut client = UnixStream::connect(&control_socket)?;
        crate::broker::write_json_frame_until(
            &mut client,
            &request,
            deadline,
            MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4,
        )?;
        let request_result = if drop_reply {
            let done_deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if telemetry
                    .lock()
                    .map_err(|_| invalid("O1 owner telemetry lock"))?
                    .is_some()
                {
                    break;
                }
                if Instant::now() >= done_deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "O1 receipt was not committed before dropped reply",
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Ok(None)
        } else {
            read_o1_frame_bytes_until(
                &mut client,
                deadline,
                MAX_CAPABILITY_CONTROL_FRAME_BYTES - 4,
            )
            .map(Some)
        };
        drop(client);
        shutdown.store(true, Ordering::Release);
        let thread_result = owner_thread
            .join()
            .map_err(|_| io::Error::other("O1 runtime owner thread panicked"))?;
        let received = request_result?;
        thread_result?;
        Ok(received)
    });
    let received_response_bytes = owner_result?;
    fs::remove_dir_all(&owner_directory)?;
    let (disposition, receipt_response_bytes) = telemetry
        .lock()
        .map_err(|_| invalid("O1 owner telemetry lock"))?
        .take()
        .unwrap_or((O1ReceiptDisposition::Rejected, None));
    if drop_reply {
        return Ok(O1TransportOutcome {
            disposition,
            response: None,
            receipt_response_bytes,
            received_response_bytes: None,
        });
    }
    let received_response_bytes =
        received_response_bytes.ok_or_else(|| io::Error::other("O1 owner omitted response"))?;
    let response: CapabilityControlResponse = serde_json::from_slice(&received_response_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid O1 response"))?;
    response.validate_for(&request).map_err(|fault| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid O1 response: {fault:?}"),
        )
    })?;
    Ok(O1TransportOutcome {
        disposition,
        response: Some(response),
        receipt_response_bytes,
        received_response_bytes: Some(received_response_bytes),
    })
}

fn o1_success(outcome: &O1TransportOutcome) -> io::Result<serde_json::Value> {
    let response = outcome
        .response
        .as_ref()
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "O1 reply was dropped"))?;
    match &response.result {
        Ok(value) => Ok(value.0.clone()),
        Err(fault) => Err(io::Error::other(format!("O1 handler fault: {fault:?}"))),
    }
}

fn read_o1_frame_bytes_until(
    stream: &mut UnixStream,
    deadline: Instant,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut prefix = [0_u8; 4];
    read_o1_bytes_until(stream, &mut prefix, deadline)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "O1 response frame size is outside limits",
        ));
    }
    let mut bytes = vec![0; length];
    read_o1_bytes_until(stream, &mut bytes, deadline)?;
    Ok(bytes)
}

fn read_o1_bytes_until(
    stream: &mut UnixStream,
    bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "O1 frame deadline exceeded",
            ));
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(&mut bytes[offset..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)] // The executable runner follows its shared fixture tests.
mod tests {
    use super::*;

    fn reconnect_socket(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "ozma-reconnect-{label}-{}-{nonce}.sock",
            std::process::id()
        ))
    }

    #[test]
    fn worker_reconnect_retries_denial_with_same_token_and_rejects_binding_change() {
        let binding = json!({"dispatch_id":"dispatch-a","generation":7});
        let path = reconnect_socket("retry");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let expected_binding = binding.clone();
        let server = thread::spawn(move || {
            for (accepted, response_binding) in
                [(false, serde_json::Value::Null), (true, expected_binding)]
            {
                let (mut stream, _) = listener.accept().unwrap();
                let hello = read_frame(&mut stream).unwrap();
                assert_eq!(hello["reconnect_handle"], "original-secret");
                assert!(hello["launch_handle"].is_null());
                write_frame(
                    &mut stream,
                    &json!({"accepted":accepted,"binding":response_binding}),
                )
                .unwrap();
            }
        });
        let stream =
            reconnect_worker_session(path.to_str().unwrap(), "original-secret", &binding).unwrap();
        server.join().unwrap();
        drop(stream);
        fs::remove_file(&path).unwrap();

        let changed_path = reconnect_socket("changed-binding");
        let listener = std::os::unix::net::UnixListener::bind(&changed_path).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let hello = read_frame(&mut stream).unwrap();
            assert_eq!(hello["reconnect_handle"], "original-secret");
            write_frame(
                &mut stream,
                &json!({
                    "accepted":true,
                    "binding":{"dispatch_id":"dispatch-b","generation":7}
                }),
            )
            .unwrap();
        });
        let error =
            reconnect_worker_session(changed_path.to_str().unwrap(), "original-secret", &binding)
                .unwrap_err();
        server.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        fs::remove_file(changed_path).unwrap();
    }

    fn peer() -> PeerCredentials {
        PeerCredentials {
            pid: unsafe { libc::getpid() } as u32,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        }
    }

    fn request(
        request_id: &str,
        operation: CapabilityControlOperation,
        dispatch_id: &str,
    ) -> CapabilityControlRequest {
        CapabilityControlRequest {
            context: crate::capability_control_protocol::CapabilityControlContext {
                ozmad_control_authorization:
                    crate::capability_control_protocol::OzmadControlAuthorizationContext {
                        version: 1,
                        grants: vec![
                            crate::capability_control_protocol::OzmadControlAuthorizationEntry {
                                provider: QualifiedRef {
                                    mesh: "ozma-dev".into(),
                                    id: "qemu-o1-authority".into(),
                                },
                                token: "ozc1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                            },
                        ],
                    },
            },
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: request_id.into(),
            operation,
            payload: CapabilityDispatchTarget {
                dispatch_id: dispatch_id.into(),
            },
        }
    }

    #[test]
    fn trusted_fixture_authorizer_binds_peer_dispatch_and_control_grant() {
        use crate::capability_control_protocol::CapabilityControlAuthorizer;

        let trusted_prepare = CapabilityPrepareRequest {
            dispatch_request_id: "p2-prepare-1".into(),
            intent: CapabilityDispatchIntent {
                controller_id: "controller-test".into(),
                dispatch_id: "dispatch-p2-grid".into(),
                manifest_digest: "a".repeat(64),
                template_id: "grid.read".into(),
                principal: QualifiedRef {
                    mesh: "mesh-a".into(),
                    id: "user-1".into(),
                },
                instance: QualifiedRef {
                    mesh: "mesh-a".into(),
                    id: "instance-1".into(),
                },
                session: QualifiedRef {
                    mesh: "mesh-a".into(),
                    id: "session-1".into(),
                },
                sdk_leases: vec![SdkServiceDispatchLease {
                    resource_id: "pty".into(),
                    lease_id: "sdk-lease-1".into(),
                    use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                    epoch: Some(1),
                    scope_kind: SdkLeaseScopeKind::Session,
                    scope: crate::capability_dispatch::SdkLeaseScope::Qualified(QualifiedRef {
                        mesh: "mesh-a".into(),
                        id: "session-1".into(),
                    }),
                }],
            },
            workload: MeshWorkloadSubmit {
                selected_node_id: "node-local".into(),
                request_id: "workload-submit-1".into(),
                expected_store_revision: 0,
                workload_id: WorkloadId::parse("workload-1").unwrap(),
                backend: BackendKind::NativeProcess,
                artifact_digest: "b".repeat(64),
            },
        };
        let snapshot = ResolvedCapabilityDispatch {
            record: CapabilityDispatchRecord {
                schema_version: 6,
                controller_id: trusted_prepare.intent.controller_id.clone(),
                dispatch_id: trusted_prepare.intent.dispatch_id.clone(),
                manifest_digest: trusted_prepare.intent.manifest_digest.clone(),
                template_id: trusted_prepare.intent.template_id.clone(),
                principal: trusted_prepare.intent.principal.clone(),
                instance: trusted_prepare.intent.instance.clone(),
                session: trusted_prepare.intent.session.clone(),
                sdk_leases: trusted_prepare.intent.sdk_leases.clone(),
                ozma_workload_id: trusted_prepare.workload.workload_id.as_str().into(),
                ozma_resource_lease_id: "lease-1".into(),
                ozma_resource_fencing_epoch: 1,
            },
            lifecycle: DispatchLifecycle {
                revision: 0,
                phase: DispatchPhase::Prepared,
                readiness: None,
            },
            recovery_required: false,
        };
        let allowed = [
            (
                "p2-prepare-1".into(),
                vec![CapabilityControlOperation::Prepare],
            ),
            ("p2-start-1".into(), vec![CapabilityControlOperation::Start]),
            (
                "p2-observe-1".into(),
                vec![CapabilityControlOperation::Observe],
            ),
        ]
        .into();
        let mut authorizer = TrustedCapabilityControlAuthorizer {
            peer_policy: ControllerPeerPolicy::qemu_fixture_policy(
                unsafe { libc::geteuid() },
                unsafe { libc::getegid() },
                "controller-test",
            ),
            dispatches: FixtureDispatchResolver { snapshot },
            grant_verifier: FixtureO1GrantVerifier { allowed },
            authorization_provider: QualifiedRef {
                mesh: "ozma-dev".into(),
                id: "qemu-o1-authority".into(),
            },
        };
        let good_peer = crate::broker::test_authenticated_peer_credentials(peer());
        assert!(authorizer.preflight(good_peer).is_ok());
        assert!(authorizer
            .preflight(crate::broker::test_authenticated_peer_credentials(
                PeerCredentials {
                    uid: peer().uid.saturating_add(1),
                    ..peer()
                },
            ))
            .is_err());
        assert!(authorizer
            .authorize(
                good_peer,
                &request(
                    "p2-start-1",
                    CapabilityControlOperation::Start,
                    "dispatch-p2-grid",
                )
            )
            .is_ok());
        assert!(authorizer
            .authorize(
                good_peer,
                &request(
                    "p2-prepare-1",
                    CapabilityControlOperation::Prepare,
                    "dispatch-p2-grid",
                )
            )
            .is_ok());
        for request in [
            request(
                "unlisted",
                CapabilityControlOperation::Start,
                "dispatch-p2-grid",
            ),
            request(
                "p2-start-1",
                CapabilityControlOperation::Cancel,
                "dispatch-p2-grid",
            ),
            request(
                "p2-start-1",
                CapabilityControlOperation::Start,
                "dispatch-other",
            ),
        ] {
            assert_eq!(
                authorizer.authorize(good_peer, &request),
                Err(BrokerFault::Denied)
            );
        }
        let mut forged = request(
            "p2-start-1",
            CapabilityControlOperation::Start,
            "dispatch-p2-grid",
        );
        forged.context.ozmad_control_authorization.grants[0].token =
            "ozc1_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into();
        assert_eq!(
            authorizer.authorize(good_peer, &forged),
            Err(BrokerFault::Denied)
        );
    }
}

/// Run the P2 lifecycle vector against a real cgroup-backed NativeProcessBackend.
/// The controller and admission authorities are synthetic; this only qualifies
/// this development guest's hard process-tree fence and cleanup behavior.
pub fn run(workloads_root: &Path, probe_executable: &Path) -> io::Result<()> {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../docs/test-vectors/capability-worker-lifecycle-v1.json"
    ))
    .map_err(io::Error::other)?;
    let fixture_digest = format!(
        "{:x}",
        Sha256::digest(include_bytes!(
            "../../../docs/test-vectors/capability-worker-lifecycle-v1.json"
        ))
    );
    let directory = std::env::temp_dir().join(format!("ozma-p2-cgroup-{}", std::process::id()));
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    let authority_state = create_authority(directory.clone());
    let membership = signed_credential(&authority_state.membership_key, &authority_state.identity);
    let workload_id = WorkloadId::parse(
        fixture["identity"]["ozmaWorkloadId"]
            .as_str()
            .ok_or_else(|| invalid("workload ID"))?
            .to_owned(),
    )
    .map_err(io::Error::other)?;
    let dispatch_id = fixture["identity"]["dispatchId"]
        .as_str()
        .ok_or_else(|| invalid("dispatch ID"))?
        .to_owned();
    let sdk_lease_id = fixture["identity"]["serviceDispatchLease"]["leaseId"]
        .as_str()
        .ok_or_else(|| invalid("SDK lease ID"))?
        .to_owned();
    let sdk_lease_epoch = fixture["identity"]["serviceDispatchLease"]["epoch"]
        .as_u64()
        .filter(|epoch| *epoch > 0)
        .ok_or_else(|| invalid("SDK lease epoch"))?;
    let generation = fixture["steps"]
        .as_array()
        .and_then(|steps| steps.iter().find(|step| step["name"] == "start"))
        .and_then(|step| step["generation"].as_u64())
        .ok_or_else(|| invalid("generation"))?;
    let socket_directory =
        std::env::temp_dir().join(format!("ozma-p2-socket-{}", std::process::id()));
    fs::create_dir(&socket_directory)?;
    fs::set_permissions(&socket_directory, fs::Permissions::from_mode(0o711))?;
    let debug_directory =
        std::env::temp_dir().join(format!("ozma-p2-debug-{}", std::process::id()));
    fs::create_dir(&debug_directory)?;
    let digest = format!("{:x}", Sha256::digest(fs::read(probe_executable)?));
    let mut registry = crate::native_process::ArtifactRegistry::new(0);
    let readiness = ReadinessEvidence {
        dispatch_id: dispatch_id.clone(),
        workload_id: workload_id.as_str().to_owned(),
        desired_revision: 1,
        generation,
        sdk_leases: vec![SdkServiceDispatchLease {
            resource_id: "pty".into(),
            lease_id: sdk_lease_id.clone(),
            use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
            epoch: Some(sdk_lease_epoch),
            scope_kind: SdkLeaseScopeKind::Session,
            scope: serde_json::from_value::<crate::capability_dispatch::SdkLeaseScope>(
                fixture["identity"]["serviceDispatchLease"]["scope"].clone(),
            )
            .map_err(io::Error::other)?,
        }],
        ozma_resource_lease_id: "pending-resource-lease".into(),
        ozma_resource_fencing_epoch: 1,
        outcome: ReadinessOutcome::Ready,
    };
    registry
        .register(
            crate::native_process::RegisteredArtifact::new(
                digest.clone(),
                probe_executable,
                vec![
                    "--p2-worker".into(),
                    debug_directory.to_string_lossy().into_owned(),
                ],
                [
                    (
                        "P2_WORKER_READINESS".into(),
                        serde_json::to_string(&readiness).map_err(io::Error::other)?,
                    ),
                    (
                        "P2_WORKER_DEBUG_DIR".into(),
                        debug_directory.to_string_lossy().into_owned(),
                    ),
                    (
                        "P2_WORKER_READINESS_REQUEST_ID".into(),
                        fixture_request(&fixture, "readiness"),
                    ),
                ]
                .into(),
            )
            .map_err(io::Error::other)?,
        )
        .map_err(io::Error::other)?;
    let cgroup_manager = CgroupManager::open_delegated(workloads_root, 0)?;
    let mut uid_allocator =
        WorkloadUidAllocator::open(directory.join("workload-uids.json"), UID_START, UID_END, 0)?;
    let workload_identity = uid_allocator.allocate(workload_id.as_str())?;
    let debug_path = std::ffi::CString::new(debug_directory.to_string_lossy().as_bytes())
        .map_err(io::Error::other)?;
    // SAFETY: the path is NUL terminated and these IDs came from the allocator.
    if unsafe {
        libc::chown(
            debug_path.as_ptr(),
            workload_identity.uid,
            workload_identity.gid,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    fs::set_permissions(&debug_directory, fs::Permissions::from_mode(0o700))?;
    let native = crate::native_process::NativeProcessBackend::open_with_cgroups(
        directory.join("native-process.json"),
        registry,
        cgroup_manager,
        uid_allocator,
        Limits {
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 128 * 1024 * 1024,
            pids_max: 8,
        },
    )
    .map_err(io::Error::other)?;
    if native
        .capabilities()
        .enforcement(WorkloadCapability::ProcessTreeContainment)
        != EnforcementLevel::Hard
    {
        return Err(invalid(
            "native backend did not advertise hard process-tree containment",
        ));
    }
    let native = Arc::new(Mutex::new(native));
    let mut backend = NativeLeaseAdapter {
        backend: Arc::clone(&native),
        workload_id: workload_id.clone(),
        artifact_digest: digest.clone(),
        workload_backend_kind: BackendKind::NativeProcess,
        lease_id: None,
        starts: 0,
        fences: 0,
        launch_deliveries: 0,
        owners: BTreeSet::new(),
        max_owners: 0,
        allow_uncontained_development: false,
    };
    // BrokerListener requires a non-writable parent. The workload runs under
    // a dedicated UID, so give it traversal only; journals remain private.
    let socket = socket_directory.join("worker.sock");
    let launches = Arc::new(Mutex::new(
        CapabilityLaunchRegistry::new(socket.to_string_lossy().into_owned())
            .map_err(io::Error::other)?,
    ));
    let listener = BrokerListener::bind(&socket, Duration::from_secs(5))?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let worker_shutdown = Arc::clone(&shutdown);
    let worker_registry = Arc::clone(&launches);
    let closed = Arc::new(AtomicBool::new(false));
    let worker_closed = Arc::clone(&closed);
    let dispatch_path = directory.join("dispatch.json");
    let (readiness_tx, readiness_rx) = mpsc::channel();
    let (control_closed_tx, control_closed_rx) = mpsc::channel();
    let readiness_handler = Arc::new(ReadinessHandler {
        control: None,
        dispatch_path: dispatch_path.clone(),
        debug_directory: debug_directory.clone(),
        control_closed_rx: Mutex::new(control_closed_rx),
        request_id: fixture_request(&fixture, "readiness"),
        expected_revision: 1,
        expected_uid: workload_identity.uid,
        expected_gid: workload_identity.gid,
        expected_cgroup_leaf: cgroup_leaf(workload_id.as_str()),
        closed: worker_closed,
        result_tx: readiness_tx,
    });
    let peer_backend = Arc::clone(&native);
    let worker_thread = thread::spawn(move || {
        listener.run_capability_workers(
            worker_shutdown,
            worker_registry,
            Arc::new(move || NativeProcessWorkerPeerPolicy::new(Arc::clone(&peer_backend))),
            readiness_handler,
            Duration::from_secs(5),
            2,
        )
    });

    let time = LocalAdmissionTime {
        now: authority_state.now,
        now_ms: authority_state.now_ms,
        max_observation_age_ms: 10_000,
    };
    let mut trusted = trusted_context(authority_state.identity.clone(), &digest);
    trusted.request_id = fixture_request(&fixture, "admit_once");
    let mut service = workload_service(&authority_state, false);
    let dispatch_path = directory.join("dispatch.json");
    let mut control = CapabilityWorkerControl::open(&dispatch_path).map_err(io::Error::other)?;
    let intent = CapabilityDispatchIntent {
        controller_id: "controller-test".into(),
        dispatch_id: dispatch_id.clone(),
        manifest_digest: fixture["identity"]["manifestDigest"]
            .as_str()
            .ok_or_else(|| invalid("manifest digest"))?
            .to_owned(),
        template_id: fixture["identity"]["templateId"]
            .as_str()
            .ok_or_else(|| invalid("template ID"))?
            .to_owned(),
        principal: serde_json::from_value::<QualifiedRef>(fixture["identity"]["principal"].clone())
            .map_err(io::Error::other)?,
        instance: serde_json::from_value::<QualifiedRef>(fixture["identity"]["instance"].clone())
            .map_err(io::Error::other)?,
        session: serde_json::from_value::<QualifiedRef>(fixture["identity"]["session"].clone())
            .map_err(io::Error::other)?,
        sdk_leases: vec![SdkServiceDispatchLease {
            resource_id: "pty".into(),
            lease_id: sdk_lease_id.clone(),
            use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
            epoch: Some(sdk_lease_epoch),
            scope_kind: SdkLeaseScopeKind::Session,
            scope: serde_json::from_value::<crate::capability_dispatch::SdkLeaseScope>(
                fixture["identity"]["serviceDispatchLease"]["scope"].clone(),
            )
            .map_err(io::Error::other)?,
        }],
    };
    let o1_allowlist = fixture_o1_allowlist(&fixture);
    let o1_receipt_path = directory.join("o1-endpoint-receipts.json");
    let trusted_prepare = CapabilityPrepareRequest {
        dispatch_request_id: fixture_request(&fixture, "admit_once"),
        intent,
        workload: MeshWorkloadSubmit {
            selected_node_id: "node-local".into(),
            request_id: "workload-submit-1".into(),
            expected_store_revision: 0,
            workload_id: workload_id.clone(),
            backend: BackendKind::NativeProcess,
            artifact_digest: digest.clone(),
        },
    };
    let capabilities_result = invoke_o1_transport_with_prepare(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Capabilities,
        &dispatch_id,
        "p2-capabilities-1",
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        Some(trusted_prepare.clone()),
        false,
    )?;
    let capabilities = o1_success(&capabilities_result)?;
    if capabilities["trusted_artifact_verification"] != "hard"
        || capabilities["process_tree_containment"] != "hard"
    {
        return Err(io::Error::other(format!(
            "O1 capability report does not reflect hard cgroup enforcement: {capabilities}"
        )));
    }
    eprintln!("p2-cgroup-o1-capabilities=trusted_artifact_verification:hard,process_tree_containment:hard");

    let prepare_result = invoke_o1_transport_with_prepare(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Prepare,
        &dispatch_id,
        &fixture_request(&fixture, "admit_once"),
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        Some(trusted_prepare),
        false,
    )?;
    let prepared = o1_success(&prepare_result)?;
    let revision = prepared["effect"]["desired_revision"]
        .as_u64()
        .ok_or_else(|| invalid("O1 prepared revision"))?;
    let resource_lease_id = prepared["effect"]["resource_lease_id"]
        .as_str()
        .ok_or_else(|| invalid("O1 prepared resource lease ID"))?;
    if resource_lease_id == sdk_lease_id {
        return Err(invalid("SDK and Ozma lease identities collapsed"));
    }
    if prepare_result.disposition != O1ReceiptDisposition::Executed
        || prepared["effect"]["prepared"] != true
        || prepared["observation"]["desired_revision"] != revision
        || prepared["observation"]["process"]["phase"] != "absent"
        || !prepared["observation"]["process"]["applied_revision"].is_null()
        || revision != 1
        || backend.starts != 0
        || !backend.owners.is_empty()
    {
        return Err(io::Error::other(format!(
            "O1 Prepare result did not match expected no-spawn commit: receipt={:?}; response={prepared}; starts={}; owners={:?}; max_owners={}",
            prepare_result.disposition,
            backend.starts,
            backend.owners,
            backend.max_owners,
        )));
    }
    eprintln!("p2-cgroup-fixture-sha256={fixture_digest}");
    eprintln!("p2-cgroup-capability=ProcessTreeContainment:hard");
    eprintln!("p2-cgroup-prepare=committed,spawned=0");
    eprintln!("p2-cgroup-o1-prepare=trusted-intent,committed,spawned=0");

    // Exercise fail-closed journal states before any worker exists. The
    // authorizer still accepts these synthetic test requests; unresolved and
    // changed-body receipts must short-circuit before lifecycle effects.
    let pending_id = "p2-qemu-o1-pending";
    let pending_request = CapabilityControlRequest {
        context: crate::capability_control_protocol::CapabilityControlContext {
            ozmad_control_authorization:
                crate::capability_control_protocol::OzmadControlAuthorizationContext {
                    version: 1,
                    grants: vec![
                        crate::capability_control_protocol::OzmadControlAuthorizationEntry {
                            provider: QualifiedRef {
                                mesh: "ozma-dev".into(),
                                id: "qemu-o1-authority".into(),
                            },
                            token: "ozc1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                        },
                    ],
                },
        },
        schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
        request_id: pending_id.into(),
        operation: CapabilityControlOperation::Start,
        payload: CapabilityDispatchTarget {
            dispatch_id: dispatch_id.clone(),
        },
    };
    {
        let mut journal =
            O1EndpointReceiptJournal::open(&o1_receipt_path).map_err(io::Error::other)?;
        let bytes = pending_request
            .receipt_identity_bytes()
            .map_err(|_| invalid("O1 receipt identity"))?;
        let peer_uid = unsafe { libc::geteuid() }.to_be_bytes();
        let peer_gid = unsafe { libc::getegid() }.to_be_bytes();
        let manifest_digest = fixture["identity"]["manifestDigest"]
            .as_str()
            .ok_or_else(|| invalid("manifest digest"))?;
        let pending_scope = o1_receipt_scope_for_fields(&[
            b"controller-test",
            &peer_uid,
            &peer_gid,
            dispatch_id.as_bytes(),
            manifest_digest.as_bytes(),
            b"ozma-dev",
            b"qemu-o1-authority",
        ])
        .map_err(|_| invalid("O1 receipt scope"))?;
        if !matches!(
            journal.begin(&pending_scope, pending_id, &bytes),
            Ok(O1ReceiptBegin::Execute(_))
        ) {
            return Err(invalid("could not seed unresolved O1 Pending receipt"));
        }
    }
    let unresolved = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Start,
        &dispatch_id,
        pending_id,
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        false,
    )?;
    if unresolved.disposition != O1ReceiptDisposition::Unresolved
        || unresolved
            .response
            .as_ref()
            .is_none_or(|response| response.result != Err(BrokerFault::Uncertain))
        || backend.starts != 0
        || !backend.owners.is_empty()
    {
        return Err(invalid(
            "reopened O1 Pending did not fail closed before start",
        ));
    }

    let conflict_id = "p2-qemu-o1-receipt-conflict";
    let conflict_seed = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Observe,
        &dispatch_id,
        conflict_id,
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        false,
    )?;
    if conflict_seed.disposition != O1ReceiptDisposition::Executed {
        return Err(invalid("O1 changed-digest conflict seed was not executed"));
    }
    let conflict = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Start,
        &dispatch_id,
        conflict_id,
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        false,
    )?;
    if conflict.disposition != O1ReceiptDisposition::Conflict
        || conflict
            .response
            .as_ref()
            .is_none_or(|response| response.result != Err(BrokerFault::Conflict))
        || backend.starts != 0
        || !backend.owners.is_empty()
    {
        return Err(invalid("changed O1 request did not conflict before start"));
    }

    let auth_order_id = "p2-qemu-o1-auth-order";
    let denied_before_receipt = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Observe,
        &dispatch_id,
        auth_order_id,
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        false,
    )?;
    if denied_before_receipt.disposition != O1ReceiptDisposition::Rejected
        || denied_before_receipt
            .response
            .as_ref()
            .is_none_or(|response| response.result != Err(BrokerFault::Denied))
    {
        return Err(invalid(
            "unauthorized O1 request was not rejected before receipt lookup",
        ));
    }
    let mut allow_after_auth_check = o1_allowlist.clone();
    allow_after_auth_check.insert(
        auth_order_id.into(),
        vec![CapabilityControlOperation::Observe],
    );
    let after_auth = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &allow_after_auth_check,
        &o1_receipt_path,
        CapabilityControlOperation::Observe,
        &dispatch_id,
        auth_order_id,
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        false,
    )?;
    if after_auth.disposition != O1ReceiptDisposition::Executed
        || backend.starts != 0
        || !backend.owners.is_empty()
    {
        return Err(invalid(
            "unauthorized O1 attempt created a receipt before authorization",
        ));
    }

    let start_id = fixture_request(&fixture, "start");
    let dropped_start_reply = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Start,
        &dispatch_id,
        &start_id,
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        true,
    )?;
    if dropped_start_reply.disposition != O1ReceiptDisposition::Executed
        || dropped_start_reply.response.is_some()
        || dropped_start_reply.received_response_bytes.is_some()
    {
        return Err(invalid(
            "first O1 Start reply was not intentionally dropped",
        ));
    }
    let retried = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Start,
        &dispatch_id,
        &start_id,
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        false,
    )?;
    let started_value = o1_success(&retried)?;
    if dropped_start_reply.receipt_response_bytes != retried.receipt_response_bytes
        || retried.received_response_bytes.as_ref() != retried.receipt_response_bytes.as_ref()
        || retried.disposition != O1ReceiptDisposition::Replayed
        || started_value["effect"]["started"] != true
        || backend.starts != 1
        || backend.max_owners != 1
    {
        return Err(invalid(
            "O1 outer replay changed response or repeated inner start effect",
        ));
    }
    eprintln!("p2-cgroup-o1-receipts=auth-before-receipt,pending-durable,reopen-unresolved,changed-typed-request-conflict,reply-dropped,reopened-exact-response-replay,outer-receipt-replays=1,inner-workload-start-effects=1,owners=1");
    // Wait until the authenticated worker has delivered readiness before
    // sampling cgroup.events; process creation is asynchronous to start().
    drop(control);
    control_closed_tx
        .send(())
        .map_err(|_| invalid("readiness handler closed before dispatch journal release"))?;
    let ready = readiness_rx
        .recv_timeout(Duration::from_secs(8))
        .map_err(|error| {
            let worker_main = debug_directory.join("worker-main").exists();
            let worker_started = debug_directory.join("worker-started").exists();
            let worker_error = fs::read_to_string(debug_directory.join("worker-error"))
                .unwrap_or_else(|_| "no worker error breadcrumb".into());
            let worker_stage = fs::read_to_string(debug_directory.join("worker-stage"))
                .unwrap_or_else(|_| "no worker stage breadcrumb".into());
            let server_stage = fs::read_to_string(debug_directory.join("server-stage"))
                .unwrap_or_else(|_| "no server stage breadcrumb".into());
            let server_error = fs::read_to_string(debug_directory.join("server-error"))
                .unwrap_or_else(|_| "no server error breadcrumb".into());
            let observation = native
                .lock()
                .ok()
                .and_then(|mut backend| backend.inspect(&workload_id).ok());
            io::Error::other(format!(
                "{error}; process={observation:?}; worker_main={worker_main}; worker_started={worker_started}; worker_stage={worker_stage}; worker={worker_error}; server_stage={server_stage}; server={server_error}"
            ))
        })?;
    let control = CapabilityWorkerControl::open(&dispatch_path).map_err(io::Error::other)?;
    if ready.0 == 0 || !ready.2 || !ready.1 || !ready.4 {
        return Err(invalid("worker peer identity/privilege report mismatch"));
    }
    let leaf = cgroup_leaf(workload_id.as_str());
    let cgroup_path = workloads_root.join(&leaf);
    let active_events = fs::read_to_string(cgroup_path.join("cgroup.events"))?;
    if !active_events
        .lines()
        .any(|line| line.trim() == "populated 1")
    {
        return Err(invalid("running P2 workload cgroup was not populated"));
    }
    eprintln!("p2-cgroup-start=one-owner,one-effect,populated-1");

    // Simulate a lost readiness reply by observing the committed receipt only
    // after reopening the controller journal; the live Ozmad child is retained.
    drop(control);
    drop(service);
    let mut service = workload_service(&authority_state, false);
    let mut control = CapabilityWorkerControl::open(&dispatch_path).map_err(io::Error::other)?;
    let replay = control
        .record_readiness(
            &fixture_request(&fixture, "readiness_exact_retry"),
            ready.3.clone(),
        )
        .map_err(io::Error::other)?;
    if !replay.replayed {
        return Err(invalid("interrupted readiness reply was not replayed"));
    }
    let observe_id = "p2-qemu-observe-ready";
    let observation = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Observe,
        &dispatch_id,
        observe_id,
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        false,
    )?;
    let observation_value = o1_success(&observation)?;
    if observation_value["lifecycle"]["readiness"]["outcome"] != "ready"
        || observation_value["process"]["phase"] != "running"
    {
        return Err(invalid("reopened readiness observation mismatch"));
    }
    eprintln!("p2-cgroup-readiness=authenticated,interrupted-reply-replayed,observe=running,uid-drop=nnp:1,caps:0");
    eprintln!("p2-cgroup-readiness-ack=first-reply-dropped,exact-retry-replayed=true");

    // Same-owner adoption after a real Ozmad restart remains unsupported.
    // O1 Reconcile reports that recovery is required without attempting a
    // readmission or replacement.
    let reconcile = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Reconcile,
        &dispatch_id,
        &fixture_request(&fixture, "reconcile"),
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        false,
    )?;
    let reconcile_value = o1_success(&reconcile)?;
    if reconcile.disposition != O1ReceiptDisposition::Executed
        || reconcile_value["recovery"]["required"] != true
        || reconcile_value["recovery"]["readmission"] != "unsupported"
        || reconcile_value["recovery"]["replacement_started"] != false
        || reconcile_value["observation"]["recovery_required"] != true
        || backend.starts != 1
        || backend.max_owners != 1
        || backend.owners.len() != 1
    {
        return Err(invalid(
            "O1 Reconcile did not report recovery without replacement",
        ));
    }
    eprintln!(
        "p2-cgroup-o1-reconcile=recovery-required,readmission-unsupported,replacement-starts=0"
    );
    drop(service);
    let mut service = workload_service(&authority_state, true);
    let revoke = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Revoke,
        &dispatch_id,
        &fixture_request(&fixture, "revoke"),
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        false,
    )?;
    let revoke_value = o1_success(&revoke)?;
    if revoke.disposition != O1ReceiptDisposition::Executed
        || revoke_value["effect"]["observed_stopped"] != true
    {
        return Err(invalid("O1 Revoke did not complete signed fence/drain"));
    }
    eprintln!("p2-cgroup-o1-revoke=signed-snapshot,fence-drain,observed-stopped");
    if !backend.owners.is_empty() || backend.starts != 1 || backend.fences != 1 {
        return Err(invalid("revocation did not fence one owner exactly once"));
    }
    let stop_id = fixture_request(&fixture, "stop");
    let stop_result = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Stop,
        &dispatch_id,
        &stop_id,
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        false,
    )?;
    let stop_value = o1_success(&stop_result)?;
    if stop_value["effect"]["observed_stopped"] != true || backend.fences != 1 {
        return Err(invalid("stop after revoke was not idempotent"));
    }
    let cancel_result = invoke_o1_transport(
        &mut control,
        &mut service,
        &mut backend,
        &launches,
        &o1_allowlist,
        &o1_receipt_path,
        CapabilityControlOperation::Cancel,
        &dispatch_id,
        "p2-qemu-cancel-after-stop",
        generation,
        membership.clone(),
        trusted.clone(),
        time,
        false,
    )?;
    let cancel_value = o1_success(&cancel_result)?;
    if cancel_value["effect"]["observed_stopped"] != true || backend.fences != 1 {
        return Err(invalid("cancel after stop was not idempotent"));
    }
    eprintln!("p2-cgroup-o1-transport=forwarded-unix-socket,bounded-owner-queue,serialized-runtime-owner,peer-policy,persisted-dispatch,ozc1-grant,allowlist=capabilities,prepare,start,observe,reconcile,revoke,stop,cancel");
    if cgroup_path.exists() {
        return Err(invalid("workload cgroup remains after cleanup"));
    }
    // The dispatch store is single-writer. Reopen it for the late-readiness
    // denial only after releasing the controller's current handle.
    drop(control);
    let mut late_control =
        CapabilityWorkerControl::open(&dispatch_path).map_err(io::Error::other)?;
    let late = late_control.record_readiness("p2-qemu-late-readiness", readiness);
    if late.is_ok() {
        return Err(invalid("late readiness accepted after revocation"));
    }
    if launches
        .lock()
        .map_err(|_| invalid("launch lock"))?
        .active_sessions()
        != 0
    {
        return Err(invalid("worker authority remained active after revocation"));
    }
    eprintln!("p2-cgroup-revoke-stop=one-fence,late-readiness-denied,active-sessions=0");
    eprintln!("p2-cgroup-cleanup=populated-0,cgroup-removed");
    closed.store(true, Ordering::Release);
    shutdown.store(true, Ordering::Release);
    worker_thread
        .join()
        .map_err(|_| invalid("worker listener panicked"))??;
    drop(late_control);
    drop(service);
    drop(backend);
    drop(native);
    fs::remove_dir_all(&directory)?;
    fs::remove_dir_all(&socket_directory)?;
    fs::remove_dir_all(&debug_directory)?;
    eprintln!("p2-cgroup-result=passed fixture-sha256={fixture_digest} qualification=none");
    Ok(())
}

fn cgroup_leaf(workload_id: &str) -> String {
    format!(
        "w-{}",
        &format!("{:x}", Sha256::digest(workload_id.as_bytes()))[..32]
    )
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
