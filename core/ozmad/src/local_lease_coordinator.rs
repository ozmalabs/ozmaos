//! Local coordinator joining durable resource leases to backend start/fence.
//!
//! A grant is persisted before backend start. Stop first persists a fencing
//! command, and capacity is released only after the backend acknowledges the
//! newer token and effect drain. This is a local integration contract: the
//! backend must provide the actual process-tree fence and drain semantics.

use crate::native_process::NativeProcessBackend;
use crate::placement_model::ResourceVector;
use crate::resource_graph_lease::{
    DurableResourceGraphLeaseModel, FenceAcknowledgement, FenceCommand, ResourceBudgetObservation,
    ResourceGraphJournalError, ResourceLease, ResourceLeaseError, ResourceLeaseRequest,
};
use crate::workload::{
    effective_requirements, BackendCapabilities, BackendKind, DesiredPhase, LaunchSecret,
    ObservedPhase, WorkloadBackend, WorkloadDesired, WorkloadId, WorkloadRequirements,
};

pub trait LocalLeaseBackend {
    /// Enforcement actually provided by the selected local workload backend.
    /// Empty defaults fail closed for hard requirements.
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::default()
    }

    /// Deliver one-shot worker launch authority before the exact workload
    /// revision is started. Test adapters may model delivery; production
    /// adapters must pass it to their process backend without persistence.
    fn prepare_launch(&mut self, _id: &WorkloadId, _secret: LaunchSecret) -> Result<(), String> {
        Err("backend does not support capability launch delivery".into())
    }

    fn cancel_launch(&mut self, _id: &WorkloadId) -> Result<(), String> {
        Err("backend does not support capability launch cancellation".into())
    }

    /// Record trusted dispatch/generation/fence metadata for the next exact
    /// workload launch. Backends without recovery support may ignore it.
    fn bind_adoption_context(
        &mut self,
        _id: &WorkloadId,
        _dispatch_id: &str,
        _generation: u64,
        _fencing_epoch: u64,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Confirm that the backend still holds the exact recovered process
    /// candidate bound to this dispatch generation and resource fencing epoch.
    /// Backends without restart-adoption support deny by default.
    fn recovery_binding_matches(
        &self,
        _id: &WorkloadId,
        _binding: &crate::native_process::AdoptionBinding,
    ) -> bool {
        false
    }

    /// Commit the authenticated adoption receipt and transfer backend
    /// ownership using the already revalidated current resource lease.
    /// Backends without restart-adoption support deny by default.
    fn activate_recovery_adoption(
        &mut self,
        _id: &WorkloadId,
        _proof: &crate::capability_worker_channel::AuthenticatedWorkerReconnect,
        _readmission: &crate::mesh_local_admission::ResourceLeaseReadmissionProof,
    ) -> Result<String, String> {
        Err("backend does not support worker restart adoption".into())
    }

    /// Must be idempotent for the same durable lease ID and token. An error is
    /// ambiguous: the start may have taken effect, so its reservation remains.
    fn start(&mut self, lease: &ResourceLease) -> Result<(), String>;

    /// Fence and drain the exact lease. `None` means state is still uncertain;
    /// an acknowledgement is trusted only after the graph validates node and
    /// monotonic token fields.
    fn fence_and_drain(
        &mut self,
        lease: &ResourceLease,
        command: &FenceCommand,
    ) -> Result<Option<FenceAcknowledgement>, String>;

    /// Optional host measurements captured around a successful contained
    /// drain. Implementations without a cgroup accounting source report none.
    fn reclamation_samples(
        &self,
        _lease: &ResourceLease,
    ) -> Option<(
        crate::cgroup_v2::MemorySample,
        crate::cgroup_v2::MemorySample,
    )> {
        None
    }

    fn clear_reclamation_samples(&mut self, _lease: &ResourceLease) -> Result<(), String> {
        Ok(())
    }
}

/// Adapter for the local native process backend. Starts are accepted only
/// when that backend reports hard process-tree containment (the cgroup mode);
/// best-effort process-group mode cannot satisfy a compute lease. Stop is
/// acknowledged only after durable apply succeeds and inspect reports the
/// exact stopped fence revision.
pub struct NativeProcessLeaseBackend<'a> {
    backend: &'a mut NativeProcessBackend,
}

impl<'a> NativeProcessLeaseBackend<'a> {
    pub fn new(backend: &'a mut NativeProcessBackend) -> Self {
        Self { backend }
    }

    fn desired(
        lease: &ResourceLease,
        revision: u64,
        phase: DesiredPhase,
    ) -> Result<WorkloadDesired, String> {
        let id = WorkloadId::parse(lease.lease_id.clone()).map_err(|error| error.to_string())?;
        let desired = WorkloadDesired {
            id,
            revision,
            backend: BackendKind::NativeProcess,
            phase,
            artifact_digest: lease.workload_digest.clone(),
            requirements: WorkloadRequirements::default(),
            admission_reservation_id: Some(lease.lease_id.clone()),
        };
        desired.validate().map_err(|error| error.to_string())?;
        Ok(desired)
    }
}

impl LocalLeaseBackend for NativeProcessLeaseBackend<'_> {
    fn capabilities(&self) -> BackendCapabilities {
        self.backend.capabilities()
    }

    fn prepare_launch(&mut self, id: &WorkloadId, secret: LaunchSecret) -> Result<(), String> {
        self.backend
            .prepare_launch(id, secret)
            .map_err(|error| error.to_string())
    }

    fn cancel_launch(&mut self, id: &WorkloadId) -> Result<(), String> {
        self.backend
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
        WorkloadBackend::bind_adoption_context(
            self.backend,
            id,
            dispatch_id,
            generation,
            fencing_epoch,
        )
        .map_err(|error| error.to_string())
    }

    fn recovery_binding_matches(
        &self,
        id: &WorkloadId,
        binding: &crate::native_process::AdoptionBinding,
    ) -> bool {
        self.backend
            .recovery_binding_matches(id, binding)
            .unwrap_or(false)
    }

    fn activate_recovery_adoption(
        &mut self,
        id: &WorkloadId,
        proof: &crate::capability_worker_channel::AuthenticatedWorkerReconnect,
        readmission: &crate::mesh_local_admission::ResourceLeaseReadmissionProof,
    ) -> Result<String, String> {
        let receipt = self
            .backend
            .commit_recovery_adoption_receipt(id, proof)
            .map_err(|error| error.to_string())?;
        self.backend
            .activate_recovery_adoption(id, &receipt, readmission)
            .map_err(|error| error.to_string())?;
        Ok(receipt)
    }

    fn start(&mut self, lease: &ResourceLease) -> Result<(), String> {
        let desired = Self::desired(lease, lease.fencing_token, DesiredPhase::Running)?;
        self.backend
            .capabilities()
            .check_requirements(&effective_requirements(&desired))
            .map_err(|error| error.to_string())?;
        self.backend
            .apply(&desired)
            .map_err(|error| error.to_string())?;
        let observed = self
            .backend
            .inspect(&desired.id)
            .map_err(|error| error.to_string())?;
        if observed.phase == ObservedPhase::Running
            && observed.applied_revision == Some(desired.revision)
        {
            Ok(())
        } else {
            Err("native process start is not durably observed at the lease revision".into())
        }
    }

    fn fence_and_drain(
        &mut self,
        lease: &ResourceLease,
        command: &FenceCommand,
    ) -> Result<Option<FenceAcknowledgement>, String> {
        if command.lease_id != lease.lease_id
            || command.node_id != lease.node_id
            || command.previous_token != lease.fencing_token
            || command.required_token <= command.previous_token
        {
            return Err("native process fence does not match the lease".into());
        }
        let desired = Self::desired(lease, command.required_token, DesiredPhase::Stopped)?;
        // An apply error is ambiguous and must never be converted into a
        // drain acknowledgement, even if a later in-memory inspect looks stopped.
        self.backend
            .apply(&desired)
            .map_err(|error| error.to_string())?;
        let observed = self
            .backend
            .inspect(&desired.id)
            .map_err(|error| error.to_string())?;
        if observed.phase == ObservedPhase::Stopped
            && observed.applied_revision == Some(command.required_token)
        {
            Ok(Some(FenceAcknowledgement {
                node_id: command.node_id.clone(),
                accepted_token: command.required_token,
                outstanding_effects_drained: true,
            }))
        } else {
            Ok(None)
        }
    }

    fn reclamation_samples(
        &self,
        lease: &ResourceLease,
    ) -> Option<(
        crate::cgroup_v2::MemorySample,
        crate::cgroup_v2::MemorySample,
    )> {
        let id = WorkloadId::parse(lease.lease_id.clone()).ok()?;
        let crate::resource_graph_lease::LeasePhase::Released { fenced_at_token } = &lease.phase
        else {
            return None;
        };
        self.backend.reclamation_samples(&id, *fenced_at_token)
    }

    fn clear_reclamation_samples(&mut self, lease: &ResourceLease) -> Result<(), String> {
        if let Ok(id) = WorkloadId::parse(lease.lease_id.clone()) {
            self.backend
                .clear_reclamation_samples(&id)
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopDisposition {
    Released,
    PendingFenceOrDrain,
}

#[derive(Debug)]
pub enum LocalLeaseCoordinatorError {
    Journal(ResourceGraphJournalError),
    Backend(String),
    LeaseNotActive,
}

impl std::fmt::Display for LocalLeaseCoordinatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Journal(error) => write!(f, "local resource lease operation failed: {error}"),
            Self::Backend(error) => write!(f, "local lease backend operation failed: {error}"),
            Self::LeaseNotActive => write!(f, "resource lease does not authorize start"),
        }
    }
}

impl std::error::Error for LocalLeaseCoordinatorError {}
impl From<ResourceGraphJournalError> for LocalLeaseCoordinatorError {
    fn from(value: ResourceGraphJournalError) -> Self {
        Self::Journal(value)
    }
}

pub struct LocalLeaseCoordinator {
    leases: DurableResourceGraphLeaseModel,
}

impl LocalLeaseCoordinator {
    pub fn new(leases: DurableResourceGraphLeaseModel) -> Self {
        Self { leases }
    }

    /// Commit a verified signed capacity observation through the same durable
    /// graph that owns placement reservations and fencing state.
    pub fn observe_node_sequence(
        &mut self,
        observation: ResourceBudgetObservation,
        sequence: u64,
    ) -> Result<(), LocalLeaseCoordinatorError> {
        self.leases
            .observe_node_sequence(observation, sequence)
            .map_err(Into::into)
    }

    /// Persist admission and the idempotency receipt before invoking the
    /// backend. A backend error deliberately leaves the reservation held.
    pub fn submit<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        request: ResourceLeaseRequest,
        now_ms: u64,
        max_observation_age_ms: u64,
    ) -> Result<ResourceLease, LocalLeaseCoordinatorError> {
        let lease = self.reserve(request, now_ms, max_observation_age_ms)?;
        self.start_reserved(backend, &lease.lease_id, now_ms)
    }

    pub fn submit_on_node<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        request: ResourceLeaseRequest,
        target_node: &str,
        now_ms: u64,
        max_observation_age_ms: u64,
    ) -> Result<ResourceLease, LocalLeaseCoordinatorError> {
        let lease = self.reserve_on_node(request, target_node, now_ms, max_observation_age_ms)?;
        self.start_reserved(backend, &lease.lease_id, now_ms)
    }

    pub fn reserve(
        &mut self,
        request: ResourceLeaseRequest,
        now_ms: u64,
        max_observation_age_ms: u64,
    ) -> Result<ResourceLease, LocalLeaseCoordinatorError> {
        self.leases
            .grant(request, now_ms, max_observation_age_ms)
            .map_err(Into::into)
    }

    pub fn reserve_on_node(
        &mut self,
        request: ResourceLeaseRequest,
        target_node: &str,
        now_ms: u64,
        max_observation_age_ms: u64,
    ) -> Result<ResourceLease, LocalLeaseCoordinatorError> {
        self.leases
            .grant_on_node(request, target_node, now_ms, max_observation_age_ms)
            .map_err(Into::into)
    }

    /// Start only an active, unexpired lease that permits `start`. The exact
    /// durable lease is loaded internally; callers cannot substitute fields.
    pub fn start_reserved<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        lease_id: &str,
        now_ms: u64,
    ) -> Result<ResourceLease, LocalLeaseCoordinatorError> {
        let lease =
            self.leases
                .lease(lease_id)
                .cloned()
                .ok_or(LocalLeaseCoordinatorError::Journal(
                    ResourceGraphJournalError::Model(ResourceLeaseError::LeaseNotFound),
                ))?;
        if !self.leases.authorize(
            &lease.lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            now_ms,
        ) {
            return Err(LocalLeaseCoordinatorError::LeaseNotActive);
        }
        backend
            .start(&lease)
            .map_err(LocalLeaseCoordinatorError::Backend)?;
        Ok(lease)
    }

    /// Persist fencing intent before effecting backend termination. Uncertain
    /// backend state or an invalid acknowledgement keeps the lease reserved.
    pub fn stop<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        lease_id: &str,
        now_ms: u64,
    ) -> Result<StopDisposition, LocalLeaseCoordinatorError> {
        let (_, command) = self.begin_fence(lease_id, now_ms)?;
        let Some(acknowledgement) = self.fence_and_drain(backend, &command)? else {
            return Ok(StopDisposition::PendingFenceOrDrain);
        };
        if self.confirm_fence(&command, &acknowledgement)? {
            let released = self
                .leases
                .lease(&command.lease_id)
                .cloned()
                .ok_or(LocalLeaseCoordinatorError::LeaseNotActive)?;
            if let Some((before, after)) = backend.reclamation_samples(&released) {
                if let Ok(receipt) = crate::resource_graph_lease::RetainedMemoryReclamationReceipt::from_cgroup_samples(
                    &released,
                    &released.lease_id,
                    &before,
                    &after,
                ) {
                    self.leases.record_reclamation_receipt(receipt)?;
                }
                backend
                    .clear_reclamation_samples(&released)
                    .map_err(LocalLeaseCoordinatorError::Backend)?;
            }
            Ok(StopDisposition::Released)
        } else {
            Ok(StopDisposition::PendingFenceOrDrain)
        }
    }

    /// Durably begin a fence and return the exact prior lease plus command.
    /// Callers coordinating an external dispatch journal can persist their
    /// matching fence intent after this method and before calling
    /// `fence_and_drain`.
    pub fn begin_fence(
        &mut self,
        lease_id: &str,
        now_ms: u64,
    ) -> Result<(ResourceLease, FenceCommand), LocalLeaseCoordinatorError> {
        let command = self.leases.begin_fence(lease_id, now_ms)?;
        let lease = self.leases.lease(lease_id).cloned().ok_or({
            LocalLeaseCoordinatorError::Journal(ResourceGraphJournalError::Model(
                ResourceLeaseError::LeaseNotFound,
            ))
        })?;
        Ok((lease, command))
    }

    /// Invoke the backend effect for an exact previously journaled fence
    /// command. This does not confirm the fence or release capacity.
    pub fn fence_and_drain<B: LocalLeaseBackend>(
        &self,
        backend: &mut B,
        command: &FenceCommand,
    ) -> Result<Option<FenceAcknowledgement>, LocalLeaseCoordinatorError> {
        let lease = self.leases.lease(&command.lease_id).cloned().ok_or(
            LocalLeaseCoordinatorError::Journal(ResourceGraphJournalError::Model(
                ResourceLeaseError::LeaseNotFound,
            )),
        )?;
        if lease.node_id != command.node_id
            || lease.fencing_token != command.previous_token
            || !matches!(
                &lease.phase,
                crate::resource_graph_lease::LeasePhase::Fencing { required_token }
                    | crate::resource_graph_lease::LeasePhase::Released {
                        fenced_at_token: required_token,
                    }
                    if *required_token == command.required_token
            )
        {
            return Err(LocalLeaseCoordinatorError::LeaseNotActive);
        }
        backend
            .fence_and_drain(&lease, command)
            .map_err(LocalLeaseCoordinatorError::Backend)
    }

    /// Durably accept an exact newer fence acknowledgement. This is the only
    /// staged API that releases the held resource reservation.
    pub fn confirm_fence(
        &mut self,
        command: &FenceCommand,
        acknowledgement: &FenceAcknowledgement,
    ) -> Result<bool, LocalLeaseCoordinatorError> {
        self.leases
            .confirm_fence(command, acknowledgement)
            .map_err(Into::into)
    }

    pub fn authorize(
        &self,
        lease_id: &str,
        node_id: &str,
        lease_epoch: u64,
        fencing_token: u64,
        operation: &str,
        now_ms: u64,
    ) -> bool {
        self.leases.authorize(
            lease_id,
            node_id,
            lease_epoch,
            fencing_token,
            operation,
            now_ms,
        )
    }

    pub fn held_capacity(&self, node_id: &str) -> Option<ResourceVector> {
        self.leases.held_capacity(node_id)
    }

    pub fn lease(&self, lease_id: &str) -> Option<&ResourceLease> {
        self.leases.lease(lease_id)
    }

    pub fn lease_boot_epoch_matches(&self, lease_id: &str) -> bool {
        self.leases.lease_boot_epoch_matches(lease_id)
    }

    pub fn reclamation_receipt(
        &self,
        lease_id: &str,
    ) -> Option<&crate::resource_graph_lease::RetainedMemoryReclamationReceipt> {
        self.leases.reclamation_receipt(lease_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_process::{ArtifactRegistry, NativeProcessBackend, RegisteredArtifact};
    use crate::resource_graph_lease::{DurableResourceGraphLeaseModel, ResourceBudgetObservation};
    use crate::resource_graph_lease::{LeasePhase, ResourceLease};
    use crate::workload::{ObservedPhase, WorkloadBackend, WorkloadId};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    #[derive(Default)]
    struct FakeBackend {
        running: BTreeSet<String>,
        uncertain_fences: usize,
        wrong_node_ack: bool,
        start_error_after_effect: bool,
        fence_calls: Vec<FenceCommand>,
        reclamation_samples: Option<(
            crate::cgroup_v2::MemorySample,
            crate::cgroup_v2::MemorySample,
        )>,
    }

    impl LocalLeaseBackend for FakeBackend {
        fn start(&mut self, lease: &ResourceLease) -> Result<(), String> {
            self.running.insert(lease.lease_id.clone());
            if self.start_error_after_effect {
                self.start_error_after_effect = false;
                return Err("start result uncertain".into());
            }
            Ok(())
        }

        fn fence_and_drain(
            &mut self,
            _lease: &ResourceLease,
            command: &FenceCommand,
        ) -> Result<Option<FenceAcknowledgement>, String> {
            self.fence_calls.push(command.clone());
            if self.uncertain_fences > 0 {
                self.uncertain_fences -= 1;
                return Ok(None);
            }
            self.running.remove(&command.lease_id);
            Ok(Some(FenceAcknowledgement {
                node_id: if self.wrong_node_ack {
                    "other-node".into()
                } else {
                    command.node_id.clone()
                },
                accepted_token: command.required_token,
                outstanding_effects_drained: true,
            }))
        }

        fn reclamation_samples(
            &self,
            _lease: &ResourceLease,
        ) -> Option<(
            crate::cgroup_v2::MemorySample,
            crate::cgroup_v2::MemorySample,
        )> {
            self.reclamation_samples.clone()
        }

        fn clear_reclamation_samples(&mut self, _lease: &ResourceLease) -> Result<(), String> {
            self.reclamation_samples = None;
            Ok(())
        }
    }

    fn temp_dir() -> std::path::PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ozma-local-lease-coordinator-{}-{timestamp}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn capacity(cpu: u64, memory: u64, processes: u64) -> ResourceVector {
        ResourceVector {
            cpu_millis: cpu,
            memory_bytes: memory,
            process_count: processes,
        }
    }

    fn request() -> ResourceLeaseRequest {
        ResourceLeaseRequest {
            request_id: "request-one".into(),
            owner: "tenant.app".into(),
            workload_digest: "a".repeat(64),
            policy_digest: "b".repeat(64),
            issuer: "local.authority".into(),
            claim: capacity(400, 512, 4),
            permitted_operations: ["start".into(), "stop".into()].into(),
            ttl_ms: 100,
        }
    }

    #[test]
    fn native_process_adapter_rejects_best_effort_mode_before_start() {
        let directory = temp_dir();
        let executable = directory.join("safe-fixture.sh");
        fs::write(&executable, b"#!/bin/sh\nexec /bin/sleep 30\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o555)).unwrap();
        let digest = format!("{:x}", Sha256::digest(fs::read(&executable).unwrap()));
        let mut registry = ArtifactRegistry::new(unsafe { libc::geteuid() });
        registry
            .register(
                RegisteredArtifact::new(digest.clone(), executable, vec![], Default::default())
                    .unwrap(),
            )
            .unwrap();
        let mut backend =
            NativeProcessBackend::open(directory.join("native-journal.json"), registry).unwrap();
        let lease = ResourceLease {
            lease_id: "lease-1".into(),
            request_id: "request-one".into(),
            owner: "tenant.app".into(),
            workload_digest: digest,
            policy_digest: "b".repeat(64),
            issuer: "authority.test".into(),
            node_id: "node-a".into(),
            claim: capacity(100, 128, 1),
            permitted_operations: ["start".into(), "stop".into()].into(),
            issued_at_ms: 1,
            expires_at_ms: 100,
            fencing_token: 1,
            lease_epoch: 1,
            boot_epoch: None,
            phase: LeasePhase::Active,
        };
        {
            let mut adapter = NativeProcessLeaseBackend::new(&mut backend);
            assert!(matches!(
                adapter.start(&lease),
                Err(message) if message.contains("ProcessTreeContainment")
            ));
        }
        let observed = backend
            .inspect(&WorkloadId::parse("lease-1").unwrap())
            .unwrap();
        assert_eq!(observed.phase, ObservedPhase::Absent);
        fs::remove_dir_all(directory).unwrap();
    }

    fn open_graph(path: &std::path::Path) -> DurableResourceGraphLeaseModel {
        let mut graph = crate::test_support::retry_fork_inherited_lock(
            || DurableResourceGraphLeaseModel::open(path, unsafe { libc::geteuid() }, 8),
            |error| matches!(error, ResourceGraphJournalError::Io(io) if io.kind() == std::io::ErrorKind::AddrInUse),
        )
        .unwrap();
        if graph.held_capacity("node-a").is_none() {
            graph
                .observe_node(ResourceBudgetObservation {
                    node_id: "node-a".into(),
                    budget: capacity(1000, 1024, 10),
                    observed_at_ms: 10,
                    age_ms_at_receipt: None,
                })
                .unwrap();
        }
        graph
    }

    fn open_graph_at_boot(
        path: &std::path::Path,
        boot: &str,
        now_ms: u64,
    ) -> DurableResourceGraphLeaseModel {
        crate::test_support::retry_fork_inherited_lock(
            || {
                DurableResourceGraphLeaseModel::open_for_boot(
                    path,
                    unsafe { libc::geteuid() },
                    8,
                    boot.to_owned(),
                    now_ms,
                )
            },
            |error| matches!(error, ResourceGraphJournalError::Io(io) if io.kind() == std::io::ErrorKind::AddrInUse),
        )
        .unwrap()
    }

    #[test]
    fn successful_native_style_drain_persists_sampled_reclamation_without_extra_capacity() {
        let directory = temp_dir();
        let journal_path = directory.join("leases.json");
        let boot = "11111111-2222-4333-8444-555555555555";
        let mut graph = open_graph_at_boot(&journal_path, boot, 10);
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: capacity(1000, 1024, 10),
                observed_at_ms: 10,
                age_ms_at_receipt: None,
            })
            .unwrap();
        let mut backend = FakeBackend::default();
        let before = crate::cgroup_v2::MemorySample {
            cgroup_dev: 7,
            cgroup_ino: 21,
            boot_id: boot.into(),
            boottime_ns: 100,
            current_bytes: 4096,
            populated: true,
        };
        let after = crate::cgroup_v2::MemorySample {
            boottime_ns: 200,
            current_bytes: 2048,
            populated: false,
            ..before.clone()
        };
        backend.reclamation_samples = Some((before, after));
        let mut coordinator = LocalLeaseCoordinator::new(graph);
        let lease = coordinator
            .submit(&mut backend, request(), 10, 100)
            .unwrap();
        assert_eq!(
            coordinator
                .stop(&mut backend, &lease.lease_id, 110)
                .unwrap(),
            StopDisposition::Released
        );
        let receipt = coordinator
            .reclamation_receipt(&lease.lease_id)
            .unwrap()
            .clone();
        assert_eq!(receipt.reclaimed_bytes, 2048);
        assert_eq!(
            coordinator.held_capacity("node-a"),
            Some(capacity(1000, 1024, 10))
        );
        drop(coordinator);

        let graph = open_graph_at_boot(&journal_path, boot, 111);
        assert_eq!(graph.reclamation_receipt(&lease.lease_id), Some(&receipt));
        assert_eq!(
            graph.held_capacity("node-a"),
            Some(capacity(1000, 1024, 10))
        );
        // A retry after reopening must replay the exact fence, without
        // releasing extra capacity or changing the reclamation receipt.
        let mut coordinator = LocalLeaseCoordinator::new(graph);
        assert_eq!(
            coordinator
                .stop(&mut backend, &lease.lease_id, 111)
                .unwrap(),
            StopDisposition::Released
        );
        assert_eq!(backend.fence_calls.len(), 2);
        assert_eq!(backend.fence_calls[1], backend.fence_calls[0]);
        assert!(backend.running.is_empty());
        assert_eq!(
            coordinator.held_capacity("node-a"),
            Some(capacity(1000, 1024, 10))
        );
        assert_eq!(
            coordinator.reclamation_receipt(&lease.lease_id),
            Some(&receipt)
        );
        drop(coordinator);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn uncertain_termination_keeps_capacity_after_restart_until_drain_ack() {
        let directory = temp_dir();
        let journal_path = directory.join("leases.json");
        let mut backend = FakeBackend {
            uncertain_fences: 1,
            ..FakeBackend::default()
        };
        let mut coordinator = LocalLeaseCoordinator::new(open_graph(&journal_path));
        let lease = coordinator
            .submit(&mut backend, request(), 10, 100)
            .unwrap();
        assert_eq!(
            coordinator.held_capacity("node-a"),
            Some(capacity(600, 512, 6))
        );
        assert_eq!(
            coordinator
                .stop(&mut backend, &lease.lease_id, 110)
                .unwrap(),
            StopDisposition::PendingFenceOrDrain
        );
        let first_command = backend.fence_calls[0].clone();
        assert_eq!(
            coordinator.held_capacity("node-a"),
            Some(capacity(600, 512, 6))
        );
        drop(coordinator);

        let mut coordinator = LocalLeaseCoordinator::new(open_graph(&journal_path));
        assert_eq!(
            coordinator
                .stop(&mut backend, &lease.lease_id, 110)
                .unwrap(),
            StopDisposition::Released
        );
        assert_eq!(backend.fence_calls[1], first_command);
        assert!(backend.running.is_empty());
        assert_eq!(
            coordinator.held_capacity("node-a"),
            Some(capacity(1000, 1024, 10))
        );
        drop(coordinator);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn staged_fence_keeps_journal_intent_separate_from_backend_effect_and_release() {
        let directory = temp_dir();
        let journal_path = directory.join("leases.json");
        let mut backend = FakeBackend::default();
        let mut coordinator = LocalLeaseCoordinator::new(open_graph(&journal_path));
        let lease = coordinator
            .submit(&mut backend, request(), 10, 100)
            .unwrap();

        let (fencing_lease, command) = coordinator.begin_fence(&lease.lease_id, 110).unwrap();
        assert_eq!(fencing_lease.lease_id, lease.lease_id);
        assert!(matches!(
            fencing_lease.phase,
            LeasePhase::Fencing { required_token } if required_token == command.required_token
        ));
        assert!(backend.fence_calls.is_empty());
        assert_eq!(
            coordinator.held_capacity("node-a"),
            Some(capacity(600, 512, 6))
        );

        let acknowledgement = coordinator
            .fence_and_drain(&mut backend, &command)
            .unwrap()
            .unwrap();
        assert_eq!(backend.fence_calls.len(), 1);
        assert_eq!(backend.fence_calls[0], command);
        assert_eq!(
            coordinator.held_capacity("node-a"),
            Some(capacity(600, 512, 6)),
            "backend acknowledgement alone must not release the reservation"
        );
        assert!(coordinator
            .confirm_fence(&command, &acknowledgement)
            .unwrap());
        assert_eq!(
            coordinator.held_capacity("node-a"),
            Some(capacity(1000, 1024, 10))
        );
        assert_eq!(
            coordinator
                .stop(&mut backend, &lease.lease_id, 110)
                .unwrap(),
            StopDisposition::Released,
            "exact retry after release must preserve stop idempotency"
        );
        assert_eq!(backend.fence_calls.len(), 2);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn ambiguous_start_retry_reuses_durable_lease_and_bad_ack_never_releases() {
        let directory = temp_dir();
        let journal_path = directory.join("leases.json");
        let mut backend = FakeBackend {
            start_error_after_effect: true,
            wrong_node_ack: true,
            ..FakeBackend::default()
        };
        let mut coordinator = LocalLeaseCoordinator::new(open_graph(&journal_path));
        assert!(matches!(
            coordinator.submit(&mut backend, request(), 10, 100),
            Err(LocalLeaseCoordinatorError::Backend(_))
        ));
        drop(coordinator);

        let mut coordinator = LocalLeaseCoordinator::new(open_graph(&journal_path));
        let lease = coordinator
            .submit(&mut backend, request(), 10, 100)
            .unwrap();
        assert_eq!(lease.lease_id, "lease-1");
        assert_eq!(backend.running, [lease.lease_id.clone()].into());
        assert_eq!(
            coordinator.stop(&mut backend, &lease.lease_id, 11).unwrap(),
            StopDisposition::PendingFenceOrDrain
        );
        assert_eq!(
            coordinator.held_capacity("node-a"),
            Some(capacity(600, 512, 6))
        );
        backend.wrong_node_ack = false;
        assert_eq!(
            coordinator.stop(&mut backend, &lease.lease_id, 11).unwrap(),
            StopDisposition::Released
        );
        drop(coordinator);
        fs::remove_dir_all(directory).unwrap();
    }
}
