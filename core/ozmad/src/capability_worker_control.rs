//! In-process coordinator for O1 capability workload stages.
//!
//! This module is not a broker handler. Callers must supply membership
//! credentials and trusted workload context obtained from an authenticated
//! policy path; it does not derive principal/session identity or provider
//! grants from request data. Production main uses this owner's dispatch store
//! for O1 resolution but still does not compose lifecycle effects.
//!
//! Preparation commits Ozmad's local workload/resource reservation before it
//! stores the dispatch mapping. A crash in that interval leaves a held,
//! idempotently recoverable local reservation, but no process is started. The
//! exact retry must use the same local and dispatch request identities. Start
//! intent is durable before execution, and any ambiguous start is moved to
//! uncertainty; this module never blindly retries a start after reopen.
//!
//! Stop/revoke orchestration persists dispatch intent and the exact drained
//! acknowledgement around Ozmad's staged fence APIs. A staged stop that has
//! not received a drain acknowledgement keeps its reservation held.

use crate::capability_dispatch::{
    CapabilityDispatchRecord, CapabilityDispatchStore, DispatchLifecycle, DispatchMutationReply,
    DispatchPhase, DispatchPrepareReply, DispatchRecordError, DispatchRecoveryEntry,
    DispatchStoreError, QualifiedRef, ReadinessEvidence, SdkServiceDispatchLease,
};
use crate::capability_launch::{
    CapabilityLaunchBinding, CapabilityLaunchError, CapabilityLaunchRegistry,
};
use crate::enrollment::EnrollmentIdentity;
use crate::local_lease_coordinator::LocalLeaseBackend;
use crate::membership_credential::SignedMembershipCredential;
use crate::mesh_local_admission::{
    LocalAdmissionTime, MeshRevokedWorkloadStop, MeshWorkloadError, MeshWorkloadPrepareReply,
    MeshWorkloadService, MeshWorkloadStartReply, MeshWorkloadStop, MeshWorkloadStopIntent,
    MeshWorkloadStopReply, MeshWorkloadSubmit, TrustedMeshLeaseContext,
};
use crate::resource_graph_lease::FenceAcknowledgement;
use crate::workload::{LaunchSecret, MutationDisposition};
use std::path::Path;

#[derive(Debug)]
pub enum CapabilityWorkerControlError {
    Dispatch(DispatchStoreError),
    Workload(MeshWorkloadError),
    Launch(CapabilityLaunchError),
    InvalidIntent,
    DispatchConflict,
    UnknownDispatch,
    RecoveryRequired,
    LifecycleConflict,
    /// The start request may have taken effect. The caller must inspect/readmit
    /// the same generation or fence it before attempting another start.
    StartUncertain {
        workload: MeshWorkloadError,
        journal: Option<DispatchStoreError>,
    },
    /// Process start returned successfully, but observation could not be
    /// durably committed. The dispatch remains non-startable until recovery.
    ObservationUncertain {
        journal: DispatchStoreError,
        recovery_journal: Option<DispatchStoreError>,
    },
    FenceOutcomeUncertain {
        workload: Option<MeshWorkloadError>,
        journal: Option<DispatchStoreError>,
    },
}

impl std::fmt::Display for CapabilityWorkerControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dispatch(error) => write!(f, "capability dispatch store failed: {error}"),
            Self::Workload(error) => write!(f, "capability workload operation failed: {error}"),
            Self::Launch(error) => write!(f, "capability worker authority revoke failed: {error}"),
            Self::InvalidIntent => f.write_str("capability workload intent did not match"),
            Self::DispatchConflict => f.write_str("capability dispatch was already committed"),
            Self::UnknownDispatch => f.write_str("capability dispatch was not found"),
            Self::RecoveryRequired => {
                f.write_str("capability dispatch requires inspect/readmit or fence recovery")
            }
            Self::LifecycleConflict => f.write_str("capability dispatch lifecycle conflicts"),
            Self::StartUncertain { workload, journal } => {
                write!(f, "capability workload start is uncertain: {workload}")?;
                if let Some(error) = journal {
                    write!(f, "; uncertainty journal failed: {error}")?;
                }
                Ok(())
            }
            Self::ObservationUncertain {
                journal,
                recovery_journal,
            } => {
                write!(f, "process observation was not durably recorded: {journal}")?;
                if let Some(error) = recovery_journal {
                    write!(f, "; uncertainty journal failed: {error}")?;
                }
                Ok(())
            }
            Self::FenceOutcomeUncertain { workload, journal } => {
                f.write_str("capability workload fence outcome is uncertain")?;
                if let Some(error) = workload {
                    write!(f, "; workload coordinator: {error}")?;
                }
                if let Some(error) = journal {
                    write!(f, "; dispatch journal: {error}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for CapabilityWorkerControlError {}

impl From<DispatchStoreError> for CapabilityWorkerControlError {
    fn from(value: DispatchStoreError) -> Self {
        Self::Dispatch(value)
    }
}

impl From<MeshWorkloadError> for CapabilityWorkerControlError {
    fn from(value: MeshWorkloadError) -> Self {
        Self::Workload(value)
    }
}

impl From<CapabilityLaunchError> for CapabilityWorkerControlError {
    fn from(value: CapabilityLaunchError) -> Self {
        Self::Launch(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityPrepareReply {
    pub dispatch: DispatchPrepareReply,
    pub workload: MeshWorkloadPrepareReply,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityStartReply {
    pub workload: MeshWorkloadStartReply,
    pub lifecycle: Option<DispatchMutationReply>,
    pub replayed_observation: bool,
}

/// Read-only join of the durable dispatch lifecycle and Ozma workload
/// observation. Process state and application readiness remain separate.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityWorkloadObservation {
    pub dispatch_id: String,
    pub ozma_workload_id: String,
    pub ozma_resource_lease_id: String,
    pub ozma_resource_fencing_epoch: u64,
    pub desired_revision: Option<u64>,
    pub process: Option<crate::workload::WorkloadObserved>,
    pub lifecycle: DispatchLifecycle,
    pub recovery_required: bool,
}

/// Authority input assembled by an in-process trusted policy. It must not be
/// constructed from broker payload fields.
pub struct VerifiedWorkloadAuthority<'a> {
    pub credential: &'a SignedMembershipCredential,
    pub trusted: &'a TrustedMeshLeaseContext,
    pub time: LocalAdmissionTime,
}

#[derive(Debug, Clone)]
pub struct CapabilityPrepareRequest {
    pub dispatch_request_id: String,
    pub intent: CapabilityDispatchIntent,
    pub workload: MeshWorkloadSubmit,
}

pub struct CapabilityStartRequest {
    pub request_id: String,
    pub dispatch_id: String,
    pub expected_revision: u64,
    pub generation: u64,
    /// Minted by Ozmad after authenticating the capability host and bound to
    /// this dispatch generation. It is never accepted from request JSON.
    pub launch_secret: Option<LaunchSecret>,
}

/// Input whose identity fields have already been resolved by a trusted
/// controller/provider policy. Ozmad fills the local workload and resource
/// lease identities from its own successful preparation result.
#[derive(Debug, Clone)]
pub struct CapabilityDispatchIntent {
    pub controller_id: String,
    pub dispatch_id: String,
    pub manifest_digest: String,
    pub template_id: String,
    pub principal: QualifiedRef,
    pub instance: QualifiedRef,
    pub session: QualifiedRef,
    pub sdk_leases: Vec<SdkServiceDispatchLease>,
}

/// In-process O1 development coordinator. It owns the dispatch journal; the
/// workload service and backend are passed per operation so they remain under
/// the caller's existing supervisor lifetime and lock ownership.
pub struct CapabilityWorkerControl {
    dispatches: CapabilityDispatchStore,
}

impl CapabilityWorkerControl {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DispatchStoreError> {
        Ok(Self {
            dispatches: CapabilityDispatchStore::open(path)?,
        })
    }

    pub fn recovery_entries(&self) -> Vec<DispatchRecoveryEntry> {
        self.dispatches.recovery_entries()
    }

    /// Recover one persisted worker after authenticating its reconnect proof.
    /// Identity comes from the durable dispatch record, current authority from
    /// the trusted policy context, and backend ownership is transferred only
    /// after current lease readmission and a durable reconnect receipt. This
    /// is an owner API; startup must keep it disabled until its authority and
    /// adoption-candidate sources are composed.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn adopt_reconnected_worker<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        authority: &VerifiedWorkloadAuthority<'_>,
        proof: &crate::capability_worker_channel::AuthenticatedWorkerReconnect,
    ) -> Result<String, CapabilityWorkerControlError> {
        let binding = &proof.binding;
        let record = self
            .dispatches
            .get(&binding.dispatch_id)
            .cloned()
            .ok_or(CapabilityWorkerControlError::UnknownDispatch)?;
        let lifecycle = self
            .dispatches
            .lifecycle(&binding.dispatch_id)
            .cloned()
            .ok_or(CapabilityWorkerControlError::UnknownDispatch)?;
        if !self.dispatches.recovery_required(&binding.dispatch_id) {
            return Err(CapabilityWorkerControlError::RecoveryRequired);
        }
        let generation = match lifecycle.phase {
            DispatchPhase::StartIntent {
                generation,
                resource_lease_id,
                resource_fencing_epoch,
            } if resource_lease_id == record.ozma_resource_lease_id
                && resource_fencing_epoch == record.ozma_resource_fencing_epoch =>
            {
                generation
            }
            DispatchPhase::Uncertain {
                resource_fencing_epoch,
            } if resource_fencing_epoch == record.ozma_resource_fencing_epoch => binding.generation,
            _ => return Err(CapabilityWorkerControlError::RecoveryRequired),
        };
        let expected_binding = CapabilityLaunchBinding {
            dispatch_id: record.dispatch_id.clone(),
            generation,
            workload_id: record.ozma_workload_id.clone(),
            manifest_digest: record.manifest_digest.clone(),
            sdk_leases: record.sdk_leases.clone(),
            resource_lease_id: record.ozma_resource_lease_id.clone(),
            resource_fencing_epoch: record.ozma_resource_fencing_epoch,
        };
        if binding != &expected_binding {
            return Err(CapabilityWorkerControlError::RecoveryRequired);
        }
        expected_binding
            .validate()
            .map_err(|_| CapabilityWorkerControlError::RecoveryRequired)?;
        let workload_id = crate::workload::WorkloadId::parse(record.ozma_workload_id.clone())
            .map_err(|_| CapabilityWorkerControlError::RecoveryRequired)?;
        let adoption_binding = crate::native_process::AdoptionBinding {
            dispatch_id: record.dispatch_id,
            generation,
            fencing_epoch: expected_binding.resource_fencing_epoch,
        };
        if !backend.recovery_binding_matches(&workload_id, &adoption_binding) {
            return Err(CapabilityWorkerControlError::RecoveryRequired);
        }
        let readmission = service.readmit_existing_worker(
            authority.credential,
            authority.trusted,
            expected_binding,
            &workload_id,
            &authority.trusted.workload_digest,
            adoption_binding.fencing_epoch,
            authority.time,
        )?;
        backend
            .activate_recovery_adoption(&workload_id, proof, &readmission)
            .map_err(|_| CapabilityWorkerControlError::RecoveryRequired)
    }

    pub fn lifecycle(&self, dispatch_id: &str) -> Option<&DispatchLifecycle> {
        self.dispatches.lifecycle(dispatch_id)
    }

    /// Resolve the exact dispatch snapshot from the same store this owner
    /// mutates. Production authorization must reuse this instance instead of
    /// opening a second dispatch writer for the same journal.
    pub(crate) fn resolve_for_control(
        &mut self,
        dispatch_id: &str,
    ) -> Result<
        crate::capability_control_authority::ResolvedCapabilityDispatch,
        crate::broker::BrokerFault,
    > {
        let record = self
            .dispatches
            .get(dispatch_id)
            .cloned()
            .ok_or(crate::broker::BrokerFault::Denied)?;
        let lifecycle = self
            .dispatches
            .lifecycle(dispatch_id)
            .cloned()
            .ok_or(crate::broker::BrokerFault::Unavailable)?;
        Ok(
            crate::capability_control_authority::ResolvedCapabilityDispatch {
                record,
                lifecycle,
                recovery_required: self.dispatches.recovery_required(dispatch_id),
            },
        )
    }

    /// Resolve the exact persisted dispatch snapshot for serialized O1
    /// authorization. The returned value is immutable and contains no
    /// request-supplied identities.
    #[cfg(feature = "qemu-smoke")]
    pub(crate) fn resolved_dispatch(
        &self,
        dispatch_id: &str,
    ) -> Option<crate::capability_control_authority::ResolvedCapabilityDispatch> {
        Some(
            crate::capability_control_authority::ResolvedCapabilityDispatch {
                record: self.dispatches.get(dispatch_id)?.clone(),
                lifecycle: self.dispatches.lifecycle(dispatch_id)?.clone(),
                recovery_required: self.dispatches.recovery_required(dispatch_id),
            },
        )
    }

    pub(crate) fn dispatch_controller_id(&self, dispatch_id: &str) -> Option<&str> {
        self.dispatches
            .get(dispatch_id)
            .map(|record| record.controller_id.as_str())
    }

    /// Observe the persisted provider mapping, process state and distinct
    /// application-readiness evidence for one dispatch without making an
    /// effect. Callers must authorize access before exposing this observation.
    pub fn observe(
        &self,
        service: &MeshWorkloadService<'_>,
        dispatch_id: &str,
    ) -> Option<CapabilityWorkloadObservation> {
        self.observe_from_snapshot(service.workloads().snapshot(), dispatch_id)
    }

    /// Observe the same dispatch against an already-owned workload snapshot.
    /// This lets the production O1 owner read through its existing
    /// `RuntimeHandler` store without opening another workload or lease owner.
    pub fn observe_from_snapshot(
        &self,
        snapshot: &crate::workload::WorkloadSnapshot,
        dispatch_id: &str,
    ) -> Option<CapabilityWorkloadObservation> {
        let record = self.dispatches.get(dispatch_id)?;
        let lifecycle = self.dispatches.lifecycle(dispatch_id)?.clone();
        let workload_id =
            crate::workload::WorkloadId::parse(record.ozma_workload_id.clone()).ok()?;
        Some(CapabilityWorkloadObservation {
            dispatch_id: record.dispatch_id.clone(),
            ozma_workload_id: record.ozma_workload_id.clone(),
            ozma_resource_lease_id: record.ozma_resource_lease_id.clone(),
            ozma_resource_fencing_epoch: record.ozma_resource_fencing_epoch,
            desired_revision: snapshot
                .desired(&workload_id)
                .map(|desired| desired.revision),
            process: snapshot.observed(&workload_id).cloned(),
            lifecycle,
            recovery_required: self.dispatches.recovery_required(dispatch_id),
        })
    }

    /// Journal the exact launch generation and resource lease before minting
    /// the volatile one-use secret. A journaled but unconsumed intent is not
    /// retried after reopen; it enters the existing recovery/fence path.
    /// Call only after the O1 authorizer has approved the caller and effect.
    pub fn issue_launch_secret(
        &mut self,
        registry: &mut CapabilityLaunchRegistry,
        dispatch_id: &str,
        generation: u64,
    ) -> Result<LaunchSecret, CapabilityLaunchError> {
        if self.dispatches.get(dispatch_id).is_none()
            || generation == 0
            || !matches!(
                self.dispatches
                    .lifecycle(dispatch_id)
                    .map(|value| value.phase.clone()),
                Some(DispatchPhase::Prepared)
            )
        {
            return Err(CapabilityLaunchError::InvalidBinding);
        }
        let request_id = format!("launch-{generation}");
        self.dispatches
            .record_launch_issued(&request_id, dispatch_id, generation)
            .map_err(|_| CapabilityLaunchError::InvalidBinding)?;
        let record = self
            .dispatches
            .get(dispatch_id)
            .ok_or(CapabilityLaunchError::InvalidBinding)?;
        registry.mint(CapabilityLaunchBinding {
            dispatch_id: record.dispatch_id.clone(),
            generation,
            workload_id: record.ozma_workload_id.clone(),
            manifest_digest: record.manifest_digest.clone(),
            sdk_leases: record.sdk_leases.clone(),
            resource_lease_id: record.ozma_resource_lease_id.clone(),
            resource_fencing_epoch: record.ozma_resource_fencing_epoch,
        })
    }

    /// Commit one workload preparation, then bind its exact Ozmad lease to the
    /// versioned dispatch record. This path never starts a process. A mapping
    /// persistence failure therefore leaves work prepared but not executing.
    pub fn prepare<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        authority: &VerifiedWorkloadAuthority<'_>,
        request: CapabilityPrepareRequest,
    ) -> Result<CapabilityPrepareReply, CapabilityWorkerControlError> {
        validate_request_id(&request.dispatch_request_id)?;
        validate_dispatch_intent(&request.intent, &request.workload)?;

        let workload = service.prepare(
            backend,
            authority.credential,
            authority.trusted,
            request.workload.clone(),
            authority.time,
        )?;
        if workload.disposition == MutationDisposition::Conflict {
            return Err(CapabilityWorkerControlError::Workload(
                MeshWorkloadError::RevisionConflict,
            ));
        }
        let fencing_epoch = workload.fencing_token;
        let record = CapabilityDispatchRecord {
            schema_version: 6,
            controller_id: request.intent.controller_id,
            dispatch_id: request.intent.dispatch_id,
            manifest_digest: request.intent.manifest_digest,
            template_id: request.intent.template_id,
            principal: request.intent.principal,
            instance: request.intent.instance,
            session: request.intent.session,
            sdk_leases: request.intent.sdk_leases,
            ozma_workload_id: request.workload.workload_id.as_str().to_owned(),
            ozma_resource_lease_id: workload.lease_id.clone(),
            ozma_resource_fencing_epoch: fencing_epoch,
        };
        let dispatch = self
            .dispatches
            .prepare(&request.dispatch_request_id, record)?;
        Ok(CapabilityPrepareReply { dispatch, workload })
    }

    /// Start only a current-process prepared dispatch. On reopen every
    /// nonterminal lifecycle is held for recovery. `generation` is supplied
    /// by the already-authorized caller and bound into process observation.
    pub fn start<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        authority: &VerifiedWorkloadAuthority<'_>,
        request: CapabilityStartRequest,
    ) -> Result<CapabilityStartReply, CapabilityWorkerControlError> {
        ensure_startable(&self.dispatches, &request.dispatch_id)?;
        let record = self
            .dispatches
            .get(&request.dispatch_id)
            .cloned()
            .ok_or(CapabilityWorkerControlError::UnknownDispatch)?;
        let lifecycle = self
            .dispatches
            .lifecycle(&request.dispatch_id)
            .cloned()
            .ok_or(CapabilityWorkerControlError::UnknownDispatch)?;
        if request.expected_revision == 0 || request.generation == 0 {
            return Err(CapabilityWorkerControlError::InvalidIntent);
        }
        validate_request_id(&request.request_id)?;
        let replayed_observation = match lifecycle.phase {
            DispatchPhase::LaunchIssued {
                generation,
                resource_lease_id,
                resource_fencing_epoch,
            } if generation == request.generation
                && resource_lease_id == record.ozma_resource_lease_id
                && resource_fencing_epoch == record.ozma_resource_fencing_epoch =>
            {
                if request.launch_secret.is_none() {
                    return Err(CapabilityWorkerControlError::InvalidIntent);
                }
                self.dispatches.record_start_intent(
                    &request.request_id,
                    &request.dispatch_id,
                    generation,
                    &resource_lease_id,
                    record.ozma_resource_fencing_epoch,
                )?;
                false
            }
            DispatchPhase::ProcessObserved {
                desired_revision,
                generation: observed_generation,
                ..
            } if desired_revision == request.expected_revision
                && observed_generation == request.generation =>
            {
                if request.launch_secret.is_some() {
                    return Err(CapabilityWorkerControlError::InvalidIntent);
                }
                true
            }
            _ => return Err(CapabilityWorkerControlError::LifecycleConflict),
        };

        let workload_id = match crate::workload::WorkloadId::parse(record.ozma_workload_id.clone())
        {
            Ok(id) => id,
            Err(_) => return Err(CapabilityWorkerControlError::InvalidIntent),
        };
        if let Some(launch_secret) = request.launch_secret {
            if let Err(workload) = backend.prepare_launch(&workload_id, launch_secret) {
                let cleanup = backend.cancel_launch(&workload_id).err();
                let journal = self
                    .dispatches
                    .record_uncertain(
                        &format!("{}.launch-uncertain", request.request_id),
                        &request.dispatch_id,
                    )
                    .err();
                return Err(CapabilityWorkerControlError::StartUncertain {
                    workload: MeshWorkloadError::Workload(crate::workload::WorkloadError::Backend(
                        match cleanup {
                            Some(cleanup) => format!(
                                "launch preparation failed: {workload}; pending-secret cleanup failed: {cleanup}"
                            ),
                            None => format!("launch preparation failed: {workload}"),
                        },
                    )),
                    journal,
                });
            }
        }
        let started = match service.start_prepared(
            backend,
            authority.credential,
            authority.trusted,
            &workload_id,
            request.expected_revision,
            authority.time,
        ) {
            Ok(started) => started,
            Err(workload) => {
                let cleanup = backend.cancel_launch(&workload_id).err();
                let journal = self
                    .dispatches
                    .record_uncertain(
                        &format!("{}.uncertain", request.request_id),
                        &request.dispatch_id,
                    )
                    .err();
                return Err(CapabilityWorkerControlError::StartUncertain {
                    workload: match cleanup {
                        Some(cleanup) => MeshWorkloadError::Workload(
                            crate::workload::WorkloadError::Backend(format!(
                                "start failed: {workload}; pending-secret cleanup failed: {cleanup}"
                            )),
                        ),
                        None => workload,
                    },
                    journal,
                });
            }
        };

        if started.lease_id != record.ozma_resource_lease_id
            || started.fencing_token != record.ozma_resource_fencing_epoch
            || started.desired_revision != request.expected_revision
        {
            let journal = self
                .dispatches
                .record_uncertain(
                    &format!("{}.binding-uncertain", request.request_id),
                    &request.dispatch_id,
                )
                .err();
            return Err(CapabilityWorkerControlError::StartUncertain {
                workload: MeshWorkloadError::UncertainBackend,
                journal,
            });
        }

        let lifecycle = if replayed_observation {
            None
        } else {
            match self.dispatches.record_process_observed(
                &format!("{}.observed", request.request_id),
                &request.dispatch_id,
                started.desired_revision,
                request.generation,
            ) {
                Ok(reply) => Some(reply),
                Err(journal) => {
                    let recovery_journal = self
                        .dispatches
                        .record_uncertain(
                            &format!("{}.observation-uncertain", request.request_id),
                            &request.dispatch_id,
                        )
                        .err();
                    return Err(CapabilityWorkerControlError::ObservationUncertain {
                        journal,
                        recovery_journal,
                    });
                }
            }
        };

        Ok(CapabilityStartReply {
            workload: started,
            lifecycle,
            replayed_observation,
        })
    }

    /// Start one prepared generation and invalidate its handle/session only
    /// after a start intent may have reached the backend. Precondition failures
    /// and exact-replay conflicts must not revoke a live worker.
    pub fn start_with_launch_registry<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        authority: &VerifiedWorkloadAuthority<'_>,
        request: CapabilityStartRequest,
        launch_registry: &mut CapabilityLaunchRegistry,
    ) -> Result<CapabilityStartReply, CapabilityWorkerControlError> {
        let dispatch_id = request.dispatch_id.clone();
        let generation = request.generation;
        let result = self.start(service, backend, authority, request);
        if result.is_err() && generation != 0 {
            let intent_may_have_reached_backend = matches!(
                self.dispatches
                    .lifecycle(&dispatch_id)
                    .map(|value| value.phase.clone()),
                Some(DispatchPhase::StartIntent { .. } | DispatchPhase::Uncertain { .. })
            );
            if intent_may_have_reached_backend {
                launch_registry.fence_generation(&dispatch_id, generation)?;
            }
        }
        result
    }

    /// Record readiness supplied by an authenticated worker/provider channel.
    /// This method validates identity and generation binding in the journal;
    /// it does not authenticate the evidence source itself.
    pub fn record_readiness(
        &mut self,
        request_id: &str,
        evidence: ReadinessEvidence,
    ) -> Result<DispatchMutationReply, CapabilityWorkerControlError> {
        self.dispatches
            .record_readiness(request_id, evidence)
            .map_err(Into::into)
    }

    /// Stop an admitted capability by persisting dispatch stop/fence evidence
    /// around the exact staged Ozmad fence operation. The dispatch ack is
    /// durable before `confirm_stop_fence` releases capacity.
    pub fn stop<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        authority: &VerifiedWorkloadAuthority<'_>,
        dispatch_id: &str,
        request: MeshWorkloadStop,
    ) -> Result<MeshWorkloadStopReply, CapabilityWorkerControlError> {
        self.stop_inner(service, backend, authority, dispatch_id, request, None)
    }

    /// Stop after durably recording intent, then revoke all pending launch
    /// handles and active worker sessions before any workload fence effect.
    pub fn stop_with_launch_registry<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        authority: &VerifiedWorkloadAuthority<'_>,
        dispatch_id: &str,
        request: MeshWorkloadStop,
        launch_registry: &mut CapabilityLaunchRegistry,
    ) -> Result<MeshWorkloadStopReply, CapabilityWorkerControlError> {
        self.stop_inner(
            service,
            backend,
            authority,
            dispatch_id,
            request,
            Some(launch_registry),
        )
    }

    fn stop_inner<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        authority: &VerifiedWorkloadAuthority<'_>,
        dispatch_id: &str,
        request: MeshWorkloadStop,
        mut launch_registry: Option<&mut CapabilityLaunchRegistry>,
    ) -> Result<MeshWorkloadStopReply, CapabilityWorkerControlError> {
        validate_request_id(&request.request_id)?;
        let record = self
            .dispatches
            .get(dispatch_id)
            .cloned()
            .ok_or(CapabilityWorkerControlError::UnknownDispatch)?;
        if request.workload_id.as_str() != record.ozma_workload_id {
            return Err(CapabilityWorkerControlError::InvalidIntent);
        }
        let request_id = request.request_id.clone();
        if matches!(
            self.dispatches
                .lifecycle(dispatch_id)
                .map(|value| value.phase.clone()),
            Some(DispatchPhase::Stopped { .. } | DispatchPhase::Revoked { .. })
        ) {
            revoke_worker_authority(&mut launch_registry, dispatch_id)?;
            return terminal_stop_reply(service, &record.ozma_workload_id);
        }
        let lifecycle_phase = self
            .dispatches
            .lifecycle(dispatch_id)
            .map(|lifecycle| lifecycle.phase.clone())
            .ok_or(CapabilityWorkerControlError::UnknownDispatch)?;
        let resuming_stop = matches!(
            lifecycle_phase,
            DispatchPhase::StopIntent { .. }
                | DispatchPhase::FenceIntent {
                    purpose: crate::capability_dispatch::FencePurpose::Stop,
                    ..
                }
                | DispatchPhase::Fenced {
                    purpose: crate::capability_dispatch::FencePurpose::Stop,
                    ..
                }
        );
        if resuming_stop {
            if !self
                .dispatches
                .stop_intent_matches_request(dispatch_id, &request_id)
            {
                return Err(CapabilityWorkerControlError::LifecycleConflict);
            }
            // prepare_stop_intent rechecks signed membership, current owner,
            // lease binding, and the exact workload mutation receipt. Skipping
            // the preflight CAS here is necessary because the original stop
            // already advanced desired state before the pending fence.
        } else {
            service.preflight_stop_intent(
                authority.credential,
                authority.trusted,
                &request.workload_id,
                request.expected_workload_revision,
                request.time,
            )?;
            self.dispatches
                .record_stop_intent(&format!("{request_id}.dispatch-stop"), dispatch_id)?;
        }
        revoke_worker_authority(&mut launch_registry, dispatch_id)?;
        let intent =
            service.prepare_stop_intent(authority.credential, authority.trusted, request)?;
        self.complete_authorized_stop(
            service,
            backend,
            authority,
            dispatch_id,
            &request_id,
            intent,
        )
    }

    /// Emergency revoke path. The lower layer validates the signed revocation
    /// snapshot and exact lease at both preparation and fencing boundaries.
    pub fn revoke<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        dispatch_id: &str,
        request: MeshRevokedWorkloadStop,
    ) -> Result<MeshWorkloadStopReply, CapabilityWorkerControlError> {
        self.revoke_inner(service, backend, dispatch_id, request, None)
    }

    /// Revoke launch handles and worker sessions after persisting the dispatch
    /// revocation intent and before any resource fence or stop effect.
    pub fn revoke_with_launch_registry<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        dispatch_id: &str,
        request: MeshRevokedWorkloadStop,
        launch_registry: &mut CapabilityLaunchRegistry,
    ) -> Result<MeshWorkloadStopReply, CapabilityWorkerControlError> {
        self.revoke_inner(
            service,
            backend,
            dispatch_id,
            request,
            Some(launch_registry),
        )
    }

    fn revoke_inner<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        dispatch_id: &str,
        request: MeshRevokedWorkloadStop,
        mut launch_registry: Option<&mut CapabilityLaunchRegistry>,
    ) -> Result<MeshWorkloadStopReply, CapabilityWorkerControlError> {
        validate_request_id(&request.request_id)?;
        let record = self
            .dispatches
            .get(dispatch_id)
            .cloned()
            .ok_or(CapabilityWorkerControlError::UnknownDispatch)?;
        if request.workload_id.as_str() != record.ozma_workload_id {
            return Err(CapabilityWorkerControlError::InvalidIntent);
        }
        let request_id = request.request_id.clone();
        if matches!(
            self.dispatches
                .lifecycle(dispatch_id)
                .map(|value| value.phase.clone()),
            Some(DispatchPhase::Revoked { .. })
        ) {
            revoke_worker_authority(&mut launch_registry, dispatch_id)?;
            return terminal_stop_reply(service, &record.ozma_workload_id);
        }

        service.preflight_revoked_stop_intent(&request)?;
        self.dispatches
            .record_revocation_intent(&format!("{request_id}.dispatch-revoke"), dispatch_id)?;
        revoke_worker_authority(&mut launch_registry, dispatch_id)?;
        let identity = request.identity.clone();
        let now = request.now;
        let now_ms = request.now_ms;
        let intent = service.prepare_revoked_stop_intent(request)?;
        self.complete_revoked_stop(
            service,
            backend,
            RevokedStopCompletion {
                identity: &identity,
                now,
                now_ms,
                dispatch_id,
                request_id: &request_id,
                intent,
            },
        )
    }

    fn complete_authorized_stop<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        authority: &VerifiedWorkloadAuthority<'_>,
        dispatch_id: &str,
        request_id: &str,
        intent: MeshWorkloadStopIntent,
    ) -> Result<MeshWorkloadStopReply, CapabilityWorkerControlError> {
        let time = authority.time;
        let command =
            service.begin_stop_fence(authority.credential, authority.trusted, &intent, time)?;
        let phase = self
            .dispatches
            .lifecycle(dispatch_id)
            .map(|lifecycle| lifecycle.phase.clone())
            .ok_or(CapabilityWorkerControlError::UnknownDispatch)?;
        let ack = match phase {
            DispatchPhase::Fenced { accepted_epoch, .. } => Some(FenceAcknowledgement {
                node_id: command.node_id.clone(),
                accepted_token: accepted_epoch,
                outstanding_effects_drained: true,
            }),
            DispatchPhase::FenceIntent { required_epoch, .. }
                if required_epoch == command.required_token =>
            {
                match service.perform_stop_fence(
                    backend,
                    authority.credential,
                    authority.trusted,
                    &intent,
                    &command,
                    time,
                )? {
                    Some(ack) => {
                        self.dispatches.record_fence_acknowledgement(
                            &format!("{request_id}.dispatch-fence-ack"),
                            dispatch_id,
                            ack.accepted_token,
                            ack.outstanding_effects_drained,
                        )?;
                        Some(ack)
                    }
                    None => None,
                }
            }
            DispatchPhase::StopIntent { .. } => {
                self.dispatches.record_fence_intent(
                    &format!("{request_id}.dispatch-fence-intent"),
                    dispatch_id,
                    command.required_token,
                )?;
                match service.perform_stop_fence(
                    backend,
                    authority.credential,
                    authority.trusted,
                    &intent,
                    &command,
                    time,
                )? {
                    Some(ack) => {
                        self.dispatches.record_fence_acknowledgement(
                            &format!("{request_id}.dispatch-fence-ack"),
                            dispatch_id,
                            ack.accepted_token,
                            ack.outstanding_effects_drained,
                        )?;
                        Some(ack)
                    }
                    None => None,
                }
            }
            _ => return Err(CapabilityWorkerControlError::LifecycleConflict),
        };
        let reply = service.confirm_stop_fence(&intent, &command, ack)?;
        if reply.observed_stopped {
            self.dispatches
                .record_stopped(&format!("{request_id}.dispatch-stopped"), dispatch_id)?;
        }
        Ok(reply)
    }

    fn complete_revoked_stop<B: LocalLeaseBackend>(
        &mut self,
        service: &mut MeshWorkloadService<'_>,
        backend: &mut B,
        completion: RevokedStopCompletion<'_>,
    ) -> Result<MeshWorkloadStopReply, CapabilityWorkerControlError> {
        let RevokedStopCompletion {
            identity,
            now,
            now_ms,
            dispatch_id,
            request_id,
            intent,
        } = completion;
        let command = service.begin_revoked_stop_fence(identity, &intent, now, now_ms)?;
        let phase = self
            .dispatches
            .lifecycle(dispatch_id)
            .map(|lifecycle| lifecycle.phase.clone())
            .ok_or(CapabilityWorkerControlError::UnknownDispatch)?;
        let ack = match phase {
            DispatchPhase::Fenced { accepted_epoch, .. } => Some(FenceAcknowledgement {
                node_id: command.node_id.clone(),
                accepted_token: accepted_epoch,
                outstanding_effects_drained: true,
            }),
            DispatchPhase::FenceIntent { required_epoch, .. }
                if required_epoch == command.required_token =>
            {
                match service
                    .perform_revoked_stop_fence(backend, identity, &intent, &command, now)?
                {
                    Some(ack) => {
                        self.dispatches.record_fence_acknowledgement(
                            &format!("{request_id}.dispatch-fence-ack"),
                            dispatch_id,
                            ack.accepted_token,
                            ack.outstanding_effects_drained,
                        )?;
                        Some(ack)
                    }
                    None => None,
                }
            }
            DispatchPhase::RevocationIntent { .. } => {
                self.dispatches.record_fence_intent(
                    &format!("{request_id}.dispatch-fence-intent"),
                    dispatch_id,
                    command.required_token,
                )?;
                match service
                    .perform_revoked_stop_fence(backend, identity, &intent, &command, now)?
                {
                    Some(ack) => {
                        self.dispatches.record_fence_acknowledgement(
                            &format!("{request_id}.dispatch-fence-ack"),
                            dispatch_id,
                            ack.accepted_token,
                            ack.outstanding_effects_drained,
                        )?;
                        Some(ack)
                    }
                    None => None,
                }
            }
            _ => return Err(CapabilityWorkerControlError::LifecycleConflict),
        };
        let reply = service.confirm_stop_fence(&intent, &command, ack)?;
        if reply.observed_stopped {
            self.dispatches
                .record_revoked(&format!("{request_id}.dispatch-revoked"), dispatch_id)?;
        }
        Ok(reply)
    }
}

impl crate::capability_control_authority::CapabilityDispatchResolver for CapabilityWorkerControl {
    fn resolve(
        &mut self,
        dispatch_id: &str,
    ) -> Result<
        crate::capability_control_authority::ResolvedCapabilityDispatch,
        crate::broker::BrokerFault,
    > {
        self.resolve_for_control(dispatch_id)
    }
}

struct RevokedStopCompletion<'a> {
    identity: &'a EnrollmentIdentity,
    now: std::time::SystemTime,
    now_ms: u64,
    dispatch_id: &'a str,
    request_id: &'a str,
    intent: MeshWorkloadStopIntent,
}

fn revoke_worker_authority(
    registry: &mut Option<&mut CapabilityLaunchRegistry>,
    dispatch_id: &str,
) -> Result<(), CapabilityWorkerControlError> {
    if let Some(registry) = registry.as_deref_mut() {
        registry.revoke_dispatch(dispatch_id)?;
    }
    Ok(())
}

fn terminal_stop_reply(
    service: &MeshWorkloadService<'_>,
    workload_id: &str,
) -> Result<MeshWorkloadStopReply, CapabilityWorkerControlError> {
    let id = crate::workload::WorkloadId::parse(workload_id.to_owned())
        .map_err(|_| CapabilityWorkerControlError::InvalidIntent)?;
    let snapshot = service.workloads().snapshot();
    let desired = snapshot
        .desired(&id)
        .ok_or(CapabilityWorkerControlError::UnknownDispatch)?;
    Ok(MeshWorkloadStopReply {
        desired_revision: desired.revision,
        disposition: crate::local_lease_coordinator::StopDisposition::Released,
        observed_stopped: true,
    })
}

fn ensure_startable(
    dispatches: &CapabilityDispatchStore,
    dispatch_id: &str,
) -> Result<(), CapabilityWorkerControlError> {
    if dispatches.recovery_required(dispatch_id) {
        return Err(CapabilityWorkerControlError::RecoveryRequired);
    }
    Ok(())
}

fn validate_request_id(value: &str) -> Result<(), CapabilityWorkerControlError> {
    if value.is_empty()
        || value.len() > 100
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(CapabilityWorkerControlError::InvalidIntent);
    }
    Ok(())
}

fn validate_dispatch_intent(
    intent: &CapabilityDispatchIntent,
    request: &MeshWorkloadSubmit,
) -> Result<(), CapabilityWorkerControlError> {
    if request.workload_id.as_str().is_empty() || request.artifact_digest.is_empty() {
        return Err(CapabilityWorkerControlError::InvalidIntent);
    }
    let preview = CapabilityDispatchRecord {
        schema_version: 6,
        controller_id: intent.controller_id.clone(),
        dispatch_id: intent.dispatch_id.clone(),
        manifest_digest: intent.manifest_digest.clone(),
        template_id: intent.template_id.clone(),
        principal: intent.principal.clone(),
        instance: intent.instance.clone(),
        session: intent.session.clone(),
        sdk_leases: intent.sdk_leases.clone(),
        ozma_workload_id: request.workload_id.as_str().to_owned(),
        ozma_resource_lease_id: "lease-pending".into(),
        ozma_resource_fencing_epoch: 1,
    };
    preview
        .validate()
        .map_err(|_: DispatchRecordError| CapabilityWorkerControlError::InvalidIntent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_dispatch::{
        DispatchPhase, QualifiedRef, SdkLeaseScope, SdkLeaseScopeKind, SdkServiceDispatchLease,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQUENCE: AtomicU64 = AtomicU64::new(1);

    fn private_dir() -> PathBuf {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ozma-capability-worker-control-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        path
    }

    fn record() -> CapabilityDispatchRecord {
        CapabilityDispatchRecord {
            schema_version: 6,
            controller_id: "controller-test".into(),
            dispatch_id: "dispatch-1".into(),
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
                scope: SdkLeaseScope::Qualified(QualifiedRef {
                    mesh: "mesh-a".into(),
                    id: "session-1".into(),
                }),
            }],
            ozma_workload_id: "workload-1".into(),
            ozma_resource_lease_id: "resource-lease-1".into(),
            ozma_resource_fencing_epoch: 1,
        }
    }

    #[test]
    fn reopened_active_dispatch_is_listed_and_start_gate_refuses_it() {
        let directory = private_dir();
        let path = directory.join("dispatch.json");
        let mut store = CapabilityDispatchStore::open(&path).unwrap();
        store.prepare("prepare-1", record()).unwrap();
        store
            .record_launch_issued("launch-1", "dispatch-1", 1)
            .unwrap();
        store
            .record_start_intent("start-1", "dispatch-1", 1, "resource-lease-1", 1)
            .unwrap();
        drop(store);

        let control = CapabilityWorkerControl::open(&path).unwrap();
        let entries = control.recovery_entries();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].recovery_required);
        assert!(matches!(
            entries[0].lifecycle.phase,
            DispatchPhase::StartIntent { .. }
        ));
        assert!(matches!(
            ensure_startable(&control.dispatches, "dispatch-1"),
            Err(CapabilityWorkerControlError::RecoveryRequired)
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn dispatch_resolver_uses_the_single_capability_worker_control_writer() {
        use crate::capability_control_authority::CapabilityDispatchResolver;

        let directory = private_dir();
        let path = directory.join("dispatch.json");
        let mut owner = CapabilityWorkerControl::open(&path).unwrap();
        assert!(CapabilityWorkerControl::open(&path).is_err());
        assert_eq!(
            owner.resolve("missing-dispatch"),
            Err(crate::broker::BrokerFault::Denied)
        );
        drop(owner);
        assert!(CapabilityWorkerControl::open(&path).is_ok());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn observe_from_existing_workload_snapshot_is_read_only_and_dispatch_scoped() {
        use crate::workload::{
            BackendKind, DesiredPhase, LocalWorkloadStore, ObservedPhase, WorkloadId,
        };

        let directory = private_dir();
        let dispatch_path = directory.join("dispatch.json");
        let mut dispatches = CapabilityDispatchStore::open(&dispatch_path).unwrap();
        dispatches.prepare("prepare-1", record()).unwrap();
        drop(dispatches);
        let owner = CapabilityWorkerControl::open(&dispatch_path).unwrap();

        let mut workloads = LocalWorkloadStore::open(directory.join("workloads.json")).unwrap();
        let workload_id = WorkloadId::parse("workload-1").unwrap();
        let desired_revision = workloads
            .set_desired(
                workload_id,
                BackendKind::NativeProcess,
                DesiredPhase::Running,
                "b".repeat(64),
            )
            .unwrap();
        let before = workloads.snapshot().clone();

        let observation = owner
            .observe_from_snapshot(workloads.snapshot(), "dispatch-1")
            .unwrap();
        assert_eq!(observation.dispatch_id, "dispatch-1");
        assert_eq!(observation.ozma_workload_id, "workload-1");
        assert_eq!(observation.desired_revision, Some(desired_revision));
        assert_eq!(
            observation.process.as_ref().unwrap().phase,
            ObservedPhase::Absent
        );
        assert_eq!(observation.lifecycle.phase, DispatchPhase::Prepared);
        assert!(!observation.recovery_required);
        assert!(owner
            .observe_from_snapshot(workloads.snapshot(), "other-dispatch")
            .is_none());
        assert_eq!(workloads.snapshot(), &before);

        drop(owner);
        drop(workloads);
        fs::remove_dir_all(directory).unwrap();
    }
}
