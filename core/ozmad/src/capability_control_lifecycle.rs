//! Development O1 lifecycle handler over the durable Ozmad coordinator.
//!
//! This module is compiled only for tests or the QEMU smoke feature. A caller
//! must build `AuthorizedCapabilityLifecycle` after authenticating the O1
//! socket peer, checking controller scope and provider grant, and resolving
//! the workload authority from trusted state. Production controller identity,
//! provider-grant verification, and endpoint receipt composition are not yet
//! implemented.

use crate::broker::{BrokerFault, StrictJson};
use crate::capability_control_protocol::{
    CapabilityControlHandler, CapabilityControlOperation, CapabilityControlRequest,
};
use crate::capability_dispatch::DispatchPhase;
use crate::capability_launch::CapabilityLaunchRegistry;
use crate::capability_worker_control::{
    CapabilityPrepareRequest, CapabilityStartRequest, CapabilityWorkerControl,
    CapabilityWorkerControlError, VerifiedWorkloadAuthority,
};
use crate::local_lease_coordinator::LocalLeaseBackend;
use crate::membership_credential::SignedMembershipCredential;
use crate::mesh_local_admission::{
    LocalAdmissionTime, MeshRevokedWorkloadStop, MeshWorkloadService, MeshWorkloadStop,
    TrustedMeshLeaseContext,
};
use crate::workload::WorkloadId;
use serde_json::json;

/// Values produced by a trusted O1 authorizer after it resolves a specific
/// operation and dispatch. The payload itself contributes only selectors.
#[derive(Debug, Clone)]
pub struct AuthorizedCapabilityLifecycle {
    operation: CapabilityControlOperation,
    dispatch_id: String,
    request_id: String,
    generation: u64,
    credential: SignedMembershipCredential,
    trusted: TrustedMeshLeaseContext,
    time: LocalAdmissionTime,
    prepare_request: Option<CapabilityPrepareRequest>,
}

impl AuthorizedCapabilityLifecycle {
    #[allow(dead_code)] // Called by the trusted O1 authorizer when composed.
    pub(crate) fn from_verified_policy(
        operation: CapabilityControlOperation,
        dispatch_id: impl Into<String>,
        request_id: impl Into<String>,
        generation: u64,
        credential: SignedMembershipCredential,
        trusted: TrustedMeshLeaseContext,
        time: LocalAdmissionTime,
    ) -> Result<Self, BrokerFault> {
        let dispatch_id = dispatch_id.into();
        let request_id = request_id.into();
        if !matches!(
            operation,
            CapabilityControlOperation::Capabilities
                | CapabilityControlOperation::Start
                | CapabilityControlOperation::Prepare
                | CapabilityControlOperation::Observe
                | CapabilityControlOperation::Stop
                | CapabilityControlOperation::Cancel
                | CapabilityControlOperation::Reconcile
                | CapabilityControlOperation::Revoke
        ) || !valid_id(&dispatch_id)
            || !valid_id(&request_id)
            || (operation == CapabilityControlOperation::Start && generation == 0)
        {
            return Err(BrokerFault::InvalidRequest);
        }
        if !valid_id(&trusted.request_id) {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(Self {
            operation,
            dispatch_id,
            request_id,
            generation,
            credential,
            trusted,
            time,
            prepare_request: None,
        })
    }

    /// Attach admission inputs resolved by trusted policy, never from the O1
    /// request payload. The O1 request ID and dispatch selector bind the
    /// already-resolved intent to this authorization context.
    #[allow(dead_code)] // The trusted production resolver is not composed yet.
    pub(crate) fn with_trusted_prepare_request(
        mut self,
        prepare_request: CapabilityPrepareRequest,
    ) -> Result<Self, BrokerFault> {
        if self.operation != CapabilityControlOperation::Prepare
            || prepare_request.dispatch_request_id != self.request_id
            || prepare_request.dispatch_request_id != self.trusted.request_id
            || prepare_request.intent.dispatch_id != self.dispatch_id
            || !valid_id(&prepare_request.workload.request_id)
        {
            return Err(BrokerFault::InvalidRequest);
        }
        self.prepare_request = Some(prepare_request);
        Ok(self)
    }
}

/// Handler composition for the O1 operations that can use existing Ozmad
/// trusted records. It mints launch authority in Ozmad and passes it through
/// `CapabilityWorkerControl` to `WorkloadBackend::prepare_launch`; the worker
/// authenticates separately on the capability worker channel.
pub struct CapabilityLifecycleHandler<'a, B> {
    control: &'a mut CapabilityWorkerControl,
    service: &'a mut MeshWorkloadService,
    backend: &'a mut B,
    launch_registry: &'a mut CapabilityLaunchRegistry,
}

impl<'a, B: LocalLeaseBackend> CapabilityLifecycleHandler<'a, B> {
    pub fn new(
        control: &'a mut CapabilityWorkerControl,
        service: &'a mut MeshWorkloadService,
        backend: &'a mut B,
        launch_registry: &'a mut CapabilityLaunchRegistry,
    ) -> Self {
        Self {
            control,
            service,
            backend,
            launch_registry,
        }
    }
}

impl<B: LocalLeaseBackend> CapabilityControlHandler<AuthorizedCapabilityLifecycle>
    for CapabilityLifecycleHandler<'_, B>
{
    fn handle(
        &mut self,
        authorized: &AuthorizedCapabilityLifecycle,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        if request.operation != authorized.operation
            || request.request_id != authorized.request_id
            || request.payload.dispatch_id != authorized.dispatch_id
        {
            return Err(BrokerFault::Denied);
        }
        match authorized.operation {
            CapabilityControlOperation::Capabilities => self.capabilities(),
            CapabilityControlOperation::Prepare => self.prepare(authorized),
            CapabilityControlOperation::Observe => self.observe(authorized),
            CapabilityControlOperation::Reconcile => self.reconcile(authorized),
            CapabilityControlOperation::Start => self.start(authorized),
            CapabilityControlOperation::Stop | CapabilityControlOperation::Cancel => {
                self.stop(authorized)
            }
            CapabilityControlOperation::Revoke => self.revoke(authorized),
        }
    }
}

impl<B: LocalLeaseBackend> CapabilityLifecycleHandler<'_, B> {
    fn capabilities(&self) -> Result<StrictJson, BrokerFault> {
        serde_json::to_value(self.backend.capabilities())
            .map(StrictJson)
            .map_err(|_| BrokerFault::BackendUnavailable)
    }

    fn prepare(
        &mut self,
        authorized: &AuthorizedCapabilityLifecycle,
    ) -> Result<StrictJson, BrokerFault> {
        let prepare_request = authorized
            .prepare_request
            .as_ref()
            .ok_or(BrokerFault::Denied)?;
        let authority = VerifiedWorkloadAuthority {
            credential: &authorized.credential,
            trusted: &authorized.trusted,
            time: authorized.time,
        };
        let prepared = self
            .control
            .prepare(
                self.service,
                self.backend,
                &authority,
                prepare_request.clone(),
            )
            .map_err(map_control_error)?;
        let observation = self
            .control
            .observe(self.service, &authorized.dispatch_id)
            .ok_or(BrokerFault::Uncertain)?;
        Ok(StrictJson(json!({
            "effect": {
                "prepared": true,
                "desired_revision": prepared.workload.desired_revision,
                "resource_lease_id": prepared.workload.lease_id,
                "resource_fencing_epoch": prepared.workload.fencing_token,
                "replayed": prepared.dispatch.replayed,
            },
            "observation": observation,
        })))
    }

    fn observe(
        &self,
        authorized: &AuthorizedCapabilityLifecycle,
    ) -> Result<StrictJson, BrokerFault> {
        let observation = self
            .control
            .observe(self.service, &authorized.dispatch_id)
            .ok_or(BrokerFault::NotFound)?;
        encode(observation)
    }

    fn reconcile(
        &self,
        authorized: &AuthorizedCapabilityLifecycle,
    ) -> Result<StrictJson, BrokerFault> {
        let observation = self
            .control
            .observe(self.service, &authorized.dispatch_id)
            .ok_or(BrokerFault::NotFound)?;
        let recovery_required = observation.recovery_required;
        Ok(StrictJson(json!({
            "recovery": {
                "required": recovery_required,
                "readmission": "unsupported",
                "next_action": if recovery_required {
                    "signed_revocation_or_operator_recovery"
                } else {
                    "none"
                },
                "replacement_started": false,
            },
            "observation": observation,
        })))
    }

    fn start(
        &mut self,
        authorized: &AuthorizedCapabilityLifecycle,
    ) -> Result<StrictJson, BrokerFault> {
        let observation = self
            .control
            .observe(self.service, &authorized.dispatch_id)
            .ok_or(BrokerFault::NotFound)?;
        let expected_revision = observation.desired_revision.ok_or(BrokerFault::Conflict)?;
        let launch_secret = if observation.lifecycle.phase == DispatchPhase::Prepared {
            Some(
                self.control
                    .issue_launch_secret(
                        self.launch_registry,
                        &authorized.dispatch_id,
                        authorized.generation,
                    )
                    .map_err(map_launch_error)?,
            )
        } else {
            None
        };
        let authority = VerifiedWorkloadAuthority {
            credential: &authorized.credential,
            trusted: &authorized.trusted,
            time: authorized.time,
        };
        let started = self
            .control
            .start_with_launch_registry(
                self.service,
                self.backend,
                &authority,
                CapabilityStartRequest {
                    request_id: authorized.request_id.clone(),
                    dispatch_id: authorized.dispatch_id.clone(),
                    expected_revision,
                    generation: authorized.generation,
                    launch_secret,
                },
                self.launch_registry,
            )
            .map_err(map_control_error)?;
        let observation = self
            .control
            .observe(self.service, &authorized.dispatch_id)
            .ok_or(BrokerFault::Uncertain)?;
        Ok(StrictJson(json!({
            "effect": {
                "started": started.workload.running,
                "desired_revision": started.workload.desired_revision,
                "fencing_epoch": started.workload.fencing_token,
                "replayed_observation": started.replayed_observation,
            },
            "observation": observation,
        })))
    }

    fn stop(
        &mut self,
        authorized: &AuthorizedCapabilityLifecycle,
    ) -> Result<StrictJson, BrokerFault> {
        let observation = self
            .control
            .observe(self.service, &authorized.dispatch_id)
            .ok_or(BrokerFault::NotFound)?;
        let expected_revision = observation.desired_revision.ok_or(BrokerFault::Conflict)?;
        let workload_id = WorkloadId::parse(observation.ozma_workload_id.clone())
            .map_err(|_| BrokerFault::BackendUnavailable)?;
        let authority = VerifiedWorkloadAuthority {
            credential: &authorized.credential,
            trusted: &authorized.trusted,
            time: authorized.time,
        };
        let stopped = self
            .control
            .stop_with_launch_registry(
                self.service,
                self.backend,
                &authority,
                &authorized.dispatch_id,
                MeshWorkloadStop {
                    workload_id,
                    request_id: authorized.request_id.clone(),
                    expected_workload_revision: expected_revision,
                    time: authorized.time,
                },
                self.launch_registry,
            )
            .map_err(map_control_error)?;
        let observation = self
            .control
            .observe(self.service, &authorized.dispatch_id)
            .ok_or(BrokerFault::Uncertain)?;
        Ok(StrictJson(json!({
            "effect": {
                "observed_stopped": stopped.observed_stopped,
                "desired_revision": stopped.desired_revision,
                "disposition": match stopped.disposition {
                    crate::local_lease_coordinator::StopDisposition::Released => "released",
                    crate::local_lease_coordinator::StopDisposition::PendingFenceOrDrain => "pending_fence_or_drain",
                },
            },
            "observation": observation,
        })))
    }

    fn revoke(
        &mut self,
        authorized: &AuthorizedCapabilityLifecycle,
    ) -> Result<StrictJson, BrokerFault> {
        let observation = self
            .control
            .observe(self.service, &authorized.dispatch_id)
            .ok_or(BrokerFault::NotFound)?;
        let expected_workload_revision =
            observation.desired_revision.ok_or(BrokerFault::Conflict)?;
        let workload_id = WorkloadId::parse(observation.ozma_workload_id.clone())
            .map_err(|_| BrokerFault::BackendUnavailable)?;
        let stopped = self
            .control
            .revoke_with_launch_registry(
                self.service,
                self.backend,
                &authorized.dispatch_id,
                MeshRevokedWorkloadStop {
                    identity: authorized.trusted.identity.clone(),
                    workload_id,
                    request_id: authorized.request_id.clone(),
                    expected_workload_revision,
                    now: authorized.time.now,
                    now_ms: authorized.time.now_ms,
                },
                self.launch_registry,
            )
            .map_err(map_control_error)?;
        let observation = self
            .control
            .observe(self.service, &authorized.dispatch_id)
            .ok_or(BrokerFault::Uncertain)?;
        Ok(StrictJson(json!({
            "effect": {
                "observed_stopped": stopped.observed_stopped,
                "desired_revision": stopped.desired_revision,
                "disposition": match stopped.disposition {
                    crate::local_lease_coordinator::StopDisposition::Released => "released",
                    crate::local_lease_coordinator::StopDisposition::PendingFenceOrDrain => "pending_fence_or_drain",
                },
            },
            "observation": observation,
        })))
    }
}

fn encode<T: serde::Serialize>(value: T) -> Result<StrictJson, BrokerFault> {
    serde_json::to_value(value)
        .map(StrictJson)
        .map_err(|_| BrokerFault::BackendUnavailable)
}

fn map_control_error(error: CapabilityWorkerControlError) -> BrokerFault {
    match error {
        CapabilityWorkerControlError::UnknownDispatch => BrokerFault::NotFound,
        CapabilityWorkerControlError::InvalidIntent
        | CapabilityWorkerControlError::DispatchConflict
        | CapabilityWorkerControlError::LifecycleConflict => BrokerFault::Conflict,
        CapabilityWorkerControlError::RecoveryRequired
        | CapabilityWorkerControlError::StartUncertain { .. }
        | CapabilityWorkerControlError::ObservationUncertain { .. }
        | CapabilityWorkerControlError::FenceOutcomeUncertain { .. } => BrokerFault::Uncertain,
        CapabilityWorkerControlError::Dispatch(_)
        | CapabilityWorkerControlError::Workload(_)
        | CapabilityWorkerControlError::Launch(_) => BrokerFault::BackendUnavailable,
    }
}

fn map_launch_error(_: crate::capability_launch::CapabilityLaunchError) -> BrokerFault {
    BrokerFault::Unavailable
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}
