//! O1 lifecycle handler over the durable Ozmad coordinator.
//!
//! A caller must build `AuthorizedCapabilityLifecycle` after authenticating
//! the O1 socket peer, checking controller scope and Ozmad control
//! authorization, and resolving workload authority from trusted state. The
//! production listener does not yet compose this handler or its trusted
//! lifecycle context resolver.

use crate::broker::{BrokerFault, StrictJson};
use crate::capability_control_protocol::{
    CapabilityControlHandler, CapabilityControlOperation, CapabilityControlRequest,
};
use crate::capability_control_receipts::{o1_receipt_scope_for_fields, O1ReceiptScope};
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::collections::BTreeMap;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::AsRawFd;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::{Arc, Mutex};

/// Values produced by a trusted O1 authorizer after it resolves a specific
/// operation and dispatch. The payload itself contributes only selectors.
#[derive(Debug, Clone)]
pub struct AuthorizedCapabilityLifecycle {
    controller_id: String,
    operation: CapabilityControlOperation,
    dispatch_id: String,
    request_id: String,
    generation: u64,
    credential: SignedMembershipCredential,
    trusted: TrustedMeshLeaseContext,
    time: LocalAdmissionTime,
    prepare_request: Option<CapabilityPrepareRequest>,
}

pub(crate) struct VerifiedCapabilityLifecycleContext {
    pub operation: CapabilityControlOperation,
    pub controller_id: String,
    pub dispatch_id: String,
    pub request_id: String,
    pub generation: u64,
    pub credential: SignedMembershipCredential,
    pub trusted: TrustedMeshLeaseContext,
    pub time: LocalAdmissionTime,
}

impl AuthorizedCapabilityLifecycle {
    #[allow(dead_code)] // Called by the trusted O1 authorizer when composed.
    pub(crate) fn from_verified_policy(
        context: VerifiedCapabilityLifecycleContext,
    ) -> Result<Self, BrokerFault> {
        let VerifiedCapabilityLifecycleContext {
            operation,
            controller_id,
            dispatch_id,
            request_id,
            generation,
            credential,
            trusted,
            time,
        } = context;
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
        ) || !valid_id(&controller_id)
            || !valid_id(&dispatch_id)
            || !valid_id(&request_id)
            || (operation == CapabilityControlOperation::Start && generation == 0)
        {
            return Err(BrokerFault::InvalidRequest);
        }
        if !valid_id(&trusted.request_id) {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(Self {
            controller_id,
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
            || prepare_request.intent.controller_id != self.controller_id
            || !valid_id(&prepare_request.workload.request_id)
        {
            return Err(BrokerFault::InvalidRequest);
        }
        self.prepare_request = Some(prepare_request);
        Ok(self)
    }
}

impl O1ReceiptScope for AuthorizedCapabilityLifecycle {
    fn o1_receipt_scope(&self) -> Result<Vec<u8>, BrokerFault> {
        o1_receipt_scope_for_fields(&[
            self.controller_id.as_bytes(),
            self.credential.identity.node_id.0.as_bytes(),
            self.credential.identity.public_key_fingerprint.0.as_bytes(),
            self.credential.credential_id.as_bytes(),
            self.dispatch_id.as_bytes(),
        ])
    }
}

/// Handler composition for the O1 operations that can use existing Ozmad
/// trusted records. It mints launch authority in Ozmad and passes it through
/// `CapabilityWorkerControl` to `WorkloadBackend::prepare_launch`; the worker
/// authenticates separately on the capability worker channel.
pub struct CapabilityLifecycleHandler<'a, 'workloads, B> {
    control: &'a mut CapabilityWorkerControl,
    service: &'a mut MeshWorkloadService<'workloads>,
    backend: &'a mut B,
    launch_registry: &'a mut CapabilityLaunchRegistry,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Clone)]
struct ReconnectAuthorityInput {
    controller_id: String,
    credential: SignedMembershipCredential,
    trusted: TrustedMeshLeaseContext,
    time: LocalAdmissionTime,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct ReconnectOwnerState {
    control: CapabilityWorkerControl,
    service: MeshWorkloadService<'static>,
    authority: BTreeMap<String, ReconnectAuthorityInput>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) type ReconnectTimeSource =
    dyn Fn() -> std::io::Result<(std::time::SystemTime, u64)> + Send + Sync;

/// Owner that joins held native candidates to the current dispatch journal,
/// signed membership and ResourceLease journal. It is not installed by the
/// production runtime loop yet; without an explicit owner the worker listener
/// denies reconnect frames.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub struct CapabilityWorkerReconnectOwner {
    state: Mutex<ReconnectOwnerState>,
    backend: Arc<Mutex<crate::native_process::NativeProcessBackend>>,
    time_source: Arc<ReconnectTimeSource>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl CapabilityWorkerReconnectOwner {
    pub fn new(
        control: CapabilityWorkerControl,
        service: MeshWorkloadService<'static>,
        backend: Arc<Mutex<crate::native_process::NativeProcessBackend>>,
    ) -> Self {
        Self::new_with_time_source(
            control,
            service,
            backend,
            Arc::new(|| {
                let now_ms = crate::broker_runtime::RuntimeMonotonicClock::new().try_now_ms()?;
                Ok((std::time::SystemTime::now(), now_ms))
            }),
        )
    }

    pub(crate) fn new_with_time_source(
        control: CapabilityWorkerControl,
        service: MeshWorkloadService<'static>,
        backend: Arc<Mutex<crate::native_process::NativeProcessBackend>>,
        time_source: Arc<ReconnectTimeSource>,
    ) -> Self {
        Self {
            state: Mutex::new(ReconnectOwnerState {
                control,
                service,
                authority: BTreeMap::new(),
            }),
            backend,
            time_source,
        }
    }

    /// Install current authority from the serialized O1 policy owner. The
    /// worker never supplies controller identity, principal/session scope or
    /// provider lease context in its reconnect frame.
    pub fn set_current_authority(
        &self,
        authorized: &AuthorizedCapabilityLifecycle,
    ) -> Result<(), BrokerFault> {
        if authorized.operation != CapabilityControlOperation::Reconcile {
            return Err(BrokerFault::Denied);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| BrokerFault::BackendUnavailable)?;
        if state
            .control
            .dispatch_controller_id(&authorized.dispatch_id)
            .is_none_or(|controller_id| controller_id != authorized.controller_id)
        {
            return Err(BrokerFault::Denied);
        }
        if state
            .authority
            .get(&authorized.dispatch_id)
            .is_some_and(|previous| {
                validate_reconnect_admission_time(previous.time, authorized.time).is_err()
            })
        {
            return Err(BrokerFault::Denied);
        }
        state.authority.insert(
            authorized.dispatch_id.clone(),
            ReconnectAuthorityInput {
                controller_id: authorized.controller_id.clone(),
                credential: authorized.credential.clone(),
                trusted: authorized.trusted.clone(),
                time: authorized.time,
            },
        );
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl crate::capability_worker_channel::CapabilityWorkerReconnectAdoption
    for CapabilityWorkerReconnectOwner
{
    fn authenticate_and_adopt(
        &self,
        stream: &mut std::os::unix::net::UnixStream,
        reconnect_handle: &str,
        registry: &Arc<Mutex<CapabilityLaunchRegistry>>,
        policy: &mut dyn crate::capability_launch::CapabilityWorkerPeerPolicy,
        owner_timeout: std::time::Duration,
    ) -> std::io::Result<crate::capability_launch::CapabilityWorkerSession> {
        let owner_deadline = std::time::Instant::now()
            .checked_add(owner_timeout)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "timeout is too large")
            })?;
        let check_budget = || {
            if std::time::Instant::now() >= owner_deadline {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "reconnect owner timed out",
                ))
            } else {
                Ok(())
            }
        };
        if owner_timeout.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "timeout must be positive",
            ));
        }
        let peer = crate::broker::peer_credentials(stream.as_raw_fd())?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| std::io::Error::other("reconnect owner lock poisoned"))?;
        let (workload_id, adoption_binding, reconnect_digest) = self
            .backend
            .lock()
            .map_err(|_| std::io::Error::other("native backend lock poisoned"))?
            .recovery_candidate_for_peer(peer.pid)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "reconnect candidate unavailable",
                )
            })?;
        let entry = state
            .control
            .recovery_entries()
            .into_iter()
            .find(|entry| {
                entry.recovery_required
                    && entry.record.dispatch_id == adoption_binding.dispatch_id
                    && entry.record.ozma_workload_id == workload_id.as_str()
                    && entry.record.ozma_resource_fencing_epoch == adoption_binding.fencing_epoch
            })
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "dispatch recovery context unavailable",
                )
            })?;
        let mut authority = state
            .authority
            .get(&entry.record.dispatch_id)
            .cloned()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "current controller authority unavailable",
                )
            })?;
        if authority.controller_id != entry.record.controller_id
            || authority.trusted.workload_digest.is_empty()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "current controller authority denied",
            ));
        }
        let binding = crate::capability_launch::CapabilityLaunchBinding {
            dispatch_id: entry.record.dispatch_id.clone(),
            generation: adoption_binding.generation,
            workload_id: entry.record.ozma_workload_id.clone(),
            manifest_digest: entry.record.manifest_digest.clone(),
            sdk_leases: entry.record.sdk_leases.clone(),
            resource_lease_id: entry.record.ozma_resource_lease_id.clone(),
            resource_fencing_epoch: entry.record.ozma_resource_fencing_epoch,
        };
        let proof = crate::capability_worker_channel::authenticate_reconnect(
            stream,
            &binding,
            &reconnect_digest,
            reconnect_handle,
            policy,
        )?;
        check_budget()?;
        let mut backend = match self.backend.lock() {
            Ok(backend) => backend,
            Err(_) => return Err(std::io::Error::other("native backend lock poisoned")),
        };
        let refreshed_time =
            refresh_reconnect_admission_time(authority.time, self.time_source.as_ref())?;
        let current_authority = state
            .authority
            .get_mut(&entry.record.dispatch_id)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "current controller authority unavailable",
                )
            })?;
        if validate_reconnect_admission_time(current_authority.time, refreshed_time).is_err() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "reconnect adoption clock regressed",
            ));
        }
        current_authority.time = refreshed_time;
        authority.time = refreshed_time;
        check_budget()?;
        let session = registry
            .lock()
            .map_err(|_| std::io::Error::other("worker registry lock poisoned"))?
            .open_reconnected_session(binding, peer)
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "reconnect session unavailable",
                )
            })?;
        let mut lease_backend =
            crate::local_lease_coordinator::NativeProcessLeaseBackend::new(&mut backend);
        let authority_ref = VerifiedWorkloadAuthority {
            credential: &authority.credential,
            trusted: &authority.trusted,
            time: refreshed_time,
        };
        if let Err(error) = check_budget() {
            registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .close_session(&session);
            return Err(error);
        }
        let ReconnectOwnerState {
            control, service, ..
        } = &mut *state;
        if control
            .adopt_reconnected_worker(service, &mut lease_backend, &authority_ref, &proof)
            .is_err()
        {
            registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .close_session(&session);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "reconnect adoption denied",
            ));
        }
        if let Err(error) = check_budget() {
            registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .close_session(&session);
            return Err(error);
        }
        Ok(session)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn refresh_reconnect_admission_time(
    previous: LocalAdmissionTime,
    time_source: &ReconnectTimeSource,
) -> std::io::Result<LocalAdmissionTime> {
    let (now, now_ms) = time_source().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "reconnect adoption clock unavailable",
        )
    })?;
    let refreshed = LocalAdmissionTime {
        now,
        now_ms,
        max_observation_age_ms: previous.max_observation_age_ms,
    };
    validate_reconnect_admission_time(previous, refreshed)?;
    Ok(refreshed)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn validate_reconnect_admission_time(
    previous: LocalAdmissionTime,
    current: LocalAdmissionTime,
) -> std::io::Result<()> {
    if current.now_ms < previous.now_ms || current.now < previous.now {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "reconnect adoption clock regressed",
        ));
    }
    Ok(())
}

impl<'a, 'workloads, B: LocalLeaseBackend> CapabilityLifecycleHandler<'a, 'workloads, B> {
    pub fn new(
        control: &'a mut CapabilityWorkerControl,
        service: &'a mut MeshWorkloadService<'workloads>,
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
    for CapabilityLifecycleHandler<'_, '_, B>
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
        if authorized.operation != CapabilityControlOperation::Capabilities {
            match self.control.dispatch_controller_id(&authorized.dispatch_id) {
                Some(controller_id) if controller_id == authorized.controller_id => {}
                Some(_) => return Err(BrokerFault::Denied),
                None if authorized.operation == CapabilityControlOperation::Prepare => {}
                None => return Err(BrokerFault::NotFound),
            }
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

impl<B: LocalLeaseBackend> CapabilityLifecycleHandler<'_, '_, B> {
    fn capabilities(&self) -> Result<StrictJson, BrokerFault> {
        let serialized = serde_json::to_value(self.backend.capabilities())
            .map_err(|_| BrokerFault::BackendUnavailable)?;
        let enforcement = serialized
            .get("enforcement")
            .cloned()
            .ok_or(BrokerFault::BackendUnavailable)?;
        Ok(StrictJson(enforcement))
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
        if launch_secret.is_some() {
            let workload_id = WorkloadId::parse(observation.ozma_workload_id.clone())
                .map_err(|_| BrokerFault::BackendUnavailable)?;
            self.backend
                .bind_adoption_context(
                    &workload_id,
                    &authorized.dispatch_id,
                    authorized.generation,
                    observation.ozma_resource_fencing_epoch,
                )
                .map_err(|_| BrokerFault::BackendUnavailable)?;
        }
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

#[cfg(test)]
mod authorization_boundary_tests {
    use super::*;
    use crate::capability_dispatch::{QualifiedRef, SdkLeaseScopeKind, SdkServiceDispatchLease};
    use crate::capability_worker_control::CapabilityDispatchIntent;
    use crate::enrollment::{EnrollmentIdentity, NodeId, PublicKeyFingerprint};
    use crate::membership_credential::SignedMembershipCredential;
    use crate::mesh_local_admission::MeshWorkloadSubmit;
    use crate::placement_model::ResourceVector;
    use crate::workload::{BackendKind, WorkloadId, WorkloadOwnerId};
    use std::collections::BTreeSet;
    use std::time::{Duration, SystemTime};

    fn trusted() -> (
        SignedMembershipCredential,
        TrustedMeshLeaseContext,
        LocalAdmissionTime,
    ) {
        let identity = EnrollmentIdentity {
            node_id: NodeId("node-a".into()),
            public_key_fingerprint: PublicKeyFingerprint("fingerprint-a".into()),
        };
        let credential = SignedMembershipCredential {
            credential_id: "credential-a".into(),
            identity: identity.clone(),
            issued_at_unix: 1,
            expires_at_unix: 2,
            scopes: BTreeSet::from(["mesh.lease.start".into()]),
            signature: [0; 64],
        };
        let trusted = TrustedMeshLeaseContext {
            request_id: "request-a".into(),
            identity,
            owner: WorkloadOwnerId::parse("owner-a").unwrap(),
            workload_digest: "digest-a".into(),
            policy_digest: "policy-a".into(),
            claim: ResourceVector {
                cpu_millis: 1,
                memory_bytes: 1,
                process_count: 1,
            },
            permitted_operations: BTreeSet::from(["mesh.lease.start".into()]),
            ttl_ms: 1_000,
        };
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
        (
            credential,
            trusted,
            LocalAdmissionTime {
                now,
                now_ms: 1_000,
                max_observation_age_ms: 1_000,
            },
        )
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn reconnect_adoption_rejects_regressed_clock_samples() {
        let previous = LocalAdmissionTime {
            now: SystemTime::UNIX_EPOCH + Duration::from_secs(20),
            now_ms: 20_000,
            max_observation_age_ms: 500,
        };
        let current = LocalAdmissionTime {
            now: previous.now + Duration::from_secs(1),
            now_ms: previous.now_ms + 1_000,
            max_observation_age_ms: 500,
        };
        assert!(validate_reconnect_admission_time(previous, current).is_ok());

        let regressed_monotonic = LocalAdmissionTime {
            now: current.now,
            now_ms: previous.now_ms - 1,
            max_observation_age_ms: 500,
        };
        assert!(validate_reconnect_admission_time(previous, regressed_monotonic).is_err());

        let regressed_wall = LocalAdmissionTime {
            now: previous.now - Duration::from_secs(1),
            now_ms: current.now_ms,
            max_observation_age_ms: 500,
        };
        assert!(validate_reconnect_admission_time(previous, regressed_wall).is_err());
    }

    fn prepare_request(request_id: &str, dispatch_id: &str) -> CapabilityPrepareRequest {
        let qualified = |id: &str| QualifiedRef {
            mesh: "mesh-a".into(),
            id: id.into(),
        };
        CapabilityPrepareRequest {
            dispatch_request_id: request_id.into(),
            intent: CapabilityDispatchIntent {
                controller_id: "controller-test".into(),
                dispatch_id: dispatch_id.into(),
                manifest_digest: "manifest-a".into(),
                template_id: "template-a".into(),
                principal: qualified("principal-a"),
                instance: qualified("instance-a"),
                session: qualified("session-a"),
                sdk_leases: vec![SdkServiceDispatchLease {
                    resource_id: "pty".into(),
                    lease_id: "sdk-lease-a".into(),
                    use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                    epoch: Some(1),
                    scope_kind: SdkLeaseScopeKind::Session,
                    scope: crate::capability_dispatch::SdkLeaseScope::Qualified(qualified(
                        "session-a",
                    )),
                }],
            },
            workload: MeshWorkloadSubmit {
                selected_node_id: "node-a".into(),
                request_id: "workload-a".into(),
                expected_store_revision: 0,
                workload_id: WorkloadId::parse("workload-a").unwrap(),
                backend: BackendKind::NativeProcess,
                artifact_digest: "digest-a".into(),
            },
        }
    }

    #[test]
    fn verified_policy_rejects_invalid_operation_ids_and_start_generation() {
        let (credential, trusted, time) = trusted();
        assert_eq!(
            AuthorizedCapabilityLifecycle::from_verified_policy(
                VerifiedCapabilityLifecycleContext {
                    operation: CapabilityControlOperation::Start,
                    controller_id: "controller-test".into(),
                    dispatch_id: "dispatch-a".into(),
                    request_id: "request-a".into(),
                    generation: 0,
                    credential: credential.clone(),
                    trusted: trusted.clone(),
                    time,
                },
            )
            .err(),
            Some(BrokerFault::InvalidRequest)
        );
        assert_eq!(
            AuthorizedCapabilityLifecycle::from_verified_policy(
                VerifiedCapabilityLifecycleContext {
                    operation: CapabilityControlOperation::Start,
                    controller_id: "controller-test".into(),
                    dispatch_id: "".into(),
                    request_id: "request-a".into(),
                    generation: 1,
                    credential: credential.clone(),
                    trusted: trusted.clone(),
                    time,
                },
            )
            .err(),
            Some(BrokerFault::InvalidRequest)
        );
        let mut invalid_trusted = trusted.clone();
        invalid_trusted.request_id.clear();
        assert_eq!(
            AuthorizedCapabilityLifecycle::from_verified_policy(
                VerifiedCapabilityLifecycleContext {
                    operation: CapabilityControlOperation::Observe,
                    controller_id: "controller-test".into(),
                    dispatch_id: "dispatch-a".into(),
                    request_id: "request-a".into(),
                    generation: 0,
                    credential,
                    trusted: invalid_trusted,
                    time,
                },
            )
            .err(),
            Some(BrokerFault::InvalidRequest)
        );
    }

    #[test]
    fn prepare_request_must_bind_to_authorized_request_dispatch_and_operation() {
        let (credential, trusted, time) = trusted();
        let authorization = AuthorizedCapabilityLifecycle::from_verified_policy(
            VerifiedCapabilityLifecycleContext {
                operation: CapabilityControlOperation::Prepare,
                controller_id: "controller-test".into(),
                dispatch_id: "dispatch-a".into(),
                request_id: "request-a".into(),
                generation: 0,
                credential: credential.clone(),
                trusted: trusted.clone(),
                time,
            },
        )
        .unwrap();
        assert!(authorization
            .clone()
            .with_trusted_prepare_request(prepare_request("request-b", "dispatch-a"))
            .is_err());
        assert!(authorization
            .clone()
            .with_trusted_prepare_request(prepare_request("request-a", "dispatch-b"))
            .is_err());
        assert!(authorization
            .with_trusted_prepare_request(prepare_request("request-a", "dispatch-a"))
            .is_ok());

        let non_prepare = AuthorizedCapabilityLifecycle::from_verified_policy(
            VerifiedCapabilityLifecycleContext {
                operation: CapabilityControlOperation::Observe,
                controller_id: "controller-test".into(),
                dispatch_id: "dispatch-a".into(),
                request_id: "request-a".into(),
                generation: 0,
                credential,
                trusted,
                time,
            },
        )
        .unwrap();
        assert!(non_prepare
            .with_trusted_prepare_request(prepare_request("request-a", "dispatch-a"))
            .is_err());
    }
}
