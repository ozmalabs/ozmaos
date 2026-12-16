//! Typed local broker adapter for the mesh workload lifecycle.
//!
//! This adapter joins broker requests to the existing local mesh admission
//! saga. It deliberately accepts placement, owner, membership, claims and
//! resource requirements only from a policy over already-authorized broker
//! context. Request JSON carries the workload intent only. It is a local
//! composition seam; it does not provide a mesh transport or remote authority.

use crate::broker::{BrokerFault, BrokerRequest, Operation, RequestHandler};
use crate::enrollment::EnrollmentIdentity;
use crate::local_lease_coordinator::LocalLeaseBackend;
use crate::membership_credential::SignedMembershipCredential;
use crate::mesh_local_admission::{
    LocalAdmissionTime, MeshWorkloadError, MeshWorkloadService, MeshWorkloadStop,
    MeshWorkloadSubmit, TrustedMeshLeaseContext,
};
use crate::workload::{BackendKind, WorkloadId, WorkloadOwnerId};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshSubmitRequest {
    pub expected_store_revision: u64,
    pub workload_id: String,
    pub backend: BackendKind,
    pub artifact_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshGetRequest {
    pub workload_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshStopRequest {
    pub workload_id: String,
    pub expected_workload_revision: u64,
}

/// Authority and placement selected by a trusted local policy. The policy
/// must bind these fields to the broker's authenticated app/session context.
#[derive(Debug, Clone)]
pub struct AuthorizedMeshWorkload {
    pub identity: EnrollmentIdentity,
    pub owner: WorkloadOwnerId,
    pub credential: SignedMembershipCredential,
    pub trusted: TrustedMeshLeaseContext,
    pub selected_node_id: String,
    pub time: LocalAdmissionTime,
    /// The backend approved by local policy for this principal and artifact.
    pub backend: BackendKind,
}

/// Translate an already-authorized broker context into mesh operation
/// authority. Implementations must derive membership and owner data from that
/// context and local policy, never from request payload fields.
pub trait MeshWorkloadBrokerPolicy<C> {
    fn authorize_submit(
        &mut self,
        context: &C,
        request_id: &str,
        body: &MeshSubmitRequest,
    ) -> Result<AuthorizedMeshWorkload, BrokerFault>;

    fn authorize_get(
        &mut self,
        context: &C,
        workload_id: &WorkloadId,
    ) -> Result<WorkloadOwnerId, BrokerFault>;

    fn authorize_stop(
        &mut self,
        context: &C,
        request_id: &str,
        workload_id: &WorkloadId,
    ) -> Result<AuthorizedMeshWorkload, BrokerFault>;
}

pub struct MeshWorkloadBrokerService<'a, 'workloads, B, P> {
    service: &'a mut MeshWorkloadService<'workloads>,
    backend: &'a mut B,
    policy: P,
}

impl<'a, 'workloads, B, P> MeshWorkloadBrokerService<'a, 'workloads, B, P> {
    pub fn new(
        service: &'a mut MeshWorkloadService<'workloads>,
        backend: &'a mut B,
        policy: P,
    ) -> Self {
        Self {
            service,
            backend,
            policy,
        }
    }
}

#[derive(Serialize)]
struct SubmitReply {
    lease_id: String,
    disposition: crate::workload::MutationDisposition,
    desired_revision: Option<u64>,
    replayed: bool,
    running: bool,
}

#[derive(Serialize)]
struct StopReply {
    desired_revision: u64,
    disposition: &'static str,
    observed_stopped: bool,
}

impl<C, B, P> RequestHandler<C> for MeshWorkloadBrokerService<'_, '_, B, P>
where
    B: LocalLeaseBackend,
    P: MeshWorkloadBrokerPolicy<C>,
{
    fn handle(&mut self, context: &C, request: &BrokerRequest) -> Result<Value, BrokerFault> {
        match request.operation {
            Operation::MeshWorkloadSubmit => {
                let body: MeshSubmitRequest = parse_payload(request)?;
                let workload_id = WorkloadId::parse(body.workload_id.clone())
                    .map_err(|_| BrokerFault::InvalidRequest)?;
                let authority =
                    self.policy
                        .authorize_submit(context, &request.request_id, &body)?;
                validate_authority(&authority, &request.request_id, &body, &workload_id)?;
                let reply = self
                    .service
                    .submit(
                        self.backend,
                        &authority.credential,
                        &authority.trusted,
                        MeshWorkloadSubmit {
                            selected_node_id: authority.selected_node_id,
                            request_id: request.request_id.clone(),
                            expected_store_revision: body.expected_store_revision,
                            workload_id,
                            backend: body.backend,
                            artifact_digest: body.artifact_digest,
                        },
                        authority.time,
                    )
                    .map_err(map_mesh_error)?;
                serde_json::to_value(SubmitReply {
                    lease_id: reply.lease_id,
                    disposition: reply.disposition,
                    desired_revision: reply.desired_revision,
                    replayed: reply.replayed,
                    running: reply.running,
                })
                .map_err(|_| BrokerFault::Unavailable)
            }
            Operation::MeshWorkloadGet => {
                let body: MeshGetRequest = parse_payload(request)?;
                let id =
                    WorkloadId::parse(body.workload_id).map_err(|_| BrokerFault::InvalidRequest)?;
                let owner = self.policy.authorize_get(context, &id)?;
                let snapshot = self.service.workloads().snapshot();
                if snapshot.owner(&id) != Some(&owner) {
                    return Err(BrokerFault::NotFound);
                }
                let desired = snapshot.desired(&id).ok_or(BrokerFault::NotFound)?;
                let observed = snapshot.observed(&id).ok_or(BrokerFault::NotFound)?;
                Ok(json!({
                    "store_revision": snapshot.revision(),
                    "desired": desired,
                    "observed": observed,
                }))
            }
            Operation::MeshWorkloadStop => {
                let body: MeshStopRequest = parse_payload(request)?;
                let workload_id =
                    WorkloadId::parse(body.workload_id).map_err(|_| BrokerFault::InvalidRequest)?;
                let authority =
                    self.policy
                        .authorize_stop(context, &request.request_id, &workload_id)?;
                validate_stop_authority(&authority, &request.request_id)?;
                let reply = self
                    .service
                    .stop(
                        self.backend,
                        &authority.credential,
                        &authority.trusted,
                        MeshWorkloadStop {
                            workload_id,
                            request_id: request.request_id.clone(),
                            expected_workload_revision: body.expected_workload_revision,
                            time: authority.time,
                        },
                    )
                    .map_err(map_mesh_error)?;
                serde_json::to_value(StopReply {
                    desired_revision: reply.desired_revision,
                    disposition: match reply.disposition {
                        crate::local_lease_coordinator::StopDisposition::Released => "released",
                        crate::local_lease_coordinator::StopDisposition::PendingFenceOrDrain => {
                            "pending_fence_or_drain"
                        }
                    },
                    observed_stopped: reply.observed_stopped,
                })
                .map_err(|_| BrokerFault::Unavailable)
            }
            _ => Err(BrokerFault::Unsupported),
        }
    }
}

fn parse_payload<T: for<'de> Deserialize<'de>>(request: &BrokerRequest) -> Result<T, BrokerFault> {
    serde_json::from_value(request.payload.0.clone()).map_err(|_| BrokerFault::InvalidRequest)
}

fn validate_authority(
    authority: &AuthorizedMeshWorkload,
    request_id: &str,
    body: &MeshSubmitRequest,
    workload_id: &WorkloadId,
) -> Result<(), BrokerFault> {
    if authority.trusted.request_id != request_id
        || authority.trusted.identity != authority.identity
        || authority.trusted.workload_digest != body.artifact_digest
        || authority.backend != body.backend
        || authority.owner != authority.trusted.owner
        || body.artifact_digest.len() != 64
        || !body
            .artifact_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || workload_id.as_str().is_empty()
    {
        return Err(BrokerFault::Denied);
    }
    Ok(())
}

fn validate_stop_authority(
    authority: &AuthorizedMeshWorkload,
    request_id: &str,
) -> Result<(), BrokerFault> {
    if authority.trusted.request_id != request_id
        || authority.trusted.identity != authority.identity
        || authority.owner != authority.trusted.owner
    {
        return Err(BrokerFault::Denied);
    }
    Ok(())
}

fn map_mesh_error(error: MeshWorkloadError) -> BrokerFault {
    match error {
        MeshWorkloadError::RevisionConflict => BrokerFault::Conflict,
        MeshWorkloadError::UncertainBackend => BrokerFault::Uncertain,
        MeshWorkloadError::LeaseCleanupPending => BrokerFault::Uncertain,
        MeshWorkloadError::Admission(
            crate::mesh_local_admission::MeshLocalAdmissionError::ScopeDenied,
        )
        | MeshWorkloadError::Admission(
            crate::mesh_local_admission::MeshLocalAdmissionError::Membership(_),
        ) => BrokerFault::Denied,
        MeshWorkloadError::Workload(crate::workload::WorkloadError::AccessDenied)
        | MeshWorkloadError::Workload(crate::workload::WorkloadError::MissingWorkload) => {
            BrokerFault::NotFound
        }
        MeshWorkloadError::Workload(crate::workload::WorkloadError::RequestIdReuse)
        | MeshWorkloadError::Workload(crate::workload::WorkloadError::RevisionExhausted) => {
            BrokerFault::Conflict
        }
        MeshWorkloadError::Workload(crate::workload::WorkloadError::ReceiptCapacity)
        | MeshWorkloadError::Workload(crate::workload::WorkloadError::ResourceExhausted) => {
            BrokerFault::ResourceExhausted
        }
        MeshWorkloadError::Workload(crate::workload::WorkloadError::Invalid(_)) => {
            BrokerFault::InvalidRequest
        }
        MeshWorkloadError::Admission(_) | MeshWorkloadError::Workload(_) => {
            BrokerFault::Unavailable
        }
    }
}
