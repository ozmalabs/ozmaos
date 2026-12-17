//! Local composition of membership verification, durable lease admission, and
//! backend workload lifecycle.
//!
//! Owner and node identity come from trusted local context. Membership is
//! checked before durable reservation and rechecked before backend start. This
//! is local admission only; it does not establish mesh-wide authority.

use crate::enrollment::EnrollmentIdentity;
use crate::enrollment_revocation::{
    PinnedRevocationVerifier, SignedRevocationSnapshot, VerifiedRevocationSnapshot,
};
use crate::enrollment_revocation_anchor::{
    accept_revocation_with_anchor, anchor_current_revocation_head, AnchoredRevocationError,
    RevocationSequenceAnchor,
};
use crate::enrollment_revocation_journal::{RevocationJournal, RevocationJournalError};
use crate::local_lease_coordinator::{
    LocalLeaseBackend, LocalLeaseCoordinator, LocalLeaseCoordinatorError, StopDisposition,
};
use crate::membership_credential::{
    MembershipCredentialError, MembershipUseError, PinnedMembershipVerifier,
    SignedMembershipCredential,
};
use crate::placement_model::{rank_candidates, NodeCapacity, ResourceVector};
use crate::resource_graph_lease::{
    FenceAcknowledgement, FenceCommand, ResourceLease, ResourceLeaseRequest,
};
use crate::workload::{
    BackendKind, DesiredPhase, FailureCode, LocalWorkloadStore, MutationDisposition, ObservedPhase,
    WorkloadError, WorkloadId, WorkloadObserved, WorkloadOwnerId, WorkloadRequirements,
    WorkloadStopMutation, WorkloadSubmitMutation,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ops::{Deref, DerefMut};
use std::time::SystemTime;

const START_SCOPE: &str = "mesh.lease.start";
const STOP_SCOPE: &str = "mesh.lease.stop";

#[derive(Debug, Clone)]
pub struct TrustedMeshLeaseContext {
    /// Stable retry ID from trusted broker/admission context.
    pub request_id: String,
    /// Authenticated local node identity, not a request field.
    pub identity: EnrollmentIdentity,
    /// Owner established from the authenticated app/workload session.
    pub owner: WorkloadOwnerId,
    pub workload_digest: String,
    pub policy_digest: String,
    pub claim: ResourceVector,
    pub permitted_operations: BTreeSet<String>,
    pub ttl_ms: u64,
}

pub struct TrustedMeshLeaseStopContext<'a> {
    pub identity: &'a EnrollmentIdentity,
    pub owner: &'a WorkloadOwnerId,
    pub lease_id: &'a str,
    pub now: SystemTime,
    pub now_ms: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct LocalAdmissionTime {
    pub now: SystemTime,
    /// Monotonic sample paired with `now`; the resource graph persists this
    /// epoch for observation freshness and lease expiration comparisons.
    pub now_ms: u64,
    pub max_observation_age_ms: u64,
}

#[derive(Debug)]
pub enum MeshLocalAdmissionError {
    Membership(MembershipUseError),
    RevocationJournal(RevocationJournalError),
    AnchoredRevocation(AnchoredRevocationError),
    RevocationAnchorUnavailable,
    ResourceObservation(crate::resource_observation::ResourceObservationError),
    Coordinator(LocalLeaseCoordinatorError),
    ScopeDenied,
    InvalidTrustedContext,
    LeaseBindingMismatch,
    IdentityNotRevoked,
    InvalidPlacementRequest,
    NoFittingPlacementTarget,
    RemotePlacementTarget(String),
}

impl std::fmt::Display for MeshLocalAdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "local mesh admission rejected: {self:?}")
    }
}

impl std::error::Error for MeshLocalAdmissionError {}
impl From<MembershipUseError> for MeshLocalAdmissionError {
    fn from(value: MembershipUseError) -> Self {
        Self::Membership(value)
    }
}
impl From<RevocationJournalError> for MeshLocalAdmissionError {
    fn from(value: RevocationJournalError) -> Self {
        Self::RevocationJournal(value)
    }
}
impl From<LocalLeaseCoordinatorError> for MeshLocalAdmissionError {
    fn from(value: LocalLeaseCoordinatorError) -> Self {
        Self::Coordinator(value)
    }
}
impl From<crate::resource_observation::ResourceObservationError> for MeshLocalAdmissionError {
    fn from(value: crate::resource_observation::ResourceObservationError) -> Self {
        Self::ResourceObservation(value)
    }
}

/// Select the highest ranked target from fresh advertised observations. The
/// result is advisory; a selected target must still run its own local admission
/// check before any backend effect.
pub fn select_placement_target(
    nodes: &[NodeCapacity],
    claim: ResourceVector,
    now_ms: u64,
    max_observation_age_ms: u64,
) -> Result<String, MeshLocalAdmissionError> {
    let decision = rank_candidates(nodes, claim, now_ms, max_observation_age_ms)
        .map_err(|_| MeshLocalAdmissionError::InvalidPlacementRequest)?;
    decision
        .ranked
        .first()
        .map(|candidate| candidate.node_id.clone())
        .ok_or(MeshLocalAdmissionError::NoFittingPlacementTarget)
}

pub struct MeshLocalAdmission {
    membership: PinnedMembershipVerifier,
    revocations: RevocationJournal,
    coordinator: LocalLeaseCoordinator,
    anchor: Option<Box<dyn RevocationSequenceAnchor>>,
}

impl MeshLocalAdmission {
    fn verify_reserved(
        &mut self,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        lease_id: &str,
        now: SystemTime,
        now_ms: u64,
    ) -> Result<&ResourceLease, MeshLocalAdmissionError> {
        validate_trusted_context(trusted)?;
        self.verify_scope(credential, &trusted.identity, START_SCOPE, now)?;
        if !trusted.permitted_operations.contains("start") {
            return Err(MeshLocalAdmissionError::ScopeDenied);
        }
        let lease = self
            .coordinator
            .lease(lease_id)
            .ok_or(MeshLocalAdmissionError::LeaseBindingMismatch)?;
        self.validate_lease_binding(lease, trusted)?;
        if lease.request_id != trusted.request_id
            || lease.claim != trusted.claim
            || lease.permitted_operations != trusted.permitted_operations
        {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch);
        }
        if !self.coordinator.authorize(
            lease_id,
            &lease.node_id,
            lease.lease_epoch,
            lease.fencing_token,
            "start",
            now_ms,
        ) {
            return Err(MeshLocalAdmissionError::ScopeDenied);
        }
        Ok(lease)
    }
    pub fn new(
        membership: PinnedMembershipVerifier,
        revocations: RevocationJournal,
        coordinator: LocalLeaseCoordinator,
    ) -> Self {
        Self {
            membership,
            revocations,
            coordinator,
            anchor: None,
        }
    }

    /// Compose local admission with an explicitly injected revocation anchor.
    /// Callers without an anchor may still construct the model object, but all
    /// effects requiring current membership or revocation state fail closed.
    pub fn new_with_anchor<A: RevocationSequenceAnchor + 'static>(
        membership: PinnedMembershipVerifier,
        revocations: RevocationJournal,
        coordinator: LocalLeaseCoordinator,
        anchor: A,
    ) -> Self {
        Self {
            membership,
            revocations,
            coordinator,
            anchor: Some(Box::new(anchor)),
        }
    }

    fn anchor_current_head(&mut self) -> Result<(), MeshLocalAdmissionError> {
        let anchor = self
            .anchor
            .as_deref_mut()
            .ok_or(MeshLocalAdmissionError::RevocationAnchorUnavailable)?;
        anchor_current_revocation_head(&self.revocations, anchor)
            .map_err(MeshLocalAdmissionError::AnchoredRevocation)
    }

    /// Verify and commit a signed capacity observation through this
    /// admission service's lease coordinator. This keeps observation sequence
    /// and capacity data in the same durable resource graph used by placement;
    /// callers must still provide the node credential from a trusted source
    /// and a monotonic sample paired with the wall-clock verification time.
    pub fn ingest_resource_observation(
        &mut self,
        credential: &SignedMembershipCredential,
        observation: &crate::resource_observation::SignedResourceObservation,
        now: SystemTime,
        monotonic_now_ms: u64,
        max_age_ms: u64,
    ) -> Result<(), MeshLocalAdmissionError> {
        let verified = crate::resource_observation::verify_signed_observation(
            &self.membership,
            &self.revocations,
            credential,
            observation,
            now,
            monotonic_now_ms,
            max_age_ms,
        )?;
        self.anchor_current_head()?;
        self.coordinator
            .observe_node_sequence(verified.observation, verified.sequence)
            .map_err(Into::into)
    }

    /// Accept and durably persist a signed revocation snapshot for subsequent
    /// membership and lease checks. The journal enforces pinned-signer
    /// continuity and strictly increasing sequence numbers, including after
    /// process reopen. This is an explicit local control hook; it does not
    /// fetch or authenticate a remote revocation feed.
    pub fn accept_revocation_snapshot(
        &mut self,
        verifier: &PinnedRevocationVerifier,
        snapshot: &SignedRevocationSnapshot,
        now: SystemTime,
    ) -> Result<VerifiedRevocationSnapshot, MeshLocalAdmissionError> {
        let anchor = self
            .anchor
            .as_deref_mut()
            .ok_or(MeshLocalAdmissionError::RevocationAnchorUnavailable)?;
        accept_revocation_with_anchor(&mut self.revocations, verifier, anchor, snapshot, now)
            .map_err(MeshLocalAdmissionError::AnchoredRevocation)
    }

    /// Stop a previously admitted local lease after its exact node identity
    /// appears in the current, signed revocation snapshot. This emergency
    /// cleanup path does not use the revoked membership credential to authorize
    /// a new workload operation; it only permits fencing and draining the
    /// lease issued to that revoked node. A stale/missing snapshot fails closed.
    pub fn stop_revoked_lease<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        identity: &EnrollmentIdentity,
        lease_id: &str,
        now: SystemTime,
        now_ms: u64,
    ) -> Result<StopDisposition, MeshLocalAdmissionError> {
        self.validate_revoked_lease(identity, lease_id, now)?;
        self.coordinator
            .stop(backend, lease_id, now_ms)
            .map_err(Into::into)
    }

    fn validate_revoked_lease(
        &mut self,
        identity: &EnrollmentIdentity,
        lease_id: &str,
        now: SystemTime,
    ) -> Result<&ResourceLease, MeshLocalAdmissionError> {
        let snapshot = self.revocations.snapshot_at(now)?;
        if !snapshot.contains(identity) {
            return Err(MeshLocalAdmissionError::IdentityNotRevoked);
        }
        self.anchor_current_head()?;
        let lease = self
            .coordinator
            .lease(lease_id)
            .ok_or(MeshLocalAdmissionError::LeaseBindingMismatch)?;
        if lease.issuer != identity.node_id.0 || lease.node_id != identity.node_id.0 {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch);
        }
        Ok(lease)
    }

    fn validate_revoked_workload_lease(
        &mut self,
        identity: &EnrollmentIdentity,
        lease_id: &str,
        owner: &WorkloadOwnerId,
        workload_digest: &str,
        now: SystemTime,
    ) -> Result<(), MeshLocalAdmissionError> {
        let lease = self.validate_revoked_lease(identity, lease_id, now)?;
        if lease.owner != owner.as_str() || lease.workload_digest != workload_digest {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch);
        }
        Ok(())
    }

    /// Verify membership, persist a node-constrained lease, recheck membership,
    /// then start through the supplied local backend. Failure after reservation
    /// leaves that reservation held for explicit reconciliation.
    pub fn admit_and_start<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        now: SystemTime,
        now_ms: u64,
        max_observation_age_ms: u64,
    ) -> Result<ResourceLease, MeshLocalAdmissionError> {
        validate_trusted_context(trusted)?;
        self.verify_scope(credential, &trusted.identity, START_SCOPE, now)?;
        if !trusted.permitted_operations.contains("start") {
            return Err(MeshLocalAdmissionError::ScopeDenied);
        }
        let node_id = trusted.identity.node_id.0.as_str();
        let request = ResourceLeaseRequest {
            request_id: trusted.request_id.clone(),
            owner: trusted.owner.as_str().to_owned(),
            workload_digest: trusted.workload_digest.clone(),
            policy_digest: trusted.policy_digest.clone(),
            issuer: node_id.to_owned(),
            claim: trusted.claim,
            permitted_operations: trusted.permitted_operations.clone(),
            ttl_ms: trusted.ttl_ms,
        };
        let lease =
            self.coordinator
                .reserve_on_node(request, node_id, now_ms, max_observation_age_ms)?;
        if lease.owner != trusted.owner.as_str()
            || lease.issuer != node_id
            || lease.node_id != node_id
            || lease.workload_digest != trusted.workload_digest
            || lease.policy_digest != trusted.policy_digest
        {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch);
        }
        // This second verification is intentional: no backend effect may
        // follow a reservation unless credential freshness and revocation are
        // valid at the effect boundary too.
        self.verify_scope(credential, &trusted.identity, START_SCOPE, now)?;
        self.coordinator
            .start_reserved(backend, &lease.lease_id, now_ms)
            .map_err(Into::into)
    }

    /// Admit a ranked target only when it is this node. The node identity is
    /// taken from trusted context, and `admit_and_start` rechecks signed
    /// membership plus the durable local resource graph before backend start.
    /// Remote targets must receive their own admission call on that target;
    /// this method never forwards a remote choice to the local backend.
    pub fn admit_selected_local_target<B: LocalLeaseBackend>(
        &mut self,
        selected_node_id: &str,
        backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        time: LocalAdmissionTime,
    ) -> Result<ResourceLease, MeshLocalAdmissionError> {
        if selected_node_id != trusted.identity.node_id.0 {
            return Err(MeshLocalAdmissionError::RemotePlacementTarget(
                selected_node_id.to_owned(),
            ));
        }
        self.admit_and_start(
            backend,
            credential,
            trusted,
            time.now,
            time.now_ms,
            time.max_observation_age_ms,
        )
    }

    /// Persist and validate a selected local lease without starting the
    /// backend. Callers can first commit linked durable workload intent, then
    /// use `start_reserved` at the effect boundary.
    pub fn reserve_selected_local_target(
        &mut self,
        selected_node_id: &str,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        time: LocalAdmissionTime,
    ) -> Result<ResourceLease, MeshLocalAdmissionError> {
        validate_trusted_context(trusted)?;
        if selected_node_id != trusted.identity.node_id.0 {
            return Err(MeshLocalAdmissionError::RemotePlacementTarget(
                selected_node_id.to_owned(),
            ));
        }
        self.verify_scope(credential, &trusted.identity, START_SCOPE, time.now)?;
        if !trusted.permitted_operations.contains("start") {
            return Err(MeshLocalAdmissionError::ScopeDenied);
        }
        let node_id = trusted.identity.node_id.0.as_str();
        let request = ResourceLeaseRequest {
            request_id: trusted.request_id.clone(),
            owner: trusted.owner.as_str().to_owned(),
            workload_digest: trusted.workload_digest.clone(),
            policy_digest: trusted.policy_digest.clone(),
            issuer: node_id.to_owned(),
            claim: trusted.claim,
            permitted_operations: trusted.permitted_operations.clone(),
            ttl_ms: trusted.ttl_ms,
        };
        let lease = self.coordinator.reserve_on_node(
            request,
            node_id,
            time.now_ms,
            time.max_observation_age_ms,
        )?;
        self.validate_lease_binding(&lease, trusted)?;
        Ok(lease)
    }

    /// Start a previously reserved lease only after rechecking membership at
    /// the backend-effect boundary. The caller is responsible for persisting
    /// linked desired workload state before calling this method.
    pub fn start_reserved<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        lease_id: &str,
        now: SystemTime,
        now_ms: u64,
    ) -> Result<ResourceLease, MeshLocalAdmissionError> {
        validate_trusted_context(trusted)?;
        self.verify_scope(credential, &trusted.identity, START_SCOPE, now)?;
        if !trusted.permitted_operations.contains("start") {
            return Err(MeshLocalAdmissionError::ScopeDenied);
        }
        let lease = self
            .coordinator
            .lease(lease_id)
            .ok_or(MeshLocalAdmissionError::LeaseBindingMismatch)?;
        self.validate_lease_binding(lease, trusted)?;
        self.coordinator
            .start_reserved(backend, lease_id, now_ms)
            .map_err(Into::into)
    }

    fn validate_lease_binding(
        &self,
        lease: &ResourceLease,
        trusted: &TrustedMeshLeaseContext,
    ) -> Result<(), MeshLocalAdmissionError> {
        let node_id = trusted.identity.node_id.0.as_str();
        if lease.owner != trusted.owner.as_str()
            || lease.issuer != node_id
            || lease.node_id != node_id
            || lease.workload_digest != trusted.workload_digest
            || lease.policy_digest != trusted.policy_digest
        {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch);
        }
        Ok(())
    }

    /// Stop requires the same trusted local principal and a current stop
    /// scope. Uncertain backend termination leaves the durable lease held.
    #[allow(clippy::too_many_arguments)]
    pub fn stop<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseStopContext<'_>,
    ) -> Result<StopDisposition, MeshLocalAdmissionError> {
        let command = self.begin_stop_fence(credential, trusted)?;
        let Some(acknowledgement) =
            self.perform_stop_fence(backend, credential, trusted, &command)?
        else {
            return Ok(StopDisposition::PendingFenceOrDrain);
        };
        if self.confirm_fence(&command, &acknowledgement)? {
            Ok(StopDisposition::Released)
        } else {
            Ok(StopDisposition::PendingFenceOrDrain)
        }
    }

    /// Persist the exact lease fencing command without performing the backend
    /// effect. An O1 coordinator can record the same required epoch in its
    /// dispatch journal before calling `perform_stop_fence`.
    pub fn begin_stop_fence(
        &mut self,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseStopContext<'_>,
    ) -> Result<FenceCommand, MeshLocalAdmissionError> {
        self.authorize_stop_lease(credential, trusted)?;
        let (_, command) = self
            .coordinator
            .begin_fence(trusted.lease_id, trusted.now_ms)?;
        Ok(command)
    }

    /// Recheck membership and lease binding at the effect boundary, then ask
    /// the backend to fence and drain the exact persisted command. A missing
    /// acknowledgement leaves the resource lease held.
    pub fn perform_stop_fence<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseStopContext<'_>,
        command: &FenceCommand,
    ) -> Result<Option<FenceAcknowledgement>, MeshLocalAdmissionError> {
        self.authorize_stop_lease(credential, trusted)?;
        if command.lease_id != trusted.lease_id {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch);
        }
        self.coordinator
            .fence_and_drain(backend, command)
            .map_err(Into::into)
    }

    /// Confirm a previously persisted dispatch fence acknowledgement and
    /// release the resource reservation only when it matches the exact lease
    /// command and reports all effects drained.
    pub fn confirm_fence(
        &mut self,
        command: &FenceCommand,
        acknowledgement: &FenceAcknowledgement,
    ) -> Result<bool, MeshLocalAdmissionError> {
        self.coordinator
            .confirm_fence(command, acknowledgement)
            .map_err(Into::into)
    }

    fn authorize_stop_lease(
        &mut self,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseStopContext<'_>,
    ) -> Result<ResourceLease, MeshLocalAdmissionError> {
        self.verify_scope(credential, trusted.identity, STOP_SCOPE, trusted.now)?;
        let lease = self
            .coordinator
            .lease(trusted.lease_id)
            .ok_or(MeshLocalAdmissionError::LeaseBindingMismatch)?;
        if lease.owner != trusted.owner.as_str()
            || lease.issuer != trusted.identity.node_id.0
            || lease.node_id != trusted.identity.node_id.0
        {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch);
        }
        if !lease.permitted_operations.contains("stop") {
            return Err(MeshLocalAdmissionError::ScopeDenied);
        }
        Ok(lease.clone())
    }

    pub fn begin_revoked_lease_fence(
        &mut self,
        identity: &EnrollmentIdentity,
        lease_id: &str,
        now: SystemTime,
        now_ms: u64,
    ) -> Result<FenceCommand, MeshLocalAdmissionError> {
        self.validate_revoked_lease(identity, lease_id, now)?;
        let (_, command) = self.coordinator.begin_fence(lease_id, now_ms)?;
        Ok(command)
    }

    pub fn perform_revoked_lease_fence<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        identity: &EnrollmentIdentity,
        lease_id: &str,
        now: SystemTime,
        command: &FenceCommand,
    ) -> Result<Option<FenceAcknowledgement>, MeshLocalAdmissionError> {
        self.validate_revoked_lease(identity, lease_id, now)?;
        if command.lease_id != lease_id {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch);
        }
        self.coordinator
            .fence_and_drain(backend, command)
            .map_err(Into::into)
    }

    pub fn held_capacity(&self, node_id: &str) -> Option<ResourceVector> {
        self.coordinator.held_capacity(node_id)
    }

    fn verify_scope(
        &mut self,
        credential: &SignedMembershipCredential,
        identity: &EnrollmentIdentity,
        scope: &str,
        now: SystemTime,
    ) -> Result<(), MeshLocalAdmissionError> {
        let verified =
            self.membership
                .verify_for_use(credential, identity, &self.revocations, now)?;
        if !verified.scopes().contains(scope) {
            return Err(MeshLocalAdmissionError::ScopeDenied);
        }
        self.anchor_current_head()
    }
}

fn validate_trusted_context(
    trusted: &TrustedMeshLeaseContext,
) -> Result<(), MeshLocalAdmissionError> {
    if trusted.request_id.is_empty()
        || trusted.request_id.len() > 128
        || !trusted
            .request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        || trusted.workload_digest.len() != 64
        || !trusted
            .workload_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || trusted.policy_digest.len() != 64
        || !trusted
            .policy_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || trusted.claim.cpu_millis == 0
        || trusted.claim.memory_bytes == 0
        || trusted.claim.process_count == 0
        || trusted.permitted_operations.is_empty()
        || trusted.permitted_operations.len() > 32
        || trusted.ttl_ms == 0
        || trusted.ttl_ms > 300_000
    {
        return Err(MeshLocalAdmissionError::InvalidTrustedContext);
    }
    Ok(())
}

fn validate_mesh_workload_intent(
    trusted: &TrustedMeshLeaseContext,
    request: &MeshWorkloadSubmit,
) -> Result<(), MeshWorkloadError> {
    validate_trusted_context(trusted)?;
    if trusted.owner.as_str().is_empty()
        || trusted.workload_digest != request.artifact_digest
        || !request
            .artifact_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(MeshLocalAdmissionError::InvalidTrustedContext.into());
    }
    Ok(())
}

#[derive(Debug)]
pub enum MeshWorkloadError {
    Admission(MeshLocalAdmissionError),
    Workload(WorkloadError),
    RevisionConflict,
    UncertainBackend,
    LeaseCleanupPending,
}

impl std::fmt::Display for MeshWorkloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mesh workload operation failed: {self:?}")
    }
}

impl std::error::Error for MeshWorkloadError {}

impl From<MeshLocalAdmissionError> for MeshWorkloadError {
    fn from(value: MeshLocalAdmissionError) -> Self {
        Self::Admission(value)
    }
}

impl From<WorkloadError> for MeshWorkloadError {
    fn from(value: WorkloadError) -> Self {
        Self::Workload(value)
    }
}

#[derive(Debug, Clone)]
pub struct MeshWorkloadSubmit {
    pub selected_node_id: String,
    pub request_id: String,
    pub expected_store_revision: u64,
    pub workload_id: WorkloadId,
    pub backend: BackendKind,
    pub artifact_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshWorkloadSubmitReply {
    pub lease_id: String,
    pub disposition: MutationDisposition,
    pub desired_revision: Option<u64>,
    pub replayed: bool,
    pub running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshWorkloadPrepareReply {
    pub lease_id: String,
    pub node_id: String,
    pub fencing_token: u64,
    pub disposition: MutationDisposition,
    pub desired_revision: Option<u64>,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshWorkloadStartReply {
    pub lease_id: String,
    pub node_id: String,
    pub fencing_token: u64,
    pub desired_revision: u64,
    pub running: bool,
}

#[derive(Debug, Clone)]
pub struct MeshWorkloadStop {
    pub workload_id: WorkloadId,
    pub request_id: String,
    pub expected_workload_revision: u64,
    pub time: LocalAdmissionTime,
}

/// Local control-plane cleanup request for a lease whose exact node identity
/// appears in the current signed revocation snapshot. This is not an app or
/// broker operation and must be created from trusted revocation handling.
#[derive(Debug, Clone)]
pub struct MeshRevokedWorkloadStop {
    pub identity: EnrollmentIdentity,
    pub workload_id: WorkloadId,
    pub request_id: String,
    pub expected_workload_revision: u64,
    pub now: SystemTime,
    pub now_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshWorkloadStopReply {
    pub desired_revision: u64,
    pub disposition: StopDisposition,
    pub observed_stopped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshWorkloadStopIntent {
    pub workload_id: WorkloadId,
    pub lease_id: String,
    pub desired_revision: u64,
    pub owner: WorkloadOwnerId,
}

#[derive(Serialize)]
struct MeshSubmitDigest<'a> {
    owner: &'a str,
    request_id: &'a str,
    expected_store_revision: u64,
    workload_id: &'a str,
    backend: BackendKind,
    artifact_digest: &'a str,
    lease_id: &'a str,
}

/// Local cross-journal saga for mesh placement and workload desired state.
/// It reserves capacity before committing the desired record, then writes a
/// durable uncertainty marker before calling the backend. Backend start
/// errors therefore retain the lease and cannot trigger a blind relaunch.
enum MeshWorkloadStore<'a> {
    Owned(LocalWorkloadStore),
    Borrowed(&'a mut LocalWorkloadStore),
}

impl Deref for MeshWorkloadStore<'_> {
    type Target = LocalWorkloadStore;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(store) => store,
            Self::Borrowed(store) => store,
        }
    }
}

impl DerefMut for MeshWorkloadStore<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Owned(store) => store,
            Self::Borrowed(store) => store,
        }
    }
}

/// Local mesh admission service. Development fixtures can give the service
/// ownership of a dedicated store; production composition can instead borrow
/// the runtime's one workload store for the duration of a lifecycle operation.
pub struct MeshWorkloadService<'a> {
    admission: MeshLocalAdmission,
    workloads: MeshWorkloadStore<'a>,
}

/// Unforgeable-in-crate result of revalidating a persisted resource lease
/// against current membership, revocation, workload and dispatch bindings.
#[derive(Clone)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(dead_code)] // Consumed by the authenticated O1 reconnect owner.
pub struct ResourceLeaseReadmissionProof {
    pub(crate) binding: crate::capability_launch::CapabilityLaunchBinding,
    pub(crate) lease: ResourceLease,
    pub(crate) readmitted_at_ms: u64,
}

impl MeshWorkloadService<'_> {
    pub fn new(admission: MeshLocalAdmission, workloads: LocalWorkloadStore) -> Self {
        Self {
            admission,
            workloads: MeshWorkloadStore::Owned(workloads),
        }
    }

    /// Compose mesh lifecycle logic over an existing runtime-owned workload
    /// store. The borrow makes a second mutable store owner impossible while
    /// this service is in use.
    pub fn borrowing<'a>(
        admission: MeshLocalAdmission,
        workloads: &'a mut LocalWorkloadStore,
    ) -> MeshWorkloadService<'a> {
        MeshWorkloadService {
            admission,
            workloads: MeshWorkloadStore::Borrowed(workloads),
        }
    }

    pub fn workloads(&self) -> &LocalWorkloadStore {
        &self.workloads
    }

    /// Revalidate the exact existing resource lease before a recovered worker
    /// can become an active native backend owner. The current lease authority
    /// must still be present and active; this method never renews or replaces
    /// an expired/fenced lease.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[allow(dead_code)] // Used by the authenticated O1 reconnect owner.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn readmit_existing_worker(
        &mut self,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        binding: crate::capability_launch::CapabilityLaunchBinding,
        workload_id: &WorkloadId,
        artifact_digest: &str,
        fencing_epoch: u64,
        time: LocalAdmissionTime,
    ) -> Result<ResourceLeaseReadmissionProof, MeshWorkloadError> {
        binding
            .validate()
            .map_err(|_| MeshLocalAdmissionError::LeaseBindingMismatch)?;
        if binding.workload_id != workload_id.as_str()
            || binding.resource_fencing_epoch != fencing_epoch
            || binding.resource_lease_id.is_empty()
            || trusted.workload_digest != artifact_digest
        {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch.into());
        }
        self.admission.anchor_current_head()?;
        let lease = self
            .admission
            .verify_reserved(
                credential,
                trusted,
                &binding.resource_lease_id,
                time.now,
                time.now_ms,
            )?
            .clone();
        if lease.fencing_token != fencing_epoch
            || lease.workload_digest != artifact_digest
            || !self.admission.coordinator.authorize(
                &lease.lease_id,
                &lease.node_id,
                lease.lease_epoch,
                fencing_epoch,
                "start",
                time.now_ms,
            )
        {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch.into());
        }
        Ok(ResourceLeaseReadmissionProof {
            binding,
            lease,
            readmitted_at_ms: time.now_ms,
        })
    }

    /// QEMU-smoke fixture hook for accepting an explicitly signed synthetic
    /// revocation snapshot into this service's already-open journal.
    #[cfg(feature = "qemu-smoke")]
    pub fn accept_fixture_revocation_snapshot(
        &mut self,
        verifier: &PinnedRevocationVerifier,
        snapshot: &SignedRevocationSnapshot,
        now: SystemTime,
    ) -> Result<VerifiedRevocationSnapshot, MeshLocalAdmissionError> {
        self.admission
            .accept_revocation_snapshot(verifier, snapshot, now)
    }

    pub fn held_capacity(&self, node_id: &str) -> Option<ResourceVector> {
        self.admission.held_capacity(node_id)
    }

    /// Publish a signed local resource observation into the same durable graph
    /// that its subsequent Submit operations consult for capacity admission.
    pub fn ingest_resource_observation(
        &mut self,
        credential: &SignedMembershipCredential,
        observation: &crate::resource_observation::SignedResourceObservation,
        now: SystemTime,
        monotonic_now_ms: u64,
        max_age_ms: u64,
    ) -> Result<(), MeshWorkloadError> {
        self.admission.ingest_resource_observation(
            credential,
            observation,
            now,
            monotonic_now_ms,
            max_age_ms,
        )?;
        Ok(())
    }

    pub fn prepare<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        request: MeshWorkloadSubmit,
        time: LocalAdmissionTime,
    ) -> Result<MeshWorkloadPrepareReply, MeshWorkloadError> {
        validate_mesh_workload_intent(trusted, &request)?;
        let lease = self.admission.reserve_selected_local_target(
            &request.selected_node_id,
            credential,
            trusted,
            time,
        )?;
        let prepared = match self.commit_reserved_lease(trusted, request, &lease) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.release_unlinked(
                    backend,
                    credential,
                    trusted,
                    &lease.lease_id,
                    time.now,
                    time.now_ms,
                )?;
                return Err(error);
            }
        };
        if prepared.disposition == MutationDisposition::Conflict {
            self.release_unlinked(
                backend,
                credential,
                trusted,
                &lease.lease_id,
                time.now,
                time.now_ms,
            )?;
        }
        Ok(prepared)
    }

    /// Link desired workload state to an existing authorized ResourceLease.
    /// The lease is reloaded from the coordinator and revalidated against the
    /// trusted caller, workload digest, target node, operation grant, and
    /// current time before the desired-state mutation. This API does not
    /// release the reservation on conflict or failure: O1 callers may already
    /// have durably recorded the dispatch mapping and must reconcile the saga.
    pub fn prepare_with_reserved_lease<B: LocalLeaseBackend>(
        &mut self,
        _backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        lease_id: &str,
        request: MeshWorkloadSubmit,
        time: LocalAdmissionTime,
    ) -> Result<MeshWorkloadPrepareReply, MeshWorkloadError> {
        validate_mesh_workload_intent(trusted, &request)?;
        let lease = self
            .admission
            .verify_reserved(credential, trusted, lease_id, time.now, time.now_ms)?
            .clone();
        if request.selected_node_id != lease.node_id
            || request.artifact_digest != lease.workload_digest
        {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch.into());
        }
        self.commit_reserved_lease(trusted, request, &lease)
    }

    fn commit_reserved_lease(
        &mut self,
        trusted: &TrustedMeshLeaseContext,
        request: MeshWorkloadSubmit,
        lease: &ResourceLease,
    ) -> Result<MeshWorkloadPrepareReply, MeshWorkloadError> {
        let intent = MeshSubmitDigest {
            owner: trusted.owner.as_str(),
            request_id: &request.request_id,
            expected_store_revision: request.expected_store_revision,
            workload_id: request.workload_id.as_str(),
            backend: request.backend,
            artifact_digest: &request.artifact_digest,
            lease_id: &lease.lease_id,
        };
        let canonical = serde_json::to_vec(&intent)
            .map_err(|_| WorkloadError::Invalid("mesh workload intent encoding"))?;
        let request_digest = hex(&Sha256::digest(&canonical));
        let mutation = WorkloadSubmitMutation {
            owner: trusted.owner.clone(),
            request_id: request.request_id,
            request_digest,
            expected_store_revision: request.expected_store_revision,
            id: request.workload_id.clone(),
            backend: request.backend,
            phase: DesiredPhase::Running,
            artifact_digest: request.artifact_digest,
            requirements: WorkloadRequirements::default(),
            admission_reservation_id: Some(lease.lease_id.clone()),
        };
        let reply = self.workloads.submit_idempotent(mutation)?;
        if reply.result.disposition == MutationDisposition::Conflict {
            return Ok(MeshWorkloadPrepareReply {
                lease_id: lease.lease_id.clone(),
                node_id: lease.node_id.clone(),
                fencing_token: lease.fencing_token,
                disposition: MutationDisposition::Conflict,
                desired_revision: reply.result.workload_revision,
                replayed: reply.replayed,
            });
        }
        let desired = self
            .workloads
            .snapshot()
            .desired(&request.workload_id)
            .cloned()
            .ok_or(WorkloadError::MissingWorkload)?;
        if desired.phase != DesiredPhase::Running
            || desired.admission_reservation_id.as_deref() != Some(lease.lease_id.as_str())
            || self.workloads.snapshot().owner(&request.workload_id) != Some(&trusted.owner)
        {
            return Err(WorkloadError::AdmissionReservationRequired.into());
        }

        Ok(MeshWorkloadPrepareReply {
            lease_id: lease.lease_id.clone(),
            node_id: lease.node_id.clone(),
            fencing_token: lease.fencing_token,
            disposition: reply.result.disposition,
            desired_revision: reply.result.workload_revision,
            replayed: reply.replayed,
        })
    }

    pub fn submit<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        request: MeshWorkloadSubmit,
        time: LocalAdmissionTime,
    ) -> Result<MeshWorkloadSubmitReply, MeshWorkloadError> {
        let workload_id = request.workload_id.clone();
        let prepared = self.prepare(backend, credential, trusted, request, time)?;
        if prepared.disposition == MutationDisposition::Conflict {
            return Ok(MeshWorkloadSubmitReply {
                lease_id: prepared.lease_id,
                disposition: prepared.disposition,
                desired_revision: prepared.desired_revision,
                replayed: prepared.replayed,
                running: false,
            });
        }
        let revision = prepared
            .desired_revision
            .ok_or(WorkloadError::MissingWorkload)?;
        let started =
            self.start_prepared(backend, credential, trusted, &workload_id, revision, time)?;
        Ok(MeshWorkloadSubmitReply {
            lease_id: started.lease_id,
            disposition: prepared.disposition,
            desired_revision: Some(started.desired_revision),
            replayed: prepared.replayed,
            running: started.running,
        })
    }

    pub fn start_prepared<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        workload_id: &WorkloadId,
        expected_revision: u64,
        time: LocalAdmissionTime,
    ) -> Result<MeshWorkloadStartReply, MeshWorkloadError> {
        let snapshot = self.workloads.snapshot();
        if snapshot.owner(workload_id) != Some(&trusted.owner) {
            return Err(WorkloadError::AccessDenied.into());
        }
        let desired = snapshot
            .desired(workload_id)
            .cloned()
            .ok_or(WorkloadError::MissingWorkload)?;
        if desired.phase != DesiredPhase::Running || desired.revision != expected_revision {
            return Err(MeshWorkloadError::RevisionConflict);
        }
        let lease_id = desired
            .admission_reservation_id
            .clone()
            .ok_or(WorkloadError::AdmissionReservationRequired)?;
        if snapshot
            .observed(workload_id)
            .is_some_and(|v| v.phase == ObservedPhase::Lost || v.phase == ObservedPhase::Failed)
        {
            return Err(MeshWorkloadError::UncertainBackend);
        }
        if snapshot.observed(workload_id).is_some_and(|v| {
            v.phase == ObservedPhase::Running && v.applied_revision == Some(desired.revision)
        }) {
            let lease = self
                .admission
                .verify_reserved(credential, trusted, &lease_id, time.now, time.now_ms)?
                .clone();
            return Ok(MeshWorkloadStartReply {
                lease_id,
                node_id: lease.node_id.clone(),
                fencing_token: lease.fencing_token,
                desired_revision: desired.revision,
                running: true,
            });
        }
        self.workloads.set_observed(
            workload_id,
            WorkloadObserved {
                phase: ObservedPhase::Lost,
                applied_revision: Some(desired.revision),
                failure: Some(FailureCode::Unknown),
            },
        )?;
        let lease = self
            .admission
            .start_reserved(
                backend,
                credential,
                trusted,
                &lease_id,
                time.now,
                time.now_ms,
            )
            .map_err(|_| MeshWorkloadError::UncertainBackend)?;
        self.workloads.set_observed(
            workload_id,
            WorkloadObserved {
                phase: ObservedPhase::Running,
                applied_revision: Some(desired.revision),
                failure: None,
            },
        )?;
        Ok(MeshWorkloadStartReply {
            lease_id,
            node_id: lease.node_id,
            fencing_token: lease.fencing_token,
            desired_revision: desired.revision,
            running: true,
        })
    }

    pub fn stop<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        request: MeshWorkloadStop,
    ) -> Result<MeshWorkloadStopReply, MeshWorkloadError> {
        let time = request.time;
        let intent = self.prepare_stop_intent(credential, trusted, request)?;
        if self
            .workloads
            .snapshot()
            .observed(&intent.workload_id)
            .is_some_and(|observed| {
                observed.phase == ObservedPhase::Stopped
                    && observed.applied_revision == Some(intent.desired_revision)
            })
        {
            return Ok(MeshWorkloadStopReply {
                desired_revision: intent.desired_revision,
                disposition: StopDisposition::Released,
                observed_stopped: true,
            });
        }
        let command = self.begin_stop_fence(credential, trusted, &intent, time)?;
        let acknowledgement =
            match self.perform_stop_fence(backend, credential, trusted, &intent, &command, time) {
                Ok(acknowledgement) => acknowledgement,
                Err(error) => {
                    self.mark_stop_uncertain(&intent.workload_id, intent.desired_revision)?;
                    return Err(error);
                }
            };
        self.confirm_stop_fence(&intent, &command, acknowledgement)
    }

    /// Commit durable stopped desired state after rechecking the trusted
    /// membership scope, but do not begin fencing. O1 callers persist their
    /// dispatch stop intent before invoking this method.
    /// Check authorization, ownership, lease binding and CAS revision without
    /// mutating desired state. O1 uses this before recording its own intent.
    pub fn preflight_stop_intent(
        &mut self,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        workload_id: &WorkloadId,
        expected_workload_revision: u64,
        time: LocalAdmissionTime,
    ) -> Result<(), MeshWorkloadError> {
        let snapshot = self.workloads.snapshot();
        if snapshot.owner(workload_id) != Some(&trusted.owner) {
            return Err(WorkloadError::AccessDenied.into());
        }
        let desired = snapshot
            .desired(workload_id)
            .ok_or(WorkloadError::MissingWorkload)?;
        let lease_id = desired
            .admission_reservation_id
            .as_deref()
            .ok_or(WorkloadError::AdmissionReservationRequired)?;
        if desired.revision != expected_workload_revision {
            return Err(MeshWorkloadError::RevisionConflict);
        }
        let context = TrustedMeshLeaseStopContext {
            identity: &trusted.identity,
            owner: &trusted.owner,
            lease_id,
            now: time.now,
            now_ms: time.now_ms,
        };
        self.admission.authorize_stop_lease(credential, &context)?;
        Ok(())
    }

    pub fn prepare_stop_intent(
        &mut self,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        request: MeshWorkloadStop,
    ) -> Result<MeshWorkloadStopIntent, MeshWorkloadError> {
        let MeshWorkloadStop {
            workload_id,
            request_id,
            expected_workload_revision,
            time,
        } = request;
        let snapshot = self.workloads.snapshot();
        if snapshot.owner(&workload_id) != Some(&trusted.owner) {
            return Err(WorkloadError::AccessDenied.into());
        }
        let desired = snapshot
            .desired(&workload_id)
            .cloned()
            .ok_or(WorkloadError::MissingWorkload)?;
        let reservation_id = desired
            .admission_reservation_id
            .clone()
            .ok_or(WorkloadError::AdmissionReservationRequired)?;
        let stop_context = TrustedMeshLeaseStopContext {
            identity: &trusted.identity,
            owner: &trusted.owner,
            lease_id: &reservation_id,
            now: time.now,
            now_ms: time.now_ms,
        };
        self.admission
            .authorize_stop_lease(credential, &stop_context)?;
        let canonical = serde_json::to_vec(&(
            trusted.owner.as_str(),
            request_id.as_str(),
            workload_id.as_str(),
            expected_workload_revision,
        ))
        .map_err(|_| WorkloadError::Invalid("mesh workload stop encoding"))?;
        let request_digest = hex(&Sha256::digest(canonical));
        let mutation = self.workloads.stop_idempotent(WorkloadStopMutation {
            owner: trusted.owner.clone(),
            request_id,
            request_digest,
            id: workload_id.clone(),
            expected_workload_revision,
        })?;
        if mutation.result.disposition == MutationDisposition::Conflict {
            return Err(MeshWorkloadError::RevisionConflict);
        }
        let stopped = self
            .workloads
            .snapshot()
            .desired(&workload_id)
            .cloned()
            .ok_or(WorkloadError::MissingWorkload)?;
        if stopped.phase != DesiredPhase::Stopped {
            return Err(WorkloadError::NotConverged.into());
        }
        Ok(MeshWorkloadStopIntent {
            workload_id,
            lease_id: reservation_id,
            desired_revision: stopped.revision,
            owner: trusted.owner.clone(),
        })
    }

    pub fn begin_stop_fence(
        &mut self,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        intent: &MeshWorkloadStopIntent,
        time: LocalAdmissionTime,
    ) -> Result<FenceCommand, MeshWorkloadError> {
        self.validate_stop_intent(intent, trusted)?;
        let context = TrustedMeshLeaseStopContext {
            identity: &trusted.identity,
            owner: &trusted.owner,
            lease_id: &intent.lease_id,
            now: time.now,
            now_ms: time.now_ms,
        };
        self.admission
            .begin_stop_fence(credential, &context)
            .map_err(Into::into)
    }

    pub fn perform_stop_fence<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        intent: &MeshWorkloadStopIntent,
        command: &FenceCommand,
        time: LocalAdmissionTime,
    ) -> Result<Option<FenceAcknowledgement>, MeshWorkloadError> {
        self.validate_stop_intent(intent, trusted)?;
        let context = TrustedMeshLeaseStopContext {
            identity: &trusted.identity,
            owner: &trusted.owner,
            lease_id: &intent.lease_id,
            now: time.now,
            now_ms: time.now_ms,
        };
        self.admission
            .perform_stop_fence(backend, credential, &context, command)
            .map_err(Into::into)
    }

    /// Confirm only after an O1 caller has persisted the matching acknowledgement.
    /// `None` or a rejected acknowledgement keeps the workload reservation held.
    pub fn confirm_stop_fence(
        &mut self,
        intent: &MeshWorkloadStopIntent,
        command: &FenceCommand,
        acknowledgement: Option<FenceAcknowledgement>,
    ) -> Result<MeshWorkloadStopReply, MeshWorkloadError> {
        if command.lease_id != intent.lease_id {
            return Err(MeshLocalAdmissionError::LeaseBindingMismatch.into());
        }
        let released = if let Some(acknowledgement) = acknowledgement.as_ref() {
            self.admission.confirm_fence(command, acknowledgement)?
        } else {
            false
        };
        if released {
            self.workloads.set_observed(
                &intent.workload_id,
                WorkloadObserved {
                    phase: ObservedPhase::Stopped,
                    applied_revision: Some(intent.desired_revision),
                    failure: None,
                },
            )?;
        } else {
            self.mark_stop_uncertain(&intent.workload_id, intent.desired_revision)?;
        }
        Ok(MeshWorkloadStopReply {
            desired_revision: intent.desired_revision,
            disposition: if released {
                StopDisposition::Released
            } else {
                StopDisposition::PendingFenceOrDrain
            },
            observed_stopped: released,
        })
    }

    fn validate_stop_intent(
        &self,
        intent: &MeshWorkloadStopIntent,
        trusted: &TrustedMeshLeaseContext,
    ) -> Result<(), MeshWorkloadError> {
        let snapshot = self.workloads.snapshot();
        let desired = snapshot
            .desired(&intent.workload_id)
            .ok_or(WorkloadError::MissingWorkload)?;
        if intent.owner != trusted.owner
            || snapshot.owner(&intent.workload_id) != Some(&intent.owner)
            || desired.phase != DesiredPhase::Stopped
            || desired.revision != intent.desired_revision
            || desired.admission_reservation_id.as_deref() != Some(intent.lease_id.as_str())
        {
            return Err(MeshWorkloadError::RevisionConflict);
        }
        Ok(())
    }

    /// Commit stopped desired state for a revoked workload without invoking
    /// any backend effect. The signed revocation snapshot and exact lease are
    /// checked before the mutation; callers must persist their dispatch revoke
    /// intent before invoking this method.
    /// Validate signed revocation, exact node identity, owner, lease and CAS
    /// revision without mutating desired state.
    pub fn preflight_revoked_stop_intent(
        &mut self,
        request: &MeshRevokedWorkloadStop,
    ) -> Result<(), MeshWorkloadError> {
        let snapshot = self.workloads.snapshot();
        let owner = snapshot
            .owner(&request.workload_id)
            .ok_or(WorkloadError::MissingWorkload)?;
        let desired = snapshot
            .desired(&request.workload_id)
            .ok_or(WorkloadError::MissingWorkload)?;
        let lease_id = desired
            .admission_reservation_id
            .as_deref()
            .ok_or(WorkloadError::AdmissionReservationRequired)?;
        if desired.revision != request.expected_workload_revision {
            return Err(MeshWorkloadError::RevisionConflict);
        }
        self.admission.validate_revoked_workload_lease(
            &request.identity,
            lease_id,
            owner,
            &desired.artifact_digest,
            request.now,
        )?;
        Ok(())
    }

    pub fn prepare_revoked_stop_intent(
        &mut self,
        request: MeshRevokedWorkloadStop,
    ) -> Result<MeshWorkloadStopIntent, MeshWorkloadError> {
        let snapshot = self.workloads.snapshot();
        let owner = snapshot
            .owner(&request.workload_id)
            .cloned()
            .ok_or(WorkloadError::MissingWorkload)?;
        let desired = snapshot
            .desired(&request.workload_id)
            .cloned()
            .ok_or(WorkloadError::MissingWorkload)?;
        let lease_id = desired
            .admission_reservation_id
            .clone()
            .ok_or(WorkloadError::AdmissionReservationRequired)?;
        self.admission.validate_revoked_workload_lease(
            &request.identity,
            &lease_id,
            &owner,
            &desired.artifact_digest,
            request.now,
        )?;
        let canonical = serde_json::to_vec(&(
            "revoked-node-stop-v1",
            owner.as_str(),
            request.request_id.as_str(),
            request.workload_id.as_str(),
            request.expected_workload_revision,
            request.identity.node_id.0.as_str(),
            request.identity.public_key_fingerprint.0.as_str(),
        ))
        .map_err(|_| WorkloadError::Invalid("revoked mesh workload stop encoding"))?;
        let mutation = self.workloads.stop_idempotent(WorkloadStopMutation {
            owner: owner.clone(),
            request_id: request.request_id,
            request_digest: hex(&Sha256::digest(canonical)),
            id: request.workload_id.clone(),
            expected_workload_revision: request.expected_workload_revision,
        })?;
        if mutation.result.disposition == MutationDisposition::Conflict {
            return Err(MeshWorkloadError::RevisionConflict);
        }
        let stopped = self
            .workloads
            .snapshot()
            .desired(&request.workload_id)
            .cloned()
            .ok_or(WorkloadError::MissingWorkload)?;
        if stopped.phase != DesiredPhase::Stopped
            || stopped.admission_reservation_id.as_deref() != Some(lease_id.as_str())
        {
            return Err(WorkloadError::NotConverged.into());
        }
        Ok(MeshWorkloadStopIntent {
            workload_id: request.workload_id,
            lease_id,
            desired_revision: stopped.revision,
            owner,
        })
    }

    pub fn begin_revoked_stop_fence(
        &mut self,
        identity: &EnrollmentIdentity,
        intent: &MeshWorkloadStopIntent,
        now: SystemTime,
        now_ms: u64,
    ) -> Result<FenceCommand, MeshWorkloadError> {
        self.validate_revoked_stop_intent(identity, intent, now)?;
        self.admission
            .begin_revoked_lease_fence(identity, &intent.lease_id, now, now_ms)
            .map_err(Into::into)
    }

    pub fn perform_revoked_stop_fence<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        identity: &EnrollmentIdentity,
        intent: &MeshWorkloadStopIntent,
        command: &FenceCommand,
        now: SystemTime,
    ) -> Result<Option<FenceAcknowledgement>, MeshWorkloadError> {
        self.validate_revoked_stop_intent(identity, intent, now)?;
        self.admission
            .perform_revoked_lease_fence(backend, identity, &intent.lease_id, now, command)
            .map_err(Into::into)
    }

    fn validate_revoked_stop_intent(
        &mut self,
        identity: &EnrollmentIdentity,
        intent: &MeshWorkloadStopIntent,
        now: SystemTime,
    ) -> Result<(), MeshWorkloadError> {
        let snapshot = self.workloads.snapshot();
        let desired = snapshot
            .desired(&intent.workload_id)
            .ok_or(WorkloadError::MissingWorkload)?;
        if snapshot.owner(&intent.workload_id) != Some(&intent.owner)
            || desired.phase != DesiredPhase::Stopped
            || desired.revision != intent.desired_revision
            || desired.admission_reservation_id.as_deref() != Some(intent.lease_id.as_str())
        {
            return Err(MeshWorkloadError::RevisionConflict);
        }
        self.admission.validate_revoked_workload_lease(
            identity,
            &intent.lease_id,
            &intent.owner,
            &desired.artifact_digest,
            now,
        )?;
        Ok(())
    }

    /// Commit stopped intent for a revoked node's workload, then use the
    /// narrow local revocation cleanup authority to fence its exact lease.
    /// Membership credentials are intentionally not accepted here: revocation
    /// makes them unusable. The signed snapshot and lease binding are checked
    /// before the desired-state mutation and again at the backend effect.
    pub fn stop_revoked<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        request: MeshRevokedWorkloadStop,
    ) -> Result<MeshWorkloadStopReply, MeshWorkloadError> {
        let snapshot = self.workloads.snapshot();
        let owner = snapshot
            .owner(&request.workload_id)
            .cloned()
            .ok_or(WorkloadError::MissingWorkload)?;
        let desired = snapshot
            .desired(&request.workload_id)
            .cloned()
            .ok_or(WorkloadError::MissingWorkload)?;
        let reservation_id = desired
            .admission_reservation_id
            .clone()
            .ok_or(WorkloadError::AdmissionReservationRequired)?;
        self.admission.validate_revoked_workload_lease(
            &request.identity,
            &reservation_id,
            &owner,
            &desired.artifact_digest,
            request.now,
        )?;
        let canonical = serde_json::to_vec(&(
            "revoked-node-stop-v1",
            owner.as_str(),
            request.request_id.as_str(),
            request.workload_id.as_str(),
            request.expected_workload_revision,
            request.identity.node_id.0.as_str(),
            request.identity.public_key_fingerprint.0.as_str(),
        ))
        .map_err(|_| WorkloadError::Invalid("revoked mesh workload stop encoding"))?;
        let mutation = self.workloads.stop_idempotent(WorkloadStopMutation {
            owner,
            request_id: request.request_id,
            request_digest: hex(&Sha256::digest(canonical)),
            id: request.workload_id.clone(),
            expected_workload_revision: request.expected_workload_revision,
        })?;
        if mutation.result.disposition == MutationDisposition::Conflict {
            return Err(MeshWorkloadError::RevisionConflict);
        }
        let stopped = self
            .workloads
            .snapshot()
            .desired(&request.workload_id)
            .cloned()
            .ok_or(WorkloadError::MissingWorkload)?;
        if stopped.phase != DesiredPhase::Stopped {
            return Err(WorkloadError::NotConverged.into());
        }
        let current_owner = self
            .workloads
            .snapshot()
            .owner(&request.workload_id)
            .cloned()
            .ok_or(WorkloadError::MissingWorkload)?;
        self.admission.validate_revoked_workload_lease(
            &request.identity,
            &reservation_id,
            &current_owner,
            &stopped.artifact_digest,
            request.now,
        )?;
        let existing_observation = self
            .workloads
            .snapshot()
            .observed(&request.workload_id)
            .cloned();
        if existing_observation.as_ref().is_some_and(|observed| {
            observed.phase == ObservedPhase::Stopped
                && observed.applied_revision == Some(stopped.revision)
        }) {
            return Ok(MeshWorkloadStopReply {
                desired_revision: stopped.revision,
                disposition: StopDisposition::Released,
                observed_stopped: true,
            });
        }
        let disposition = match self.admission.stop_revoked_lease(
            backend,
            &request.identity,
            &reservation_id,
            request.now,
            request.now_ms,
        ) {
            Ok(disposition) => disposition,
            Err(error) => {
                self.mark_stop_uncertain(&request.workload_id, stopped.revision)?;
                return Err(error.into());
            }
        };
        let observed_stopped = disposition == StopDisposition::Released;
        if observed_stopped {
            self.workloads.set_observed(
                &request.workload_id,
                WorkloadObserved {
                    phase: ObservedPhase::Stopped,
                    applied_revision: Some(stopped.revision),
                    failure: None,
                },
            )?;
        } else {
            self.mark_stop_uncertain(&request.workload_id, stopped.revision)?;
        }
        Ok(MeshWorkloadStopReply {
            desired_revision: stopped.revision,
            disposition,
            observed_stopped,
        })
    }

    fn release_unlinked<B: LocalLeaseBackend>(
        &mut self,
        backend: &mut B,
        credential: &SignedMembershipCredential,
        trusted: &TrustedMeshLeaseContext,
        lease_id: &str,
        now: SystemTime,
        now_ms: u64,
    ) -> Result<(), MeshWorkloadError> {
        let context = TrustedMeshLeaseStopContext {
            identity: &trusted.identity,
            owner: &trusted.owner,
            lease_id,
            now,
            now_ms,
        };
        match self.admission.stop(backend, credential, &context)? {
            StopDisposition::Released => Ok(()),
            StopDisposition::PendingFenceOrDrain => Err(MeshWorkloadError::LeaseCleanupPending),
        }
    }

    fn mark_stop_uncertain(
        &mut self,
        workload_id: &WorkloadId,
        revision: u64,
    ) -> Result<(), MeshWorkloadError> {
        self.workloads.set_observed(
            workload_id,
            WorkloadObserved {
                phase: ObservedPhase::Lost,
                applied_revision: Some(revision),
                failure: Some(FailureCode::Unknown),
            },
        )?;
        Ok(())
    }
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

impl From<MembershipCredentialError> for MeshLocalAdmissionError {
    fn from(value: MembershipCredentialError) -> Self {
        Self::Membership(MembershipUseError::Credential(value))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::broker::RequestHandler;
    use crate::capability_dispatch::ReadinessEvidence;
    use crate::capability_launch::{
        CapabilityLaunchBinding, CapabilityLaunchRegistry, CapabilityWorkerPeerPolicy,
        CapabilityWorkerSession,
    };
    use crate::capability_worker_channel::{self, CapabilityWorkerChannelHandler};
    use crate::enrollment::{NodeId, PublicKeyFingerprint};
    use crate::enrollment_revocation::{
        PinnedRevocationVerifier, RevokedIdentity, SignedRevocationSnapshot,
    };
    use crate::enrollment_revocation_anchor::RevocationAnchorError;
    use crate::local_lease_coordinator::{
        LocalLeaseBackend, LocalLeaseCoordinator, StopDisposition,
    };
    use crate::membership_credential::SignedMembershipCredential;
    use crate::resource_graph_lease::{
        DurableResourceGraphLeaseModel, FenceAcknowledgement, FenceCommand,
        ResourceBudgetObservation,
    };
    use crate::workload::WorkloadBackend;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn fixture_sdk_lease(
        fixture: &serde_json::Value,
    ) -> crate::capability_dispatch::SdkServiceDispatchLease {
        use crate::capability_dispatch::{
            SdkLeaseScope, SdkLeaseScopeKind, SdkServiceDispatchLease,
        };
        let lease = &fixture["identity"]["serviceDispatchLease"];
        SdkServiceDispatchLease {
            resource_id: "pty".into(),
            lease_id: lease["leaseId"].as_str().unwrap().to_owned(),
            use_kind: match lease["useKind"].as_str().unwrap() {
                "exclusive" => crate::capability_dispatch::SdkLeaseUse::Exclusive,
                "shared" => crate::capability_dispatch::SdkLeaseUse::Shared,
                value => panic!("unknown fixture SDK lease use {value}"),
            },
            epoch: lease["epoch"].as_u64().filter(|epoch| *epoch > 0),
            scope_kind: match lease["scopeKind"].as_str().unwrap() {
                "principal" => SdkLeaseScopeKind::Principal,
                "session" => SdkLeaseScopeKind::Session,
                "instance" => SdkLeaseScopeKind::Instance,
                "mesh" => SdkLeaseScopeKind::Mesh,
                value => panic!("unknown fixture SDK lease scope kind {value}"),
            },
            scope: serde_json::from_value::<SdkLeaseScope>(lease["scope"].clone()).unwrap(),
        }
    }

    fn readiness_for(
        dispatch_id: String,
        workload_id: String,
        desired_revision: u64,
        generation: u64,
        sdk_lease: &crate::capability_dispatch::SdkServiceDispatchLease,
        resource_lease_id: String,
        resource_fencing_epoch: u64,
    ) -> ReadinessEvidence {
        ReadinessEvidence {
            dispatch_id,
            workload_id,
            desired_revision,
            generation,
            sdk_leases: vec![sdk_lease.clone()],
            ozma_resource_lease_id: resource_lease_id,
            ozma_resource_fencing_epoch: resource_fencing_epoch,
            outcome: crate::capability_dispatch::ReadinessOutcome::Ready,
        }
    }

    #[derive(Default)]
    struct TestRevocationAnchor {
        heads: BTreeMap<[u8; 32], (u64, [u8; 32])>,
    }

    impl RevocationSequenceAnchor for TestRevocationAnchor {
        fn check_and_advance(
            &mut self,
            signer: [u8; 32],
            sequence: u64,
            digest: [u8; 32],
        ) -> Result<(), RevocationAnchorError> {
            match self.heads.get(&signer).copied() {
                Some((head, _)) if sequence < head => Err(RevocationAnchorError::SequenceRollback),
                Some((head, current_digest)) if sequence == head => {
                    if current_digest == digest {
                        Ok(())
                    } else {
                        Err(RevocationAnchorError::ConflictingHead)
                    }
                }
                _ => {
                    self.heads.insert(signer, (sequence, digest));
                    Ok(())
                }
            }
        }
    }

    #[derive(Default)]
    struct FakeCgroupBackend {
        started: Vec<ResourceLease>,
        stops_pending: usize,
        stop_commands: Vec<FenceCommand>,
        fail_start_after_effect_once: bool,
        recovery_binding: Option<crate::native_process::AdoptionBinding>,
        #[cfg(feature = "qemu-smoke")]
        adoption_calls: usize,
    }

    impl LocalLeaseBackend for FakeCgroupBackend {
        fn prepare_launch(
            &mut self,
            _id: &crate::workload::WorkloadId,
            _secret: crate::workload::LaunchSecret,
        ) -> Result<(), String> {
            Ok(())
        }

        fn start(&mut self, lease: &ResourceLease) -> Result<(), String> {
            self.started.push(lease.clone());
            if self.fail_start_after_effect_once {
                self.fail_start_after_effect_once = false;
                return Err("simulated lost start acknowledgement".into());
            }
            Ok(())
        }

        fn recovery_binding_matches(
            &self,
            _id: &WorkloadId,
            binding: &crate::native_process::AdoptionBinding,
        ) -> bool {
            self.recovery_binding.as_ref() == Some(binding)
        }

        #[cfg(feature = "qemu-smoke")]
        fn activate_recovery_adoption(
            &mut self,
            _id: &WorkloadId,
            proof: &crate::capability_worker_channel::AuthenticatedWorkerReconnect,
            readmission: &ResourceLeaseReadmissionProof,
        ) -> Result<String, String> {
            if proof.binding != readmission.binding || proof.peer_pid == 0 {
                return Err("proof/readmission mismatch".into());
            }
            self.adoption_calls += 1;
            Ok("test-adoption-receipt".into())
        }

        fn fence_and_drain(
            &mut self,
            lease: &ResourceLease,
            command: &FenceCommand,
        ) -> Result<Option<FenceAcknowledgement>, String> {
            self.stop_commands.push(command.clone());
            if command.lease_id != lease.lease_id {
                return Err("lease mismatch".into());
            }
            if self.stops_pending > 0 {
                self.stops_pending -= 1;
                return Ok(None);
            }
            Ok(Some(FenceAcknowledgement {
                node_id: lease.node_id.clone(),
                accepted_token: command.required_token,
                outstanding_effects_drained: true,
            }))
        }
    }

    pub(crate) struct Fixtures {
        pub(crate) directory: std::path::PathBuf,
        pub(crate) membership_key: SigningKey,
        pub(crate) revocation_key: SigningKey,
        pub(crate) identity: EnrollmentIdentity,
        pub(crate) now: SystemTime,
    }

    pub(crate) fn fixtures() -> Fixtures {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "ozma-mesh-local-admission-{}-{timestamp}-{sequence}",
            std::process::id()
        ));
        fixtures_at(directory)
    }

    /// Reopen the deterministic development authority fixture from another
    /// Supervisor process. The directory contains the durable lease and
    /// workload journals; signing material remains test-only and is recreated
    /// from fixed fixture bytes rather than persisted as production authority.
    pub(crate) fn fixtures_at(directory: std::path::PathBuf) -> Fixtures {
        fs::create_dir_all(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        Fixtures {
            directory,
            membership_key: SigningKey::from_bytes(&[101; 32]),
            revocation_key: SigningKey::from_bytes(&[102; 32]),
            identity: EnrollmentIdentity {
                node_id: NodeId("node-local".into()),
                public_key_fingerprint: PublicKeyFingerprint("sha256:node-key".into()),
            },
            now: UNIX_EPOCH + Duration::from_secs(1_800_000_100),
        }
    }

    fn signed_credential(
        key: &SigningKey,
        identity: &EnrollmentIdentity,
        scopes: &[&str],
    ) -> SignedMembershipCredential {
        let mut credential = SignedMembershipCredential {
            credential_id: "membership-test".into(),
            identity: identity.clone(),
            issued_at_unix: 1_800_000_000,
            expires_at_unix: 1_800_000_300,
            scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            signature: [0; 64],
        };
        credential.signature = key
            .sign(&credential.canonical_signing_bytes().unwrap())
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
            .sign(&snapshot.canonical_signing_bytes().unwrap())
            .to_bytes();
        snapshot
    }

    pub(crate) fn context(identity: EnrollmentIdentity) -> TrustedMeshLeaseContext {
        TrustedMeshLeaseContext {
            request_id: "trusted-request-1".into(),
            identity,
            owner: WorkloadOwnerId::parse("tenant.app").unwrap(),
            workload_digest: "a".repeat(64),
            policy_digest: "b".repeat(64),
            claim: ResourceVector {
                cpu_millis: 400,
                memory_bytes: 512,
                process_count: 4,
            },
            permitted_operations: ["start".into(), "stop".into()].into(),
            ttl_ms: 100,
        }
    }

    fn stop_context<'a>(
        trusted: &'a TrustedMeshLeaseContext,
        lease_id: &'a str,
        now: SystemTime,
        now_ms: u64,
    ) -> TrustedMeshLeaseStopContext<'a> {
        TrustedMeshLeaseStopContext {
            identity: &trusted.identity,
            owner: &trusted.owner,
            lease_id,
            now,
            now_ms,
        }
    }

    fn graph(directory: &std::path::Path) -> DurableResourceGraphLeaseModel {
        let mut graph = DurableResourceGraphLeaseModel::open(
            directory.join("leases.json"),
            unsafe { libc::geteuid() },
            8,
        )
        .unwrap();
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-local".into(),
                budget: ResourceVector {
                    cpu_millis: 1000,
                    memory_bytes: 1024,
                    process_count: 10,
                },
                observed_at_ms: 1_800_000_100_000,
                age_ms_at_receipt: None,
            })
            .unwrap();
        // A more capacious remote candidate ensures trusted local identity
        // constrains placement rather than silently launching elsewhere.
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-remote".into(),
                budget: ResourceVector {
                    cpu_millis: 10_000,
                    memory_bytes: 10_240,
                    process_count: 100,
                },
                observed_at_ms: 1_800_000_100_000,
                age_ms_at_receipt: None,
            })
            .unwrap();
        graph
    }

    fn build_service(fixtures: &Fixtures, revoked: bool) -> MeshLocalAdmission {
        let revocation_verifier =
            PinnedRevocationVerifier::new(fixtures.revocation_key.verifying_key().to_bytes())
                .unwrap();
        let revocation_path = fixtures.directory.join("revocations.json");
        let mut revocations = crate::test_support::retry_fork_inherited_lock(
            || {
                RevocationJournal::open(
                    &revocation_path,
                    unsafe { libc::geteuid() },
                    &revocation_verifier,
                )
            },
            |error| {
                matches!(error, crate::enrollment_revocation_journal::RevocationJournalError::Io(io) if io.kind() == std::io::ErrorKind::AddrInUse)
            },
        )
        .unwrap();
        let entries = if revoked {
            vec![RevokedIdentity {
                node_id: fixtures.identity.node_id.clone(),
                public_key_fingerprint: fixtures.identity.public_key_fingerprint.clone(),
            }]
        } else {
            vec![]
        };
        let current_revocations = revocations.snapshot().unwrap();
        let desired_revocations: Vec<_> = entries.iter().map(RevokedIdentity::identity).collect();
        if current_revocations
            .as_ref()
            .is_none_or(|current| current.revoked != desired_revocations)
        {
            let sequence = revocations.sequence().checked_add(1).unwrap();
            revocations
                .accept(
                    &revocation_verifier,
                    &signed_revocations(&fixtures.revocation_key, sequence, entries),
                    fixtures.now,
                )
                .unwrap();
        }
        let membership =
            PinnedMembershipVerifier::new(fixtures.membership_key.verifying_key().to_bytes())
                .unwrap();
        let coordinator = LocalLeaseCoordinator::new(graph(&fixtures.directory));
        MeshLocalAdmission::new_with_anchor(
            membership,
            revocations,
            coordinator,
            TestRevocationAnchor::default(),
        )
    }

    pub(crate) fn build_workload_service(
        fixtures: &Fixtures,
        revoked: bool,
    ) -> MeshWorkloadService<'static> {
        let workloads =
            crate::workload::LocalWorkloadStore::open(fixtures.directory.join("workloads.json"))
                .unwrap();
        MeshWorkloadService::new(build_service(fixtures, revoked), workloads)
    }

    fn build_observation_workload_service(fixtures: &Fixtures) -> MeshWorkloadService<'static> {
        let revocation_verifier =
            PinnedRevocationVerifier::new(fixtures.revocation_key.verifying_key().to_bytes())
                .unwrap();
        let revocation_path = fixtures.directory.join("observation-revocations.json");
        let mut revocations = RevocationJournal::open(
            &revocation_path,
            unsafe { libc::geteuid() },
            &revocation_verifier,
        )
        .unwrap();
        if revocations.sequence() == 0 {
            revocations
                .accept(
                    &revocation_verifier,
                    &signed_revocations(&fixtures.revocation_key, 1, vec![]),
                    fixtures.now,
                )
                .unwrap();
        }
        let membership =
            PinnedMembershipVerifier::new(fixtures.membership_key.verifying_key().to_bytes())
                .unwrap();
        let graph = DurableResourceGraphLeaseModel::open(
            fixtures.directory.join("observation-workload-graph.json"),
            unsafe { libc::geteuid() },
            8,
        )
        .unwrap();
        let coordinator = LocalLeaseCoordinator::new(graph);
        let admission = MeshLocalAdmission::new_with_anchor(
            membership,
            revocations,
            coordinator,
            TestRevocationAnchor::default(),
        );
        let workloads = crate::workload::LocalWorkloadStore::open(
            fixtures.directory.join("observation-workloads.json"),
        )
        .unwrap();
        MeshWorkloadService::new(admission, workloads)
    }

    #[test]
    fn mesh_workload_service_can_borrow_the_runtime_workload_store() {
        let fixtures = fixtures();
        let workload_path = fixtures.directory.join("runtime-workloads.json");
        let mut runtime_workloads =
            crate::workload::LocalWorkloadStore::open(&workload_path).unwrap();
        let expected_store = &runtime_workloads as *const crate::workload::LocalWorkloadStore;

        let service =
            MeshWorkloadService::borrowing(build_service(&fixtures, false), &mut runtime_workloads);

        assert_eq!(
            service.workloads() as *const crate::workload::LocalWorkloadStore,
            expected_store,
            "mesh lifecycle must use the same store supplied by RuntimeHandler"
        );
        drop(service);
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    fn workload_submit(selected_node_id: &str) -> MeshWorkloadSubmit {
        MeshWorkloadSubmit {
            selected_node_id: selected_node_id.into(),
            request_id: "workload-submit-1".into(),
            expected_store_revision: 0,
            workload_id: WorkloadId::parse("mesh-workload-1").unwrap(),
            backend: crate::workload::BackendKind::Wasm,
            artifact_digest: "a".repeat(64),
        }
    }

    struct JournalCheckingBackend {
        dispatch_path: std::path::PathBuf,
        observed_start_intent: bool,
        observed_fence_intent: bool,
        starts: usize,
        fences: usize,
    }

    impl JournalCheckingBackend {
        fn phase(&self) -> String {
            let bytes = fs::read(&self.dispatch_path).unwrap();
            let snapshot: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            snapshot["lifecycles"][0]["lifecycle"]["phase"]["phase"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    }

    impl LocalLeaseBackend for JournalCheckingBackend {
        fn prepare_launch(
            &mut self,
            _id: &crate::workload::WorkloadId,
            _secret: crate::workload::LaunchSecret,
        ) -> Result<(), String> {
            Ok(())
        }

        fn start(&mut self, _lease: &ResourceLease) -> Result<(), String> {
            self.starts += 1;
            self.observed_start_intent |= self.phase() == "start_intent";
            Ok(())
        }

        fn fence_and_drain(
            &mut self,
            _lease: &ResourceLease,
            command: &FenceCommand,
        ) -> Result<Option<FenceAcknowledgement>, String> {
            self.fences += 1;
            self.observed_fence_intent |= self.phase() == "fence_intent";
            Ok(Some(FenceAcknowledgement {
                node_id: command.node_id.clone(),
                accepted_token: command.required_token,
                outstanding_effects_drained: true,
            }))
        }
    }

    struct P2FixtureBackend {
        committed_starts: BTreeSet<String>,
        live_owners: BTreeSet<String>,
        max_live_owners: usize,
        fences: usize,
        launch_secret: Option<crate::workload::LaunchSecret>,
        expected_worker_pid: Arc<Mutex<Option<u32>>>,
        child: Option<Child>,
        worker_env: Vec<(String, String)>,
    }

    impl Default for P2FixtureBackend {
        fn default() -> Self {
            Self {
                committed_starts: BTreeSet::new(),
                live_owners: BTreeSet::new(),
                max_live_owners: 0,
                fences: 0,
                launch_secret: None,
                expected_worker_pid: Arc::new(Mutex::new(None)),
                child: None,
                worker_env: Vec::new(),
            }
        }
    }

    impl LocalLeaseBackend for P2FixtureBackend {
        fn prepare_launch(
            &mut self,
            _id: &crate::workload::WorkloadId,
            secret: crate::workload::LaunchSecret,
        ) -> Result<(), String> {
            if self.launch_secret.is_some() {
                return Err("P2 fixture already has launch authority".into());
            }
            self.launch_secret = Some(secret);
            Ok(())
        }

        fn start(&mut self, lease: &ResourceLease) -> Result<(), String> {
            if self.child.is_some() {
                return Err("P2 fixture worker already has a child".into());
            }
            let secret = self
                .launch_secret
                .take()
                .ok_or("P2 fixture start omitted launch authority")?;
            let executable = std::env::current_exe().map_err(|error| error.to_string())?;
            let mut command = Command::new(executable);
            command
                .args([
                    "--exact",
                    "mesh_local_admission::tests::p2_fixture_worker_authenticates_and_reports_ready",
                    "--nocapture",
                ])
                .env_clear()
                .envs(secret.environment())
                .envs(self.worker_env.iter().cloned())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let child = command.spawn().map_err(|error| error.to_string())?;
            *self
                .expected_worker_pid
                .lock()
                .map_err(|_| "P2 fixture worker PID lock poisoned")? = Some(child.id());
            self.child = Some(child);
            self.committed_starts.insert(lease.lease_id.clone());
            self.live_owners.insert(lease.lease_id.clone());
            self.max_live_owners = self.max_live_owners.max(self.live_owners.len());
            Ok(())
        }

        fn fence_and_drain(
            &mut self,
            lease: &ResourceLease,
            command: &FenceCommand,
        ) -> Result<Option<FenceAcknowledgement>, String> {
            if command.lease_id != lease.lease_id {
                return Err("P2 fixture fence names a different lease".into());
            }
            self.fences += 1;
            if let Some(mut child) = self.child.take() {
                // Revocation removes the authenticated session before this
                // fence callback. Give the worker channel a bounded interval
                // to close cleanly, then terminate a nonresponsive child.
                let mut exited = false;
                for _ in 0..50 {
                    if child
                        .try_wait()
                        .map_err(|error| error.to_string())?
                        .is_some()
                    {
                        exited = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                if !exited {
                    child.kill().map_err(|error| error.to_string())?;
                }
                child.wait().map_err(|error| error.to_string())?;
            }
            self.live_owners.remove(&lease.lease_id);
            Ok(Some(FenceAcknowledgement {
                node_id: command.node_id.clone(),
                accepted_token: command.required_token,
                outstanding_effects_drained: true,
            }))
        }
    }

    /// P2 composition adapter that sends the admitted workload into the real
    /// NativeProcessBackend while keeping controller lease identity separate
    /// from the Ozma resource-lease ID. Test-only launch bypass is enabled on
    /// the wrapped backend; this adapter therefore provides no hard
    /// process-tree containment claim.
    struct P2NativeProcessBackend {
        backend: Arc<Mutex<crate::native_process::NativeProcessBackend>>,
        workload_id: WorkloadId,
        artifact_digest: String,
        starts: usize,
        fences: usize,
        live_owners: BTreeSet<String>,
        max_live_owners: usize,
        resource_lease_id: Option<String>,
    }

    impl LocalLeaseBackend for P2NativeProcessBackend {
        fn prepare_launch(
            &mut self,
            id: &WorkloadId,
            secret: crate::workload::LaunchSecret,
        ) -> Result<(), String> {
            if id != &self.workload_id {
                return Err("P2 native adapter received a different workload ID".into());
            }
            self.backend
                .lock()
                .map_err(|_| "P2 native backend lock poisoned")?
                .prepare_launch(id, secret)
                .map_err(|error| error.to_string())
        }

        fn cancel_launch(&mut self, id: &WorkloadId) -> Result<(), String> {
            self.backend
                .lock()
                .map_err(|_| "P2 native backend lock poisoned")?
                .cancel_launch(id)
                .map_err(|error| error.to_string())
        }

        fn start(&mut self, lease: &ResourceLease) -> Result<(), String> {
            if lease.workload_digest != self.artifact_digest
                || self
                    .resource_lease_id
                    .as_ref()
                    .is_some_and(|lease_id| lease_id != &lease.lease_id)
            {
                return Err("P2 native start does not match the prepared lease".into());
            }
            if self
                .live_owners
                .iter()
                .any(|owner| owner != &lease.lease_id)
            {
                return Err("P2 native backend already has a different live owner".into());
            }
            if self.live_owners.contains(&lease.lease_id) {
                let observed = self
                    .backend
                    .lock()
                    .map_err(|_| "P2 native backend lock poisoned")?
                    .inspect(&self.workload_id)
                    .map_err(|error| error.to_string())?;
                if observed.phase == crate::workload::ObservedPhase::Running
                    && observed.applied_revision == Some(lease.fencing_token)
                {
                    return Ok(());
                }
                return Err("P2 native owner is not at its committed running revision".into());
            }
            self.resource_lease_id = Some(lease.lease_id.clone());
            let desired = crate::workload::WorkloadDesired {
                id: self.workload_id.clone(),
                revision: lease.fencing_token,
                backend: crate::workload::BackendKind::NativeProcess,
                phase: crate::workload::DesiredPhase::Running,
                artifact_digest: self.artifact_digest.clone(),
                requirements: Default::default(),
                admission_reservation_id: Some(lease.lease_id.clone()),
            };
            let mut backend = self
                .backend
                .lock()
                .map_err(|_| "P2 native backend lock poisoned")?;
            backend.apply(&desired).map_err(|error| error.to_string())?;
            let observed = backend
                .inspect(&self.workload_id)
                .map_err(|error| error.to_string())?;
            if observed.phase != crate::workload::ObservedPhase::Running
                || observed.applied_revision != Some(desired.revision)
            {
                return Err("P2 native child was not observed running".into());
            }
            self.starts += 1;
            self.live_owners.insert(lease.lease_id.clone());
            self.max_live_owners = self.max_live_owners.max(self.live_owners.len());
            Ok(())
        }

        fn fence_and_drain(
            &mut self,
            lease: &ResourceLease,
            command: &FenceCommand,
        ) -> Result<Option<FenceAcknowledgement>, String> {
            if self.resource_lease_id.as_deref() != Some(lease.lease_id.as_str())
                || command.lease_id != lease.lease_id
                || command.node_id != lease.node_id
                || command.previous_token != lease.fencing_token
                || command.required_token <= command.previous_token
            {
                return Err("P2 native fence does not match the started lease".into());
            }
            let desired = crate::workload::WorkloadDesired {
                id: self.workload_id.clone(),
                revision: command.required_token,
                backend: crate::workload::BackendKind::NativeProcess,
                phase: crate::workload::DesiredPhase::Stopped,
                artifact_digest: self.artifact_digest.clone(),
                requirements: Default::default(),
                admission_reservation_id: Some(lease.lease_id.clone()),
            };
            let mut backend = self
                .backend
                .lock()
                .map_err(|_| "P2 native backend lock poisoned")?;
            backend.apply(&desired).map_err(|error| error.to_string())?;
            let observed = backend
                .inspect(&self.workload_id)
                .map_err(|error| error.to_string())?;
            if observed.phase != crate::workload::ObservedPhase::Stopped
                || observed.applied_revision != Some(command.required_token)
            {
                return Ok(None);
            }
            self.fences += 1;
            self.live_owners.remove(&lease.lease_id);
            Ok(Some(FenceAcknowledgement {
                node_id: command.node_id.clone(),
                accepted_token: command.required_token,
                outstanding_effects_drained: true,
            }))
        }
    }

    #[derive(Debug)]
    struct P2WorkerReadiness {
        peer_pid: u32,
        evidence: ReadinessEvidence,
        mutation_reply: crate::capability_dispatch::DispatchMutationReply,
    }

    struct P2WorkerPeerPolicy {
        expected_pid: Arc<Mutex<Option<u32>>>,
        expected_dispatch_id: String,
        expected_generation: u64,
        expected_workload_id: String,
        expected_sdk_leases: Vec<crate::capability_dispatch::SdkServiceDispatchLease>,
        expected_resource_lease_id: String,
        expected_resource_fencing_epoch: u64,
    }

    impl CapabilityWorkerPeerPolicy for P2WorkerPeerPolicy {
        fn authorize_peer(
            &mut self,
            peer: crate::broker::PeerCredentials,
            binding: &CapabilityLaunchBinding,
        ) -> bool {
            self.expected_pid.lock().ok().and_then(|pid| *pid) == Some(peer.pid)
                && binding.dispatch_id == self.expected_dispatch_id
                && binding.generation == self.expected_generation
                && binding.workload_id == self.expected_workload_id
                && binding.sdk_leases == self.expected_sdk_leases
                && binding.resource_lease_id == self.expected_resource_lease_id
                && binding.resource_fencing_epoch == self.expected_resource_fencing_epoch
        }
    }

    struct P2WorkerReadinessHandler {
        expected: ReadinessEvidence,
        dispatch_path: std::path::PathBuf,
        request_id: String,
        control_closed_rx: Mutex<mpsc::Receiver<()>>,
        ready_tx: mpsc::Sender<P2WorkerReadiness>,
    }

    impl CapabilityWorkerChannelHandler for P2WorkerReadinessHandler {
        fn serve(
            &self,
            stream: &mut UnixStream,
            session: &CapabilityWorkerSession,
            registry: Arc<Mutex<CapabilityLaunchRegistry>>,
            shutdown: Arc<AtomicBool>,
        ) {
            // The accepted worker stream arrives only after CapabilityWorkerControl
            // has durably committed Start. Reopen that state here, then persist
            // readiness through the same helper the authenticated O1 channel
            // will use. The test drops its stale controller handle and reopens
            // the journal below to verify durable readback.
            if self
                .control_closed_rx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .recv_timeout(Duration::from_secs(2))
                .is_err()
            {
                return;
            }
            let (peer, evidence, mutation_reply) = {
                let Ok(mut control) =
                    crate::capability_worker_control::CapabilityWorkerControl::open(
                        &self.dispatch_path,
                    )
                else {
                    return;
                };
                let Ok(result) = capability_worker_channel::receive_and_record_readiness(
                    stream,
                    Duration::from_secs(2),
                    &registry,
                    session,
                    self.expected.desired_revision,
                    &self.request_id,
                    &mut control,
                ) else {
                    return;
                };
                result
            };
            if self
                .ready_tx
                .send(P2WorkerReadiness {
                    peer_pid: peer.pid,
                    evidence,
                    mutation_reply,
                })
                .is_err()
            {
                return;
            }

            // Keep the authenticated channel live so the lifecycle test can
            // prove that revoke invalidates the session before fencing.
            while !shutdown.load(Ordering::Acquire) {
                let active = registry
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .session_is_active(session, peer);
                if !active {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    fn write_p2_worker_frame(stream: &mut UnixStream, value: &serde_json::Value) {
        let body = serde_json::to_vec(value).unwrap();
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
    }

    fn read_p2_worker_frame(stream: &mut UnixStream) -> serde_json::Value {
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).unwrap();
        let length = u32::from_be_bytes(prefix) as usize;
        assert!((1..=4096).contains(&length));
        let mut body = vec![0; length];
        stream.read_exact(&mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// The P2 fixture re-executes this test binary as its worker. Without the
    /// one-use launch environment the parent test harness sees a no-op.
    #[test]
    fn p2_fixture_worker_authenticates_and_reports_ready() {
        let (Ok(socket), Ok(handle), Ok(readiness)) = (
            std::env::var(crate::workload::LaunchSecret::SOCKET_ENV),
            std::env::var(crate::workload::LaunchSecret::HANDLE_ENV),
            std::env::var("P2_WORKER_READINESS")
                .or_else(|_| std::env::var("OZMA_P2_WORKER_READINESS")),
        ) else {
            return;
        };
        let evidence: ReadinessEvidence = serde_json::from_str(&readiness).unwrap();
        // Give the parent a chance to bind the just-spawned PID into the peer
        // policy before hello authentication is evaluated.
        std::thread::sleep(Duration::from_millis(50));
        let mut stream = UnixStream::connect(socket).unwrap();
        write_p2_worker_frame(
            &mut stream,
            &serde_json::json!({"schema_version":capability_worker_channel::CAPABILITY_WORKER_HANDSHAKE_VERSION,"launch_handle":handle}),
        );
        let welcome = read_p2_worker_frame(&mut stream);
        assert_eq!(welcome["accepted"], true);
        let mut evidence = serde_json::to_value(evidence).unwrap();
        for key in ["dispatch_id", "workload_id", "generation", "sdk_leases"] {
            evidence[key] = welcome["binding"][key].clone();
        }
        evidence["ozma_resource_lease_id"] = welcome["binding"]["resource_lease_id"].clone();
        evidence["ozma_resource_fencing_epoch"] =
            welcome["binding"]["resource_fencing_epoch"].clone();
        write_p2_worker_frame(&mut stream, &evidence);
        let mut byte = [0; 1];
        assert_eq!(stream.read(&mut byte).unwrap(), 0, "revoked channel closes");
    }

    #[test]
    fn p2_shared_fixture_runs_through_recovery_revoke_stop_and_cleanup() {
        use crate::capability_dispatch::{
            QualifiedRef, ReadinessOutcome, SdkLeaseScope, SdkLeaseScopeKind,
            SdkServiceDispatchLease,
        };
        use crate::capability_launch::CapabilityLaunchRegistry;
        use crate::capability_worker_control::{
            CapabilityDispatchIntent, CapabilityPrepareRequest, CapabilityStartRequest,
            CapabilityWorkerControl, VerifiedWorkloadAuthority,
        };

        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/capability-worker-lifecycle-v1.json"
        ))
        .unwrap();
        assert_eq!(fixture["fixtureVersion"], 1);
        assert_eq!(fixture["wireContract"], false);
        let step_names: Vec<_> = fixture["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| step["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            step_names,
            [
                "admit_once",
                "start",
                "start_exact_retry",
                "readiness",
                "readiness_reply_interrupted",
                "restart",
                "readiness_exact_retry",
                "reconcile",
                "revoke",
                "stop",
                "cleanup",
            ]
        );
        let step_request = |name: &str| -> String {
            fixture["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|step| step["name"] == name)
                .unwrap_or_else(|| panic!("missing P2 fixture step {name}"))["requestId"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_default()
        };
        let intersect = |field: &str| -> BTreeSet<String> {
            fixture["authorization"][field]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect()
        };
        let controller_grants = intersect("controllerScopes");
        let provider_grants = intersect("providerGrantOperations");
        let expected_effective: BTreeSet<_> = controller_grants
            .intersection(&provider_grants)
            .cloned()
            .collect();
        assert_eq!(expected_effective, intersect("expectedEffectiveOperations"));

        let fixtures = fixtures();
        let membership = workload_credential(&fixtures);
        let mut trusted = context(fixtures.identity.clone());
        trusted.request_id = step_request("admit_once");
        let time = admission_time(fixtures.now, 1_800_000_100_000);
        let authority = VerifiedWorkloadAuthority {
            credential: &membership,
            trusted: &trusted,
            time,
        };
        let dispatch_id = fixture["identity"]["dispatchId"]
            .as_str()
            .unwrap()
            .to_owned();
        let workload_id = WorkloadId::parse(
            fixture["identity"]["ozmaWorkloadId"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
        .unwrap();
        let generation = fixture["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|step| step["name"] == "start")
            .unwrap()["generation"]
            .as_u64()
            .unwrap();
        let worker_socket = fixtures.directory.join("p2-capability-worker.sock");
        let worker_socket_string = worker_socket.to_string_lossy().into_owned();
        let launch_handles = Arc::new(Mutex::new(
            CapabilityLaunchRegistry::new(worker_socket_string).unwrap(),
        ));
        let dispatch_path = fixtures.directory.join("p2-shared-dispatch.json");
        let mut control = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = P2FixtureBackend::default();
        let expected_worker_pid = Arc::clone(&backend.expected_worker_pid);
        let prepared = control
            .prepare(
                &mut service,
                &mut backend,
                &authority,
                CapabilityPrepareRequest {
                    dispatch_request_id: "p2-prepare-commit".into(),
                    intent: CapabilityDispatchIntent {
                        controller_id: "controller-test".into(),
                        dispatch_id: dispatch_id.clone(),
                        manifest_digest: fixture["identity"]["manifestDigest"]
                            .as_str()
                            .unwrap()
                            .to_owned(),
                        template_id: fixture["identity"]["templateId"]
                            .as_str()
                            .unwrap()
                            .to_owned(),
                        principal: serde_json::from_value::<QualifiedRef>(
                            fixture["identity"]["principal"].clone(),
                        )
                        .unwrap(),
                        instance: serde_json::from_value::<QualifiedRef>(
                            fixture["identity"]["instance"].clone(),
                        )
                        .unwrap(),
                        session: serde_json::from_value::<QualifiedRef>(
                            fixture["identity"]["session"].clone(),
                        )
                        .unwrap(),
                        sdk_leases: vec![SdkServiceDispatchLease {
                            resource_id: "pty".into(),
                            lease_id: fixture["identity"]["serviceDispatchLease"]["leaseId"]
                                .as_str()
                                .unwrap()
                                .to_owned(),
                            use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                            epoch: fixture["identity"]["serviceDispatchLease"]["epoch"]
                                .as_u64()
                                .filter(|epoch| *epoch > 0),
                            scope_kind: match fixture["identity"]["serviceDispatchLease"]
                                ["scopeKind"]
                                .as_str()
                                .unwrap()
                            {
                                "principal" => SdkLeaseScopeKind::Principal,
                                "session" => SdkLeaseScopeKind::Session,
                                "instance" => SdkLeaseScopeKind::Instance,
                                "mesh" => SdkLeaseScopeKind::Mesh,
                                value => panic!("unknown fixture lease scope kind {value}"),
                            },
                            scope: serde_json::from_value::<SdkLeaseScope>(
                                fixture["identity"]["serviceDispatchLease"]["scope"].clone(),
                            )
                            .unwrap(),
                        }],
                    },
                    workload: workload_submit("node-local"),
                },
            )
            .unwrap();
        assert!(backend.live_owners.is_empty(), "admit must not start work");
        assert_eq!(backend.committed_starts.len(), 0);
        let revision = prepared.workload.desired_revision.unwrap();
        let resource_lease_id = prepared.workload.lease_id.clone();
        let sdk_lease = fixture_sdk_lease(&fixture);
        let readiness = readiness_for(
            dispatch_id.clone(),
            workload_id.as_str().to_owned(),
            revision,
            generation,
            &sdk_lease,
            resource_lease_id.clone(),
            prepared.workload.fencing_token,
        );
        backend.worker_env = vec![(
            "P2_WORKER_READINESS".into(),
            serde_json::to_string(&readiness).unwrap(),
        )];
        let listener =
            crate::broker_listener::BrokerListener::bind(&worker_socket, Duration::from_secs(2))
                .unwrap();
        let worker_shutdown = Arc::new(AtomicBool::new(false));
        let worker_server_shutdown = Arc::clone(&worker_shutdown);
        let worker_registry = Arc::clone(&launch_handles);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (control_closed_tx, control_closed_rx) = mpsc::channel();
        let worker_handler = Arc::new(P2WorkerReadinessHandler {
            expected: readiness.clone(),
            dispatch_path: dispatch_path.clone(),
            request_id: step_request("readiness"),
            control_closed_rx: Mutex::new(control_closed_rx),
            ready_tx,
        });
        let worker_policy_pid = Arc::clone(&expected_worker_pid);
        let worker_policy_dispatch = dispatch_id.clone();
        let worker_policy_generation = generation;
        let worker_policy_workload = workload_id.as_str().to_owned();
        let worker_policy_sdk_leases = readiness.sdk_leases.clone();
        let worker_policy_resource_lease = readiness.ozma_resource_lease_id.clone();
        let worker_policy_resource_epoch = readiness.ozma_resource_fencing_epoch;
        let worker_server = std::thread::spawn(move || {
            listener.run_capability_workers(
                worker_server_shutdown,
                worker_registry,
                Arc::new(move || P2WorkerPeerPolicy {
                    expected_pid: Arc::clone(&worker_policy_pid),
                    expected_dispatch_id: worker_policy_dispatch.clone(),
                    expected_generation: worker_policy_generation,
                    expected_workload_id: worker_policy_workload.clone(),
                    expected_sdk_leases: worker_policy_sdk_leases.clone(),
                    expected_resource_lease_id: worker_policy_resource_lease.clone(),
                    expected_resource_fencing_epoch: worker_policy_resource_epoch,
                }),
                worker_handler,
                Duration::from_secs(2),
                2,
            )
        });
        let launch_secret = control
            .issue_launch_secret(
                &mut launch_handles.lock().unwrap(),
                &dispatch_id,
                generation,
            )
            .unwrap();
        assert_eq!(launch_handles.lock().unwrap().pending_handles(), 1);
        control
            .start_with_launch_registry(
                &mut service,
                &mut backend,
                &authority,
                CapabilityStartRequest {
                    request_id: step_request("start"),
                    dispatch_id: dispatch_id.clone(),
                    expected_revision: revision,
                    generation,
                    launch_secret: Some(launch_secret),
                },
                &mut launch_handles.lock().unwrap(),
            )
            .unwrap();
        control
            .start_with_launch_registry(
                &mut service,
                &mut backend,
                &authority,
                CapabilityStartRequest {
                    request_id: step_request("start_exact_retry"),
                    dispatch_id: dispatch_id.clone(),
                    expected_revision: revision,
                    generation,
                    launch_secret: None,
                },
                &mut launch_handles.lock().unwrap(),
            )
            .unwrap();
        // The dispatch journal is single-writer. Close the controller handle
        // before the authenticated worker handler reopens it to persist
        // readiness; reopen it after the handler has dropped its reply.
        drop(control);
        control_closed_tx.send(()).unwrap();
        let authenticated_readiness = ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(authenticated_readiness.evidence, readiness);
        assert_eq!(
            Some(authenticated_readiness.peer_pid),
            *expected_worker_pid.lock().unwrap()
        );
        assert_eq!(launch_handles.lock().unwrap().pending_handles(), 0);
        assert_eq!(launch_handles.lock().unwrap().active_sessions(), 1);
        assert_eq!(backend.committed_starts.len(), 1);
        assert_eq!(backend.live_owners.len(), 1);
        assert_eq!(backend.max_live_owners, 1);
        // The worker handler has committed readiness but does not return a
        // reply on the worker channel. Reopen the dispatch journal to verify
        // durable readback.
        assert!(!authenticated_readiness.mutation_reply.replayed);
        let control = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        let observed = control.observe(&service, &dispatch_id).unwrap();
        assert_eq!(observed.ozma_workload_id, workload_id.as_str());
        assert_eq!(observed.ozma_resource_lease_id, resource_lease_id);
        assert_eq!(
            observed.ozma_resource_fencing_epoch,
            prepared.workload.fencing_token
        );
        assert_eq!(observed.desired_revision, Some(revision));
        assert_eq!(
            observed.process.unwrap().phase,
            crate::workload::ObservedPhase::Running
        );
        assert_eq!(
            observed.lifecycle.readiness.unwrap().outcome,
            ReadinessOutcome::Ready
        );
        drop(control);
        drop(service);

        let mut service = build_workload_service(&fixtures, false);
        let mut control = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        let exact_retry = control
            .record_readiness(&step_request("readiness_exact_retry"), readiness)
            .unwrap();
        assert!(exact_retry.replayed);
        let recovery = control
            .recovery_entries()
            .into_iter()
            .find(|entry| entry.record.dispatch_id == dispatch_id)
            .unwrap();
        assert!(recovery.recovery_required);
        // A persisted owner tuple is not enough to restore worker authority:
        // the launch registry/session is volatile and no host readmit proof is
        // available through this adapter. Keep the existing process held and
        // fail closed instead of issuing another start for the same identity.
        let readmit = control.start_with_launch_registry(
            &mut service,
            &mut backend,
            &authority,
            CapabilityStartRequest {
                request_id: "p2-readmit-unsupported".into(),
                dispatch_id: dispatch_id.clone(),
                expected_revision: revision,
                generation,
                launch_secret: None,
            },
            &mut launch_handles.lock().unwrap(),
        );
        assert!(matches!(
            readmit,
            Err(crate::capability_worker_control::CapabilityWorkerControlError::RecoveryRequired)
        ));
        assert_eq!(backend.committed_starts.len(), 1);
        assert_eq!(backend.live_owners.len(), 1);
        assert_eq!(backend.max_live_owners, 1);
        let unsupported_paths = ["same_owner_readmit"];
        assert!(unsupported_paths.contains(&"same_owner_readmit"));

        let verifier =
            PinnedRevocationVerifier::new(fixtures.revocation_key.verifying_key().to_bytes())
                .unwrap();
        service
            .admission
            .accept_revocation_snapshot(
                &verifier,
                &signed_revocations(
                    &fixtures.revocation_key,
                    2,
                    vec![RevokedIdentity {
                        node_id: fixtures.identity.node_id.clone(),
                        public_key_fingerprint: fixtures.identity.public_key_fingerprint.clone(),
                    }],
                ),
                fixtures.now,
            )
            .unwrap();
        let revoked = control
            .revoke_with_launch_registry(
                &mut service,
                &mut backend,
                &dispatch_id,
                MeshRevokedWorkloadStop {
                    identity: fixtures.identity.clone(),
                    workload_id: workload_id.clone(),
                    request_id: step_request("revoke"),
                    expected_workload_revision: revision,
                    now: fixtures.now,
                    now_ms: 1_800_000_100_001,
                },
                &mut launch_handles.lock().unwrap(),
            )
            .unwrap();
        assert!(revoked.observed_stopped);
        assert!(backend.live_owners.is_empty());
        assert_eq!(backend.committed_starts.len(), 1);
        assert_eq!(backend.max_live_owners, 1);
        assert_eq!(launch_handles.lock().unwrap().pending_handles(), 0);
        assert_eq!(launch_handles.lock().unwrap().active_sessions(), 0);
        assert!(matches!(
            control.record_readiness(
                "p2-stale-readiness-after-revoke",
                readiness_for(
                    dispatch_id.clone(),
                    workload_id.as_str().to_owned(),
                    revision,
                    generation,
                    &sdk_lease,
                    resource_lease_id.clone(),
                    prepared.workload.fencing_token,
                ),
            ),
            Err(
                crate::capability_worker_control::CapabilityWorkerControlError::Dispatch(
                    crate::capability_dispatch::DispatchStoreError::InvalidTransition
                )
            )
        ));
        let stopped = control
            .stop_with_launch_registry(
                &mut service,
                &mut backend,
                &authority,
                &dispatch_id,
                MeshWorkloadStop {
                    workload_id,
                    request_id: step_request("stop"),
                    expected_workload_revision: revision,
                    time,
                },
                &mut launch_handles.lock().unwrap(),
            )
            .unwrap();
        assert!(stopped.observed_stopped);
        assert_eq!(backend.fences, 1, "stop after revoke is idempotent");
        assert_eq!(backend.live_owners.len(), 0);
        let available = service
            .admission
            .coordinator
            .held_capacity("node-local")
            .unwrap();
        assert_eq!(available.cpu_millis, 1000);
        assert_eq!(available.memory_bytes, 1024);
        assert_eq!(available.process_count, 10);
        assert_ne!(
            resource_lease_id,
            fixture["identity"]["serviceDispatchLease"]["leaseId"]
                .as_str()
                .unwrap(),
            "provider and SDK leases must stay distinct"
        );
        assert_eq!(unsupported_paths, ["same_owner_readmit"]);
        eprintln!(
            "P2 shared fixture: one start effect; owner fenced/released; unsupported={unsupported_paths:?}"
        );
        drop(control);
        drop(service);
        let reopened = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        assert!(matches!(
            reopened.lifecycle(&dispatch_id).unwrap().phase,
            crate::capability_dispatch::DispatchPhase::Revoked { .. }
        ));
        drop(reopened);
        worker_shutdown.store(true, Ordering::Release);
        worker_server.join().unwrap().unwrap();
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn p2_shared_fixture_runs_with_native_process_and_authenticated_worker_channel() {
        use crate::capability_control_lifecycle::{
            AuthorizedCapabilityLifecycle, CapabilityLifecycleHandler,
            VerifiedCapabilityLifecycleContext,
        };
        use crate::capability_control_protocol::{
            CapabilityControlHandler, CapabilityControlOperation, CapabilityControlRequest,
            CapabilityDispatchTarget, CAPABILITY_CONTROL_SCHEMA_VERSION,
        };
        use crate::capability_dispatch::{
            QualifiedRef, ReadinessOutcome, SdkLeaseScope, SdkLeaseScopeKind,
            SdkServiceDispatchLease,
        };
        use crate::capability_launch::CapabilityLaunchRegistry;
        use crate::capability_worker_channel::NativeProcessWorkerPeerPolicy;
        use crate::capability_worker_control::{
            CapabilityDispatchIntent, CapabilityPrepareRequest, CapabilityStartRequest,
            CapabilityWorkerControl, VerifiedWorkloadAuthority,
        };
        use crate::native_process::{ArtifactRegistry, NativeProcessBackend, RegisteredArtifact};

        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/capability-worker-lifecycle-v1.json"
        ))
        .unwrap();
        let grant_set = |field: &str| -> BTreeSet<String> {
            fixture["authorization"][field]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect()
        };
        let controller_grants = grant_set("controllerScopes");
        let provider_grants = grant_set("providerGrantOperations");
        assert_eq!(
            controller_grants
                .intersection(&provider_grants)
                .cloned()
                .collect::<BTreeSet<_>>(),
            grant_set("expectedEffectiveOperations")
        );
        let step_request = |name: &str| -> String {
            fixture["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|step| step["name"] == name)
                .unwrap_or_else(|| panic!("missing P2 fixture step {name}"))["requestId"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_default()
        };
        let fixtures = fixtures();
        let executable = fixtures.directory.join("p2-native-worker-executable");
        fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o555)).unwrap();
        let executable_digest = hex(&Sha256::digest(fs::read(&executable).unwrap()));
        let workload_id = WorkloadId::parse(
            fixture["identity"]["ozmaWorkloadId"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
        .unwrap();
        let dispatch_id = fixture["identity"]["dispatchId"]
            .as_str()
            .unwrap()
            .to_owned();
        let generation = fixture["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|step| step["name"] == "start")
            .unwrap()["generation"]
            .as_u64()
            .unwrap();
        // A new LocalWorkloadStore has revision zero; this shared fixture's
        // first prepare commits desired revision one.
        let sdk_lease = fixture_sdk_lease(&fixture);
        let readiness_template = ReadinessEvidence {
            dispatch_id: dispatch_id.clone(),
            workload_id: workload_id.as_str().to_owned(),
            desired_revision: 1,
            generation,
            sdk_leases: vec![sdk_lease.clone()],
            ozma_resource_lease_id: "pending-resource-lease".into(),
            ozma_resource_fencing_epoch: 1,
            outcome: ReadinessOutcome::Ready,
        };
        let mut artifacts = ArtifactRegistry::new(unsafe { libc::geteuid() });
        artifacts
            .register(
                RegisteredArtifact::new(
                    executable_digest.clone(),
                    executable,
                    vec![
                        "--exact".into(),
                        "mesh_local_admission::tests::p2_fixture_worker_authenticates_and_reports_ready"
                            .into(),
                        "--nocapture".into(),
                    ],
                    [(
                        "P2_WORKER_READINESS".into(),
                        serde_json::to_string(&readiness_template).unwrap(),
                    )]
                        .into(),
                )
                .unwrap(),
            )
            .unwrap();
        let mut native = NativeProcessBackend::open(
            fixtures.directory.join("p2-native-process-journal.json"),
            artifacts,
        )
        .unwrap();
        native.allow_uncontained_launch_for_test();
        assert_eq!(
            native
                .capabilities()
                .enforcement(crate::workload::WorkloadCapability::ProcessTreeContainment),
            crate::workload::EnforcementLevel::Unsupported,
            "this test must not claim hard process-tree containment"
        );
        let native = Arc::new(Mutex::new(native));
        let mut backend = P2NativeProcessBackend {
            backend: Arc::clone(&native),
            workload_id: workload_id.clone(),
            artifact_digest: executable_digest.clone(),
            starts: 0,
            fences: 0,
            live_owners: BTreeSet::new(),
            max_live_owners: 0,
            resource_lease_id: None,
        };
        let membership = workload_credential(&fixtures);
        let mut trusted = context(fixtures.identity.clone());
        trusted.request_id = step_request("admit_once");
        trusted.workload_digest = executable_digest.clone();
        // Executable verification and the native spawn take longer than the
        // compact fake-backend fixture's 100 ms admission lease.
        trusted.ttl_ms = 30_000;
        let time = admission_time(fixtures.now, 1_800_000_100_000);
        let authority = VerifiedWorkloadAuthority {
            credential: &membership,
            trusted: &trusted,
            time,
        };
        let socket_path = fixtures.directory.join("p2-native-worker.sock");
        let launch_handles = Arc::new(Mutex::new(
            CapabilityLaunchRegistry::new(socket_path.to_string_lossy().into_owned()).unwrap(),
        ));
        let dispatch_path = fixtures.directory.join("p2-native-dispatch.json");
        let mut control = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        let mut service = build_workload_service(&fixtures, false);
        let prepared = control
            .prepare(
                &mut service,
                &mut backend,
                &authority,
                CapabilityPrepareRequest {
                    dispatch_request_id: "p2-native-prepare-commit".into(),
                    intent: CapabilityDispatchIntent {
                        controller_id: "controller-test".into(),
                        dispatch_id: dispatch_id.clone(),
                        manifest_digest: fixture["identity"]["manifestDigest"]
                            .as_str()
                            .unwrap()
                            .to_owned(),
                        template_id: fixture["identity"]["templateId"]
                            .as_str()
                            .unwrap()
                            .to_owned(),
                        principal: serde_json::from_value::<QualifiedRef>(
                            fixture["identity"]["principal"].clone(),
                        )
                        .unwrap(),
                        instance: serde_json::from_value::<QualifiedRef>(
                            fixture["identity"]["instance"].clone(),
                        )
                        .unwrap(),
                        session: serde_json::from_value::<QualifiedRef>(
                            fixture["identity"]["session"].clone(),
                        )
                        .unwrap(),
                        sdk_leases: vec![SdkServiceDispatchLease {
                            resource_id: sdk_lease.resource_id.clone(),
                            lease_id: sdk_lease.lease_id.clone(),
                            use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                            epoch: Some(1),
                            scope_kind: SdkLeaseScopeKind::Session,
                            scope: serde_json::from_value::<SdkLeaseScope>(
                                fixture["identity"]["serviceDispatchLease"]["scope"].clone(),
                            )
                            .unwrap(),
                        }],
                    },
                    workload: MeshWorkloadSubmit {
                        selected_node_id: "node-local".into(),
                        request_id: "workload-submit-1".into(),
                        expected_store_revision: 0,
                        workload_id: workload_id.clone(),
                        backend: crate::workload::BackendKind::NativeProcess,
                        artifact_digest: executable_digest,
                    },
                },
            )
            .unwrap();
        let revision = prepared.workload.desired_revision.unwrap();
        let resource_lease_id = prepared.workload.lease_id.clone();
        let readiness = readiness_for(
            dispatch_id.clone(),
            workload_id.as_str().to_owned(),
            revision,
            generation,
            &sdk_lease,
            resource_lease_id.clone(),
            prepared.workload.fencing_token,
        );
        assert_eq!(revision, readiness.desired_revision);
        assert!(backend.live_owners.is_empty(), "prepare must not spawn");
        assert_eq!(backend.starts, 0);

        let listener =
            crate::broker_listener::BrokerListener::bind(&socket_path, Duration::from_secs(2))
                .unwrap();
        let worker_shutdown = Arc::new(AtomicBool::new(false));
        let worker_server_shutdown = Arc::clone(&worker_shutdown);
        let worker_registry = Arc::clone(&launch_handles);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (control_closed_tx, control_closed_rx) = mpsc::channel();
        let worker_handler = Arc::new(P2WorkerReadinessHandler {
            expected: readiness.clone(),
            dispatch_path: dispatch_path.clone(),
            request_id: step_request("readiness"),
            control_closed_rx: Mutex::new(control_closed_rx),
            ready_tx,
        });
        let policy_backend = Arc::clone(&native);
        let worker_server = std::thread::spawn(move || {
            listener.run_capability_workers(
                worker_server_shutdown,
                worker_registry,
                Arc::new(move || NativeProcessWorkerPeerPolicy::new(Arc::clone(&policy_backend))),
                worker_handler,
                Duration::from_secs(2),
                2,
            )
        });

        let mut start_request = |operation_name: &str| {
            let request_id = step_request(operation_name);
            let authorization = AuthorizedCapabilityLifecycle::from_verified_policy(
                VerifiedCapabilityLifecycleContext {
                    operation: CapabilityControlOperation::Start,
                    controller_id: "controller-test".into(),
                    dispatch_id: dispatch_id.clone(),
                    request_id: request_id.clone(),
                    generation,
                    credential: membership.clone(),
                    trusted: trusted.clone(),
                    time,
                },
            )
            .unwrap();
            let request = CapabilityControlRequest {
                context: crate::capability_control_protocol::CapabilityControlContext {
                    ozmad_control_authorization:
                        crate::capability_control_protocol::OzmadControlAuthorizationContext::test_context(),
                },
                schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
                request_id,
                operation: CapabilityControlOperation::Start,
                payload: CapabilityDispatchTarget {
                    dispatch_id: dispatch_id.clone(),
                },
            };
            let mut registry = launch_handles.lock().unwrap();
            let mut handler = CapabilityLifecycleHandler::new(
                &mut control,
                &mut service,
                &mut backend,
                &mut registry,
            );
            handler.handle(&authorization, &request).unwrap()
        };
        let started = start_request("start");
        assert_eq!(started.0["effect"]["started"], true);
        let retried = start_request("start_exact_retry");
        assert_eq!(retried.0["effect"]["started"], true);
        assert_eq!(retried.0["effect"]["replayed_observation"], true);
        drop(start_request);
        assert_eq!(
            backend.starts, 1,
            "exact start retry must not add an effect"
        );
        assert_eq!(backend.live_owners.len(), 1);
        assert_eq!(backend.max_live_owners, 1);
        let mut competing_lease = service
            .admission
            .coordinator
            .lease(&resource_lease_id)
            .unwrap()
            .clone();
        competing_lease.lease_id = "lease-p2-competing-owner".into();
        assert!(backend.start(&competing_lease).is_err());
        assert_eq!(backend.starts, 1, "a different lease cannot add an owner");
        assert_eq!(backend.live_owners.len(), 1);
        assert_eq!(backend.max_live_owners, 1);

        drop(control);
        control_closed_tx.send(()).unwrap();
        let authenticated_readiness = ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(authenticated_readiness.evidence, readiness);
        assert!(native
            .lock()
            .unwrap()
            .is_live_direct_worker(&workload_id, authenticated_readiness.peer_pid)
            .unwrap());
        assert!(!authenticated_readiness.mutation_reply.replayed);
        drop(service);

        // Model a controller connection/process restart while Ozmad retains
        // ownership of its live NativeProcessBackend child. A Supervisor
        // process restart would conservatively lose this child and is outside
        // this test's readmission claim.
        let mut service = build_workload_service(&fixtures, false);
        let mut control = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        let exact_retry = control
            .record_readiness(&step_request("readiness_exact_retry"), readiness.clone())
            .unwrap();
        assert!(exact_retry.replayed);
        let o1_observation = {
            let authorization = AuthorizedCapabilityLifecycle::from_verified_policy(
                VerifiedCapabilityLifecycleContext {
                    operation: CapabilityControlOperation::Observe,
                    controller_id: "controller-test".into(),
                    dispatch_id: dispatch_id.clone(),
                    request_id: "p2-native-observe-ready".into(),
                    generation,
                    credential: membership.clone(),
                    trusted: trusted.clone(),
                    time,
                },
            )
            .unwrap();
            let request = CapabilityControlRequest {
                context: crate::capability_control_protocol::CapabilityControlContext {
                    ozmad_control_authorization:
                        crate::capability_control_protocol::OzmadControlAuthorizationContext::test_context(),
                },
                schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
                request_id: "p2-native-observe-ready".into(),
                operation: CapabilityControlOperation::Observe,
                payload: CapabilityDispatchTarget {
                    dispatch_id: dispatch_id.clone(),
                },
            };
            let mut registry = launch_handles.lock().unwrap();
            let mut handler = CapabilityLifecycleHandler::new(
                &mut control,
                &mut service,
                &mut backend,
                &mut registry,
            );
            handler.handle(&authorization, &request).unwrap().0
        };
        assert_eq!(
            o1_observation["lifecycle"]["readiness"]["outcome"],
            serde_json::json!("ready")
        );
        assert_eq!(
            o1_observation["process"]["phase"],
            serde_json::json!("running")
        );
        let observation = control.observe(&service, &dispatch_id).unwrap();
        assert_eq!(
            observation.lifecycle.readiness.unwrap().outcome,
            ReadinessOutcome::Ready
        );
        let readmit = control.start_with_launch_registry(
            &mut service,
            &mut backend,
            &authority,
            CapabilityStartRequest {
                request_id: "p2-native-readmit-unsupported".into(),
                dispatch_id: dispatch_id.clone(),
                expected_revision: revision,
                generation,
                launch_secret: None,
            },
            &mut launch_handles.lock().unwrap(),
        );
        assert!(matches!(
            readmit,
            Err(crate::capability_worker_control::CapabilityWorkerControlError::RecoveryRequired)
        ));
        assert_eq!(backend.starts, 1);
        assert_eq!(backend.live_owners.len(), 1);

        service
            .admission
            .accept_revocation_snapshot(
                &PinnedRevocationVerifier::new(fixtures.revocation_key.verifying_key().to_bytes())
                    .unwrap(),
                &signed_revocations(
                    &fixtures.revocation_key,
                    2,
                    vec![RevokedIdentity {
                        node_id: fixtures.identity.node_id.clone(),
                        public_key_fingerprint: fixtures.identity.public_key_fingerprint.clone(),
                    }],
                ),
                fixtures.now,
            )
            .unwrap();
        let revoked = control
            .revoke_with_launch_registry(
                &mut service,
                &mut backend,
                &dispatch_id,
                MeshRevokedWorkloadStop {
                    identity: fixtures.identity.clone(),
                    workload_id: workload_id.clone(),
                    request_id: step_request("revoke"),
                    expected_workload_revision: revision,
                    now: fixtures.now,
                    now_ms: 1_800_000_100_001,
                },
                &mut launch_handles.lock().unwrap(),
            )
            .unwrap();
        assert!(revoked.observed_stopped);
        assert!(backend.live_owners.is_empty());
        assert_eq!(backend.starts, 1);
        assert_eq!(backend.fences, 1);
        assert_eq!(backend.max_live_owners, 1);
        assert_eq!(launch_handles.lock().unwrap().active_sessions(), 0);
        assert!(matches!(
            control.record_readiness("p2-native-late-readiness", readiness),
            Err(
                crate::capability_worker_control::CapabilityWorkerControlError::Dispatch(
                    crate::capability_dispatch::DispatchStoreError::InvalidTransition
                )
            )
        ));
        assert_eq!(
            native.lock().unwrap().inspect(&workload_id).unwrap().phase,
            crate::workload::ObservedPhase::Stopped
        );
        let stop_request_id = step_request("stop");
        let stop_result = {
            let authorization = AuthorizedCapabilityLifecycle::from_verified_policy(
                VerifiedCapabilityLifecycleContext {
                    operation: CapabilityControlOperation::Stop,
                    controller_id: "controller-test".into(),
                    dispatch_id: dispatch_id.clone(),
                    request_id: stop_request_id.clone(),
                    generation,
                    credential: membership.clone(),
                    trusted: trusted.clone(),
                    time,
                },
            )
            .unwrap();
            let request = CapabilityControlRequest {
                context: crate::capability_control_protocol::CapabilityControlContext {
                    ozmad_control_authorization:
                        crate::capability_control_protocol::OzmadControlAuthorizationContext::test_context(),
                },
                schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
                request_id: stop_request_id,
                operation: CapabilityControlOperation::Stop,
                payload: CapabilityDispatchTarget {
                    dispatch_id: dispatch_id.clone(),
                },
            };
            let mut registry = launch_handles.lock().unwrap();
            let mut handler = CapabilityLifecycleHandler::new(
                &mut control,
                &mut service,
                &mut backend,
                &mut registry,
            );
            handler.handle(&authorization, &request).unwrap().0
        };
        assert_eq!(stop_result["effect"]["observed_stopped"], true);
        assert_eq!(backend.fences, 1, "stop after revoke is idempotent");
        let held = service
            .admission
            .coordinator
            .held_capacity("node-local")
            .unwrap();
        assert_eq!(held.cpu_millis, 1000);
        assert_eq!(held.memory_bytes, 1024);
        assert_eq!(held.process_count, 10);

        drop(control);
        drop(service);
        let reopened = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        assert!(matches!(
            reopened.lifecycle(&dispatch_id).unwrap().phase,
            crate::capability_dispatch::DispatchPhase::Revoked { .. }
        ));
        drop(reopened);
        worker_shutdown.store(true, Ordering::Release);
        worker_server.join().unwrap().unwrap();
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn capability_control_journals_start_and_fence_before_backend_effects() {
        use crate::capability_dispatch::{
            QualifiedRef, SdkLeaseScopeKind, SdkServiceDispatchLease,
        };
        use crate::capability_launch::CapabilityLaunchRegistry;
        use crate::capability_worker_control::{
            CapabilityDispatchIntent, CapabilityPrepareRequest, CapabilityStartRequest,
            CapabilityWorkerControl, VerifiedWorkloadAuthority,
        };

        let fixtures = fixtures();
        let membership = signed_credential(
            &fixtures.membership_key,
            &fixtures.identity,
            &["mesh.lease.start", "mesh.lease.stop"],
        );
        let mut trusted = context(fixtures.identity.clone());
        trusted.request_id = "workload-submit-1".into();
        let time = LocalAdmissionTime {
            now: fixtures.now,
            now_ms: 1_800_000_100_000,
            max_observation_age_ms: 10_000,
        };
        let authority = VerifiedWorkloadAuthority {
            credential: &membership,
            trusted: &trusted,
            time,
        };
        let dispatch_path = fixtures.directory.join("capability-dispatch.json");
        let mut control = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = JournalCheckingBackend {
            dispatch_path: dispatch_path.clone(),
            observed_start_intent: false,
            observed_fence_intent: false,
            starts: 0,
            fences: 0,
        };
        let submit = workload_submit("node-local");
        let sdk_lease = SdkServiceDispatchLease {
            resource_id: "pty".into(),
            lease_id: "sdk-lease-1".into(),
            use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
            epoch: Some(1),
            scope_kind: SdkLeaseScopeKind::Session,
            scope: crate::capability_dispatch::SdkLeaseScope::Qualified(QualifiedRef {
                mesh: "mesh-a".into(),
                id: "session-1".into(),
            }),
        };
        let intent = CapabilityDispatchIntent {
            controller_id: "controller-test".into(),
            dispatch_id: "dispatch-1".into(),
            manifest_digest: "c".repeat(64),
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
            sdk_leases: vec![sdk_lease.clone()],
        };
        let prepared = control
            .prepare(
                &mut service,
                &mut backend,
                &authority,
                CapabilityPrepareRequest {
                    dispatch_request_id: "dispatch-prepare-1".into(),
                    intent,
                    workload: submit,
                },
            )
            .unwrap();
        assert_eq!(backend.starts, 0, "prepare must not execute the workload");
        let revision = prepared.workload.desired_revision.unwrap();
        assert_eq!(
            control.lifecycle("dispatch-1").unwrap().phase,
            crate::capability_dispatch::DispatchPhase::Prepared
        );

        let mut launches =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let launch_secret = control
            .issue_launch_secret(&mut launches, "dispatch-1", 7)
            .unwrap();
        let start = |launch_secret| CapabilityStartRequest {
            request_id: "start-1".into(),
            dispatch_id: "dispatch-1".into(),
            expected_revision: revision,
            generation: 7,
            launch_secret,
        };
        control
            .start(
                &mut service,
                &mut backend,
                &authority,
                start(Some(launch_secret)),
            )
            .unwrap();
        control
            .start(
                &mut service,
                &mut backend,
                &authority,
                CapabilityStartRequest {
                    launch_secret: None,
                    ..start(None)
                },
            )
            .unwrap();
        assert_eq!(
            backend.starts, 1,
            "exact retry must have one backend effect"
        );
        assert!(
            backend.observed_start_intent,
            "start intent must be durable before backend start"
        );
        control
            .record_readiness(
                "ready-1",
                readiness_for(
                    "dispatch-1".into(),
                    "mesh-workload-1".into(),
                    revision,
                    7,
                    &sdk_lease,
                    prepared.workload.lease_id.clone(),
                    prepared.workload.fencing_token,
                ),
            )
            .unwrap();

        let stopped = control
            .stop(
                &mut service,
                &mut backend,
                &authority,
                "dispatch-1",
                MeshWorkloadStop {
                    workload_id: WorkloadId::parse("mesh-workload-1").unwrap(),
                    request_id: "stop-1".into(),
                    expected_workload_revision: revision,
                    time,
                },
            )
            .unwrap();
        assert!(stopped.observed_stopped);
        assert!(
            backend.observed_fence_intent,
            "fence intent must be durable before backend drain"
        );
        assert_eq!(backend.fences, 1);
        assert_eq!(
            control.lifecycle("dispatch-1").unwrap().phase,
            crate::capability_dispatch::DispatchPhase::Stopped { accepted_epoch: 2 }
        );
        assert!(matches!(
            control.record_readiness(
                "stale-ready-after-stop",
                readiness_for(
                    "dispatch-1".into(),
                    "mesh-workload-1".into(),
                    revision,
                    7,
                    &sdk_lease,
                    prepared.workload.lease_id.clone(),
                    prepared.workload.fencing_token,
                ),
            ),
            Err(
                crate::capability_worker_control::CapabilityWorkerControlError::Dispatch(
                    crate::capability_dispatch::DispatchStoreError::InvalidTransition
                )
            )
        ));

        drop(control);
        let reopened = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        assert!(matches!(
            reopened.lifecycle("dispatch-1").unwrap().phase,
            crate::capability_dispatch::DispatchPhase::Stopped { .. }
        ));
        assert_eq!(backend.starts, 1);
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn capability_control_revoke_journals_intent_before_fence_and_reopens_terminal() {
        use crate::capability_dispatch::{
            QualifiedRef, SdkLeaseScopeKind, SdkServiceDispatchLease,
        };
        use crate::capability_launch::CapabilityLaunchRegistry;
        use crate::capability_worker_control::{
            CapabilityDispatchIntent, CapabilityPrepareRequest, CapabilityStartRequest,
            CapabilityWorkerControl, VerifiedWorkloadAuthority,
        };

        let fixtures = fixtures();
        let membership = workload_credential(&fixtures);
        let mut trusted = context(fixtures.identity.clone());
        trusted.request_id = "workload-submit-1".into();
        let time = admission_time(fixtures.now, 1_800_000_100_000);
        let authority = VerifiedWorkloadAuthority {
            credential: &membership,
            trusted: &trusted,
            time,
        };
        let dispatch_path = fixtures.directory.join("capability-revoke-dispatch.json");
        let mut control = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = JournalCheckingBackend {
            dispatch_path: dispatch_path.clone(),
            observed_start_intent: false,
            observed_fence_intent: false,
            starts: 0,
            fences: 0,
        };
        let prepared = control
            .prepare(
                &mut service,
                &mut backend,
                &authority,
                CapabilityPrepareRequest {
                    dispatch_request_id: "dispatch-prepare-1".into(),
                    intent: CapabilityDispatchIntent {
                        controller_id: "controller-test".into(),
                        dispatch_id: "dispatch-revoke".into(),
                        manifest_digest: "d".repeat(64),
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
                            lease_id: "sdk-lease-revoke".into(),
                            use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                            epoch: Some(1),
                            scope_kind: SdkLeaseScopeKind::Session,
                            scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                                QualifiedRef {
                                    mesh: "mesh-a".into(),
                                    id: "session-1".into(),
                                },
                            ),
                        }],
                    },
                    workload: workload_submit("node-local"),
                },
            )
            .unwrap();
        let mut launches =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let launch_secret = control
            .issue_launch_secret(&mut launches, "dispatch-revoke", 9)
            .unwrap();
        control
            .start(
                &mut service,
                &mut backend,
                &authority,
                CapabilityStartRequest {
                    request_id: "start-revoke".into(),
                    dispatch_id: "dispatch-revoke".into(),
                    expected_revision: prepared.workload.desired_revision.unwrap(),
                    generation: 9,
                    launch_secret: Some(launch_secret),
                },
            )
            .unwrap();
        let verifier =
            PinnedRevocationVerifier::new(fixtures.revocation_key.verifying_key().to_bytes())
                .unwrap();
        service
            .admission
            .accept_revocation_snapshot(
                &verifier,
                &signed_revocations(
                    &fixtures.revocation_key,
                    2,
                    vec![RevokedIdentity {
                        node_id: fixtures.identity.node_id.clone(),
                        public_key_fingerprint: fixtures.identity.public_key_fingerprint.clone(),
                    }],
                ),
                fixtures.now,
            )
            .unwrap();

        let revoked = control
            .revoke(
                &mut service,
                &mut backend,
                "dispatch-revoke",
                MeshRevokedWorkloadStop {
                    identity: fixtures.identity.clone(),
                    workload_id: WorkloadId::parse("mesh-workload-1").unwrap(),
                    request_id: "revoke-1".into(),
                    expected_workload_revision: prepared.workload.desired_revision.unwrap(),
                    now: fixtures.now,
                    now_ms: 1_800_000_100_001,
                },
            )
            .unwrap();
        assert!(revoked.observed_stopped);
        assert!(
            backend.observed_fence_intent,
            "fence intent must precede revoked-workload drain"
        );
        assert_eq!(backend.fences, 1);
        drop(control);
        let mut reopened = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        assert!(matches!(
            reopened.lifecycle("dispatch-revoke").unwrap().phase,
            crate::capability_dispatch::DispatchPhase::Revoked { .. }
        ));
        let stop_after_revoke = reopened
            .stop(
                &mut service,
                &mut backend,
                &authority,
                "dispatch-revoke",
                MeshWorkloadStop {
                    workload_id: WorkloadId::parse("mesh-workload-1").unwrap(),
                    request_id: "stop-after-revoke".into(),
                    expected_workload_revision: prepared.workload.desired_revision.unwrap(),
                    time,
                },
            )
            .unwrap();
        assert!(stop_after_revoke.observed_stopped);
        assert_eq!(backend.starts, 1);
        assert_eq!(backend.fences, 1, "stop after revoke must be idempotent");
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn capability_control_interrupted_start_reopens_then_authorized_stop_fences_once() {
        use crate::capability_dispatch::{
            QualifiedRef, SdkLeaseScopeKind, SdkServiceDispatchLease,
        };
        use crate::capability_launch::CapabilityLaunchRegistry;
        use crate::capability_worker_control::{
            CapabilityDispatchIntent, CapabilityPrepareRequest, CapabilityStartRequest,
            CapabilityWorkerControl, CapabilityWorkerControlError, VerifiedWorkloadAuthority,
        };

        let fixtures = fixtures();
        let membership = workload_credential(&fixtures);
        let mut trusted = context(fixtures.identity.clone());
        trusted.request_id = "workload-submit-1".into();
        let time = admission_time(fixtures.now, 1_800_000_100_000);
        let authority = VerifiedWorkloadAuthority {
            credential: &membership,
            trusted: &trusted,
            time,
        };
        let dispatch_path = fixtures
            .directory
            .join("capability-uncertain-dispatch.json");
        let mut control = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = FakeCgroupBackend {
            fail_start_after_effect_once: true,
            ..FakeCgroupBackend::default()
        };
        let prepared = control
            .prepare(
                &mut service,
                &mut backend,
                &authority,
                CapabilityPrepareRequest {
                    dispatch_request_id: "dispatch-prepare-1".into(),
                    intent: CapabilityDispatchIntent {
                        controller_id: "controller-test".into(),
                        dispatch_id: "dispatch-uncertain".into(),
                        manifest_digest: "e".repeat(64),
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
                            lease_id: "sdk-lease-uncertain".into(),
                            use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                            epoch: Some(1),
                            scope_kind: SdkLeaseScopeKind::Session,
                            scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                                QualifiedRef {
                                    mesh: "mesh-a".into(),
                                    id: "session-1".into(),
                                },
                            ),
                        }],
                    },
                    workload: workload_submit("node-local"),
                },
            )
            .unwrap();
        let mut launches =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let launch_secret = control
            .issue_launch_secret(&mut launches, "dispatch-uncertain", 10)
            .unwrap();
        let start = CapabilityStartRequest {
            request_id: "start-uncertain".into(),
            dispatch_id: "dispatch-uncertain".into(),
            expected_revision: prepared.workload.desired_revision.unwrap(),
            generation: 10,
            launch_secret: Some(launch_secret),
        };
        assert!(matches!(
            control.start(&mut service, &mut backend, &authority, start),
            Err(CapabilityWorkerControlError::StartUncertain { .. })
        ));
        assert_eq!(
            backend.started.len(),
            1,
            "backend effect occurred before lost acknowledgement"
        );
        drop(control);
        let mut reopened = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        assert!(matches!(
            reopened.lifecycle("dispatch-uncertain").unwrap().phase,
            crate::capability_dispatch::DispatchPhase::Uncertain { .. }
        ));
        assert!(matches!(
            reopened.start(
                &mut service,
                &mut backend,
                &authority,
                CapabilityStartRequest {
                    request_id: "start-retry-after-reopen".into(),
                    dispatch_id: "dispatch-uncertain".into(),
                    expected_revision: prepared.workload.desired_revision.unwrap(),
                    generation: 10,
                    launch_secret: None,
                },
            ),
            Err(CapabilityWorkerControlError::RecoveryRequired)
        ));
        assert_eq!(
            backend.started.len(),
            1,
            "reopen must block a blind second start"
        );

        let dispatch = reopened
            .recovery_entries()
            .into_iter()
            .find(|entry| entry.record.dispatch_id == "dispatch-uncertain")
            .expect("uncertain dispatch must be available for recovery");
        let lease_id = dispatch.record.ozma_resource_lease_id.clone();
        let available_before = service
            .admission
            .coordinator
            .held_capacity("node-local")
            .expect("node budget remains available");
        assert!(available_before.cpu_millis < 1000);
        assert!(available_before.memory_bytes < 1024);
        assert!(available_before.process_count < 10);
        assert_eq!(
            service
                .admission
                .coordinator
                .lease(&lease_id)
                .unwrap()
                .phase,
            crate::resource_graph_lease::LeasePhase::Active,
            "uncertain start must retain its reservation before cleanup"
        );

        backend.stops_pending = 1;
        let stop_request = MeshWorkloadStop {
            workload_id: WorkloadId::parse("mesh-workload-1").unwrap(),
            request_id: "stop-after-uncertain-reopen".into(),
            expected_workload_revision: prepared.workload.desired_revision.unwrap(),
            time,
        };
        let pending = reopened
            .stop(
                &mut service,
                &mut backend,
                &authority,
                "dispatch-uncertain",
                stop_request.clone(),
            )
            .unwrap();
        assert!(!pending.observed_stopped);
        assert_eq!(
            reopened.lifecycle("dispatch-uncertain").unwrap().phase,
            crate::capability_dispatch::DispatchPhase::FenceIntent {
                previous_epoch: dispatch.record.ozma_resource_fencing_epoch,
                required_epoch: dispatch.record.ozma_resource_fencing_epoch + 1,
                purpose: crate::capability_dispatch::FencePurpose::Stop,
            }
        );
        assert_eq!(backend.started.len(), 1, "recovery must not start again");
        assert_eq!(backend.stop_commands.len(), 1);
        let command = backend.stop_commands[0].clone();
        assert!(command.required_token > dispatch.record.ozma_resource_fencing_epoch);
        assert_eq!(
            service
                .admission
                .coordinator
                .lease(&lease_id)
                .unwrap()
                .phase,
            crate::resource_graph_lease::LeasePhase::Fencing {
                required_token: command.required_token,
            },
            "missing drain acknowledgement must keep the resource lease fenced and held"
        );
        assert_eq!(
            service.admission.coordinator.held_capacity("node-local"),
            Some(available_before),
            "a pending fence must not release any capacity"
        );

        drop(service);
        drop(reopened);
        let mut service = build_workload_service(&fixtures, false);
        let mut reopened = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        assert!(matches!(
            reopened.lifecycle("dispatch-uncertain").unwrap().phase,
            crate::capability_dispatch::DispatchPhase::FenceIntent {
                purpose: crate::capability_dispatch::FencePurpose::Stop,
                ..
            }
        ));
        assert!(
            reopened
                .recovery_entries()
                .into_iter()
                .find(|entry| entry.record.dispatch_id == "dispatch-uncertain")
                .unwrap()
                .recovery_required
        );
        assert_eq!(
            service
                .admission
                .coordinator
                .lease(&lease_id)
                .unwrap()
                .phase,
            crate::resource_graph_lease::LeasePhase::Fencing {
                required_token: command.required_token,
            },
            "resource lease fence intent must survive service reopen"
        );
        assert_eq!(
            service.admission.coordinator.held_capacity("node-local"),
            Some(available_before),
            "service reopen must preserve the held reservation"
        );
        backend.stops_pending = 0;
        let request_with_changed_id = MeshWorkloadStop {
            request_id: "different-stop-request".into(),
            ..stop_request.clone()
        };
        assert!(matches!(
            reopened.stop(
                &mut service,
                &mut backend,
                &authority,
                "dispatch-uncertain",
                request_with_changed_id,
            ),
            Err(crate::capability_worker_control::CapabilityWorkerControlError::LifecycleConflict)
        ));
        let request_with_changed_revision = MeshWorkloadStop {
            expected_workload_revision: stop_request.expected_workload_revision + 1,
            ..stop_request.clone()
        };
        assert!(matches!(
            reopened.stop(
                &mut service,
                &mut backend,
                &authority,
                "dispatch-uncertain",
                request_with_changed_revision,
            ),
            Err(
                crate::capability_worker_control::CapabilityWorkerControlError::Workload(
                    MeshWorkloadError::Workload(crate::workload::WorkloadError::RequestIdReuse)
                )
            )
        ));
        assert_eq!(backend.stop_commands.len(), 1);
        let stopped = reopened
            .stop(
                &mut service,
                &mut backend,
                &authority,
                "dispatch-uncertain",
                stop_request,
            )
            .unwrap();
        assert!(stopped.observed_stopped);
        assert_eq!(backend.started.len(), 1, "resume must not start again");
        assert_eq!(backend.stop_commands.len(), 2);
        assert_eq!(
            backend.stop_commands[1], command,
            "retry must reuse exact fence"
        );
        let lease = service
            .admission
            .coordinator
            .lease(&lease_id)
            .expect("resource lease remains inspectable after drain");
        assert_eq!(
            lease.phase,
            crate::resource_graph_lease::LeasePhase::Released {
                fenced_at_token: command.required_token,
            },
            "capacity may release only at the exact acknowledged fence epoch"
        );
        let available_after = service
            .admission
            .coordinator
            .held_capacity("node-local")
            .expect("node budget remains available");
        assert_eq!(
            available_after.cpu_millis,
            available_before.cpu_millis + trusted.claim.cpu_millis,
            "drained fence returns this workload's CPU reservation"
        );
        assert_eq!(
            available_after.memory_bytes,
            available_before.memory_bytes + trusted.claim.memory_bytes,
            "drained fence returns this workload's memory reservation"
        );
        assert_eq!(
            available_after.process_count,
            available_before.process_count + trusted.claim.process_count,
            "drained fence returns this workload's process reservation"
        );
        drop(reopened);
        let reopened = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        assert!(matches!(
            reopened.lifecycle("dispatch-uncertain").unwrap().phase,
            crate::capability_dispatch::DispatchPhase::Stopped { accepted_epoch }
                if accepted_epoch == command.required_token
        ));
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn signed_resource_observation_drives_same_graph_workload_admission_after_reopen() {
        let fixtures = fixtures();
        let node_key = SigningKey::from_bytes(&[103; 32]);
        let identity = EnrollmentIdentity {
            node_id: NodeId("node-local".into()),
            public_key_fingerprint: PublicKeyFingerprint(format!(
                "sha256:{:x}",
                Sha256::digest(node_key.verifying_key().to_bytes())
            )),
        };
        let observation_now_unix_ms =
            fixtures.now.duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
        let observation_timestamp_ms = observation_now_unix_ms - 25;
        let monotonic_now_ms = 100;
        let credential = signed_credential(
            &fixtures.membership_key,
            &identity,
            &[
                "mesh.resource.publish",
                "mesh.lease.start",
                "mesh.lease.stop",
            ],
        );
        let denied_credential = signed_credential(
            &fixtures.membership_key,
            &identity,
            &["mesh.lease.start", "mesh.lease.stop"],
        );
        let mut service = build_observation_workload_service(&fixtures);
        let denied_observation = crate::resource_observation::sign_observation(
            &node_key,
            identity.clone(),
            1,
            observation_timestamp_ms,
            ResourceVector {
                cpu_millis: 100,
                memory_bytes: 1024,
                process_count: 8,
            },
        )
        .unwrap();
        assert!(matches!(
            service.ingest_resource_observation(
                &denied_credential,
                &denied_observation,
                fixtures.now,
                monotonic_now_ms,
                5000,
            ),
            Err(MeshWorkloadError::Admission(
                MeshLocalAdmissionError::ResourceObservation(
                    crate::resource_observation::ResourceObservationError::ScopeDenied
                )
            ))
        ));
        service
            .ingest_resource_observation(
                &credential,
                &denied_observation,
                fixtures.now,
                monotonic_now_ms,
                5000,
            )
            .unwrap();
        assert_eq!(
            service.held_capacity("node-local"),
            Some(ResourceVector {
                cpu_millis: 100,
                memory_bytes: 1024,
                process_count: 8,
            })
        );
        drop(service);

        // Reopen the workload service: signed observation and lease admission
        // must resolve through one graph journal and retain the same capacity.
        let mut service = build_observation_workload_service(&fixtures);
        assert_eq!(
            service.held_capacity("node-local"),
            Some(ResourceVector {
                cpu_millis: 100,
                memory_bytes: 1024,
                process_count: 8,
            })
        );
        let mut trusted = context(identity.clone());
        trusted.request_id = "observation-submit-1".into();
        let request = MeshWorkloadSubmit {
            selected_node_id: "node-local".into(),
            request_id: trusted.request_id.clone(),
            expected_store_revision: 0,
            workload_id: WorkloadId::parse("observation-workload-1").unwrap(),
            backend: crate::workload::BackendKind::Wasm,
            artifact_digest: "a".repeat(64),
        };
        let time = LocalAdmissionTime {
            now: fixtures.now,
            now_ms: monotonic_now_ms,
            max_observation_age_ms: 5000,
        };
        let mut backend = FakeCgroupBackend::default();
        assert!(service
            .submit(&mut backend, &credential, &trusted, request.clone(), time,)
            .is_err());
        assert!(backend.started.is_empty());

        let adequate_observation = crate::resource_observation::sign_observation(
            &node_key,
            identity,
            2,
            observation_timestamp_ms,
            ResourceVector {
                cpu_millis: 1000,
                memory_bytes: 2048,
                process_count: 16,
            },
        )
        .unwrap();
        service
            .ingest_resource_observation(
                &credential,
                &adequate_observation,
                fixtures.now,
                monotonic_now_ms + 2,
                5000,
            )
            .unwrap();
        let time = LocalAdmissionTime {
            now: fixtures.now,
            now_ms: monotonic_now_ms + 2,
            max_observation_age_ms: 5000,
        };
        let started = service
            .submit(&mut backend, &credential, &trusted, request.clone(), time)
            .unwrap();
        assert!(started.running);
        assert_eq!(backend.started.len(), 1);
        let replay = service
            .submit(&mut backend, &credential, &trusted, request, time)
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(backend.started.len(), 1);
        let stopped = service
            .stop(
                &mut backend,
                &credential,
                &trusted,
                MeshWorkloadStop {
                    workload_id: WorkloadId::parse("observation-workload-1").unwrap(),
                    request_id: "observation-stop-1".into(),
                    expected_workload_revision: started.desired_revision.unwrap(),
                    time,
                },
            )
            .unwrap();
        assert!(stopped.observed_stopped);
        assert_eq!(
            service.held_capacity("node-local"),
            Some(ResourceVector {
                cpu_millis: 1000,
                memory_bytes: 2048,
                process_count: 16,
            })
        );
        drop(service);
        drop(fixtures);
    }

    #[test]
    fn missing_revocation_anchor_denies_before_lease_or_backend_effects() {
        let fixtures = fixtures();
        let mut service = build_service(&fixtures, false);
        service.anchor = None;
        let credential =
            signed_credential(&fixtures.membership_key, &fixtures.identity, &[START_SCOPE]);
        let trusted = context(fixtures.identity.clone());
        let mut backend = FakeCgroupBackend::default();
        let capacity_before = service.held_capacity("node-local");

        assert!(matches!(
            service.admit_and_start(&mut backend, &credential, &trusted, fixtures.now, 10, 5000,),
            Err(MeshLocalAdmissionError::RevocationAnchorUnavailable)
        ));
        assert!(backend.started.is_empty());
        assert_eq!(service.held_capacity("node-local"), capacity_before);
    }

    pub(crate) fn admission_time(now: SystemTime, now_ms: u64) -> LocalAdmissionTime {
        LocalAdmissionTime {
            now,
            now_ms,
            max_observation_age_ms: 100,
        }
    }

    pub(crate) fn workload_credential(fixtures: &Fixtures) -> SignedMembershipCredential {
        signed_credential(
            &fixtures.membership_key,
            &fixtures.identity,
            &[START_SCOPE, STOP_SCOPE],
        )
    }

    #[test]
    fn local_entrypoint_binds_identity_and_owner_and_holds_until_stop_ack() {
        let fixtures = fixtures();
        let credential = signed_credential(
            &fixtures.membership_key,
            &fixtures.identity,
            &[START_SCOPE, STOP_SCOPE],
        );
        let trusted = context(fixtures.identity.clone());
        let mut service = build_service(&fixtures, false);
        let mut backend = FakeCgroupBackend {
            stops_pending: 1,
            ..FakeCgroupBackend::default()
        };
        let lease = service
            .admit_and_start(
                &mut backend,
                &credential,
                &trusted,
                fixtures.now,
                1_800_000_100_000,
                100,
            )
            .unwrap();
        assert_eq!(lease.owner, "tenant.app");
        assert_eq!(lease.issuer, "node-local");
        assert_eq!(lease.node_id, "node-local");
        assert_eq!(backend.started.len(), 1);
        assert_eq!(backend.started[0].lease_id, lease.lease_id);
        assert_eq!(
            service.held_capacity("node-local"),
            Some(ResourceVector {
                cpu_millis: 600,
                memory_bytes: 512,
                process_count: 6,
            })
        );
        assert_eq!(
            service
                .stop(
                    &mut backend,
                    &credential,
                    &stop_context(&trusted, &lease.lease_id, fixtures.now, 1_800_000_100_001,),
                )
                .unwrap(),
            StopDisposition::PendingFenceOrDrain
        );
        assert_eq!(service.held_capacity("node-local").unwrap().cpu_millis, 600);
        assert_eq!(
            service
                .stop(
                    &mut backend,
                    &credential,
                    &stop_context(&trusted, &lease.lease_id, fixtures.now, 1_800_000_100_001,),
                )
                .unwrap(),
            StopDisposition::Released
        );
        assert_eq!(
            service.held_capacity("node-local").unwrap().cpu_millis,
            1000
        );
        drop(service);

        let mut service = build_service(&fixtures, false);
        let scope_limited =
            signed_credential(&fixtures.membership_key, &fixtures.identity, &[STOP_SCOPE]);
        let starts_before_scope_denial = backend.started.len();
        assert!(matches!(
            service.admit_and_start(
                &mut backend,
                &scope_limited,
                &trusted,
                fixtures.now,
                1_800_000_100_000,
                100,
            ),
            Err(MeshLocalAdmissionError::ScopeDenied)
        ));
        assert_eq!(backend.started.len(), starts_before_scope_denial);
        assert_eq!(
            service.held_capacity("node-local").unwrap().cpu_millis,
            1000
        );
        drop(service);
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn revoked_or_scope_limited_identity_cannot_reserve_a_local_lease() {
        let fixtures = fixtures();
        let credential =
            signed_credential(&fixtures.membership_key, &fixtures.identity, &[START_SCOPE]);
        let trusted = context(fixtures.identity.clone());
        let mut service = build_service(&fixtures, true);
        let mut backend = FakeCgroupBackend::default();
        assert!(matches!(
            service.admit_and_start(
                &mut backend,
                &credential,
                &trusted,
                fixtures.now,
                1_800_000_100_000,
                100,
            ),
            Err(MeshLocalAdmissionError::Membership(
                MembershipUseError::Credential(MembershipCredentialError::IdentityRevoked)
            ))
        ));
        assert!(backend.started.is_empty());
        assert_eq!(
            service.held_capacity("node-local").unwrap().cpu_millis,
            1000
        );
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn remote_top_ranked_candidate_is_never_started_by_local_backend() {
        let fixtures = fixtures();
        let credential =
            signed_credential(&fixtures.membership_key, &fixtures.identity, &[START_SCOPE]);
        let trusted = context(fixtures.identity.clone());
        let mut service = build_service(&fixtures, false);
        let mut backend = FakeCgroupBackend::default();
        let nodes = [
            NodeCapacity {
                node_id: "node-local".into(),
                available: ResourceVector {
                    cpu_millis: 2_000,
                    memory_bytes: 2_048,
                    process_count: 20,
                },
                observed_at_ms: 1_800_000_100_000,
            },
            NodeCapacity {
                node_id: "node-remote".into(),
                available: ResourceVector {
                    cpu_millis: 800,
                    memory_bytes: 600,
                    process_count: 5,
                },
                observed_at_ms: 1_800_000_100_000,
            },
        ];
        let target =
            select_placement_target(&nodes, trusted.claim, 1_800_000_100_000, 100).unwrap();
        assert_eq!(target, "node-remote");
        assert!(matches!(
            service.admit_selected_local_target(
                &target,
                &mut backend,
                &credential,
                &trusted,
                LocalAdmissionTime {
                    now: fixtures.now,
                    now_ms: 1_800_000_100_000,
                    max_observation_age_ms: 100,
                },
            ),
            Err(MeshLocalAdmissionError::RemotePlacementTarget(node)) if node == "node-remote"
        ));
        assert!(backend.started.is_empty());
        assert_eq!(
            service.held_capacity("node-local").unwrap().cpu_millis,
            1000
        );
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn selected_local_target_rechecks_membership_before_backend_start() {
        let fixtures = fixtures();
        let credential =
            signed_credential(&fixtures.membership_key, &fixtures.identity, &[START_SCOPE]);
        let trusted = context(fixtures.identity.clone());
        let mut service = build_service(&fixtures, false);
        let mut backend = FakeCgroupBackend::default();
        let nodes = [NodeCapacity {
            node_id: "node-local".into(),
            available: trusted.claim,
            observed_at_ms: 1_800_000_100_000,
        }];
        let target =
            select_placement_target(&nodes, trusted.claim, 1_800_000_100_000, 100).unwrap();
        service
            .accept_revocation_snapshot(
                &PinnedRevocationVerifier::new(fixtures.revocation_key.verifying_key().to_bytes())
                    .unwrap(),
                &signed_revocations(
                    &fixtures.revocation_key,
                    2,
                    vec![RevokedIdentity {
                        node_id: fixtures.identity.node_id.clone(),
                        public_key_fingerprint: fixtures.identity.public_key_fingerprint.clone(),
                    }],
                ),
                fixtures.now,
            )
            .unwrap();

        assert!(matches!(
            service.admit_selected_local_target(
                &target,
                &mut backend,
                &credential,
                &trusted,
                LocalAdmissionTime {
                    now: fixtures.now,
                    now_ms: 1_800_000_100_000,
                    max_observation_age_ms: 100,
                },
            ),
            Err(MeshLocalAdmissionError::Membership(
                MembershipUseError::Credential(MembershipCredentialError::IdentityRevoked)
            ))
        ));
        assert!(backend.started.is_empty());
        assert_eq!(
            service.held_capacity("node-local").unwrap().cpu_millis,
            1000
        );
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn persisted_revocation_after_reservation_survives_reopen_and_blocks_start() {
        let fixtures = fixtures();
        let credential =
            signed_credential(&fixtures.membership_key, &fixtures.identity, &[START_SCOPE]);
        let trusted = context(fixtures.identity.clone());
        let mut service = build_service(&fixtures, false);
        let time = LocalAdmissionTime {
            now: fixtures.now,
            now_ms: 1_800_000_100_000,
            max_observation_age_ms: 100,
        };
        let lease = service
            .reserve_selected_local_target("node-local", &credential, &trusted, time)
            .unwrap();
        assert_eq!(service.held_capacity("node-local").unwrap().cpu_millis, 600);

        let verifier =
            PinnedRevocationVerifier::new(fixtures.revocation_key.verifying_key().to_bytes())
                .unwrap();
        service
            .accept_revocation_snapshot(
                &verifier,
                &signed_revocations(
                    &fixtures.revocation_key,
                    2,
                    vec![RevokedIdentity {
                        node_id: fixtures.identity.node_id.clone(),
                        public_key_fingerprint: fixtures.identity.public_key_fingerprint.clone(),
                    }],
                ),
                fixtures.now,
            )
            .unwrap();
        drop(service);

        // Reopen both durable authorities. The reservation remains held and
        // the accepted revocation head is loaded before any backend effect.
        let mut reopened = build_service(&fixtures, true);
        let mut backend = FakeCgroupBackend::default();
        assert!(matches!(
            reopened.start_reserved(
                &mut backend,
                &credential,
                &trusted,
                &lease.lease_id,
                fixtures.now,
                time.now_ms,
            ),
            Err(MeshLocalAdmissionError::Membership(
                MembershipUseError::Credential(MembershipCredentialError::IdentityRevoked)
            ))
        ));
        assert!(backend.started.is_empty());
        assert_eq!(
            reopened.held_capacity("node-local").unwrap().cpu_millis,
            600
        );
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn current_signed_revocation_can_fence_an_already_started_local_lease() {
        let fixtures = fixtures();
        let credential =
            signed_credential(&fixtures.membership_key, &fixtures.identity, &[START_SCOPE]);
        let trusted = context(fixtures.identity.clone());
        let mut admission = build_service(&fixtures, false);
        let time = LocalAdmissionTime {
            now: fixtures.now,
            now_ms: 1_800_000_100_000,
            max_observation_age_ms: 100,
        };
        let lease = admission
            .reserve_selected_local_target("node-local", &credential, &trusted, time)
            .unwrap();
        let mut backend = FakeCgroupBackend::default();
        admission
            .start_reserved(
                &mut backend,
                &credential,
                &trusted,
                &lease.lease_id,
                fixtures.now,
                time.now_ms,
            )
            .unwrap();
        assert_eq!(backend.started.len(), 1);

        assert!(matches!(
            admission.stop_revoked_lease(
                &mut backend,
                &fixtures.identity,
                &lease.lease_id,
                fixtures.now,
                time.now_ms,
            ),
            Err(MeshLocalAdmissionError::IdentityNotRevoked)
        ));
        assert!(backend.stop_commands.is_empty());

        let verifier =
            PinnedRevocationVerifier::new(fixtures.revocation_key.verifying_key().to_bytes())
                .unwrap();
        admission
            .accept_revocation_snapshot(
                &verifier,
                &signed_revocations(
                    &fixtures.revocation_key,
                    2,
                    vec![RevokedIdentity {
                        node_id: fixtures.identity.node_id.clone(),
                        public_key_fingerprint: fixtures.identity.public_key_fingerprint.clone(),
                    }],
                ),
                fixtures.now,
            )
            .unwrap();
        assert_eq!(
            admission
                .stop_revoked_lease(
                    &mut backend,
                    &fixtures.identity,
                    &lease.lease_id,
                    fixtures.now,
                    time.now_ms,
                )
                .unwrap(),
            StopDisposition::Released
        );
        assert_eq!(backend.stop_commands.len(), 1);
        assert_eq!(
            admission.held_capacity("node-local").unwrap().cpu_millis,
            1000
        );
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn selected_local_target_rechecks_current_capacity_after_ranking() {
        let fixtures = fixtures();
        let credential =
            signed_credential(&fixtures.membership_key, &fixtures.identity, &[START_SCOPE]);
        let mut service = build_service(&fixtures, false);
        let mut backend = FakeCgroupBackend::default();
        let nodes = [NodeCapacity {
            node_id: "node-local".into(),
            available: ResourceVector {
                cpu_millis: 1000,
                memory_bytes: 1024,
                process_count: 10,
            },
            observed_at_ms: 1_800_000_100_000,
        }];
        for sequence in 1..=3 {
            let mut trusted = context(fixtures.identity.clone());
            trusted.request_id = format!("trusted-request-{sequence}");
            let target =
                select_placement_target(&nodes, trusted.claim, 1_800_000_100_000, 100).unwrap();
            assert_eq!(target, "node-local");
            let result = service.admit_selected_local_target(
                &target,
                &mut backend,
                &credential,
                &trusted,
                LocalAdmissionTime {
                    now: fixtures.now,
                    now_ms: 1_800_000_100_000 + sequence,
                    max_observation_age_ms: 100,
                },
            );
            if sequence < 3 {
                result.unwrap();
            } else {
                assert!(matches!(
                    result,
                    Err(MeshLocalAdmissionError::Coordinator(_))
                ));
            }
        }
        assert_eq!(backend.started.len(), 2);
        assert_eq!(service.held_capacity("node-local").unwrap().cpu_millis, 200);
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn mesh_workload_remote_or_revoked_target_denies_before_desired_state_or_backend() {
        let fixtures = fixtures();
        let credential = workload_credential(&fixtures);
        let trusted = context(fixtures.identity.clone());
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = FakeCgroupBackend::default();
        assert!(matches!(
            service.submit(
                &mut backend,
                &credential,
                &trusted,
                workload_submit("node-remote"),
                admission_time(fixtures.now, 1_800_000_100_000),
            ),
            Err(MeshWorkloadError::Admission(
                MeshLocalAdmissionError::RemotePlacementTarget(node)
            )) if node == "node-remote"
        ));
        assert_eq!(service.workloads().snapshot().revision(), 0);
        assert!(backend.started.is_empty());
        assert_eq!(
            service.held_capacity("node-local").unwrap().cpu_millis,
            1000
        );
        drop(service);

        let mut service = build_workload_service(&fixtures, true);
        assert!(matches!(
            service.submit(
                &mut backend,
                &credential,
                &trusted,
                workload_submit("node-local"),
                admission_time(fixtures.now, 1_800_000_100_000),
            ),
            Err(MeshWorkloadError::Admission(
                MeshLocalAdmissionError::Membership(MembershipUseError::Credential(
                    MembershipCredentialError::IdentityRevoked
                ))
            ))
        ));
        assert_eq!(service.workloads().snapshot().revision(), 0);
        assert!(backend.started.is_empty());
        assert_eq!(
            service.held_capacity("node-local").unwrap().cpu_millis,
            1000
        );
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn mesh_workload_persists_desired_before_start_and_exact_replay_does_not_restart() {
        let fixtures = fixtures();
        let credential = workload_credential(&fixtures);
        let trusted = context(fixtures.identity.clone());
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = FakeCgroupBackend::default();
        let time = admission_time(fixtures.now, 1_800_000_100_000);
        let prepared = service
            .prepare(
                &mut backend,
                &credential,
                &trusted,
                workload_submit("node-local"),
                time,
            )
            .unwrap();
        assert_eq!(prepared.disposition, MutationDisposition::DesiredCommitted);
        assert!(!prepared.replayed);
        assert!(backend.started.is_empty());
        let id = WorkloadId::parse("mesh-workload-1").unwrap();
        let desired = service.workloads().snapshot().desired(&id).unwrap().clone();
        assert_eq!(desired.phase, DesiredPhase::Running);
        assert_eq!(
            desired.admission_reservation_id.as_deref(),
            Some(prepared.lease_id.as_str())
        );
        assert_eq!(prepared.node_id, "node-local");
        assert_eq!(prepared.fencing_token, 1);
        assert_eq!(desired.revision, prepared.desired_revision.unwrap());
        assert!(!service
            .workloads()
            .snapshot()
            .observed(&id)
            .is_some_and(|observed| observed.phase == ObservedPhase::Running));

        assert!(matches!(
            service.start_prepared(
                &mut backend,
                &credential,
                &trusted,
                &id,
                desired.revision + 1,
                time
            ),
            Err(MeshWorkloadError::RevisionConflict)
        ));
        assert!(backend.started.is_empty());
        let first = service
            .start_prepared(
                &mut backend,
                &credential,
                &trusted,
                &id,
                desired.revision,
                time,
            )
            .unwrap();
        assert_eq!(first.lease_id, prepared.lease_id);
        assert_eq!(first.node_id, prepared.node_id);
        assert_eq!(first.fencing_token, prepared.fencing_token);
        assert!(first.running);
        let observed = service.workloads().snapshot().observed(&id).unwrap();
        assert_eq!(observed.phase, ObservedPhase::Running);
        assert_eq!(observed.applied_revision, Some(desired.revision));
        assert_eq!(backend.started.len(), 1);

        let replay = service
            .start_prepared(
                &mut backend,
                &credential,
                &trusted,
                &id,
                desired.revision,
                admission_time(fixtures.now, 1_800_000_100_001),
            )
            .unwrap();
        assert!(replay.running);
        assert_eq!(replay.lease_id, first.lease_id);
        assert_eq!(backend.started.len(), 1);
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn mesh_workload_prepare_reuses_only_the_exact_authorized_reserved_lease() {
        let fixtures = fixtures();
        let credential = workload_credential(&fixtures);
        let trusted = context(fixtures.identity.clone());
        let time = admission_time(fixtures.now, 1_800_000_100_000);
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = FakeCgroupBackend::default();
        let lease = service
            .admission
            .reserve_selected_local_target("node-local", &credential, &trusted, time)
            .unwrap();

        assert!(matches!(
            service.prepare_with_reserved_lease(
                &mut backend,
                &credential,
                &trusted,
                "missing-lease",
                workload_submit("node-local"),
                time,
            ),
            Err(MeshWorkloadError::Admission(
                MeshLocalAdmissionError::LeaseBindingMismatch
            ))
        ));
        assert!(matches!(
            service.prepare_with_reserved_lease(
                &mut backend,
                &credential,
                &trusted,
                &lease.lease_id,
                workload_submit("node-remote"),
                time,
            ),
            Err(MeshWorkloadError::Admission(
                MeshLocalAdmissionError::LeaseBindingMismatch
            ))
        ));
        let id = WorkloadId::parse("mesh-workload-1").unwrap();
        assert_eq!(service.workloads().snapshot().revision(), 0);
        assert!(service.workloads().snapshot().desired(&id).is_none());
        assert!(backend.started.is_empty());

        let prepared = service
            .prepare_with_reserved_lease(
                &mut backend,
                &credential,
                &trusted,
                &lease.lease_id,
                workload_submit("node-local"),
                time,
            )
            .unwrap();
        assert_eq!(prepared.disposition, MutationDisposition::DesiredCommitted);
        assert_eq!(prepared.lease_id, lease.lease_id);
        assert_eq!(prepared.node_id, lease.node_id);
        assert_eq!(prepared.fencing_token, lease.fencing_token);
        let desired = service.workloads().snapshot().desired(&id).unwrap();
        assert_eq!(
            desired.admission_reservation_id.as_deref(),
            Some(lease.lease_id.as_str())
        );
        assert_eq!(desired.revision, prepared.desired_revision.unwrap());
        assert!(backend.started.is_empty());
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn mesh_workload_lost_start_result_survives_reopen_without_relaunch() {
        let fixtures = fixtures();
        let credential = workload_credential(&fixtures);
        let trusted = context(fixtures.identity.clone());
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = FakeCgroupBackend {
            fail_start_after_effect_once: true,
            ..FakeCgroupBackend::default()
        };
        let time = admission_time(fixtures.now, 1_800_000_100_000);
        let prepared = service
            .prepare(
                &mut backend,
                &credential,
                &trusted,
                workload_submit("node-local"),
                time,
            )
            .unwrap();
        let id = WorkloadId::parse("mesh-workload-1").unwrap();
        let revision = prepared.desired_revision.unwrap();
        assert!(matches!(
            service.start_prepared(&mut backend, &credential, &trusted, &id, revision, time),
            Err(MeshWorkloadError::UncertainBackend)
        ));
        assert_eq!(
            service.workloads().snapshot().observed(&id).unwrap().phase,
            ObservedPhase::Lost
        );
        assert_eq!(service.held_capacity("node-local").unwrap().cpu_millis, 600);
        drop(service);

        let mut service = build_workload_service(&fixtures, false);
        assert!(matches!(
            service.start_prepared(
                &mut backend,
                &credential,
                &trusted,
                &id,
                revision,
                admission_time(fixtures.now, 1_800_000_100_001),
            ),
            Err(MeshWorkloadError::UncertainBackend)
        ));
        assert_eq!(backend.started.len(), 1);
        assert_eq!(service.held_capacity("node-local").unwrap().cpu_millis, 600);
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn mesh_workload_capacity_releases_only_after_stop_ack_and_observed_revision() {
        let fixtures = fixtures();
        let credential = workload_credential(&fixtures);
        let trusted = context(fixtures.identity.clone());
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = FakeCgroupBackend {
            stops_pending: 1,
            ..FakeCgroupBackend::default()
        };
        let started = service
            .submit(
                &mut backend,
                &credential,
                &trusted,
                workload_submit("node-local"),
                admission_time(fixtures.now, 1_800_000_100_000),
            )
            .unwrap();
        let id = WorkloadId::parse("mesh-workload-1").unwrap();
        let first_stop = service
            .stop(
                &mut backend,
                &credential,
                &trusted,
                MeshWorkloadStop {
                    workload_id: id.clone(),
                    request_id: "workload-stop-1".into(),
                    expected_workload_revision: started.desired_revision.unwrap(),
                    time: admission_time(fixtures.now, 1_800_000_100_001),
                },
            )
            .unwrap();
        assert_eq!(first_stop.disposition, StopDisposition::PendingFenceOrDrain);
        assert!(!first_stop.observed_stopped);
        assert_eq!(service.held_capacity("node-local").unwrap().cpu_millis, 600);
        let desired = service.workloads().snapshot().desired(&id).unwrap();
        let observed = service.workloads().snapshot().observed(&id).unwrap();
        assert_eq!(desired.phase, DesiredPhase::Stopped);
        assert_eq!(observed.phase, ObservedPhase::Lost);
        assert_eq!(observed.applied_revision, Some(desired.revision));

        let second_stop = service
            .stop(
                &mut backend,
                &credential,
                &trusted,
                MeshWorkloadStop {
                    workload_id: id.clone(),
                    request_id: "workload-stop-1".into(),
                    expected_workload_revision: started.desired_revision.unwrap(),
                    time: admission_time(fixtures.now, 1_800_000_100_002),
                },
            )
            .unwrap();
        assert_eq!(second_stop.disposition, StopDisposition::Released);
        assert!(second_stop.observed_stopped);
        assert_eq!(
            service.held_capacity("node-local").unwrap().cpu_millis,
            1000
        );
        let desired = service.workloads().snapshot().desired(&id).unwrap();
        let observed = service.workloads().snapshot().observed(&id).unwrap();
        assert_eq!(desired.phase, DesiredPhase::Stopped);
        assert_eq!(observed.phase, ObservedPhase::Stopped);
        assert_eq!(observed.applied_revision, Some(desired.revision));
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn staged_mesh_stop_exposes_fence_command_before_effect_and_confirmation() {
        let fixtures = fixtures();
        let credential = workload_credential(&fixtures);
        let trusted = context(fixtures.identity.clone());
        let time = admission_time(fixtures.now, 1_800_000_100_000);
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = FakeCgroupBackend::default();
        let prepared = service
            .prepare(
                &mut backend,
                &credential,
                &trusted,
                workload_submit("node-local"),
                time,
            )
            .unwrap();
        let id = WorkloadId::parse("mesh-workload-1").unwrap();
        let running_revision = prepared.desired_revision.unwrap();
        service
            .start_prepared(
                &mut backend,
                &credential,
                &trusted,
                &id,
                running_revision,
                time,
            )
            .unwrap();

        let intent = service
            .prepare_stop_intent(
                &credential,
                &trusted,
                MeshWorkloadStop {
                    workload_id: id.clone(),
                    request_id: "stop-staged".into(),
                    expected_workload_revision: running_revision,
                    time,
                },
            )
            .unwrap();
        assert_eq!(intent.lease_id, prepared.lease_id);
        assert_eq!(intent.desired_revision, running_revision + 1);
        assert_eq!(backend.started.len(), 1);
        assert_eq!(backend.started[0].lease_id, intent.lease_id);

        let command = service
            .begin_stop_fence(&credential, &trusted, &intent, time)
            .unwrap();
        assert_eq!(command.lease_id, intent.lease_id);
        assert!(command.required_token > command.previous_token);
        assert_eq!(backend.started.len(), 1);
        assert_eq!(backend.started[0].lease_id, intent.lease_id);
        assert!(backend.stop_commands.is_empty());
        assert_eq!(
            service.held_capacity("node-local"),
            Some(ResourceVector {
                cpu_millis: 600,
                memory_bytes: 512,
                process_count: 6,
            })
        );

        let acknowledgement = service
            .perform_stop_fence(&mut backend, &credential, &trusted, &intent, &command, time)
            .unwrap()
            .unwrap();
        assert_eq!(acknowledgement.accepted_token, command.required_token);
        assert_eq!(backend.stop_commands.len(), 1);
        assert_eq!(backend.stop_commands[0], command);
        assert_eq!(
            service.held_capacity("node-local"),
            Some(ResourceVector {
                cpu_millis: 600,
                memory_bytes: 512,
                process_count: 6,
            }),
            "backend acknowledgement alone cannot release capacity"
        );

        let completed = service
            .confirm_stop_fence(&intent, &command, Some(acknowledgement))
            .unwrap();
        assert_eq!(completed.disposition, StopDisposition::Released);
        assert!(completed.observed_stopped);
        assert_eq!(
            service.workloads().snapshot().observed(&id).unwrap().phase,
            ObservedPhase::Stopped
        );
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn revoked_mesh_workload_persists_stop_and_retries_until_fence_drain() {
        let fixtures = fixtures();
        let credential = workload_credential(&fixtures);
        let trusted = context(fixtures.identity.clone());
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = FakeCgroupBackend {
            stops_pending: 1,
            ..FakeCgroupBackend::default()
        };
        let started = service
            .submit(
                &mut backend,
                &credential,
                &trusted,
                workload_submit("node-local"),
                admission_time(fixtures.now, 1_800_000_100_000),
            )
            .unwrap();
        let id = WorkloadId::parse("mesh-workload-1").unwrap();
        let original_revision = started.desired_revision.unwrap();

        let request = || MeshRevokedWorkloadStop {
            identity: fixtures.identity.clone(),
            workload_id: id.clone(),
            request_id: "revocation-stop-1".into(),
            expected_workload_revision: original_revision,
            now: fixtures.now,
            now_ms: 1_800_000_100_001,
        };
        assert!(matches!(
            service.stop_revoked(&mut backend, request()),
            Err(MeshWorkloadError::Admission(
                MeshLocalAdmissionError::IdentityNotRevoked
            ))
        ));
        assert_eq!(
            service
                .workloads()
                .snapshot()
                .desired(&id)
                .unwrap()
                .revision,
            original_revision,
            "an unrevoked identity must not mutate desired workload state"
        );
        assert!(backend.stop_commands.is_empty());

        let verifier =
            PinnedRevocationVerifier::new(fixtures.revocation_key.verifying_key().to_bytes())
                .unwrap();
        service
            .admission
            .accept_revocation_snapshot(
                &verifier,
                &signed_revocations(
                    &fixtures.revocation_key,
                    2,
                    vec![RevokedIdentity {
                        node_id: fixtures.identity.node_id.clone(),
                        public_key_fingerprint: fixtures.identity.public_key_fingerprint.clone(),
                    }],
                ),
                fixtures.now,
            )
            .unwrap();

        let pending = service.stop_revoked(&mut backend, request()).unwrap();
        assert_eq!(pending.disposition, StopDisposition::PendingFenceOrDrain);
        assert!(!pending.observed_stopped);
        assert_eq!(
            service.workloads().snapshot().desired(&id).unwrap().phase,
            DesiredPhase::Stopped
        );
        let observed = service.workloads().snapshot().observed(&id).unwrap();
        assert_eq!(observed.phase, ObservedPhase::Lost);
        assert_eq!(observed.applied_revision, Some(pending.desired_revision));
        assert_eq!(service.held_capacity("node-local").unwrap().cpu_millis, 600);

        // Reopen both journals with the same signed revocation head. The
        // exact cleanup retry must reuse the stopped intent and fence command.
        drop(service);
        let mut service = build_workload_service(&fixtures, true);
        assert_eq!(service.held_capacity("node-local").unwrap().cpu_millis, 600);

        let released = service.stop_revoked(&mut backend, request()).unwrap();
        assert!(released.observed_stopped);
        assert_eq!(released.disposition, StopDisposition::Released);
        assert_eq!(released.desired_revision, pending.desired_revision);
        assert_eq!(backend.stop_commands.len(), 2);
        assert_eq!(
            service.held_capacity("node-local").unwrap().cpu_millis,
            1000
        );
        let observed = service.workloads().snapshot().observed(&id).unwrap();
        assert_eq!(observed.phase, ObservedPhase::Stopped);
        assert_eq!(observed.applied_revision, Some(released.desired_revision));
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    struct TestMeshBrokerPolicy {
        membership_key: SigningKey,
        identity: EnrollmentIdentity,
        owner: WorkloadOwnerId,
        now: SystemTime,
    }

    impl crate::mesh_workload_broker::MeshWorkloadBrokerPolicy<()> for TestMeshBrokerPolicy {
        fn authorize_submit(
            &mut self,
            _context: &(),
            request_id: &str,
            body: &crate::mesh_workload_broker::MeshSubmitRequest,
        ) -> Result<crate::mesh_workload_broker::AuthorizedMeshWorkload, crate::broker::BrokerFault>
        {
            let mut trusted = context(self.identity.clone());
            trusted.request_id = request_id.to_owned();
            trusted.workload_digest = body.artifact_digest.clone();
            Ok(crate::mesh_workload_broker::AuthorizedMeshWorkload {
                identity: self.identity.clone(),
                owner: self.owner.clone(),
                credential: signed_credential(
                    &self.membership_key,
                    &self.identity,
                    &[START_SCOPE, STOP_SCOPE],
                ),
                trusted,
                selected_node_id: "node-local".into(),
                time: admission_time(self.now, 1_800_000_100_000),
                backend: body.backend,
            })
        }

        fn authorize_get(
            &mut self,
            _context: &(),
            _workload_id: &WorkloadId,
        ) -> Result<WorkloadOwnerId, crate::broker::BrokerFault> {
            Ok(self.owner.clone())
        }

        fn authorize_stop(
            &mut self,
            _context: &(),
            request_id: &str,
            _workload_id: &WorkloadId,
        ) -> Result<crate::mesh_workload_broker::AuthorizedMeshWorkload, crate::broker::BrokerFault>
        {
            let mut trusted = context(self.identity.clone());
            trusted.request_id = request_id.to_owned();
            Ok(crate::mesh_workload_broker::AuthorizedMeshWorkload {
                identity: self.identity.clone(),
                owner: self.owner.clone(),
                credential: signed_credential(
                    &self.membership_key,
                    &self.identity,
                    &[START_SCOPE, STOP_SCOPE],
                ),
                trusted,
                selected_node_id: "node-local".into(),
                time: admission_time(self.now, 1_800_000_100_002),
                backend: BackendKind::Wasm,
            })
        }
    }

    fn mesh_broker_request(
        request_id: &str,
        operation: crate::broker::Operation,
        payload: serde_json::Value,
    ) -> crate::broker::BrokerRequest {
        crate::broker::BrokerRequest {
            protocol_version: crate::broker::PROTOCOL_VERSION,
            request_id: request_id.into(),
            operation,
            payload: crate::broker::StrictJson(payload),
        }
    }

    #[test]
    fn mesh_workload_broker_composes_submit_get_stop() {
        let fixtures = fixtures();
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = FakeCgroupBackend::default();
        let policy = TestMeshBrokerPolicy {
            membership_key: fixtures.membership_key.clone(),
            identity: fixtures.identity.clone(),
            owner: WorkloadOwnerId::parse("tenant.app").unwrap(),
            now: fixtures.now,
        };
        let mut handler = crate::mesh_workload_broker::MeshWorkloadBrokerService::new(
            &mut service,
            &mut backend,
            policy,
        );
        let submit = handler
            .handle(
                &(),
                &mesh_broker_request(
                    "broker-submit-1",
                    crate::broker::Operation::MeshWorkloadSubmit,
                    serde_json::json!({
                        "expected_store_revision": 0,
                        "workload_id": "broker-workload-1",
                        "backend": "wasm",
                        "artifact_digest": "a".repeat(64)
                    }),
                ),
            )
            .unwrap();
        assert_eq!(submit["running"], true);
        assert_eq!(submit["replayed"], false);

        let get = handler
            .handle(
                &(),
                &mesh_broker_request(
                    "broker-get-1",
                    crate::broker::Operation::MeshWorkloadGet,
                    serde_json::json!({ "workload_id": "broker-workload-1" }),
                ),
            )
            .unwrap();
        assert_eq!(get["desired"]["phase"], "running");
        assert_eq!(get["observed"]["phase"], "running");

        let stop = handler
            .handle(
                &(),
                &mesh_broker_request(
                    "broker-stop-1",
                    crate::broker::Operation::MeshWorkloadStop,
                    serde_json::json!({
                        "workload_id": "broker-workload-1",
                        "expected_workload_revision": 1
                    }),
                ),
            )
            .unwrap();
        assert_eq!(stop["disposition"], "released");
        assert_eq!(stop["observed_stopped"], true);
        drop(handler);
        assert_eq!(backend.started.len(), 1);
        assert_eq!(
            service.held_capacity("node-local").unwrap().cpu_millis,
            1000
        );
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[test]
    fn mesh_workload_broker_rejects_client_supplied_owner_and_placement() {
        let fixtures = fixtures();
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = FakeCgroupBackend::default();
        let policy = TestMeshBrokerPolicy {
            membership_key: fixtures.membership_key.clone(),
            identity: fixtures.identity.clone(),
            owner: WorkloadOwnerId::parse("tenant.app").unwrap(),
            now: fixtures.now,
        };
        let mut handler = crate::mesh_workload_broker::MeshWorkloadBrokerService::new(
            &mut service,
            &mut backend,
            policy,
        );
        let result = handler.handle(
            &(),
            &mesh_broker_request(
                "broker-submit-injection",
                crate::broker::Operation::MeshWorkloadSubmit,
                serde_json::json!({
                    "expected_store_revision": 0,
                    "workload_id": "broker-workload-1",
                    "backend": "wasm",
                    "artifact_digest": "a".repeat(64),
                    "owner": "attacker.app",
                    "selected_node_id": "node-remote"
                }),
            ),
        );
        assert_eq!(result, Err(crate::broker::BrokerFault::InvalidRequest));
        drop(handler);
        assert_eq!(service.workloads().snapshot().revision(), 0);
        assert!(backend.started.is_empty());
        fs::remove_dir_all(fixtures.directory).unwrap();
    }

    #[cfg(feature = "qemu-smoke")]
    #[test]
    fn recovered_worker_owner_requires_current_membership_and_exact_dispatch_lease() {
        use crate::capability_dispatch::{
            QualifiedRef, SdkLeaseScope, SdkLeaseScopeKind, SdkServiceDispatchLease,
        };
        use crate::capability_launch::CapabilityLaunchRegistry;
        use crate::capability_worker_control::{
            CapabilityDispatchIntent, CapabilityPrepareRequest, CapabilityStartRequest,
            VerifiedWorkloadAuthority,
        };
        use crate::workload::{BackendKind, WorkloadId};

        let fixtures = fixtures();
        let mut credential = workload_credential(&fixtures);
        let mut trusted = context(fixtures.identity.clone());
        trusted.request_id = "recovery-admit-request".into();
        trusted.workload_digest = "c".repeat(64);
        trusted.ttl_ms = 30_000;
        let time = admission_time(fixtures.now, 1_800_000_100_000);
        let authority = VerifiedWorkloadAuthority {
            credential: &credential,
            trusted: &trusted,
            time,
        };
        let workload_id = WorkloadId::parse("recovered-grid").unwrap();
        let dispatch_id = "dispatch-recovery-owner";
        let sdk_lease = SdkServiceDispatchLease {
            resource_id: "grid".into(),
            lease_id: "sdk-grid-lease".into(),
            use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
            epoch: Some(1),
            scope_kind: SdkLeaseScopeKind::Session,
            scope: SdkLeaseScope::Qualified(QualifiedRef {
                mesh: "mesh-local".into(),
                id: "session-recovery".into(),
            }),
        };
        let dispatch_path = fixtures.directory.join("recovery-owner-dispatch.json");
        let mut control =
            crate::capability_worker_control::CapabilityWorkerControl::open(&dispatch_path)
                .unwrap();
        let mut service = build_workload_service(&fixtures, false);
        let mut backend = FakeCgroupBackend {
            fail_start_after_effect_once: true,
            ..FakeCgroupBackend::default()
        };
        let prepared = control
            .prepare(
                &mut service,
                &mut backend,
                &authority,
                CapabilityPrepareRequest {
                    dispatch_request_id: "dispatch-prepare-recovery".into(),
                    intent: CapabilityDispatchIntent {
                        controller_id: "controller-recovery".into(),
                        dispatch_id: dispatch_id.into(),
                        manifest_digest: "a".repeat(64),
                        template_id: "grid.read".into(),
                        principal: QualifiedRef {
                            mesh: "mesh-local".into(),
                            id: "principal-recovery".into(),
                        },
                        instance: QualifiedRef {
                            mesh: "mesh-local".into(),
                            id: "instance-recovery".into(),
                        },
                        session: QualifiedRef {
                            mesh: "mesh-local".into(),
                            id: "session-recovery".into(),
                        },
                        sdk_leases: vec![sdk_lease.clone()],
                    },
                    workload: MeshWorkloadSubmit {
                        selected_node_id: "node-local".into(),
                        request_id: "workload-recovery-request".into(),
                        expected_store_revision: 0,
                        workload_id: workload_id.clone(),
                        backend: BackendKind::Wasm,
                        artifact_digest: trusted.workload_digest.clone(),
                    },
                },
            )
            .unwrap();
        let generation = 9;
        backend.recovery_binding = Some(crate::native_process::AdoptionBinding {
            dispatch_id: dispatch_id.into(),
            generation,
            fencing_epoch: prepared.workload.fencing_token,
        });
        let socket_path = fixtures.directory.join("recovery-owner-worker.sock");
        let mut launch_registry =
            CapabilityLaunchRegistry::new(socket_path.to_string_lossy().into_owned()).unwrap();
        let launch_secret = control
            .issue_launch_secret(&mut launch_registry, dispatch_id, generation)
            .unwrap();
        let start = control.start_with_launch_registry(
            &mut service,
            &mut backend,
            &authority,
            CapabilityStartRequest {
                request_id: "recovery-owner-start".into(),
                dispatch_id: dispatch_id.into(),
                expected_revision: prepared.workload.desired_revision.unwrap(),
                generation,
                launch_secret: Some(launch_secret),
            },
            &mut launch_registry,
        );
        assert!(matches!(
            start,
            Err(
                crate::capability_worker_control::CapabilityWorkerControlError::StartUncertain { .. }
            )
        ));
        drop(control);
        let mut control =
            crate::capability_worker_control::CapabilityWorkerControl::open(&dispatch_path)
                .unwrap();
        assert!(control.recovery_entries()[0].recovery_required);

        let binding = crate::capability_launch::CapabilityLaunchBinding {
            dispatch_id: dispatch_id.into(),
            generation,
            workload_id: workload_id.as_str().into(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![sdk_lease],
            resource_lease_id: prepared.workload.lease_id.clone(),
            resource_fencing_epoch: prepared.workload.fencing_token,
        };
        let proof = crate::capability_worker_channel::AuthenticatedWorkerReconnect {
            binding: binding.clone(),
            peer_pid: 4242,
            reconnect_handle_digest: "d".repeat(64),
        };

        credential.expires_at_unix = 1_800_000_099;
        credential.signature = fixtures
            .membership_key
            .sign(&credential.canonical_signing_bytes().unwrap())
            .to_bytes();
        let stale_authority = VerifiedWorkloadAuthority {
            credential: &credential,
            trusted: &trusted,
            time,
        };
        assert!(matches!(
            control.adopt_reconnected_worker(&mut service, &mut backend, &stale_authority, &proof,),
            Err(crate::capability_worker_control::CapabilityWorkerControlError::Workload(_))
        ));
        assert_eq!(backend.adoption_calls, 0);

        credential = workload_credential(&fixtures);
        let current_authority = VerifiedWorkloadAuthority {
            credential: &credential,
            trusted: &trusted,
            time,
        };
        let receipt = control
            .adopt_reconnected_worker(&mut service, &mut backend, &current_authority, &proof)
            .unwrap();
        assert_eq!(receipt, "test-adoption-receipt");
        assert_eq!(backend.adoption_calls, 1);
        assert!(control.recovery_entries()[0].recovery_required);
        fs::remove_dir_all(fixtures.directory).unwrap();
    }
}
