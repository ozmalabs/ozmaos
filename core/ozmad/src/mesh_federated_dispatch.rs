//! Draft authority-bound remote placement exchange over existing lease types.
//!
//! The dispatcher is a reusable Core boundary, not a live network adapter. It
//! passes the existing `ResourceLeaseRequest` to an authority adapter and an
//! authenticated target peer, then validates the returned `ResourceLease`.
//! Target adapters must use the existing durable lease model for idempotency
//! and local admission. No authority, revocation feed, or connector is wired
//! into production runtime.

use crate::resource_graph_lease::{LeasePhase, ResourceLease, ResourceLeaseRequest};
use sha2::{Digest, Sha256};
use std::time::SystemTime;

const INTENT_DOMAIN: &[u8] = b"ozmaos/mesh-placement-intent/v1\0";
const MAX_FIELD_BYTES: usize = 256;
const MAX_AUTHORIZATION_BYTES: usize = 4096;
const MAX_OPERATIONS: usize = 16;

/// Exact requester, target, and local lease request to authorize at a remote
/// node. `lease_request.issuer` must be the target node because that node
/// performs final local admission and issues the lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshPlacementIntent {
    pub requester_node_id: String,
    pub target_node_id: String,
    pub lease_request: ResourceLeaseRequest,
}

impl MeshPlacementIntent {
    fn validate(&self) -> Result<(), MeshPlacementError> {
        for value in [
            &self.requester_node_id,
            &self.target_node_id,
            &self.lease_request.request_id,
            &self.lease_request.owner,
            &self.lease_request.workload_digest,
            &self.lease_request.policy_digest,
        ] {
            if value.is_empty()
                || value.len() > MAX_FIELD_BYTES
                || !value.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(MeshPlacementError::InvalidIntent);
            }
        }
        let request = &self.lease_request;
        if self.requester_node_id == self.target_node_id
            || request.issuer != self.target_node_id
            || request.workload_digest.len() != 64
            || !request
                .workload_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || request.policy_digest.len() != 64
            || !request
                .policy_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || request.claim.cpu_millis == 0
            || request.claim.memory_bytes == 0
            || request.claim.process_count == 0
            || request.ttl_ms == 0
            || request.ttl_ms > 300_000
            || request.permitted_operations.is_empty()
            || request.permitted_operations.len() > MAX_OPERATIONS
            || request.permitted_operations.iter().any(|op| {
                op.is_empty() || op.len() > 32 || !op.bytes().all(|b| b.is_ascii_graphic())
            })
        {
            return Err(MeshPlacementError::InvalidIntent);
        }
        Ok(())
    }

    /// Canonical development-draft encoding over the existing lease request.
    /// It binds idempotency, identities, owner, workload/policy digests,
    /// resource claims, TTL, and permitted operations.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, MeshPlacementError> {
        self.validate()?;
        let request = &self.lease_request;
        let mut bytes = INTENT_DOMAIN.to_vec();
        bytes.extend_from_slice(&1u16.to_be_bytes());
        for value in [
            &self.requester_node_id,
            &self.target_node_id,
            &request.request_id,
            &request.owner,
            &request.workload_digest,
            &request.policy_digest,
            &request.issuer,
        ] {
            encode_field(&mut bytes, value)?;
        }
        bytes.extend_from_slice(&request.claim.cpu_millis.to_be_bytes());
        bytes.extend_from_slice(&request.claim.memory_bytes.to_be_bytes());
        bytes.extend_from_slice(&request.claim.process_count.to_be_bytes());
        bytes.extend_from_slice(&request.ttl_ms.to_be_bytes());
        bytes.extend_from_slice(&(request.permitted_operations.len() as u16).to_be_bytes());
        for operation in &request.permitted_operations {
            encode_field(&mut bytes, operation)?;
        }
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<[u8; 32], MeshPlacementError> {
        Ok(Sha256::digest(self.canonical_bytes()?).into())
    }
}

fn encode_field(bytes: &mut Vec<u8>, value: &str) -> Result<(), MeshPlacementError> {
    let length = u16::try_from(value.len()).map_err(|_| MeshPlacementError::InvalidIntent)?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(value.as_bytes());
    Ok(())
}

/// Opaque authority output. The authority adapter must sign or otherwise bind
/// these exact identities, request key, intent digest, workload digest, and
/// expiry, and enforce current membership/revocation before issuing it.
#[derive(Clone, Debug)]
pub struct AuthorityPlacementGrant {
    pub requester_node_id: String,
    pub target_node_id: String,
    pub request_id: String,
    pub workload_digest: String,
    pub intent_digest: [u8; 32],
    pub expires_at: SystemTime,
    pub proof: Vec<u8>,
}

/// Injected coordinator authority. Implementations must fail closed for stale
/// or revoked requester scope and return proof bytes verifiable by the target.
pub trait MeshPlacementAuthority {
    fn authorize(
        &mut self,
        intent: &MeshPlacementIntent,
        intent_digest: [u8; 32],
        now: SystemTime,
    ) -> Result<AuthorityPlacementGrant, MeshPlacementError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemotePlacementReceipt {
    pub requester_node_id: String,
    pub target_node_id: String,
    pub request_id: String,
    pub intent_digest: [u8; 32],
    pub lease: ResourceLease,
}

/// Only a transport adapter that has authenticated the remote target may
/// provide this peer. The target verifies grant proof, local membership and
/// revocation, and local capacity before calling its durable lease model.
/// Existing lease request IDs provide exact replay and changed-body conflict
/// behavior; uncertain replies must be inspected under the same request ID.
pub trait AuthenticatedMeshPlacementPeer {
    fn authenticated_node_id(&self) -> &str;

    fn dispatch(
        &mut self,
        grant: &AuthorityPlacementGrant,
        intent: &MeshPlacementIntent,
    ) -> Result<RemotePlacementReceipt, MeshPlacementError>;
}

pub trait MeshPlacementConnector {
    type Peer: AuthenticatedMeshPlacementPeer;

    fn connect(&mut self, target_node_id: &str) -> Result<Self::Peer, MeshPlacementError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshPlacementError {
    InvalidIntent,
    AuthorityUnavailable,
    InvalidAuthorization,
    StaleAuthorization,
    TransportUnavailable,
    PeerIdentityMismatch,
    RemoteOutcomeUncertain,
}

/// Validate an authority grant and authenticated peer around one remote
/// placement request. A transport error after dispatch or a mismatched reply
/// is reported as uncertain: callers must inspect/reconcile the same request
/// ID and must not launch another owner.
pub struct FederatedPlacementDispatcher<A, C> {
    authority: A,
    connector: C,
}

impl<A, C> FederatedPlacementDispatcher<A, C>
where
    A: MeshPlacementAuthority,
    C: MeshPlacementConnector,
{
    pub fn new(authority: A, connector: C) -> Self {
        Self {
            authority,
            connector,
        }
    }

    pub fn dispatch(
        &mut self,
        intent: MeshPlacementIntent,
        now: SystemTime,
    ) -> Result<RemotePlacementReceipt, MeshPlacementError> {
        let intent_digest = intent.digest()?;
        let grant = self
            .authority
            .authorize(&intent, intent_digest, now)
            .map_err(|_| MeshPlacementError::AuthorityUnavailable)?;
        if grant.requester_node_id != intent.requester_node_id
            || grant.target_node_id != intent.target_node_id
            || grant.request_id != intent.lease_request.request_id
            || grant.workload_digest != intent.lease_request.workload_digest
            || grant.intent_digest != intent_digest
            || grant.proof.is_empty()
            || grant.proof.len() > MAX_AUTHORIZATION_BYTES
        {
            return Err(MeshPlacementError::InvalidAuthorization);
        }
        if grant.expires_at <= now {
            return Err(MeshPlacementError::StaleAuthorization);
        }

        let mut peer = self
            .connector
            .connect(&intent.target_node_id)
            .map_err(|_| MeshPlacementError::TransportUnavailable)?;
        if peer.authenticated_node_id() != intent.target_node_id {
            return Err(MeshPlacementError::PeerIdentityMismatch);
        }
        let receipt = peer
            .dispatch(&grant, &intent)
            .map_err(|_| MeshPlacementError::RemoteOutcomeUncertain)?;
        if !receipt_matches(&receipt, &intent, intent_digest, now) {
            return Err(MeshPlacementError::RemoteOutcomeUncertain);
        }
        Ok(receipt)
    }
}

fn receipt_matches(
    receipt: &RemotePlacementReceipt,
    intent: &MeshPlacementIntent,
    intent_digest: [u8; 32],
    now: SystemTime,
) -> bool {
    let request = &intent.lease_request;
    let lease = &receipt.lease;
    let Some(now_ms) = now
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
    else {
        return false;
    };
    receipt.requester_node_id == intent.requester_node_id
        && receipt.target_node_id == intent.target_node_id
        && receipt.request_id == request.request_id
        && receipt.intent_digest == intent_digest
        && lease.request_id == request.request_id
        && lease.owner == request.owner
        && lease.workload_digest == request.workload_digest
        && lease.policy_digest == request.policy_digest
        && lease.issuer == intent.target_node_id
        && lease.node_id == intent.target_node_id
        && lease.claim == request.claim
        && lease.permitted_operations == request.permitted_operations
        && !lease.lease_id.is_empty()
        && lease.lease_id.len() <= MAX_FIELD_BYTES
        && lease.issued_at_ms <= now_ms
        && lease.expires_at_ms > now_ms
        && lease.issued_at_ms < lease.expires_at_ms
        && lease.expires_at_ms - lease.issued_at_ms <= request.ttl_ms
        && lease.fencing_token > 0
        && lease.phase == LeasePhase::Active
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::rc::Rc;
    use std::time::{Duration, UNIX_EPOCH};

    #[derive(Default)]
    struct TestAuthority {
        stale: bool,
        revoked: bool,
        denied: bool,
    }

    impl MeshPlacementAuthority for TestAuthority {
        fn authorize(
            &mut self,
            intent: &MeshPlacementIntent,
            digest: [u8; 32],
            now: SystemTime,
        ) -> Result<AuthorityPlacementGrant, MeshPlacementError> {
            if self.denied || self.revoked {
                return Err(MeshPlacementError::AuthorityUnavailable);
            }
            Ok(AuthorityPlacementGrant {
                requester_node_id: intent.requester_node_id.clone(),
                target_node_id: intent.target_node_id.clone(),
                request_id: intent.lease_request.request_id.clone(),
                workload_digest: intent.lease_request.workload_digest.clone(),
                intent_digest: digest,
                expires_at: if self.stale {
                    now
                } else {
                    now + Duration::from_secs(60)
                },
                proof: b"development-authority-proof".to_vec(),
            })
        }
    }

    #[derive(Default)]
    struct TargetState {
        receipts: BTreeMap<(String, String), (String, RemotePlacementReceipt)>,
        effects: usize,
        reply_loss_after_commit: bool,
        mismatch_lease_receipt: bool,
        expired_lease: bool,
    }

    struct TestPeer {
        node_id: String,
        state: Rc<RefCell<TargetState>>,
        dispatches: Rc<Cell<usize>>,
    }

    impl AuthenticatedMeshPlacementPeer for TestPeer {
        fn authenticated_node_id(&self) -> &str {
            &self.node_id
        }

        fn dispatch(
            &mut self,
            grant: &AuthorityPlacementGrant,
            intent: &MeshPlacementIntent,
        ) -> Result<RemotePlacementReceipt, MeshPlacementError> {
            self.dispatches.set(self.dispatches.get() + 1);
            if grant.proof.is_empty()
                || grant.request_id != intent.lease_request.request_id
                || grant.target_node_id != self.node_id
                || grant.expires_at <= UNIX_EPOCH
            {
                return Err(MeshPlacementError::InvalidAuthorization);
            }
            let digest_hex = intent
                .digest()?
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let key = (
                intent.requester_node_id.clone(),
                intent.lease_request.request_id.clone(),
            );
            let mut state = self.state.borrow_mut();
            if let Some((previous_digest, receipt)) = state.receipts.get(&key) {
                return if previous_digest == &digest_hex {
                    Ok(receipt.clone())
                } else {
                    Err(MeshPlacementError::RemoteOutcomeUncertain)
                };
            }
            let request = &intent.lease_request;
            // The fake authority grants for 60 seconds. Anchor the target
            // lease at the grant's issue time and keep its requested TTL.
            let grant_expiry_ms = grant
                .expires_at
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let issued_at_ms = grant_expiry_ms
                - 60_000
                - if state.expired_lease {
                    request.ttl_ms + 1
                } else {
                    0
                };
            let lease = ResourceLease {
                lease_id: format!("target-lease-{}", state.receipts.len() + 1),
                request_id: request.request_id.clone(),
                owner: request.owner.clone(),
                workload_digest: request.workload_digest.clone(),
                policy_digest: request.policy_digest.clone(),
                issuer: intent.target_node_id.clone(),
                node_id: intent.target_node_id.clone(),
                claim: request.claim,
                permitted_operations: request.permitted_operations.clone(),
                issued_at_ms,
                expires_at_ms: issued_at_ms + request.ttl_ms,
                fencing_token: 1,
                lease_epoch: 1,
                boot_epoch: None,
                phase: LeasePhase::Active,
            };
            let mut receipt = RemotePlacementReceipt {
                requester_node_id: intent.requester_node_id.clone(),
                target_node_id: intent.target_node_id.clone(),
                request_id: request.request_id.clone(),
                intent_digest: intent.digest()?,
                lease,
            };
            if state.mismatch_lease_receipt {
                receipt.lease.issuer = "node-impostor".into();
                state.mismatch_lease_receipt = false;
            }
            state.effects += 1;
            state.receipts.insert(key, (digest_hex, receipt.clone()));
            if state.reply_loss_after_commit {
                state.reply_loss_after_commit = false;
                return Err(MeshPlacementError::RemoteOutcomeUncertain);
            }
            Ok(receipt)
        }
    }

    struct TestConnector {
        peer_node_id: String,
        state: Rc<RefCell<TargetState>>,
        connects: usize,
        dispatches: Rc<Cell<usize>>,
    }

    impl MeshPlacementConnector for TestConnector {
        type Peer = TestPeer;

        fn connect(&mut self, target_node_id: &str) -> Result<Self::Peer, MeshPlacementError> {
            self.connects += 1;
            if self.peer_node_id.is_empty() || target_node_id.is_empty() {
                return Err(MeshPlacementError::TransportUnavailable);
            }
            Ok(TestPeer {
                node_id: self.peer_node_id.clone(),
                state: Rc::clone(&self.state),
                dispatches: Rc::clone(&self.dispatches),
            })
        }
    }

    fn intent() -> MeshPlacementIntent {
        MeshPlacementIntent {
            requester_node_id: "node-coordinator".into(),
            target_node_id: "node-target".into(),
            lease_request: ResourceLeaseRequest {
                request_id: "placement-req-1".into(),
                owner: "tenant.app".into(),
                workload_digest: "ab".repeat(32),
                policy_digest: "cd".repeat(32),
                issuer: "node-target".into(),
                claim: crate::placement_model::ResourceVector {
                    cpu_millis: 200,
                    memory_bytes: 1024,
                    process_count: 2,
                },
                permitted_operations: ["start".to_owned(), "stop".to_owned()]
                    .into_iter()
                    .collect(),
                ttl_ms: 5000,
            },
        }
    }

    fn dispatcher(
        authority: TestAuthority,
        peer_node_id: &str,
        state: Rc<RefCell<TargetState>>,
        connects: usize,
        dispatches: Rc<Cell<usize>>,
    ) -> FederatedPlacementDispatcher<TestAuthority, TestConnector> {
        FederatedPlacementDispatcher::new(
            authority,
            TestConnector {
                peer_node_id: peer_node_id.into(),
                state,
                connects,
                dispatches,
            },
        )
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_100)
    }

    #[test]
    fn denied_or_revoked_authority_fails_before_transport_connection() {
        for authority in [
            TestAuthority {
                denied: true,
                ..TestAuthority::default()
            },
            TestAuthority {
                revoked: true,
                ..TestAuthority::default()
            },
        ] {
            let state = Rc::new(RefCell::new(TargetState::default()));
            let dispatches = Rc::new(Cell::new(0));
            let mut dispatcher = dispatcher(
                authority,
                "node-target",
                state.clone(),
                0,
                dispatches.clone(),
            );
            assert_eq!(
                dispatcher.dispatch(intent(), now()),
                Err(MeshPlacementError::AuthorityUnavailable)
            );
            assert_eq!(dispatcher.connector.connects, 0);
            assert_eq!(dispatches.get(), 0);
            assert_eq!(state.borrow().effects, 0);
        }
    }

    #[test]
    fn stale_authorization_and_wrong_authenticated_target_fail_before_dispatch() {
        let state = Rc::new(RefCell::new(TargetState::default()));
        let dispatches = Rc::new(Cell::new(0));
        let mut dispatcher = dispatcher(
            TestAuthority {
                stale: true,
                ..TestAuthority::default()
            },
            "node-target",
            state.clone(),
            0,
            dispatches.clone(),
        );
        assert_eq!(
            dispatcher.dispatch(intent(), now()),
            Err(MeshPlacementError::StaleAuthorization)
        );
        assert_eq!(dispatcher.connector.connects, 0);

        dispatcher.authority.stale = false;
        dispatcher.connector.peer_node_id = "node-impostor".into();
        assert_eq!(
            dispatcher.dispatch(intent(), now()),
            Err(MeshPlacementError::PeerIdentityMismatch)
        );
        assert_eq!(dispatches.get(), 0);
        assert_eq!(state.borrow().effects, 0);
    }

    #[test]
    fn target_replay_returns_the_same_lease_and_conflicting_body_never_relaunches() {
        let state = Rc::new(RefCell::new(TargetState::default()));
        let dispatches = Rc::new(Cell::new(0));
        let mut dispatcher = dispatcher(
            TestAuthority::default(),
            "node-target",
            state.clone(),
            0,
            dispatches.clone(),
        );
        let request = intent();
        let first = dispatcher.dispatch(request.clone(), now()).unwrap();
        let replay = dispatcher.dispatch(request.clone(), now()).unwrap();
        assert_eq!(replay, first);
        assert_eq!(state.borrow().effects, 1);

        let mut conflicting = request;
        conflicting.lease_request.workload_digest = "ef".repeat(32);
        assert_eq!(
            dispatcher.dispatch(conflicting, now()),
            Err(MeshPlacementError::RemoteOutcomeUncertain)
        );
        assert_eq!(state.borrow().effects, 1);
        assert_eq!(dispatches.get(), 3);
    }

    #[test]
    fn ambiguous_send_can_be_recovered_by_exact_request_id_retry() {
        let state = Rc::new(RefCell::new(TargetState {
            reply_loss_after_commit: true,
            ..TargetState::default()
        }));
        let dispatches = Rc::new(Cell::new(0));
        let mut dispatcher = dispatcher(
            TestAuthority::default(),
            "node-target",
            state.clone(),
            0,
            dispatches.clone(),
        );
        let request = intent();
        assert_eq!(
            dispatcher.dispatch(request.clone(), now()),
            Err(MeshPlacementError::RemoteOutcomeUncertain)
        );
        assert_eq!(state.borrow().effects, 1);
        let recovered = dispatcher.dispatch(request, now()).unwrap();
        assert_eq!(recovered.lease.lease_id, "target-lease-1");
        assert_eq!(state.borrow().effects, 1);
        assert_eq!(dispatches.get(), 2);
    }

    #[test]
    fn mismatched_lease_receipt_is_uncertain() {
        let state = Rc::new(RefCell::new(TargetState {
            mismatch_lease_receipt: true,
            ..TargetState::default()
        }));
        let dispatches = Rc::new(Cell::new(0));
        let mut dispatcher = dispatcher(
            TestAuthority::default(),
            "node-target",
            state.clone(),
            0,
            dispatches,
        );
        assert_eq!(
            dispatcher.dispatch(intent(), now()),
            Err(MeshPlacementError::RemoteOutcomeUncertain)
        );
        assert_eq!(state.borrow().effects, 1);
        assert_eq!(dispatcher.connector.connects, 1);
    }

    #[test]
    fn already_expired_remote_lease_is_uncertain() {
        let state = Rc::new(RefCell::new(TargetState {
            expired_lease: true,
            ..TargetState::default()
        }));
        let dispatches = Rc::new(Cell::new(0));
        let mut dispatcher = dispatcher(
            TestAuthority::default(),
            "node-target",
            state.clone(),
            0,
            dispatches.clone(),
        );

        assert_eq!(
            dispatcher.dispatch(intent(), now()),
            Err(MeshPlacementError::RemoteOutcomeUncertain)
        );
        assert_eq!(state.borrow().effects, 1);
        assert_eq!(dispatches.get(), 1);
    }
}
