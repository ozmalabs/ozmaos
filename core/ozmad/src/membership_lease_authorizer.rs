//! Model adapter joining verified membership credentials to resource leases.
//!
//! The adapter requires an explicit owner, issuer identity, scope, current
//! revocation head, and active lease token. It is not a persistent lease
//! authority and is not wired to a process or backend enforcement path.

use crate::enrollment::EnrollmentIdentity;
use crate::enrollment_revocation::RevocationError;
use crate::enrollment_revocation_journal::{RevocationJournal, RevocationJournalError};
use crate::membership_credential::VerifiedMembershipCredential;
use crate::resource_graph_lease::{ResourceGraphLeaseModel, ResourceLease};
use std::time::SystemTime;

#[derive(Debug)]
pub enum MembershipLeaseError {
    RevocationJournal(RevocationJournalError),
    RevocationUnavailable,
    IdentityMismatch,
    OwnerMismatch,
    IssuerMismatch,
    CredentialNotYetValid,
    CredentialExpired,
    IdentityRevoked,
    ScopeDenied,
    LeaseNotFound,
    LeaseDenied,
}

impl std::fmt::Display for MembershipLeaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "membership lease authorization denied: {self:?}")
    }
}

impl std::error::Error for MembershipLeaseError {}

pub struct LeaseAuthorizationContext<'a> {
    pub lease_id: &'a str,
    pub expected_identity: &'a EnrollmentIdentity,
    pub expected_owner: &'a str,
    pub expected_issuer: &'a EnrollmentIdentity,
    pub operation: &'a str,
    pub lease_epoch: u64,
    pub fencing_token: u64,
    pub now: SystemTime,
    pub now_ms: u64,
}

/// Authorize one lease operation using a credential previously verified by
/// `PinnedMembershipVerifier`. The credential's private verification marker
/// prevents external struct-literal fabrication; revocation and time are
/// rechecked here at operation use. The lease's `issuer` is the acting node ID
/// and must match the verified identity; `owner` is supplied independently by
/// the caller's authenticated workload policy.
pub fn authorize_lease_operation(
    graph: &ResourceGraphLeaseModel,
    credential: &VerifiedMembershipCredential,
    revocations: &RevocationJournal,
    context: &LeaseAuthorizationContext<'_>,
) -> Result<(), MembershipLeaseError> {
    let lease = graph
        .lease(context.lease_id)
        .ok_or(MembershipLeaseError::LeaseNotFound)?;
    authorize_fields(lease, credential, revocations, context)?;
    if !graph.authorize(
        context.lease_id,
        &credential.identity().node_id.0,
        context.lease_epoch,
        context.fencing_token,
        context.operation,
        context.now_ms,
    ) {
        return Err(MembershipLeaseError::LeaseDenied);
    }
    Ok(())
}

fn authorize_fields(
    lease: &ResourceLease,
    credential: &VerifiedMembershipCredential,
    revocations: &RevocationJournal,
    context: &LeaseAuthorizationContext<'_>,
) -> Result<(), MembershipLeaseError> {
    if credential.identity() != context.expected_identity
        || context.expected_issuer != context.expected_identity
    {
        return Err(MembershipLeaseError::IdentityMismatch);
    }
    if lease.owner != context.expected_owner {
        return Err(MembershipLeaseError::OwnerMismatch);
    }
    if lease.lease_epoch != context.lease_epoch {
        return Err(MembershipLeaseError::LeaseDenied);
    }
    if lease.issuer != context.expected_issuer.node_id.0
        || lease.node_id != context.expected_issuer.node_id.0
    {
        return Err(MembershipLeaseError::IssuerMismatch);
    }
    if credential.issued_at() > context.now {
        return Err(MembershipLeaseError::CredentialNotYetValid);
    }
    if credential.expires_at() <= context.now {
        return Err(MembershipLeaseError::CredentialExpired);
    }
    let snapshot = revocations
        .snapshot_at(context.now)
        .map_err(|error| match error {
            RevocationJournalError::MissingSnapshot
            | RevocationJournalError::Verify(
                RevocationError::Expired | RevocationError::NotYetValid,
            ) => MembershipLeaseError::RevocationUnavailable,
            other => MembershipLeaseError::RevocationJournal(other),
        })?;
    if snapshot.contains(context.expected_identity) {
        return Err(MembershipLeaseError::IdentityRevoked);
    }
    let required_scope = format!("mesh.lease.{}", context.operation);
    if !credential.scopes().contains(&required_scope) {
        return Err(MembershipLeaseError::ScopeDenied);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::{NodeId, PublicKeyFingerprint};
    use crate::enrollment_revocation::{
        PinnedRevocationVerifier, RevokedIdentity, SignedRevocationSnapshot,
    };
    use crate::membership_credential::{PinnedMembershipVerifier, SignedMembershipCredential};
    use crate::placement_model::ResourceVector;
    use crate::resource_graph_lease::{
        ResourceBudgetObservation, ResourceGraphLeaseModel, ResourceLeaseRequest,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, UNIX_EPOCH};

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn identity() -> EnrollmentIdentity {
        EnrollmentIdentity {
            node_id: NodeId("node-a".into()),
            public_key_fingerprint: PublicKeyFingerprint("sha256:node-key".into()),
        }
    }

    fn credential(key: &SigningKey, identity: EnrollmentIdentity) -> SignedMembershipCredential {
        let mut credential = SignedMembershipCredential {
            credential_id: "member-1".into(),
            identity,
            issued_at_unix: 1_800_000_000,
            expires_at_unix: 1_800_000_300,
            scopes: BTreeSet::from(["mesh.lease.start".into(), "mesh.lease.stop".into()]),
            signature: [0; 64],
        };
        credential.signature = key
            .sign(&credential.canonical_signing_bytes().unwrap())
            .to_bytes();
        credential
    }

    fn revocation_snapshot(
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

    fn graph() -> ResourceGraphLeaseModel {
        let mut graph = ResourceGraphLeaseModel::new(4).unwrap();
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: ResourceVector {
                    cpu_millis: 1000,
                    memory_bytes: 1024,
                    process_count: 10,
                },
                observed_at_ms: 1_800_000_100_000,
                age_ms_at_receipt: None,
            })
            .unwrap();
        graph
    }

    fn temp_dir() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ozma-membership-lease-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn binds_lease_owner_issuer_identity_and_scope_then_rechecks_revocation() {
        let path = temp_dir();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        let identity = identity();
        let member_key = SigningKey::from_bytes(&[91; 32]);
        let member_verifier =
            PinnedMembershipVerifier::new(member_key.verifying_key().to_bytes()).unwrap();
        let signed = credential(&member_key, identity.clone());
        let revocation_key = SigningKey::from_bytes(&[92; 32]);
        let revocation_verifier =
            PinnedRevocationVerifier::new(revocation_key.verifying_key().to_bytes()).unwrap();
        let mut revocations = RevocationJournal::open(
            path.join("revocations.json"),
            unsafe { libc::geteuid() },
            &revocation_verifier,
        )
        .unwrap();
        revocations
            .accept(
                &revocation_verifier,
                &revocation_snapshot(&revocation_key, 1, vec![]),
                now,
            )
            .unwrap();
        let credential = member_verifier
            .verify_for_use(&signed, &identity, &revocations, now)
            .unwrap();

        let mut graph = graph();
        let lease = graph
            .grant(
                ResourceLeaseRequest {
                    request_id: "lease-request".into(),
                    owner: "tenant.app".into(),
                    workload_digest: "a".repeat(64),
                    policy_digest: "b".repeat(64),
                    issuer: "node-a".into(),
                    claim: ResourceVector {
                        cpu_millis: 100,
                        memory_bytes: 128,
                        process_count: 1,
                    },
                    permitted_operations: BTreeSet::from(["start".into()]),
                    ttl_ms: 1000,
                },
                1_800_000_100_000,
                50_000,
            )
            .unwrap();
        assert_eq!(lease.node_id, "node-a");
        authorize_lease_operation(
            &graph,
            &credential,
            &revocations,
            &LeaseAuthorizationContext {
                lease_id: &lease.lease_id,
                expected_identity: &identity,
                expected_owner: "tenant.app",
                expected_issuer: &identity,
                operation: "start",
                lease_epoch: lease.lease_epoch,
                fencing_token: lease.fencing_token,
                now,
                now_ms: 1_800_000_100_000,
            },
        )
        .unwrap();
        assert!(matches!(
            authorize_lease_operation(
                &graph,
                &credential,
                &revocations,
                &LeaseAuthorizationContext {
                    lease_id: &lease.lease_id,
                    expected_identity: &identity,
                    expected_owner: "tenant.other",
                    expected_issuer: &identity,
                    operation: "start",
                    lease_epoch: lease.lease_epoch,
                    fencing_token: lease.fencing_token,
                    now,
                    now_ms: 1_800_000_100_000,
                },
            ),
            Err(MembershipLeaseError::OwnerMismatch)
        ));
        let other_identity = EnrollmentIdentity {
            node_id: NodeId("node-b".into()),
            ..identity.clone()
        };
        assert!(matches!(
            authorize_lease_operation(
                &graph,
                &credential,
                &revocations,
                &LeaseAuthorizationContext {
                    lease_id: &lease.lease_id,
                    expected_identity: &other_identity,
                    expected_owner: "tenant.app",
                    expected_issuer: &identity,
                    operation: "start",
                    lease_epoch: lease.lease_epoch,
                    fencing_token: lease.fencing_token,
                    now,
                    now_ms: 1_800_000_100_000,
                },
            ),
            Err(MembershipLeaseError::IdentityMismatch)
        ));
        let mut wrong_issuer = lease.clone();
        wrong_issuer.issuer = "node-b".into();
        assert!(matches!(
            authorize_fields(
                &wrong_issuer,
                &credential,
                &revocations,
                &LeaseAuthorizationContext {
                    lease_id: &lease.lease_id,
                    expected_identity: &identity,
                    expected_owner: "tenant.app",
                    expected_issuer: &identity,
                    operation: "start",
                    lease_epoch: lease.lease_epoch,
                    fencing_token: lease.fencing_token,
                    now,
                    now_ms: 1_800_000_100_000,
                },
            ),
            Err(MembershipLeaseError::IssuerMismatch)
        ));
        assert!(matches!(
            authorize_lease_operation(
                &graph,
                &credential,
                &revocations,
                &LeaseAuthorizationContext {
                    lease_id: &lease.lease_id,
                    expected_identity: &identity,
                    expected_owner: "tenant.app",
                    expected_issuer: &identity,
                    operation: "delete",
                    lease_epoch: lease.lease_epoch,
                    fencing_token: lease.fencing_token,
                    now,
                    now_ms: 1_800_000_100_000,
                },
            ),
            Err(MembershipLeaseError::ScopeDenied)
        ));
        revocations
            .accept(
                &revocation_verifier,
                &revocation_snapshot(
                    &revocation_key,
                    2,
                    vec![RevokedIdentity {
                        node_id: identity.node_id.clone(),
                        public_key_fingerprint: identity.public_key_fingerprint.clone(),
                    }],
                ),
                now,
            )
            .unwrap();
        assert!(matches!(
            authorize_lease_operation(
                &graph,
                &credential,
                &revocations,
                &LeaseAuthorizationContext {
                    lease_id: &lease.lease_id,
                    expected_identity: &identity,
                    expected_owner: "tenant.app",
                    expected_issuer: &identity,
                    operation: "start",
                    lease_epoch: lease.lease_epoch,
                    fencing_token: lease.fencing_token,
                    now,
                    now_ms: 1_800_000_100_000,
                },
            ),
            Err(MembershipLeaseError::IdentityRevoked)
        ));
        drop(revocations);
        fs::remove_dir_all(path).unwrap();
    }
}
