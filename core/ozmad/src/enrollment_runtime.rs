//! Local orchestration seam for signed mesh enrollment grants.
//!
//! This joins the pure enrollment state machine to the pinned-key verifier and
//! durable replay journal. Callers still provision the authority key and
//! deliver grants; this module has no network transport, CSR/key generation,
//! certificate issuance, or live mesh identity integration.

use crate::enrollment::{BeginEnrollment, CertificateMetadata, EnrollmentError, EnrollmentState};
use crate::enrollment_authority::{EnrollmentRequest, PinnedGrantVerifier, SignedEnrollmentGrant};
use crate::enrollment_journal::{GrantReplayJournal, JournalError};
use crate::enrollment_revocation::RevocationError;
use crate::enrollment_revocation_journal::{RevocationJournal, RevocationJournalError};
use crate::node_identity::EnrollmentProofOfPossession;
use std::time::SystemTime;

#[derive(Debug)]
pub enum RuntimeEnrollmentError {
    State(EnrollmentError),
    Journal(JournalError),
    RevocationJournal(RevocationJournalError),
    RevocationUnavailable,
    RevocationExpired,
    IdentityRevoked,
}

impl std::fmt::Display for RuntimeEnrollmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::State(error) => write!(f, "enrollment state rejected operation: {error:?}"),
            Self::Journal(error) => write!(f, "enrollment grant rejected: {error}"),
            Self::RevocationJournal(error) => write!(f, "revocation state unavailable: {error}"),
            Self::RevocationUnavailable => {
                write!(f, "no accepted revocation snapshot is available")
            }
            Self::RevocationExpired => {
                write!(f, "accepted revocation snapshot is not currently valid")
            }
            Self::IdentityRevoked => write!(f, "enrollment identity is revoked"),
        }
    }
}

impl std::error::Error for RuntimeEnrollmentError {}

/// One request's enrollment orchestration state. The stable request identifier
/// is retained locally and must be the identifier signed by the authority.
#[derive(Debug, Clone)]
pub struct EnrollmentRuntime {
    request: EnrollmentRequest,
    state: EnrollmentState,
}

impl EnrollmentRuntime {
    pub fn begin(proof: EnrollmentProofOfPossession) -> Result<Self, EnrollmentError> {
        if proof.verify().is_err()
            || proof.request_id.is_empty()
            || proof.request_id.len() > 256
            || proof.request_id.contains('\0')
        {
            return Err(EnrollmentError::InvalidTransition);
        }
        let identity = proof.identity.clone();
        let request = EnrollmentRequest {
            request_id: proof.request_id.clone(),
            identity: identity.clone(),
            proof_of_possession: proof,
        };
        let mut state = EnrollmentState::default();
        state.begin(BeginEnrollment { identity })?;
        Ok(Self { request, state })
    }

    /// Require current durable revocation state, then verify and durably
    /// consume the grant before transitioning the local model to Authorized.
    /// The revocation journal must already have accepted a signed snapshot.
    pub fn accept_grant(
        &mut self,
        verifier: &PinnedGrantVerifier,
        journal: &mut GrantReplayJournal,
        revocations: &RevocationJournal,
        grant: &SignedEnrollmentGrant,
        now: SystemTime,
    ) -> Result<(), RuntimeEnrollmentError> {
        self.ensure_not_revoked(revocations, now)?;
        let authorization = journal
            .verify_and_consume(verifier, &self.request, grant, now)
            .map_err(RuntimeEnrollmentError::Journal)?;
        self.state
            .accept_authorization(authorization, now)
            .map_err(RuntimeEnrollmentError::State)
    }

    /// Fail closed when no valid revocation snapshot is durably available or
    /// this exact node/key identity appears in it.
    pub fn ensure_not_revoked(
        &self,
        revocations: &RevocationJournal,
        now: SystemTime,
    ) -> Result<(), RuntimeEnrollmentError> {
        let snapshot = revocations.snapshot_at(now).map_err(|error| match error {
            RevocationJournalError::MissingSnapshot => {
                RuntimeEnrollmentError::RevocationUnavailable
            }
            RevocationJournalError::Verify(
                RevocationError::Expired | RevocationError::NotYetValid,
            ) => RuntimeEnrollmentError::RevocationExpired,
            other => RuntimeEnrollmentError::RevocationJournal(other),
        })?;
        if snapshot.contains(&self.request.identity) {
            return Err(RuntimeEnrollmentError::IdentityRevoked);
        }
        Ok(())
    }

    /// Recheck the current durable revocation head immediately before moving
    /// the state model from Authorized to Enrolled. Certificate metadata is
    /// still supplied by a caller; this does not validate or install a real
    /// certificate.
    pub fn complete_enrollment(
        &mut self,
        revocations: &RevocationJournal,
        certificate: CertificateMetadata,
        now: SystemTime,
    ) -> Result<(), RuntimeEnrollmentError> {
        self.ensure_not_revoked(revocations, now)?;
        self.state
            .complete(certificate, now)
            .map_err(RuntimeEnrollmentError::State)
    }

    pub fn request(&self) -> &EnrollmentRequest {
        &self.request
    }
    pub fn state(&self) -> &EnrollmentState {
        &self.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::{AuthorizationGrant, CertificateMetadata, TokenMetadata};
    use crate::enrollment_revocation::{
        PinnedRevocationVerifier, RevokedIdentity, SignedRevocationSnapshot,
    };
    use crate::node_identity::NodeIdentityStore;
    use crate::{
        enrollment_authority::PinnedGrantVerifier, enrollment_journal::GrantReplayJournal,
        mesh_authority_simulator::FakeAuthorityTransport,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, UNIX_EPOCH};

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

    #[test]
    fn runtime_request_is_bound_to_persistent_node_proof() {
        let path =
            std::env::temp_dir().join(format!("ozma-enrollment-runtime-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store =
            NodeIdentityStore::open_or_create(path.join("node.key"), "runtime-node", unsafe {
                libc::geteuid()
            })
            .unwrap();
        let proof = store.prove_enrollment_request("request-42").unwrap();
        let runtime = EnrollmentRuntime::begin(proof.clone()).unwrap();
        assert_eq!(runtime.request().request_id, "request-42");
        assert_eq!(runtime.request().identity, *store.identity());
        assert_eq!(runtime.request().proof_of_possession, proof);
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn revocation_state_gates_enrollment_for_exact_node_key_identity() {
        let path = std::env::temp_dir().join(format!(
            "ozma-enrollment-revocation-runtime-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store =
            NodeIdentityStore::open_or_create(path.join("node.key"), "runtime-node", unsafe {
                libc::geteuid()
            })
            .unwrap();
        let runtime =
            EnrollmentRuntime::begin(store.prove_enrollment_request("request-43").unwrap())
                .unwrap();
        let signing_key = SigningKey::from_bytes(&[71; 32]);
        let verifier =
            PinnedRevocationVerifier::new(signing_key.verifying_key().to_bytes()).unwrap();
        let mut journal = RevocationJournal::open(
            path.join("revocations.json"),
            unsafe { libc::geteuid() },
            &verifier,
        )
        .unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        assert!(matches!(
            runtime.ensure_not_revoked(&journal, now),
            Err(RuntimeEnrollmentError::RevocationUnavailable)
        ));
        journal
            .accept(
                &verifier,
                &signed_revocations(
                    &signing_key,
                    1,
                    vec![RevokedIdentity {
                        node_id: runtime.request.identity.node_id.clone(),
                        public_key_fingerprint: runtime
                            .request
                            .identity
                            .public_key_fingerprint
                            .clone(),
                    }],
                ),
                now,
            )
            .unwrap();
        assert!(matches!(
            runtime.ensure_not_revoked(&journal, now),
            Err(RuntimeEnrollmentError::IdentityRevoked)
        ));
        journal
            .accept(&verifier, &signed_revocations(&signing_key, 2, vec![]), now)
            .unwrap();
        runtime.ensure_not_revoked(&journal, now).unwrap();
        assert!(matches!(
            runtime.ensure_not_revoked(&journal, UNIX_EPOCH + Duration::from_secs(1_800_000_500)),
            Err(RuntimeEnrollmentError::RevocationExpired)
        ));
        drop(journal);
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn completion_rechecks_revocation_before_marking_identity_enrolled() {
        let path = std::env::temp_dir().join(format!(
            "ozma-enrollment-complete-revocation-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store =
            NodeIdentityStore::open_or_create(path.join("node.key"), "runtime-node", unsafe {
                libc::geteuid()
            })
            .unwrap();
        let mut runtime =
            EnrollmentRuntime::begin(store.prove_enrollment_request("request-44").unwrap())
                .unwrap();
        let identity = runtime.request().identity.clone();
        runtime
            .state
            .accept_authorization(
                AuthorizationGrant {
                    identity: identity.clone(),
                    token: TokenMetadata {
                        token_id: "test-token".into(),
                        expires_at: UNIX_EPOCH + Duration::from_secs(1_800_000_400),
                    },
                },
                UNIX_EPOCH + Duration::from_secs(1_800_000_100),
            )
            .unwrap();

        let signing_key = SigningKey::from_bytes(&[72; 32]);
        let verifier =
            PinnedRevocationVerifier::new(signing_key.verifying_key().to_bytes()).unwrap();
        let mut journal = RevocationJournal::open(
            path.join("revocations.json"),
            unsafe { libc::geteuid() },
            &verifier,
        )
        .unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        journal
            .accept(&verifier, &signed_revocations(&signing_key, 1, vec![]), now)
            .unwrap();
        journal
            .accept(
                &verifier,
                &signed_revocations(
                    &signing_key,
                    2,
                    vec![RevokedIdentity {
                        node_id: identity.node_id.clone(),
                        public_key_fingerprint: identity.public_key_fingerprint.clone(),
                    }],
                ),
                now,
            )
            .unwrap();
        let certificate = CertificateMetadata {
            certificate_id: "fixture-cert".into(),
            not_before: now - Duration::from_secs(1),
            not_after: now + Duration::from_secs(300),
        };
        assert!(matches!(
            runtime.complete_enrollment(&journal, certificate.clone(), now),
            Err(RuntimeEnrollmentError::IdentityRevoked)
        ));
        assert!(matches!(
            runtime.state(),
            EnrollmentState::Authorized { .. }
        ));

        journal
            .accept(&verifier, &signed_revocations(&signing_key, 3, vec![]), now)
            .unwrap();
        runtime
            .complete_enrollment(&journal, certificate, now)
            .unwrap();
        assert!(matches!(runtime.state(), EnrollmentState::Enrolled(_)));
        drop(journal);
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn revoked_identity_does_not_consume_grant_before_simulated_authority_retry() {
        let path = std::env::temp_dir().join(format!(
            "ozma-enrollment-transport-revocation-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store =
            NodeIdentityStore::open_or_create(path.join("node.key"), "runtime-node", unsafe {
                libc::geteuid()
            })
            .unwrap();
        let mut runtime = EnrollmentRuntime::begin(
            store
                .prove_enrollment_request("request-transport-1")
                .unwrap(),
        )
        .unwrap();
        let authority = FakeAuthorityTransport::new([73; 32]);
        let grant_verifier = PinnedGrantVerifier::new(authority.pinned_key()).unwrap();
        let grant = authority
            .exchange(runtime.request(), "mesh-token-transport-1", 1_900_000_000)
            .unwrap();
        let replay_path = path.join("grants.json");
        let mut replay =
            GrantReplayJournal::open(&replay_path, unsafe { libc::geteuid() }, &grant_verifier)
                .unwrap();

        let revocation_key = SigningKey::from_bytes(&[74; 32]);
        let revocation_verifier =
            PinnedRevocationVerifier::new(revocation_key.verifying_key().to_bytes()).unwrap();
        let mut revocations = RevocationJournal::open(
            path.join("revocations.json"),
            unsafe { libc::geteuid() },
            &revocation_verifier,
        )
        .unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        let identity = runtime.request().identity.clone();
        revocations
            .accept(
                &revocation_verifier,
                &signed_revocations(
                    &revocation_key,
                    1,
                    vec![RevokedIdentity {
                        node_id: identity.node_id.clone(),
                        public_key_fingerprint: identity.public_key_fingerprint.clone(),
                    }],
                ),
                now,
            )
            .unwrap();

        assert!(matches!(
            runtime.accept_grant(&grant_verifier, &mut replay, &revocations, &grant, now),
            Err(RuntimeEnrollmentError::IdentityRevoked)
        ));
        assert_eq!(replay.consumed_count(), 0);
        assert!(matches!(
            runtime.state(),
            EnrollmentState::AwaitingAuthorization { .. }
        ));

        revocations
            .accept(
                &revocation_verifier,
                &signed_revocations(&revocation_key, 2, vec![]),
                now,
            )
            .unwrap();
        runtime
            .accept_grant(&grant_verifier, &mut replay, &revocations, &grant, now)
            .unwrap();
        assert_eq!(replay.consumed_count(), 1);
        assert!(matches!(
            runtime.state(),
            EnrollmentState::Authorized { .. }
        ));

        drop(revocations);
        drop(replay);
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }
}
