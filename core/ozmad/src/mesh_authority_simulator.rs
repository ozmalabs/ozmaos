//! In-process mesh authority conformance harness.
//!
//! `FakeAuthorityTransport` is a deterministic test seam, not a network
//! adapter. It exercises the real node proof, signed grant verifier, durable
//! replay journal, and durable revocation journal together.

use crate::enrollment::{NodeId, PublicKeyFingerprint};
use crate::enrollment_authority::{EnrollmentRequest, SignedEnrollmentGrant};
use crate::node_identity::EnrollmentProofOfPossession;
use ed25519_dalek::{Signer, SigningKey};

/// Test-only authority endpoint. The private signing key represents a mock
/// authority and must never be used as a production credential.
pub struct FakeAuthorityTransport {
    key: SigningKey,
}

impl FakeAuthorityTransport {
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn pinned_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Simulate one request/response exchange; verifies request-bound proof
    /// before returning a grant bound to that request and node key.
    pub fn exchange(
        &self,
        request: &EnrollmentRequest,
        token_id: &str,
        expires_at_unix: u64,
    ) -> Result<SignedEnrollmentGrant, FakeTransportError> {
        let proof: &EnrollmentProofOfPossession = &request.proof_of_possession;
        if proof.request_id != request.request_id
            || proof.identity != request.identity
            || proof.verify().is_err()
        {
            return Err(FakeTransportError::InvalidProof);
        }
        let mut grant = SignedEnrollmentGrant {
            request_id: request.request_id.clone(),
            node_id: NodeId(request.identity.node_id.0.clone()),
            public_key_fingerprint: PublicKeyFingerprint(
                request.identity.public_key_fingerprint.0.clone(),
            ),
            token_id: token_id.into(),
            expires_at_unix,
            signature: [0; 64],
        };
        let bytes = grant
            .canonical_signing_bytes()
            .map_err(|_| FakeTransportError::Malformed)?;
        grant.signature = self.key.sign(&bytes).to_bytes();
        Ok(grant)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeTransportError {
    InvalidProof,
    Malformed,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        enrollment_authority::PinnedGrantVerifier,
        enrollment_journal::{GrantReplayJournal, JournalError},
        node_identity::NodeIdentityStore,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::os::unix::fs::PermissionsExt;
    use std::{
        fs,
        time::{Duration, UNIX_EPOCH},
    };

    fn fixture(
        label: &str,
    ) -> (
        std::path::PathBuf,
        EnrollmentRequest,
        FakeAuthorityTransport,
    ) {
        let root = std::env::temp_dir().join(format!(
            "ozma-mesh-sim-{}-{label}-{}",
            std::process::id(),
            TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let node = NodeIdentityStore::open_or_create(root.join("node.key"), "node-test", unsafe {
            libc::geteuid()
        })
        .unwrap();
        let proof = node.prove_enrollment_request("nonce-1").unwrap();
        let request = EnrollmentRequest {
            request_id: proof.request_id.clone(),
            identity: proof.identity.clone(),
            proof_of_possession: proof,
        };
        (root, request, FakeAuthorityTransport::new([71; 32]))
    }
    static TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

    #[test]
    fn mock_exchange_binds_node_nonce_expiry_and_replay_across_reopen() {
        let (root, request, transport) = fixture("grant");
        let verifier = PinnedGrantVerifier::new(transport.pinned_key()).unwrap();
        let grant = transport
            .exchange(&request, "token-1", 1_900_000_000)
            .unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let grants_path = root.join("grants.json");
        let mut journal = crate::test_support::retry_fork_inherited_lock(
            || GrantReplayJournal::open(&grants_path, unsafe { libc::geteuid() }, &verifier),
            |error| matches!(error, JournalError::Io(io) if io.kind() == std::io::ErrorKind::WouldBlock),
        )
        .unwrap();
        journal
            .verify_and_consume(&verifier, &request, &grant, now)
            .unwrap();
        drop(journal);
        let mut journal = crate::test_support::retry_fork_inherited_lock(
            || GrantReplayJournal::open(&grants_path, unsafe { libc::geteuid() }, &verifier),
            |error| matches!(error, JournalError::Io(io) if io.kind() == std::io::ErrorKind::WouldBlock),
        )
        .unwrap();
        assert!(matches!(
            journal.verify_and_consume(&verifier, &request, &grant, now),
            Err(JournalError::Replay)
        ));
        assert_eq!(
            verifier.verify(
                &request,
                &grant,
                UNIX_EPOCH + Duration::from_secs(1_900_000_000)
            ),
            Err(crate::enrollment_authority::VerifyGrantError::Expired)
        );
        let mut other = request.clone();
        other.request_id = "nonce-2".into();
        assert_eq!(
            verifier.verify(&other, &grant, now),
            Err(crate::enrollment_authority::VerifyGrantError::RequestMismatch)
        );
        drop(journal);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn proof_tampering_is_rejected_by_simulated_transport() {
        let (_root, mut request, transport) = fixture("proof");
        request.proof_of_possession.signature[0] ^= 1;
        assert_eq!(
            transport.exchange(&request, "token-2", 1_900_000_000),
            Err(FakeTransportError::InvalidProof)
        );
    }

    #[test]
    fn signed_revocation_sequence_survives_reopen_and_rejects_rollback() {
        use crate::enrollment_revocation::{
            PinnedRevocationVerifier, RevocationError, SignedRevocationSnapshot,
        };
        use crate::enrollment_revocation_journal::{RevocationJournal, RevocationJournalError};
        let (root, _, _) = fixture("revocation");
        let authority = SigningKey::from_bytes(&[72; 32]);
        let verifier = PinnedRevocationVerifier::new(authority.verifying_key().to_bytes()).unwrap();
        let mut snapshot = SignedRevocationSnapshot {
            sequence: 7,
            issued_at_unix: 1_800_000_000,
            expires_at_unix: 1_900_000_000,
            revoked: vec![],
            signature: [0; 64],
        };
        snapshot.signature = authority
            .sign(&snapshot.canonical_signing_bytes().unwrap())
            .to_bytes();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        let path = root.join("revocations.json");
        let mut journal =
            RevocationJournal::open(path.clone(), unsafe { libc::geteuid() }, &verifier).unwrap();
        journal.accept(&verifier, &snapshot, now).unwrap();
        drop(journal);
        let mut journal = crate::test_support::retry_fork_inherited_lock(
            || RevocationJournal::open(&path, unsafe { libc::geteuid() }, &verifier),
            |error| matches!(error, RevocationJournalError::Io(io) if io.kind() == std::io::ErrorKind::AddrInUse),
        )
        .unwrap();
        assert_eq!(journal.sequence(), 7);
        assert!(matches!(
            journal.accept(&verifier, &snapshot, now),
            Err(RevocationJournalError::Verify(
                RevocationError::SequenceRollback
            ))
        ));
        drop(journal);
        let _ = fs::remove_dir_all(root);
    }
}
