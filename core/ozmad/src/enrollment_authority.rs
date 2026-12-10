//! Cryptographic boundary for authority-signed node enrollment grants.
//!
//! This verifies a pinned Ed25519 authority signature and binds the grant to
//! the exact node identity, public-key fingerprint, and enrollment request.
//! It does not fetch keys, persist replay state, issue certificates, or prove
//! that the pinned key is the correct production mesh authority.

use crate::enrollment::{
    AuthorizationGrant, EnrollmentIdentity, NodeId, PublicKeyFingerprint, TokenMetadata,
};
use crate::node_identity::EnrollmentProofOfPossession;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DOMAIN: &[u8] = b"ozmaos/enrollment-grant/v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentRequest {
    pub request_id: String,
    pub identity: EnrollmentIdentity,
    pub proof_of_possession: EnrollmentProofOfPossession,
}

/// Signed fields use integer Unix seconds and bounded UTF-8 identifiers. The
/// signature is over `canonical_signing_bytes`, never serde or JSON output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEnrollmentGrant {
    pub request_id: String,
    pub node_id: NodeId,
    pub public_key_fingerprint: PublicKeyFingerprint,
    pub token_id: String,
    pub expires_at_unix: u64,
    pub signature: [u8; 64],
}

impl SignedEnrollmentGrant {
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, VerifyGrantError> {
        let mut out = DOMAIN.to_vec();
        for value in [
            self.request_id.as_str(),
            self.node_id.0.as_str(),
            self.public_key_fingerprint.0.as_str(),
            self.token_id.as_str(),
        ] {
            if value.is_empty() || value.len() > 256 || value.contains('\0') {
                return Err(VerifyGrantError::Malformed);
            }
            let len = u32::try_from(value.len()).map_err(|_| VerifyGrantError::Malformed)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyGrantError {
    Malformed,
    RequestMismatch,
    InvalidProofOfPossession,
    Expired,
    InvalidSignature,
    InvalidAuthorityKey,
    TimeOutOfRange,
}

/// Verifier with a locally pinned Ed25519 authority key.
#[derive(Debug, Clone)]
pub struct PinnedGrantVerifier {
    authority_key: VerifyingKey,
}

impl PinnedGrantVerifier {
    pub fn new(authority_key: [u8; 32]) -> Result<Self, VerifyGrantError> {
        let authority_key = VerifyingKey::from_bytes(&authority_key)
            .map_err(|_| VerifyGrantError::InvalidAuthorityKey)?;
        Ok(Self { authority_key })
    }

    pub fn verify(
        &self,
        request: &EnrollmentRequest,
        grant: &SignedEnrollmentGrant,
        now: SystemTime,
    ) -> Result<AuthorizationGrant, VerifyGrantError> {
        if request.request_id.is_empty()
            || request.request_id.len() > 256
            || request.request_id.contains('\0')
            || grant.request_id != request.request_id
            || grant.node_id != request.identity.node_id
            || grant.public_key_fingerprint != request.identity.public_key_fingerprint
        {
            return Err(VerifyGrantError::RequestMismatch);
        }
        if request.proof_of_possession.request_id != request.request_id
            || request.proof_of_possession.identity != request.identity
            || request.proof_of_possession.verify().is_err()
        {
            return Err(VerifyGrantError::InvalidProofOfPossession);
        }
        let bytes = grant.canonical_signing_bytes()?;
        self.authority_key
            .verify_strict(&bytes, &Signature::from_bytes(&grant.signature))
            .map_err(|_| VerifyGrantError::InvalidSignature)?;
        let expiration = UNIX_EPOCH
            .checked_add(Duration::from_secs(grant.expires_at_unix))
            .ok_or(VerifyGrantError::TimeOutOfRange)?;
        if expiration <= now {
            return Err(VerifyGrantError::Expired);
        }
        Ok(AuthorizationGrant {
            identity: request.identity.clone(),
            token: TokenMetadata {
                token_id: grant.token_id.clone(),
                expires_at: expiration,
            },
        })
    }

    /// Stable identifier for binding durable replay history to this exact
    /// verifier key. This does not establish who authorized the key.
    pub fn authority_key_fingerprint(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"ozmaos/enrollment-authority-key/v1\0");
        hash.update(self.authority_key.as_bytes());
        format!("{:x}", hash.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQUENCE: AtomicU64 = AtomicU64::new(1);

    fn fixture() -> (
        SigningKey,
        EnrollmentRequest,
        SignedEnrollmentGrant,
        SystemTime,
    ) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let id = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ozma-enrollment-authority-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = crate::node_identity::NodeIdentityStore::open_or_create(
            dir.join("node.key"),
            "node-a",
            unsafe { libc::geteuid() },
        )
        .unwrap();
        let proof = node.prove_enrollment_request("req-123").unwrap();
        let request = EnrollmentRequest {
            request_id: "req-123".into(),
            identity: proof.identity.clone(),
            proof_of_possession: proof,
        };
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut grant = SignedEnrollmentGrant {
            request_id: request.request_id.clone(),
            node_id: request.identity.node_id.clone(),
            public_key_fingerprint: request.identity.public_key_fingerprint.clone(),
            token_id: "token-9".into(),
            expires_at_unix: 1_800_000_300,
            signature: [0; 64],
        };
        grant.signature = key
            .sign(&grant.canonical_signing_bytes().unwrap())
            .to_bytes();
        (key, request, grant, now)
    }

    #[test]
    fn verifies_and_binds_authority_grant() {
        let (key, request, grant, now) = fixture();
        let verifier = PinnedGrantVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let accepted = verifier.verify(&request, &grant, now).unwrap();
        assert_eq!(accepted.identity, request.identity);
        assert_eq!(accepted.token.token_id, "token-9");
        assert_eq!(
            accepted.token.expires_at,
            UNIX_EPOCH + Duration::from_secs(1_800_000_300)
        );
    }

    #[test]
    fn rejects_wrong_request_identity_expiry_and_signature() {
        let (key, request, grant, now) = fixture();
        let verifier = PinnedGrantVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let mut wrong = request.clone();
        wrong.request_id.push('x');
        assert_eq!(
            verifier.verify(&wrong, &grant, now),
            Err(VerifyGrantError::RequestMismatch)
        );
        assert_eq!(
            verifier.verify(&request, &grant, grant_expiry(&grant)),
            Err(VerifyGrantError::Expired)
        );
        let mut tampered = grant.clone();
        tampered.token_id.push('x');
        assert_eq!(
            verifier.verify(&request, &tampered, now),
            Err(VerifyGrantError::InvalidSignature)
        );
        let mut invalid_proof = request.clone();
        invalid_proof.proof_of_possession.signature[0] ^= 1;
        assert_eq!(
            verifier.verify(&invalid_proof, &grant, now),
            Err(VerifyGrantError::InvalidProofOfPossession)
        );
    }

    fn grant_expiry(grant: &SignedEnrollmentGrant) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(grant.expires_at_unix)
    }
}
