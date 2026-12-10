//! Deterministic signed membership credential model.
//!
//! A pinned Ed25519 verifier binds a short-lived signed credential to one
//! exact `(node_id, public_key_fingerprint)` pair. Use-time verification also
//! requires a current durable revocation snapshot. This module does not issue
//! or install certificates, establish signer provenance, or integrate mesh
//! transport.

use crate::enrollment::EnrollmentIdentity;
use crate::enrollment_revocation_journal::{RevocationJournal, RevocationJournalError};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DOMAIN: &[u8] = b"ozmaos/membership-credential/v1\0";
const MAX_SCOPES: usize = 128;
const MAX_FIELD_BYTES: usize = 256;
const MAX_CREDENTIAL_TTL_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedMembershipCredential {
    pub credential_id: String,
    pub identity: EnrollmentIdentity,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub scopes: BTreeSet<String>,
    pub signature: [u8; 64],
}

impl SignedMembershipCredential {
    /// Signature bytes are domain-separated, length-prefixed, and independent
    /// of serde or JSON serialization.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, MembershipCredentialError> {
        if !valid_field(&self.credential_id)
            || !valid_field(&self.identity.node_id.0)
            || !valid_field(&self.identity.public_key_fingerprint.0)
            || self.scopes.is_empty()
            || self.scopes.len() > MAX_SCOPES
            || self.scopes.iter().any(|scope| !valid_field(scope))
            || self.expires_at_unix <= self.issued_at_unix
            || self.expires_at_unix - self.issued_at_unix > MAX_CREDENTIAL_TTL_SECS
        {
            return Err(MembershipCredentialError::Malformed);
        }
        let mut out = DOMAIN.to_vec();
        for value in [
            self.credential_id.as_str(),
            self.identity.node_id.0.as_str(),
            self.identity.public_key_fingerprint.0.as_str(),
        ] {
            append_field(&mut out, value)?;
        }
        out.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out.extend_from_slice(&(self.scopes.len() as u32).to_be_bytes());
        for scope in &self.scopes {
            append_field(&mut out, scope)?;
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipCredentialError {
    InvalidAuthorityKey,
    InvalidSignature,
    Malformed,
    IdentityMismatch,
    NotYetValid,
    Expired,
    TimeOutOfRange,
    RevocationUnavailable,
    IdentityRevoked,
}

#[derive(Debug)]
pub enum MembershipUseError {
    Credential(MembershipCredentialError),
    RevocationJournal(RevocationJournalError),
}

impl std::fmt::Display for MembershipUseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Credential(error) => write!(f, "membership credential rejected: {error:?}"),
            Self::RevocationJournal(error) => write!(f, "revocation state unavailable: {error}"),
        }
    }
}

impl std::error::Error for MembershipUseError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMembershipCredential {
    credential_id: String,
    identity: EnrollmentIdentity,
    issued_at: SystemTime,
    expires_at: SystemTime,
    scopes: BTreeSet<String>,
    // Prevent callers outside this module from manufacturing verification
    // receipts with a struct literal.
    _verified: (),
}

impl VerifiedMembershipCredential {
    pub fn credential_id(&self) -> &str {
        &self.credential_id
    }

    pub fn identity(&self) -> &EnrollmentIdentity {
        &self.identity
    }

    pub fn issued_at(&self) -> SystemTime {
        self.issued_at
    }

    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    pub fn scopes(&self) -> &BTreeSet<String> {
        &self.scopes
    }
}

#[derive(Debug, Clone)]
pub struct PinnedMembershipVerifier {
    key: VerifyingKey,
}

impl PinnedMembershipVerifier {
    pub fn new(key: [u8; 32]) -> Result<Self, MembershipCredentialError> {
        let key = VerifyingKey::from_bytes(&key)
            .map_err(|_| MembershipCredentialError::InvalidAuthorityKey)?;
        Ok(Self { key })
    }

    pub fn key_fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.key.as_bytes()).into()
    }

    /// Verify signature, exact expected identity, validity, and current
    /// durable revocation state as one use-time decision.
    pub fn verify_for_use(
        &self,
        credential: &SignedMembershipCredential,
        expected_identity: &EnrollmentIdentity,
        revocations: &RevocationJournal,
        now: SystemTime,
    ) -> Result<VerifiedMembershipCredential, MembershipUseError> {
        if &credential.identity != expected_identity {
            return Err(MembershipCredentialError::IdentityMismatch.into());
        }
        let bytes = credential.canonical_signing_bytes()?;
        self.key
            .verify_strict(&bytes, &Signature::from_bytes(&credential.signature))
            .map_err(|_| MembershipCredentialError::InvalidSignature)?;
        let issued_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(credential.issued_at_unix))
            .ok_or(MembershipCredentialError::TimeOutOfRange)?;
        let expires_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(credential.expires_at_unix))
            .ok_or(MembershipCredentialError::TimeOutOfRange)?;
        if issued_at > now {
            return Err(MembershipCredentialError::NotYetValid.into());
        }
        if expires_at <= now {
            return Err(MembershipCredentialError::Expired.into());
        }
        let snapshot = revocations
            .snapshot()
            .map_err(MembershipUseError::RevocationJournal)?
            .ok_or(MembershipCredentialError::RevocationUnavailable)?;
        if snapshot.issued_at > now || snapshot.expires_at <= now {
            return Err(MembershipCredentialError::RevocationUnavailable.into());
        }
        if snapshot.contains(expected_identity) {
            return Err(MembershipCredentialError::IdentityRevoked.into());
        }
        Ok(VerifiedMembershipCredential {
            credential_id: credential.credential_id.clone(),
            identity: credential.identity.clone(),
            issued_at,
            expires_at,
            scopes: credential.scopes.clone(),
            _verified: (),
        })
    }
}

fn append_field(out: &mut Vec<u8>, value: &str) -> Result<(), MembershipCredentialError> {
    if !valid_field(value) {
        return Err(MembershipCredentialError::Malformed);
    }
    let len = u32::try_from(value.len()).map_err(|_| MembershipCredentialError::Malformed)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn valid_field(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_FIELD_BYTES
        && !value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
}

impl From<MembershipCredentialError> for MembershipUseError {
    fn from(value: MembershipCredentialError) -> Self {
        Self::Credential(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::{NodeId, PublicKeyFingerprint};
    use crate::enrollment_revocation::{
        PinnedRevocationVerifier, RevokedIdentity, SignedRevocationSnapshot,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn identity() -> EnrollmentIdentity {
        EnrollmentIdentity {
            node_id: NodeId("node-a".into()),
            public_key_fingerprint: PublicKeyFingerprint("sha256:node-key".into()),
        }
    }

    fn credential(key: &SigningKey, identity: EnrollmentIdentity) -> SignedMembershipCredential {
        let mut credential = SignedMembershipCredential {
            credential_id: "membership-7".into(),
            identity,
            issued_at_unix: 1_800_000_000,
            expires_at_unix: 1_800_000_300,
            scopes: [
                "mesh.control.read".into(),
                "mesh.observation.publish".into(),
            ]
            .into(),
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

    fn temp_dir() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ozma-membership-credential-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn verifies_bound_live_credential_and_rechecks_revocation_at_use() {
        let path = temp_dir();
        let signing_key = SigningKey::from_bytes(&[81; 32]);
        let verifier =
            PinnedMembershipVerifier::new(signing_key.verifying_key().to_bytes()).unwrap();
        let revocation_key = SigningKey::from_bytes(&[82; 32]);
        let revocation_verifier =
            PinnedRevocationVerifier::new(revocation_key.verifying_key().to_bytes()).unwrap();
        let mut journal = RevocationJournal::open(
            path.join("revocations.json"),
            unsafe { libc::geteuid() },
            &revocation_verifier,
        )
        .unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        let member = identity();
        let signed = credential(&signing_key, member.clone());
        assert!(matches!(
            verifier.verify_for_use(&signed, &member, &journal, now),
            Err(MembershipUseError::Credential(
                MembershipCredentialError::RevocationUnavailable
            ))
        ));
        journal
            .accept(
                &revocation_verifier,
                &revocation_snapshot(&revocation_key, 1, vec![]),
                now,
            )
            .unwrap();
        let verified = verifier
            .verify_for_use(&signed, &member, &journal, now)
            .unwrap();
        assert_eq!(verified.credential_id(), "membership-7");
        assert!(verified.scopes().contains("mesh.control.read"));
        let wrong_identity = EnrollmentIdentity {
            node_id: NodeId("node-b".into()),
            ..member.clone()
        };
        assert!(matches!(
            verifier.verify_for_use(&signed, &wrong_identity, &journal, now),
            Err(MembershipUseError::Credential(
                MembershipCredentialError::IdentityMismatch
            ))
        ));
        journal
            .accept(
                &revocation_verifier,
                &revocation_snapshot(
                    &revocation_key,
                    2,
                    vec![RevokedIdentity {
                        node_id: member.node_id.clone(),
                        public_key_fingerprint: member.public_key_fingerprint.clone(),
                    }],
                ),
                now,
            )
            .unwrap();
        assert!(matches!(
            verifier.verify_for_use(&signed, &member, &journal, now),
            Err(MembershipUseError::Credential(
                MembershipCredentialError::IdentityRevoked
            ))
        ));
        drop(journal);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn rejects_changed_signed_fields_and_expired_credential() {
        let path = temp_dir();
        let signing_key = SigningKey::from_bytes(&[83; 32]);
        let verifier =
            PinnedMembershipVerifier::new(signing_key.verifying_key().to_bytes()).unwrap();
        let revocation_key = SigningKey::from_bytes(&[84; 32]);
        let revocation_verifier =
            PinnedRevocationVerifier::new(revocation_key.verifying_key().to_bytes()).unwrap();
        let mut journal = RevocationJournal::open(
            path.join("revocations.json"),
            unsafe { libc::geteuid() },
            &revocation_verifier,
        )
        .unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        journal
            .accept(
                &revocation_verifier,
                &revocation_snapshot(&revocation_key, 1, vec![]),
                now,
            )
            .unwrap();
        let member = identity();
        let mut signed = credential(&signing_key, member.clone());
        signed.scopes.insert("mesh.admin".into());
        assert!(matches!(
            verifier.verify_for_use(&signed, &member, &journal, now),
            Err(MembershipUseError::Credential(
                MembershipCredentialError::InvalidSignature
            ))
        ));
        let signed = credential(&signing_key, member.clone());
        assert!(matches!(
            verifier.verify_for_use(
                &signed,
                &member,
                &journal,
                UNIX_EPOCH + Duration::from_secs(1_800_000_300)
            ),
            Err(MembershipUseError::Credential(
                MembershipCredentialError::Expired
            ))
        ));
        drop(journal);
        fs::remove_dir_all(path).unwrap();
    }
}
