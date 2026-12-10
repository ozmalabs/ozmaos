//! Pinned-key verification for bounded enrollment revocation snapshots.
//!
//! This is an offline contract only. It checks signature, ordering, expiry,
//! and monotonic sequence when a caller retains the prior sequence. It does
//! not fetch or persist snapshots, establish production key provenance, or
//! revoke live mesh credentials by itself.

use crate::enrollment::{EnrollmentIdentity, NodeId, PublicKeyFingerprint};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DOMAIN: &[u8] = b"ozmaos/enrollment-revocations/v1\0";
const MAX_ENTRIES: usize = 16_384;
const MAX_IDENTIFIER_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedIdentity {
    pub node_id: NodeId,
    pub public_key_fingerprint: PublicKeyFingerprint,
}

impl RevokedIdentity {
    pub fn identity(&self) -> EnrollmentIdentity {
        EnrollmentIdentity {
            node_id: self.node_id.clone(),
            public_key_fingerprint: self.public_key_fingerprint.clone(),
        }
    }
}

/// Snapshot fields are signed in this exact canonical form. Entries must be
/// strictly sorted by `(node_id, fingerprint)` and unique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRevocationSnapshot {
    pub sequence: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub revoked: Vec<RevokedIdentity>,
    pub signature: [u8; 64],
}

impl SignedRevocationSnapshot {
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, RevocationError> {
        if self.sequence == 0 || self.revoked.len() > MAX_ENTRIES {
            return Err(RevocationError::Malformed);
        }
        let mut out = DOMAIN.to_vec();
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out.extend_from_slice(&(self.revoked.len() as u32).to_be_bytes());
        let mut previous: Option<(&str, &str)> = None;
        for entry in &self.revoked {
            let node = entry.node_id.0.as_str();
            let fingerprint = entry.public_key_fingerprint.0.as_str();
            if !valid_field(node) || !valid_field(fingerprint) {
                return Err(RevocationError::Malformed);
            }
            if previous.is_some_and(|old| old >= (node, fingerprint)) {
                return Err(RevocationError::Malformed);
            }
            append_field(&mut out, node);
            append_field(&mut out, fingerprint);
            previous = Some((node, fingerprint));
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationError {
    InvalidKey,
    InvalidSignature,
    Malformed,
    NotYetValid,
    Expired,
    SequenceRollback,
    TimeOutOfRange,
}

#[derive(Debug, Clone)]
pub struct PinnedRevocationVerifier {
    key: VerifyingKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRevocationSnapshot {
    pub sequence: u64,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub revoked: Vec<EnrollmentIdentity>,
}

impl VerifiedRevocationSnapshot {
    pub fn contains(&self, identity: &EnrollmentIdentity) -> bool {
        self.revoked.iter().any(|entry| entry == identity)
    }
}

impl PinnedRevocationVerifier {
    pub fn new(key: [u8; 32]) -> Result<Self, RevocationError> {
        let key = VerifyingKey::from_bytes(&key).map_err(|_| RevocationError::InvalidKey)?;
        Ok(Self { key })
    }

    /// Verify only the canonical snapshot signature. Durable callers use this
    /// when reopening an accepted snapshot and separately check its current
    /// validity interval before relying on it.
    pub fn verify_signature(
        &self,
        snapshot: &SignedRevocationSnapshot,
    ) -> Result<(), RevocationError> {
        let bytes = snapshot.canonical_signing_bytes()?;
        self.key
            .verify_strict(&bytes, &Signature::from_bytes(&snapshot.signature))
            .map_err(|_| RevocationError::InvalidSignature)
    }

    /// Stable identifier for binding a durable revocation sequence to the
    /// exact pinned signer. This does not establish key provenance.
    pub fn key_fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.key.as_bytes()).into()
    }

    /// Verify a snapshot and require its sequence to advance beyond the
    /// caller-retained sequence. Persist the accepted sequence before using
    /// the result in a real control path.
    pub fn verify(
        &self,
        snapshot: &SignedRevocationSnapshot,
        previous_sequence: u64,
        now: SystemTime,
    ) -> Result<VerifiedRevocationSnapshot, RevocationError> {
        if snapshot.sequence <= previous_sequence {
            return Err(RevocationError::SequenceRollback);
        }
        self.verify_signature(snapshot)?;
        let issued_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(snapshot.issued_at_unix))
            .ok_or(RevocationError::TimeOutOfRange)?;
        let expires_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(snapshot.expires_at_unix))
            .ok_or(RevocationError::TimeOutOfRange)?;
        if issued_at > now {
            return Err(RevocationError::NotYetValid);
        }
        if expires_at <= now || expires_at <= issued_at {
            return Err(RevocationError::Expired);
        }
        Ok(VerifiedRevocationSnapshot {
            sequence: snapshot.sequence,
            issued_at,
            expires_at,
            revoked: snapshot
                .revoked
                .iter()
                .map(RevokedIdentity::identity)
                .collect(),
        })
    }
}

fn valid_field(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_BYTES
        && !value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
}

fn append_field(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn sample(key: &SigningKey) -> SignedRevocationSnapshot {
        let mut snapshot = SignedRevocationSnapshot {
            sequence: 4,
            issued_at_unix: 1_800_000_000,
            expires_at_unix: 1_800_000_300,
            revoked: vec![RevokedIdentity {
                node_id: NodeId("node-a".into()),
                public_key_fingerprint: PublicKeyFingerprint("sha256:abc".into()),
            }],
            signature: [0; 64],
        };
        snapshot.signature = key
            .sign(&snapshot.canonical_signing_bytes().unwrap())
            .to_bytes();
        snapshot
    }

    #[test]
    fn verifies_snapshot_and_matches_exact_node_key_pair() {
        let key = SigningKey::from_bytes(&[31; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let snapshot = sample(&key);
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        let verified = verifier.verify(&snapshot, 3, now).unwrap();
        assert!(verified.contains(&snapshot.revoked[0].identity()));
        assert!(!verified.contains(&EnrollmentIdentity {
            node_id: NodeId("node-a".into()),
            public_key_fingerprint: PublicKeyFingerprint("sha256:different".into()),
        }));
    }

    #[test]
    fn rejects_signature_expiry_future_time_and_rollback() {
        let key = SigningKey::from_bytes(&[32; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let snapshot = sample(&key);
        let before = UNIX_EPOCH + Duration::from_secs(1_799_999_999);
        let after = UNIX_EPOCH + Duration::from_secs(1_800_000_300);
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        assert_eq!(
            verifier.verify(&snapshot, 4, now),
            Err(RevocationError::SequenceRollback)
        );
        assert_eq!(
            verifier.verify(&snapshot, 0, before),
            Err(RevocationError::NotYetValid)
        );
        assert_eq!(
            verifier.verify(&snapshot, 0, after),
            Err(RevocationError::Expired)
        );
        let mut changed = snapshot;
        changed.sequence += 1;
        assert_eq!(
            verifier.verify(&changed, 0, now),
            Err(RevocationError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_duplicate_or_unsorted_entries() {
        let key = SigningKey::from_bytes(&[33; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let mut snapshot = sample(&key);
        snapshot.revoked.push(snapshot.revoked[0].clone());
        assert_eq!(
            snapshot.canonical_signing_bytes(),
            Err(RevocationError::Malformed)
        );
        assert_eq!(
            verifier.verify(&snapshot, 0, UNIX_EPOCH),
            Err(RevocationError::Malformed)
        );
    }
}
