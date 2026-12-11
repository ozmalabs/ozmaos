//! Narrow adapter boundary for anchoring an accepted revocation sequence.
//!
//! The trait does not provide an anchor implementation. A production adapter
//! must atomically enforce its contract outside the revocation journal's
//! rollback domain; this module includes no hardware-backed implementation.

use crate::enrollment_revocation::{
    PinnedRevocationVerifier, RevocationError, SignedRevocationSnapshot, VerifiedRevocationSnapshot,
};
use crate::enrollment_revocation_journal::{RevocationJournal, RevocationJournalError};
use sha2::{Digest, Sha256};
use std::time::SystemTime;

const ANCHOR_DIGEST_DOMAIN: &[u8] = b"ozmaos/revocation-anchor-head/v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationAnchorError {
    Unavailable,
    SequenceRollback,
    ConflictingHead,
}

/// External monotonic store keyed by the exact pinned signer fingerprint.
/// Implementations must atomically reject lower sequences and accept an equal
/// sequence only when the canonical signed-snapshot digest is identical.
pub trait RevocationSequenceAnchor {
    fn check_and_advance(
        &mut self,
        signer_fingerprint: [u8; 32],
        sequence: u64,
        canonical_signed_snapshot_digest: [u8; 32],
    ) -> Result<(), RevocationAnchorError>;
}

#[derive(Debug)]
pub enum AnchoredRevocationError {
    Journal(RevocationJournalError),
    Verify(RevocationError),
    Anchor(RevocationAnchorError),
}

impl From<RevocationJournalError> for AnchoredRevocationError {
    fn from(value: RevocationJournalError) -> Self {
        Self::Journal(value)
    }
}

/// Verify and time-bound a snapshot, advance the external anchor, then persist
/// the local journal. If the local write fails after anchor advancement, an
/// identical-head retry can safely complete the journal write.
pub fn accept_revocation_with_anchor<A: RevocationSequenceAnchor>(
    journal: &mut RevocationJournal,
    verifier: &PinnedRevocationVerifier,
    anchor: &mut A,
    snapshot: &SignedRevocationSnapshot,
    now: SystemTime,
) -> Result<VerifiedRevocationSnapshot, AnchoredRevocationError> {
    let signer_fingerprint = verifier.key_fingerprint();
    if journal.verifier_key_fingerprint() != signer_fingerprint {
        return Err(AnchoredRevocationError::Journal(
            RevocationJournalError::KeyMismatch,
        ));
    }
    verifier
        .verify(snapshot, journal.sequence(), now)
        .map_err(AnchoredRevocationError::Verify)?;
    let digest =
        canonical_signed_snapshot_digest(snapshot).map_err(AnchoredRevocationError::Verify)?;
    anchor
        .check_and_advance(signer_fingerprint, snapshot.sequence, digest)
        .map_err(AnchoredRevocationError::Anchor)?;
    journal
        .accept(verifier, snapshot, now)
        .map_err(AnchoredRevocationError::Journal)
}

/// Hashes the exact canonical signing bytes and signature using fixed-width
/// signature binding and a dedicated domain. Invalid canonical snapshots fail.
pub fn canonical_signed_snapshot_digest(
    snapshot: &SignedRevocationSnapshot,
) -> Result<[u8; 32], RevocationError> {
    let canonical = snapshot.canonical_signing_bytes()?;
    let mut hasher = Sha256::new();
    hasher.update(ANCHOR_DIGEST_DOMAIN);
    hasher.update(canonical);
    hasher.update(snapshot.signature);
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::{NodeId, PublicKeyFingerprint};
    use crate::enrollment_revocation::RevokedIdentity;
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MemoryAnchor {
        heads: BTreeMap<[u8; 32], (u64, [u8; 32])>,
        unavailable: bool,
    }

    impl RevocationSequenceAnchor for MemoryAnchor {
        fn check_and_advance(
            &mut self,
            signer_fingerprint: [u8; 32],
            sequence: u64,
            digest: [u8; 32],
        ) -> Result<(), RevocationAnchorError> {
            if self.unavailable {
                return Err(RevocationAnchorError::Unavailable);
            }
            match self.heads.get(&signer_fingerprint).copied() {
                Some((old_sequence, _)) if sequence < old_sequence => {
                    Err(RevocationAnchorError::SequenceRollback)
                }
                Some((old_sequence, old_digest)) if sequence == old_sequence => {
                    if digest == old_digest {
                        Ok(())
                    } else {
                        Err(RevocationAnchorError::ConflictingHead)
                    }
                }
                _ => {
                    self.heads.insert(signer_fingerprint, (sequence, digest));
                    Ok(())
                }
            }
        }
    }

    fn signed(key: &SigningKey, sequence: u64, marker: &str) -> SignedRevocationSnapshot {
        let mut snapshot = SignedRevocationSnapshot {
            sequence,
            issued_at_unix: 1_800_000_000,
            expires_at_unix: 1_800_000_500,
            revoked: vec![RevokedIdentity {
                node_id: NodeId(marker.into()),
                public_key_fingerprint: PublicKeyFingerprint("sha256:anchor-test".into()),
            }],
            signature: [0; 64],
        };
        snapshot.signature = key
            .sign(&snapshot.canonical_signing_bytes().unwrap())
            .to_bytes();
        snapshot
    }

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_100)
    }

    #[test]
    fn anchor_is_signer_bound_monotonic_and_allows_only_identical_head_retry() {
        let key = SigningKey::from_bytes(&[81; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let signer = verifier.key_fingerprint();
        let first = signed(&key, 4, "node-a");
        let first_digest = canonical_signed_snapshot_digest(&first).unwrap();
        let mut anchor = MemoryAnchor::default();
        anchor.check_and_advance(signer, 4, first_digest).unwrap();
        anchor.check_and_advance(signer, 4, first_digest).unwrap();
        let conflicting_digest =
            canonical_signed_snapshot_digest(&signed(&key, 4, "node-b")).unwrap();
        assert_eq!(
            anchor.check_and_advance(signer, 4, conflicting_digest),
            Err(RevocationAnchorError::ConflictingHead)
        );
        assert_eq!(
            anchor.check_and_advance(signer, 3, [8; 32]),
            Err(RevocationAnchorError::SequenceRollback)
        );
        assert!(anchor.heads.contains_key(&signer));
    }

    #[test]
    fn anchor_errors_and_invalid_snapshots_fail_before_local_acceptance() {
        let key = SigningKey::from_bytes(&[82; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "ozma-anchor-unavailable-{}-{}",
            std::process::id(),
            verifier.key_fingerprint()[0]
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("revocations.json");
        let mut journal =
            RevocationJournal::open(&path, unsafe { libc::geteuid() }, &verifier).unwrap();
        let mut anchor = MemoryAnchor {
            unavailable: true,
            ..MemoryAnchor::default()
        };
        assert!(matches!(
            accept_revocation_with_anchor(
                &mut journal,
                &verifier,
                &mut anchor,
                &signed(&key, 4, "node-a"),
                now()
            ),
            Err(AnchoredRevocationError::Anchor(
                RevocationAnchorError::Unavailable
            ))
        ));
        assert_eq!(journal.sequence(), 0);
        anchor.unavailable = false;
        let mut invalid = signed(&key, 4, "node-a");
        invalid.sequence = 5;
        assert!(matches!(
            accept_revocation_with_anchor(&mut journal, &verifier, &mut anchor, &invalid, now()),
            Err(AnchoredRevocationError::Verify(
                RevocationError::InvalidSignature
            ))
        ));
        assert!(anchor.heads.is_empty());
        let mut expired = signed(&key, 4, "node-a");
        expired.expires_at_unix = expired.issued_at_unix;
        expired.signature = key
            .sign(&expired.canonical_signing_bytes().unwrap())
            .to_bytes();
        assert!(matches!(
            accept_revocation_with_anchor(&mut journal, &verifier, &mut anchor, &expired, now()),
            Err(AnchoredRevocationError::Verify(RevocationError::Expired))
        ));
        assert!(anchor.heads.is_empty());
        drop(journal);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn identical_head_retry_recovers_when_local_journal_commit_fails() {
        let key = SigningKey::from_bytes(&[83; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("ozma-anchor-retry-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("revocations.json");
        let owner_uid = unsafe { libc::geteuid() };
        let snapshot = signed(&key, 4, "node-a");
        let mut anchor = MemoryAnchor::default();
        let mut journal = RevocationJournal::open(&path, owner_uid, &verifier).unwrap();

        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            accept_revocation_with_anchor(&mut journal, &verifier, &mut anchor, &snapshot, now()),
            Err(AnchoredRevocationError::Journal(
                RevocationJournalError::Unsafe
            ))
        ));
        assert_eq!(journal.sequence(), 0);
        let digest = canonical_signed_snapshot_digest(&snapshot).unwrap();
        assert_eq!(
            anchor.heads.get(&verifier.key_fingerprint()),
            Some(&(snapshot.sequence, digest))
        );
        drop(journal);

        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut reopened = RevocationJournal::open(&path, owner_uid, &verifier).unwrap();
        assert_eq!(
            accept_revocation_with_anchor(&mut reopened, &verifier, &mut anchor, &snapshot, now())
                .unwrap()
                .sequence,
            4
        );
        assert_eq!(reopened.sequence(), 4);
        drop(reopened);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
