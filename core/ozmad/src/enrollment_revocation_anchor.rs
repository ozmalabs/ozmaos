//! Narrow adapter boundary for anchoring an accepted revocation sequence.
//!
//! The file-backed implementation is only for development and restart tests.
//! A production adapter must atomically enforce the trait contract outside the
//! revocation journal's rollback domain; this module has no such implementation.

use crate::enrollment_revocation::{
    PinnedRevocationVerifier, RevocationError, SignedRevocationSnapshot, VerifiedRevocationSnapshot,
};
use crate::enrollment_revocation_journal::{RevocationJournal, RevocationJournalError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

const ANCHOR_DIGEST_DOMAIN: &[u8] = b"ozmaos/revocation-anchor-head/v1\0";
const FILE_ANCHOR_VERSION: u32 = 1;
const MAX_FILE_ANCHOR_BYTES: u64 = 128 * 1024;
const MAX_ANCHORED_SIGNERS: usize = 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationAnchorError {
    Unavailable,
    SequenceRollback,
    ConflictingHead,
}

/// External monotonic store keyed by the exact pinned signer fingerprint.
/// Implementations must atomically reject lower sequences and accept an equal
/// sequence only when the canonical signed-snapshot digest is identical.
pub trait RevocationSequenceAnchor: Send {
    fn check_and_advance(
        &mut self,
        signer_fingerprint: [u8; 32],
        sequence: u64,
        canonical_signed_snapshot_digest: [u8; 32],
    ) -> Result<(), RevocationAnchorError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAnchorState {
    version: u32,
    heads: BTreeMap<String, FileAnchorHead>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAnchorHead {
    sequence: u64,
    digest: [u8; 32],
}

/// Owner-private file-backed anchor for development and process-restart
/// testing. Atomic replacement protects against interrupted writes, but a
/// filesystem snapshot restore can roll this file back; it is not a
/// production monotonic store.
pub struct FileRevocationAnchor {
    path: PathBuf,
    owner_uid: u32,
    state: FileAnchorState,
    poisoned: bool,
    _lock: File,
}

impl FileRevocationAnchor {
    /// Open or initialize a bounded, owner-private anchor. The parent must
    /// already exist and be owned by `owner_uid` with no group/other access.
    pub fn open(path: impl Into<PathBuf>, owner_uid: u32) -> Result<Self, RevocationAnchorError> {
        let path = path.into();
        validate_anchor_parent(&path, owner_uid)?;
        let lock = open_anchor_lock(&path.with_extension("anchor.lock"), owner_uid)?;
        let state = match read_anchor(&path, owner_uid)? {
            Some(state) => {
                validate_anchor_state(&state)?;
                state
            }
            None => FileAnchorState {
                version: FILE_ANCHOR_VERSION,
                heads: BTreeMap::new(),
            },
        };
        let anchor = Self {
            path,
            owner_uid,
            state,
            poisoned: false,
            _lock: lock,
        };
        if !anchor.path.exists() {
            anchor.persist(&anchor.state)?;
        }
        Ok(anchor)
    }

    fn persist(&self, state: &FileAnchorState) -> Result<(), RevocationAnchorError> {
        let bytes = serde_json::to_vec(state).map_err(|_| RevocationAnchorError::Unavailable)?;
        if bytes.len() as u64 > MAX_FILE_ANCHOR_BYTES {
            return Err(RevocationAnchorError::Unavailable);
        }
        validate_anchor_parent(&self.path, self.owner_uid)?;
        let mut temp = self.path.as_os_str().to_os_string();
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        temp.push(format!(".tmp-{}-{sequence}", std::process::id()));
        let temp_path = PathBuf::from(temp);
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let result = (|| -> io::Result<()> {
            let mut file = options.open(&temp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temp_path, &self.path)?;
            File::open(self.path.parent().unwrap_or_else(|| Path::new(".")))?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result.map_err(|_| RevocationAnchorError::Unavailable)
    }
}

impl RevocationSequenceAnchor for FileRevocationAnchor {
    fn check_and_advance(
        &mut self,
        signer_fingerprint: [u8; 32],
        sequence: u64,
        canonical_signed_snapshot_digest: [u8; 32],
    ) -> Result<(), RevocationAnchorError> {
        if self.poisoned {
            return Err(RevocationAnchorError::Unavailable);
        }
        let signer = hex(&signer_fingerprint);
        if let Some(current) = self.state.heads.get(&signer) {
            if sequence < current.sequence {
                return Err(RevocationAnchorError::SequenceRollback);
            }
            if sequence == current.sequence {
                return if canonical_signed_snapshot_digest == current.digest {
                    Ok(())
                } else {
                    Err(RevocationAnchorError::ConflictingHead)
                };
            }
        } else if self.state.heads.len() >= MAX_ANCHORED_SIGNERS {
            return Err(RevocationAnchorError::Unavailable);
        }

        let mut next = self.state.clone();
        next.heads.insert(
            signer,
            FileAnchorHead {
                sequence,
                digest: canonical_signed_snapshot_digest,
            },
        );
        if self.persist(&next).is_err() {
            // Rename may have completed before a directory flush failed. Do
            // not allow this handle's stale in-memory head to overwrite it.
            self.poisoned = true;
            return Err(RevocationAnchorError::Unavailable);
        }
        self.state = next;
        Ok(())
    }
}

fn validate_anchor_parent(path: &Path, owner_uid: u32) -> Result<(), RevocationAnchorError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent).map_err(|_| RevocationAnchorError::Unavailable)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.mode() & 0o300 != 0o300
    {
        return Err(RevocationAnchorError::Unavailable);
    }
    Ok(())
}

fn open_anchor_lock(path: &Path, owner_uid: u32) -> Result<File, RevocationAnchorError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options
        .open(path)
        .map_err(|_| RevocationAnchorError::Unavailable)?;
    let metadata = file
        .metadata()
        .map_err(|_| RevocationAnchorError::Unavailable)?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(RevocationAnchorError::Unavailable);
    }
    // SAFETY: the descriptor remains owned by `file` for the call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(RevocationAnchorError::Unavailable);
    }
    Ok(file)
}

fn read_anchor(
    path: &Path,
    owner_uid: u32,
) -> Result<Option<FileAnchorState>, RevocationAnchorError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(RevocationAnchorError::Unavailable),
    };
    let metadata = file
        .metadata()
        .map_err(|_| RevocationAnchorError::Unavailable)?;
    if !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_FILE_ANCHOR_BYTES
    {
        return Err(RevocationAnchorError::Unavailable);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_FILE_ANCHOR_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RevocationAnchorError::Unavailable)?;
    if bytes.len() as u64 > MAX_FILE_ANCHOR_BYTES {
        return Err(RevocationAnchorError::Unavailable);
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| RevocationAnchorError::Unavailable)
}

fn validate_anchor_state(state: &FileAnchorState) -> Result<(), RevocationAnchorError> {
    if state.version != FILE_ANCHOR_VERSION || state.heads.len() > MAX_ANCHORED_SIGNERS {
        return Err(RevocationAnchorError::Unavailable);
    }
    if state.heads.keys().any(|fingerprint| {
        fingerprint.len() != 64
            || !fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }) {
        return Err(RevocationAnchorError::Unavailable);
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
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

/// Bind the journal's already verified, current signed head to the injected
/// anchor. Callers should check current validity before using the head to
/// authorize an operation. This helper does not reread or fetch a feed.
pub fn anchor_current_revocation_head<A: RevocationSequenceAnchor + ?Sized>(
    journal: &RevocationJournal,
    anchor: &mut A,
) -> Result<(), AnchoredRevocationError> {
    let snapshot = journal
        .signed_snapshot()?
        .ok_or(AnchoredRevocationError::Journal(
            RevocationJournalError::MissingSnapshot,
        ))?;
    let digest =
        canonical_signed_snapshot_digest(&snapshot).map_err(AnchoredRevocationError::Verify)?;
    anchor
        .check_and_advance(
            journal.verifier_key_fingerprint(),
            snapshot.sequence,
            digest,
        )
        .map_err(AnchoredRevocationError::Anchor)
}

/// Verify and time-bound a snapshot, advance the external anchor, then persist
/// the local journal. If the local write fails after anchor advancement, an
/// identical-head retry can safely complete the journal write.
pub fn accept_revocation_with_anchor<A: RevocationSequenceAnchor + ?Sized>(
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
    // A caller may lose the feed acknowledgement after the serialized owner
    // has committed this exact snapshot. Treat only the journal's exact signed
    // head as an idempotent retry; the anchor still has to confirm the same
    // signer, sequence, and digest. Freshness is checked when the snapshot is
    // used for authorization, while this branch only reports the prior commit.
    if snapshot.sequence == journal.sequence() {
        let current = journal
            .signed_snapshot()
            .map_err(AnchoredRevocationError::Journal)?
            .ok_or(AnchoredRevocationError::Journal(
                RevocationJournalError::MissingSnapshot,
            ))?;
        let current_digest =
            canonical_signed_snapshot_digest(&current).map_err(AnchoredRevocationError::Verify)?;
        let retry_digest =
            canonical_signed_snapshot_digest(snapshot).map_err(AnchoredRevocationError::Verify)?;
        if current_digest == retry_digest {
            anchor
                .check_and_advance(signer_fingerprint, snapshot.sequence, retry_digest)
                .map_err(AnchoredRevocationError::Anchor)?;
            return journal
                .snapshot()
                .map_err(AnchoredRevocationError::Journal)?
                .ok_or(AnchoredRevocationError::Journal(
                    RevocationJournalError::MissingSnapshot,
                ));
        }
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
    fn exact_committed_head_retry_is_acknowledged_but_conflicting_head_is_denied() {
        let key = SigningKey::from_bytes(&[87; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "ozma-anchor-exact-retry-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("revocations.json");
        let mut journal =
            RevocationJournal::open(&path, unsafe { libc::geteuid() }, &verifier).unwrap();
        let mut anchor = MemoryAnchor::default();
        let snapshot = signed(&key, 4, "node-a");
        assert_eq!(
            accept_revocation_with_anchor(&mut journal, &verifier, &mut anchor, &snapshot, now())
                .unwrap()
                .sequence,
            4
        );

        let expired_retry = now() + std::time::Duration::from_secs(600);
        assert_eq!(
            accept_revocation_with_anchor(
                &mut journal,
                &verifier,
                &mut anchor,
                &snapshot,
                expired_retry
            )
            .unwrap()
            .sequence,
            4
        );

        let conflicting = signed(&key, 4, "node-b");
        assert!(matches!(
            accept_revocation_with_anchor(
                &mut journal,
                &verifier,
                &mut anchor,
                &conflicting,
                now()
            ),
            Err(AnchoredRevocationError::Verify(
                RevocationError::SequenceRollback
            ))
        ));
        assert_eq!(journal.sequence(), 4);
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

    #[test]
    fn file_anchor_reopens_signer_scoped_heads_and_rejects_rollback() {
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "ozma-file-anchor-reopen-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("anchor.json");
        let signer_a = [0x11; 32];
        let signer_b = [0x22; 32];
        let head_digest = [0x33; 32];
        {
            let mut anchor = FileRevocationAnchor::open(&path, unsafe { libc::geteuid() }).unwrap();
            anchor.check_and_advance(signer_a, 9, head_digest).unwrap();
            anchor.check_and_advance(signer_b, 2, [0x44; 32]).unwrap();
        }

        let mut reopened = FileRevocationAnchor::open(&path, unsafe { libc::geteuid() }).unwrap();
        reopened
            .check_and_advance(signer_a, 9, head_digest)
            .unwrap();
        assert_eq!(
            reopened.check_and_advance(signer_a, 8, [0x55; 32]),
            Err(RevocationAnchorError::SequenceRollback)
        );
        assert_eq!(
            reopened.check_and_advance(signer_a, 9, [0x66; 32]),
            Err(RevocationAnchorError::ConflictingHead)
        );
        assert_eq!(
            reopened.check_and_advance(signer_b, 1, [0x44; 32]),
            Err(RevocationAnchorError::SequenceRollback)
        );
        drop(reopened);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn durable_anchor_retry_completes_journal_after_process_reopen() {
        let key = SigningKey::from_bytes(&[84; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "ozma-anchor-cross-reopen-{}-{stamp}",
            std::process::id()
        ));
        let journal_dir = root.join("journal");
        let anchor_dir = root.join("anchor");
        std::fs::create_dir_all(&journal_dir).unwrap();
        std::fs::create_dir_all(&anchor_dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        for directory in [&root, &journal_dir, &anchor_dir] {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let owner_uid = unsafe { libc::geteuid() };
        let journal_path = journal_dir.join("revocations.json");
        let anchor_path = anchor_dir.join("anchor.json");
        let snapshot = signed(&key, 4, "node-a");
        let mut journal = RevocationJournal::open(&journal_path, owner_uid, &verifier).unwrap();
        let mut anchor = FileRevocationAnchor::open(&anchor_path, owner_uid).unwrap();

        std::fs::set_permissions(&journal_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            accept_revocation_with_anchor(&mut journal, &verifier, &mut anchor, &snapshot, now()),
            Err(AnchoredRevocationError::Journal(
                RevocationJournalError::Unsafe
            ))
        ));
        assert_eq!(journal.sequence(), 0);
        drop(journal);
        drop(anchor);

        std::fs::set_permissions(&journal_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut reopened_journal =
            RevocationJournal::open(&journal_path, owner_uid, &verifier).unwrap();
        let mut reopened_anchor = FileRevocationAnchor::open(&anchor_path, owner_uid).unwrap();
        assert_eq!(
            accept_revocation_with_anchor(
                &mut reopened_journal,
                &verifier,
                &mut reopened_anchor,
                &snapshot,
                now()
            )
            .unwrap()
            .sequence,
            4
        );
        assert_eq!(reopened_journal.sequence(), 4);
        drop(reopened_journal);
        drop(reopened_anchor);
        std::fs::remove_dir_all(root).unwrap();
    }
}
