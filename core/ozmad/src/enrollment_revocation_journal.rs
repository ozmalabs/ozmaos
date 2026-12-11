//! Durable single-writer acceptance journal for offline revocation snapshots.
//!
//! The journal persists an accepted sequence and snapshot before returning it
//! to the caller. It provides process-crash recovery only; it does not fetch
//! snapshots, establish signer provenance, or revoke live credentials.

use crate::enrollment::{EnrollmentIdentity, NodeId, PublicKeyFingerprint};
use crate::enrollment_revocation::{
    PinnedRevocationVerifier, RevocationError, SignedRevocationSnapshot, VerifiedRevocationSnapshot,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const JOURNAL_VERSION: u32 = 1;
const MAX_JOURNAL_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ENTRIES: usize = 16_384;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRevocations {
    version: u32,
    verifier_key_fingerprint: String,
    sequence: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    signature: Vec<u8>,
    revoked: Vec<PersistedIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedIdentity {
    node_id: String,
    public_key_fingerprint: String,
}

#[derive(Debug)]
pub enum RevocationJournalError {
    Io(io::Error),
    Verify(RevocationError),
    Corrupt,
    Unsafe,
    KeyMismatch,
    StateUnavailable,
    MissingSnapshot,
}

impl std::fmt::Display for RevocationJournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "revocation journal I/O failed: {error}"),
            Self::Verify(error) => write!(f, "revocation snapshot rejected: {error:?}"),
            Self::Corrupt => write!(f, "revocation journal is corrupt"),
            Self::Unsafe => write!(f, "revocation journal ownership or mode is unsafe"),
            Self::KeyMismatch => write!(f, "revocation journal belongs to a different signer"),
            Self::StateUnavailable => write!(f, "revocation journal durability is uncertain"),
            Self::MissingSnapshot => write!(f, "no accepted revocation snapshot is available"),
        }
    }
}

impl std::error::Error for RevocationJournalError {}
impl From<io::Error> for RevocationJournalError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Durable accepted revocation state. The advisory lock is held for the
/// object's lifetime so two writers cannot accept competing sequence heads.
pub struct RevocationJournal {
    path: PathBuf,
    owner_uid: u32,
    key_fingerprint: [u8; 32],
    state: PersistedRevocations,
    poisoned: bool,
    _lock: File,
}

impl RevocationJournal {
    /// Open or create a private journal associated with `verifier`'s exact
    /// pinned key. Its parent directory must already exist and be private.
    pub fn open(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        verifier: &PinnedRevocationVerifier,
    ) -> Result<Self, RevocationJournalError> {
        let path = path.into();
        validate_parent(&path, owner_uid)?;
        let lock_path = path.with_extension("revocation.lock");
        let lock = open_lock(&lock_path, owner_uid)?;
        let fingerprint = verifier.key_fingerprint();
        let key_fingerprint = hex(&fingerprint);
        let state = match read_state(&path, owner_uid)? {
            Some(state) => {
                validate_state(&state)?;
                if state.verifier_key_fingerprint != key_fingerprint {
                    return Err(RevocationJournalError::KeyMismatch);
                }
                if state.sequence > 0 {
                    verifier
                        .verify_signature(&to_signed_snapshot(&state)?)
                        .map_err(RevocationJournalError::Verify)?;
                }
                state
            }
            None => PersistedRevocations {
                version: JOURNAL_VERSION,
                verifier_key_fingerprint: key_fingerprint,
                sequence: 0,
                issued_at_unix: 0,
                expires_at_unix: 0,
                signature: Vec::new(),
                revoked: Vec::new(),
            },
        };
        let journal = Self {
            path,
            owner_uid,
            key_fingerprint: fingerprint,
            state,
            poisoned: false,
            _lock: lock,
        };
        if !journal.path.exists() {
            journal.persist(&journal.state)?;
        }
        Ok(journal)
    }

    pub fn sequence(&self) -> u64 {
        self.state.sequence
    }

    /// Exact verifier key bound to this durable journal.
    pub fn verifier_key_fingerprint(&self) -> [u8; 32] {
        self.key_fingerprint
    }

    /// Verify a newer snapshot and persist it atomically before exposing the
    /// verified state. A write error leaves both the journal and in-memory
    /// sequence unchanged.
    pub fn accept(
        &mut self,
        verifier: &PinnedRevocationVerifier,
        snapshot: &SignedRevocationSnapshot,
        now: SystemTime,
    ) -> Result<VerifiedRevocationSnapshot, RevocationJournalError> {
        if self.poisoned {
            return Err(RevocationJournalError::StateUnavailable);
        }
        if verifier.key_fingerprint() != self.key_fingerprint {
            return Err(RevocationJournalError::KeyMismatch);
        }
        let verified = verifier
            .verify(snapshot, self.state.sequence, now)
            .map_err(RevocationJournalError::Verify)?;
        let next = PersistedRevocations {
            version: JOURNAL_VERSION,
            verifier_key_fingerprint: hex(&self.key_fingerprint),
            sequence: snapshot.sequence,
            issued_at_unix: snapshot.issued_at_unix,
            expires_at_unix: snapshot.expires_at_unix,
            signature: snapshot.signature.to_vec(),
            revoked: snapshot
                .revoked
                .iter()
                .map(|entry| PersistedIdentity {
                    node_id: entry.node_id.0.clone(),
                    public_key_fingerprint: entry.public_key_fingerprint.0.clone(),
                })
                .collect(),
        };
        if let Err(error) = self.persist(&next) {
            // A rename may have succeeded before a later sync failure. Do not
            // accept further state against a possibly stale in-memory head.
            self.poisoned = true;
            return Err(error);
        }
        self.state = next;
        Ok(verified)
    }

    /// Reconstruct the last accepted snapshot. It is not revalidated against
    /// wall time here; callers must check expiry before relying on it.
    pub fn snapshot(&self) -> Result<Option<VerifiedRevocationSnapshot>, RevocationJournalError> {
        if self.poisoned {
            return Err(RevocationJournalError::StateUnavailable);
        }
        if self.state.sequence == 0 {
            return Ok(None);
        }
        let issued_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(self.state.issued_at_unix))
            .ok_or(RevocationJournalError::Corrupt)?;
        let expires_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(self.state.expires_at_unix))
            .ok_or(RevocationJournalError::Corrupt)?;
        Ok(Some(VerifiedRevocationSnapshot {
            sequence: self.state.sequence,
            issued_at,
            expires_at,
            revoked: self
                .state
                .revoked
                .iter()
                .map(|entry| EnrollmentIdentity {
                    node_id: NodeId(entry.node_id.clone()),
                    public_key_fingerprint: PublicKeyFingerprint(
                        entry.public_key_fingerprint.clone(),
                    ),
                })
                .collect(),
        }))
    }

    /// Return the exact signed bytes represented by the current durable head.
    /// The signature was checked on open or acceptance; this accessor is for
    /// binding that same head to a separate sequence anchor.
    pub fn signed_snapshot(
        &self,
    ) -> Result<Option<SignedRevocationSnapshot>, RevocationJournalError> {
        if self.poisoned {
            return Err(RevocationJournalError::StateUnavailable);
        }
        if self.state.sequence == 0 {
            return Ok(None);
        }
        to_signed_snapshot(&self.state).map(Some)
    }

    /// Return the accepted snapshot only while its signed validity interval
    /// contains `now`. Callers that authorize an operation should use this
    /// method so a stale or future-dated snapshot cannot be mistaken for
    /// current revocation state.
    pub fn snapshot_at(
        &self,
        now: SystemTime,
    ) -> Result<VerifiedRevocationSnapshot, RevocationJournalError> {
        let snapshot = self
            .snapshot()?
            .ok_or(RevocationJournalError::MissingSnapshot)?;
        if snapshot.issued_at > now {
            return Err(RevocationJournalError::Verify(RevocationError::NotYetValid));
        }
        if snapshot.expires_at <= now {
            return Err(RevocationJournalError::Verify(RevocationError::Expired));
        }
        Ok(snapshot)
    }

    fn persist(&self, state: &PersistedRevocations) -> Result<(), RevocationJournalError> {
        let bytes = serde_json::to_vec(state).map_err(|_| RevocationJournalError::Corrupt)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(RevocationJournalError::Corrupt);
        }
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        validate_parent(&self.path, self.owner_uid)?;
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let mut temp = self.path.as_os_str().to_os_string();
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
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result.map_err(RevocationJournalError::Io)
    }
}

fn validate_parent(path: &Path, owner_uid: u32) -> Result<(), RevocationJournalError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.mode() & 0o300 != 0o300
    {
        return Err(RevocationJournalError::Unsafe);
    }
    Ok(())
}

fn open_lock(path: &Path, owner_uid: u32) -> Result<File, RevocationJournalError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(RevocationJournalError::Unsafe);
    }
    // SAFETY: the descriptor is valid and owned by `file` for the call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(RevocationJournalError::Io(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another revocation journal writer is active",
            )));
        }
        return Err(error.into());
    }
    Ok(file)
}

fn read_state(
    path: &Path,
    owner_uid: u32,
) -> Result<Option<PersistedRevocations>, RevocationJournalError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_JOURNAL_BYTES
    {
        return Err(RevocationJournalError::Unsafe);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(RevocationJournalError::Corrupt);
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| RevocationJournalError::Corrupt)
}

fn validate_state(state: &PersistedRevocations) -> Result<(), RevocationJournalError> {
    if state.version != JOURNAL_VERSION
        || state.verifier_key_fingerprint.len() != 64
        || !state
            .verifier_key_fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || state.revoked.len() > MAX_ENTRIES
        || (state.sequence == 0
            && (state.issued_at_unix != 0
                || state.expires_at_unix != 0
                || !state.signature.is_empty()
                || !state.revoked.is_empty()))
        || (state.sequence > 0
            && (state.expires_at_unix <= state.issued_at_unix || state.signature.len() != 64))
    {
        return Err(RevocationJournalError::Corrupt);
    }
    let mut previous: Option<(&str, &str)> = None;
    for entry in &state.revoked {
        if !valid_identifier(&entry.node_id) || !valid_identifier(&entry.public_key_fingerprint) {
            return Err(RevocationJournalError::Corrupt);
        }
        let key = (
            entry.node_id.as_str(),
            entry.public_key_fingerprint.as_str(),
        );
        if previous.is_some_and(|value| value >= key) {
            return Err(RevocationJournalError::Corrupt);
        }
        previous = Some(key);
    }
    Ok(())
}

fn to_signed_snapshot(
    state: &PersistedRevocations,
) -> Result<SignedRevocationSnapshot, RevocationJournalError> {
    let signature: [u8; 64] = state
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| RevocationJournalError::Corrupt)?;
    Ok(SignedRevocationSnapshot {
        sequence: state.sequence,
        issued_at_unix: state.issued_at_unix,
        expires_at_unix: state.expires_at_unix,
        revoked: state
            .revoked
            .iter()
            .map(|entry| crate::enrollment_revocation::RevokedIdentity {
                node_id: NodeId(entry.node_id.clone()),
                public_key_fingerprint: PublicKeyFingerprint(entry.public_key_fingerprint.clone()),
            })
            .collect(),
        signature,
    })
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment_revocation::RevokedIdentity;
    use ed25519_dalek::{Signer, SigningKey};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = TEST_DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ozma-revocation-{label}-{}-{}-{timestamp}-{sequence}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn open_after_fork(
        path: &Path,
        owner_uid: u32,
        verifier: &PinnedRevocationVerifier,
    ) -> Result<RevocationJournal, RevocationJournalError> {
        crate::test_support::retry_fork_inherited_lock(
            || super::RevocationJournal::open(path, owner_uid, verifier),
            |error| matches!(error, RevocationJournalError::Io(io) if io.kind() == io::ErrorKind::AddrInUse),
        )
    }

    fn signed(key: &SigningKey, sequence: u64) -> SignedRevocationSnapshot {
        let mut snapshot = SignedRevocationSnapshot {
            sequence,
            issued_at_unix: 1_800_000_000 + sequence,
            expires_at_unix: 1_800_000_500 + sequence,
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
    fn persists_before_returning_and_reopens_accepted_snapshot() {
        let key = SigningKey::from_bytes(&[41; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let directory = temp_dir("reopen");
        let path = directory.join("revocations.json");
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        {
            let mut journal =
                open_after_fork(&path, unsafe { libc::geteuid() }, &verifier).unwrap();
            let accepted = journal.accept(&verifier, &signed(&key, 4), now).unwrap();
            assert_eq!(accepted.sequence, 4);
            assert_eq!(journal.sequence(), 4);
        }
        let reopened = open_after_fork(&path, unsafe { libc::geteuid() }, &verifier).unwrap();
        assert_eq!(reopened.sequence(), 4);
        let restored = reopened.snapshot().unwrap().unwrap();
        assert!(restored.contains(&EnrollmentIdentity {
            node_id: NodeId("node-a".into()),
            public_key_fingerprint: PublicKeyFingerprint("sha256:abc".into()),
        }));
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reopened_head_rejects_old_sequences_and_accepts_next_sequence() {
        let key = SigningKey::from_bytes(&[47; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let directory = temp_dir("monotonic-reopen");
        let path = directory.join("revocations.json");
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        {
            let mut journal =
                open_after_fork(&path, unsafe { libc::geteuid() }, &verifier).unwrap();
            journal.accept(&verifier, &signed(&key, 4), now).unwrap();
        }

        {
            let mut reopened =
                open_after_fork(&path, unsafe { libc::geteuid() }, &verifier).unwrap();
            assert_eq!(reopened.sequence(), 4);
            for stale_sequence in [3, 4] {
                assert!(matches!(
                    reopened.accept(&verifier, &signed(&key, stale_sequence), now),
                    Err(RevocationJournalError::Verify(
                        RevocationError::SequenceRollback
                    ))
                ));
            }
            assert_eq!(reopened.sequence(), 4);
            assert_eq!(
                reopened
                    .accept(&verifier, &signed(&key, 5), now)
                    .unwrap()
                    .sequence,
                5
            );
        }

        let reopened = open_after_fork(&path, unsafe { libc::geteuid() }, &verifier).unwrap();
        assert_eq!(reopened.sequence(), 5);
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn snapshot_at_fails_closed_when_missing_future_or_expired() {
        let key = SigningKey::from_bytes(&[46; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let directory = temp_dir("snapshot-time");
        let path = directory.join("revocations.json");
        let mut journal = open_after_fork(&path, unsafe { libc::geteuid() }, &verifier).unwrap();
        assert!(matches!(
            journal.snapshot_at(UNIX_EPOCH + Duration::from_secs(1_800_000_100)),
            Err(RevocationJournalError::MissingSnapshot)
        ));
        journal
            .accept(
                &verifier,
                &signed(&key, 4),
                UNIX_EPOCH + Duration::from_secs(1_800_000_100),
            )
            .unwrap();
        assert!(matches!(
            journal.snapshot_at(UNIX_EPOCH + Duration::from_secs(1_800_000_003)),
            Err(RevocationJournalError::Verify(RevocationError::NotYetValid))
        ));
        assert_eq!(
            journal
                .snapshot_at(UNIX_EPOCH + Duration::from_secs(1_800_000_104))
                .unwrap()
                .sequence,
            4
        );
        assert!(matches!(
            journal.snapshot_at(UNIX_EPOCH + Duration::from_secs(1_800_000_504)),
            Err(RevocationJournalError::Verify(RevocationError::Expired))
        ));
        drop(journal);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_replay_key_change_and_concurrent_writer() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let other = PinnedRevocationVerifier::new(
            SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
        )
        .unwrap();
        let directory = temp_dir("reject");
        let path = directory.join("revocations.json");
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        let mut journal = open_after_fork(&path, unsafe { libc::geteuid() }, &verifier).unwrap();
        let snapshot = signed(&key, 4);
        journal.accept(&verifier, &snapshot, now).unwrap();
        assert!(matches!(
            journal.accept(&verifier, &snapshot, now),
            Err(RevocationJournalError::Verify(
                RevocationError::SequenceRollback
            ))
        ));
        assert!(matches!(
            journal.accept(&other, &signed(&SigningKey::from_bytes(&[43; 32]), 5), now),
            Err(RevocationJournalError::KeyMismatch)
        ));
        assert!(matches!(
            open_after_fork(&path, unsafe { libc::geteuid() }, &verifier),
            Err(RevocationJournalError::Io(error)) if error.kind() == io::ErrorKind::AddrInUse
        ));
        drop(journal);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn corrupt_journal_fails_closed() {
        let key = SigningKey::from_bytes(&[44; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let directory = temp_dir("corrupt");
        let path = directory.join("revocations.json");
        fs::write(&path, b"not-json").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            open_after_fork(&path, unsafe { libc::geteuid() }, &verifier),
            Err(RevocationJournalError::Corrupt)
        ));
        drop(fs::remove_dir_all(directory));
    }

    #[test]
    fn modified_persisted_snapshot_is_rejected_on_reopen() {
        let key = SigningKey::from_bytes(&[45; 32]);
        let verifier = PinnedRevocationVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let directory = temp_dir("tamper");
        let path = directory.join("revocations.json");
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        {
            let mut journal =
                open_after_fork(&path, unsafe { libc::geteuid() }, &verifier).unwrap();
            journal.accept(&verifier, &signed(&key, 4), now).unwrap();
        }
        let mut persisted: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        persisted["revoked"][0]["node_id"] = serde_json::Value::String("node-b".into());
        fs::write(&path, serde_json::to_vec(&persisted).unwrap()).unwrap();
        assert!(matches!(
            open_after_fork(&path, unsafe { libc::geteuid() }, &verifier),
            Err(RevocationJournalError::Verify(
                RevocationError::InvalidSignature
            ))
        ));
        fs::remove_dir_all(directory).unwrap();
    }
}
