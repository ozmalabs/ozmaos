//! Durable single-writer replay protection for signed enrollment grants.
//!
//! Replay markers are committed only after signature, identity, and expiry
//! validation succeeds. The journal is tied to one verifier key and fails
//! closed on corruption, key changes, or exhausted history. It does not
//! establish the provenance of that key or integrate a live mesh transport.

use crate::enrollment::AuthorizationGrant;
use crate::enrollment_authority::{
    EnrollmentRequest, PinnedGrantVerifier, SignedEnrollmentGrant, VerifyGrantError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

const JOURNAL_VERSION: u32 = 1;
const MAX_JOURNAL_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CONSUMED_GRANTS: usize = 16_384;
const MAX_MARKER_HEX_BYTES: usize = 64;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedJournal {
    version: u32,
    authority_key_fingerprint: String,
    consumed_requests: Vec<String>,
    consumed_tokens: Vec<String>,
}

#[derive(Debug)]
pub enum JournalError {
    Io(io::Error),
    Verify(VerifyGrantError),
    Replay,
    Full,
    Corrupt,
    Unsafe,
    AuthorityKeyMismatch,
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "enrollment journal I/O failed: {error}"),
            Self::Verify(error) => write!(f, "enrollment grant rejected: {error:?}"),
            Self::Replay => write!(f, "enrollment request or token was already consumed"),
            Self::Full => write!(f, "enrollment replay history is full"),
            Self::Corrupt => write!(f, "enrollment replay journal is corrupt"),
            Self::Unsafe => write!(f, "enrollment replay journal ownership or mode is unsafe"),
            Self::AuthorityKeyMismatch => {
                write!(
                    f,
                    "enrollment replay journal belongs to a different authority key"
                )
            }
        }
    }
}

impl std::error::Error for JournalError {}
impl From<io::Error> for JournalError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Single-writer durable replay journal. The advisory lock is held until drop.
/// Each valid request ID and token ID is recorded once; old records are not
/// pruned automatically because expiry alone is not enough to establish that
/// a token cannot be replayed under every authority policy.
pub struct GrantReplayJournal {
    path: PathBuf,
    owner_uid: u32,
    authority_key_fingerprint: String,
    consumed_requests: BTreeSet<String>,
    consumed_tokens: BTreeSet<String>,
    _lock: File,
}

impl GrantReplayJournal {
    /// Open or create a private journal associated with this exact verifier
    /// key. The parent directory must already exist, be owned by `owner_uid`,
    /// and not be writable by group or other users.
    pub fn open(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        verifier: &PinnedGrantVerifier,
    ) -> Result<Self, JournalError> {
        let path = path.into();
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent_md = fs::metadata(parent)?;
        if !parent_md.is_dir()
            || parent_md.uid() != owner_uid
            || parent_md.mode() & 0o022 != 0
            || parent_md.mode() & 0o300 != 0o300
        {
            return Err(JournalError::Unsafe);
        }

        let lock_path = path.with_extension("replay.lock");
        let lock = open_lock(&lock_path, owner_uid)?;
        let key_fingerprint = verifier.authority_key_fingerprint();

        let (requests, tokens) = match open_journal(&path, owner_uid) {
            Ok(file) => {
                let metadata = file.metadata()?;
                if metadata.len() > MAX_JOURNAL_BYTES {
                    return Err(JournalError::Corrupt);
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_JOURNAL_BYTES {
                    return Err(JournalError::Corrupt);
                }
                let persisted: PersistedJournal =
                    serde_json::from_slice(&bytes).map_err(|_| JournalError::Corrupt)?;
                validate_persisted(&persisted)?;
                if persisted.authority_key_fingerprint != key_fingerprint {
                    return Err(JournalError::AuthorityKeyMismatch);
                }
                (
                    persisted.consumed_requests.into_iter().collect(),
                    persisted.consumed_tokens.into_iter().collect(),
                )
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                (BTreeSet::new(), BTreeSet::new())
            }
            Err(error) => return Err(error.into()),
        };

        let journal = Self {
            path,
            owner_uid,
            authority_key_fingerprint: key_fingerprint,
            consumed_requests: requests,
            consumed_tokens: tokens,
            _lock: lock,
        };
        if !journal.path.exists() {
            journal.persist(&journal.consumed_requests, &journal.consumed_tokens)?;
        }
        Ok(journal)
    }

    /// Verify first, then atomically persist both replay markers before
    /// returning the authorization grant. If persistence fails, the caller
    /// receives no grant and in-memory history remains unchanged.
    pub fn verify_and_consume(
        &mut self,
        verifier: &PinnedGrantVerifier,
        request: &EnrollmentRequest,
        grant: &SignedEnrollmentGrant,
        now: SystemTime,
    ) -> Result<AuthorizationGrant, JournalError> {
        let fingerprint = verifier.authority_key_fingerprint();
        if fingerprint != self.authority_key_fingerprint {
            return Err(JournalError::AuthorityKeyMismatch);
        }
        let verified = verifier
            .verify(request, grant, now)
            .map_err(JournalError::Verify)?;
        let request_marker = marker(b"request", &grant.request_id);
        let token_marker = marker(b"token", &grant.token_id);
        if self.consumed_requests.contains(&request_marker)
            || self.consumed_tokens.contains(&token_marker)
        {
            return Err(JournalError::Replay);
        }
        if self.consumed_requests.len() >= MAX_CONSUMED_GRANTS
            || self.consumed_tokens.len() >= MAX_CONSUMED_GRANTS
        {
            return Err(JournalError::Full);
        }
        let mut requests = self.consumed_requests.clone();
        let mut tokens = self.consumed_tokens.clone();
        requests.insert(request_marker);
        tokens.insert(token_marker);
        self.persist(&requests, &tokens)?;
        self.consumed_requests = requests;
        self.consumed_tokens = tokens;
        Ok(verified)
    }

    pub fn consumed_count(&self) -> usize {
        self.consumed_tokens.len()
    }

    fn persist(
        &self,
        consumed_requests: &BTreeSet<String>,
        consumed_tokens: &BTreeSet<String>,
    ) -> Result<(), JournalError> {
        let persisted = PersistedJournal {
            version: JOURNAL_VERSION,
            authority_key_fingerprint: self.authority_key_fingerprint.clone(),
            consumed_requests: consumed_requests.iter().cloned().collect(),
            consumed_tokens: consumed_tokens.iter().cloned().collect(),
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| JournalError::Corrupt)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(JournalError::Full);
        }
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(
            ".enrollment-replay-{}-{sequence}.tmp",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let mut file = options.open(&temporary)?;
        let result = (|| -> Result<(), io::Error> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary);
            return Err(JournalError::Io(error));
        }
        let metadata = fs::metadata(&self.path)?;
        if metadata.uid() != self.owner_uid || metadata.mode() & 0o077 != 0 {
            return Err(JournalError::Unsafe);
        }
        Ok(())
    }
}

fn validate_persisted(persisted: &PersistedJournal) -> Result<(), JournalError> {
    if persisted.version != JOURNAL_VERSION
        || !is_hex_digest(&persisted.authority_key_fingerprint)
        || persisted.consumed_requests.len() > MAX_CONSUMED_GRANTS
        || persisted.consumed_tokens.len() > MAX_CONSUMED_GRANTS
    {
        return Err(JournalError::Corrupt);
    }
    for marker in persisted
        .consumed_requests
        .iter()
        .chain(persisted.consumed_tokens.iter())
    {
        if marker.len() != MAX_MARKER_HEX_BYTES
            || !marker.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(JournalError::Corrupt);
        }
    }
    if persisted
        .consumed_requests
        .iter()
        .collect::<BTreeSet<_>>()
        .len()
        != persisted.consumed_requests.len()
        || persisted
            .consumed_tokens
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != persisted.consumed_tokens.len()
    {
        return Err(JournalError::Corrupt);
    }
    Ok(())
}

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn marker(kind: &[u8], value: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"ozmaos/enrollment-replay/v1\0");
    hash.update((kind.len() as u32).to_be_bytes());
    hash.update(kind);
    hash.update((value.len() as u32).to_be_bytes());
    hash.update(value.as_bytes());
    format!("{:x}", hash.finalize())
}

fn open_journal(path: &Path, owner_uid: u32) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal must be an owned private regular file",
        ));
    }
    Ok(file)
}

fn open_lock(path: &Path, owner_uid: u32) -> Result<File, JournalError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(JournalError::Unsafe);
    }
    // SAFETY: this live file descriptor is owned by `file` and flock takes no pointers.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(JournalError::Io(io::Error::last_os_error()));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, UNIX_EPOCH};

    static SEQUENCE: AtomicU64 = AtomicU64::new(1);

    fn fixture_dir() -> PathBuf {
        let id = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ozma-enrollment-journal-{}-{id}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn fixture_grant(
        key: &SigningKey,
        request_id: &str,
        token_id: &str,
    ) -> (EnrollmentRequest, SignedEnrollmentGrant, SystemTime) {
        let node_dir = fixture_dir();
        let node = crate::node_identity::NodeIdentityStore::open_or_create(
            node_dir.join("node.key"),
            "node-a",
            unsafe { libc::geteuid() },
        )
        .unwrap();
        let proof = node.prove_enrollment_request(request_id).unwrap();
        let identity = proof.identity.clone();
        let request = EnrollmentRequest {
            request_id: request_id.into(),
            identity: identity.clone(),
            proof_of_possession: proof,
        };
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut grant = SignedEnrollmentGrant {
            request_id: request_id.into(),
            node_id: identity.node_id,
            public_key_fingerprint: identity.public_key_fingerprint,
            token_id: token_id.into(),
            expires_at_unix: 1_800_000_300,
            signature: [0; 64],
        };
        grant.signature = key
            .sign(&grant.canonical_signing_bytes().unwrap())
            .to_bytes();
        drop(node);
        fs::remove_dir_all(node_dir).unwrap();
        (request, grant, now)
    }

    fn open(path: &Path, verifier: &PinnedGrantVerifier) -> GrantReplayJournal {
        crate::test_support::retry_fork_inherited_lock(
            || GrantReplayJournal::open(path, unsafe { libc::geteuid() }, verifier),
            |error| matches!(error, JournalError::Io(io) if io.kind() == io::ErrorKind::WouldBlock),
        )
        .unwrap()
    }

    #[test]
    fn consumed_request_and_token_survive_reopen_and_replay_is_denied() {
        let dir = fixture_dir();
        let path = dir.join("grants.json");
        let key = SigningKey::from_bytes(&[8; 32]);
        let verifier = PinnedGrantVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let (request, grant, now) = fixture_grant(&key, "request-1", "token-1");
        let mut journal = open(&path, &verifier);
        let accepted = journal
            .verify_and_consume(&verifier, &request, &grant, now)
            .unwrap();
        assert_eq!(accepted.token.token_id, "token-1");
        assert_eq!(journal.consumed_count(), 1);
        drop(journal);

        let mut reopened = open(&path, &verifier);
        assert_eq!(reopened.consumed_count(), 1);
        assert!(matches!(
            reopened.verify_and_consume(&verifier, &request, &grant, now),
            Err(JournalError::Replay)
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_signature_does_not_consume_valid_request_or_token() {
        let dir = fixture_dir();
        let path = dir.join("grants.json");
        let key = SigningKey::from_bytes(&[9; 32]);
        let verifier = PinnedGrantVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let (request, grant, now) = fixture_grant(&key, "request-2", "token-2");
        let mut journal = open(&path, &verifier);
        let mut invalid = grant.clone();
        invalid.signature[0] ^= 0x80;
        assert!(matches!(
            journal.verify_and_consume(&verifier, &request, &invalid, now),
            Err(JournalError::Verify(VerifyGrantError::InvalidSignature))
        ));
        journal
            .verify_and_consume(&verifier, &request, &grant, now)
            .unwrap();
        assert_eq!(journal.consumed_count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn authority_key_mismatch_and_corrupt_state_fail_closed() {
        let dir = fixture_dir();
        let path = dir.join("grants.json");
        let key = SigningKey::from_bytes(&[10; 32]);
        let verifier = PinnedGrantVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let journal = open(&path, &verifier);
        drop(journal);
        let other_key = SigningKey::from_bytes(&[11; 32]);
        let other_verifier =
            PinnedGrantVerifier::new(other_key.verifying_key().to_bytes()).unwrap();
        assert!(matches!(
            GrantReplayJournal::open(&path, unsafe { libc::geteuid() }, &other_verifier),
            Err(JournalError::AuthorityKeyMismatch)
        ));
        fs::write(&path, b"{truncated").unwrap();
        assert!(matches!(
            GrantReplayJournal::open(&path, unsafe { libc::geteuid() }, &verifier),
            Err(JournalError::Corrupt)
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn second_writer_is_refused_while_first_journal_is_open() {
        let dir = fixture_dir();
        let path = dir.join("grants.json");
        let key = SigningKey::from_bytes(&[12; 32]);
        let verifier = PinnedGrantVerifier::new(key.verifying_key().to_bytes()).unwrap();
        let journal = open(&path, &verifier);
        assert!(matches!(
            GrantReplayJournal::open(&path, unsafe { libc::geteuid() }, &verifier),
            Err(JournalError::Io(_))
        ));
        drop(journal);
        fs::remove_dir_all(dir).unwrap();
    }
}
