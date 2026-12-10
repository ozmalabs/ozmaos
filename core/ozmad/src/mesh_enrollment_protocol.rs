//! Offline development model for enrollment protocol negotiation and credential issuance.
//!
//! This is an unqualified compatibility scaffold. It uses caller supplied
//! development signing seeds and does not implement an Ozma wire protocol,
//! secure transport, production key policy, certificate chain, or live authority.

use crate::enrollment::{EnrollmentIdentity, NodeId, PublicKeyFingerprint};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    fs,
    io::{self, Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const OFFER_DOMAIN: &[u8] = b"ozmaos/dev-enrollment-offer/v1\0";
const CREDENTIAL_DOMAIN: &[u8] = b"ozmaos/dev-enrollment-credential/v1\0";
const MAX_ITEMS: usize = 32;
const MAX_FIELD: usize = 128;
const REPLAY_JOURNAL_VERSION: u32 = 1;
const MAX_REPLAY_JOURNAL_BYTES: u64 = 4 * 1024 * 1024;
const MAX_REPLAY_ENTRIES: usize = 16_384;
static REPLAY_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentCompatibilityOffer {
    pub request_id: String,
    pub node_id: NodeId,
    pub public_key_fingerprint: PublicKeyFingerprint,
    pub node_public_key: [u8; 32],
    pub supported_versions: Vec<u16>,
    pub capabilities: Vec<String>,
    pub nonce: [u8; 32],
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentOfferRequest {
    pub request_id: String,
    pub identity: EnrollmentIdentity,
    pub supported_versions: Vec<u16>,
    pub capabilities: Vec<String>,
    pub nonce: [u8; 32],
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevelopmentEnrollmentPolicy {
    pub supported_versions: Vec<u16>,
    pub allowed_capabilities: Vec<String>,
    pub serial: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

impl EnrollmentCompatibilityOffer {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, EnrollmentProtocolError> {
        validate_text(&self.request_id)?;
        validate_text(&self.node_id.0)?;
        validate_text(&self.public_key_fingerprint.0)?;
        if self.supported_versions.is_empty()
            || self.supported_versions.len() > MAX_ITEMS
            || self.supported_versions.contains(&0)
            || self
                .supported_versions
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(EnrollmentProtocolError::Malformed);
        }
        validate_list(&self.capabilities)?;
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(EnrollmentProtocolError::Malformed);
        }
        let identity = EnrollmentIdentity {
            node_id: self.node_id.clone(),
            public_key_fingerprint: self.public_key_fingerprint.clone(),
        };
        if fingerprint(self.node_public_key) != identity.public_key_fingerprint.0 {
            return Err(EnrollmentProtocolError::IdentityMismatch);
        }
        let mut out = OFFER_DOMAIN.to_vec();
        append_text(&mut out, &self.request_id)?;
        append_text(&mut out, &self.node_id.0)?;
        append_text(&mut out, &self.public_key_fingerprint.0)?;
        out.extend_from_slice(&self.node_public_key);
        append_list(&mut out, &self.supported_versions)?;
        append_text_list(&mut out, &self.capabilities)?;
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        Ok(out)
    }

    pub fn verify(&self) -> Result<(), EnrollmentProtocolError> {
        let key = VerifyingKey::from_bytes(&self.node_public_key)
            .map_err(|_| EnrollmentProtocolError::InvalidSignature)?;
        key.verify_strict(
            &self.signing_bytes()?,
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| EnrollmentProtocolError::InvalidSignature)
    }
}

/// A local authority response signed by the explicitly supplied dev key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevelopmentEnrollmentCredential {
    pub request_id: String,
    pub identity: EnrollmentIdentity,
    pub node_public_key: [u8; 32],
    pub protocol_version: u16,
    pub capabilities: Vec<String>,
    pub serial: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub authority_signature: [u8; 64],
}

impl DevelopmentEnrollmentCredential {
    fn signing_bytes(&self) -> Result<Vec<u8>, EnrollmentProtocolError> {
        validate_text(&self.request_id)?;
        validate_text(&self.identity.node_id.0)?;
        validate_text(&self.identity.public_key_fingerprint.0)?;
        validate_text(&self.serial)?;
        if self.protocol_version == 0 || self.not_after_unix <= self.not_before_unix {
            return Err(EnrollmentProtocolError::Malformed);
        }
        if fingerprint(self.node_public_key) != self.identity.public_key_fingerprint.0 {
            return Err(EnrollmentProtocolError::IdentityMismatch);
        }
        validate_list(&self.capabilities)?;
        let mut out = CREDENTIAL_DOMAIN.to_vec();
        append_text(&mut out, &self.request_id)?;
        append_text(&mut out, &self.identity.node_id.0)?;
        append_text(&mut out, &self.identity.public_key_fingerprint.0)?;
        out.extend_from_slice(&self.node_public_key);
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        append_text_list(&mut out, &self.capabilities)?;
        append_text(&mut out, &self.serial)?;
        out.extend_from_slice(&self.not_before_unix.to_be_bytes());
        out.extend_from_slice(&self.not_after_unix.to_be_bytes());
        Ok(out)
    }

    pub fn verify(
        &self,
        pinned_dev_authority_key: [u8; 32],
        offer: &EnrollmentCompatibilityOffer,
        now: SystemTime,
    ) -> Result<(), EnrollmentProtocolError> {
        offer.verify()?;
        if self.request_id != offer.request_id
            || self.identity.node_id != offer.node_id
            || self.identity.public_key_fingerprint != offer.public_key_fingerprint
            || self.node_public_key != offer.node_public_key
            || !offer.supported_versions.contains(&self.protocol_version)
            || !self
                .capabilities
                .iter()
                .all(|item| offer.capabilities.contains(item))
        {
            return Err(EnrollmentProtocolError::OfferMismatch);
        }
        let key = VerifyingKey::from_bytes(&pinned_dev_authority_key)
            .map_err(|_| EnrollmentProtocolError::InvalidAuthorityKey)?;
        key.verify_strict(
            &self.signing_bytes()?,
            &Signature::from_bytes(&self.authority_signature),
        )
        .map_err(|_| EnrollmentProtocolError::InvalidSignature)?;
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| EnrollmentProtocolError::TimeOutOfRange)?
            .as_secs();
        if self.not_before_unix > now || self.not_after_unix <= now {
            return Err(EnrollmentProtocolError::Expired);
        }
        Ok(())
    }
}

/// Deterministic offline authority for local development and adversarial tests.
/// Never provision this seed in a production image or use it for live mesh join.
pub struct DevelopmentEnrollmentAuthority {
    signing_key: SigningKey,
}

impl DevelopmentEnrollmentAuthority {
    pub fn from_development_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn verifying_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn issuer_fingerprint(&self) -> String {
        authority_fingerprint(self.verifying_key())
    }

    pub fn negotiate_and_issue(
        &self,
        offer: &EnrollmentCompatibilityOffer,
        policy: &DevelopmentEnrollmentPolicy,
        now_unix: u64,
    ) -> Result<DevelopmentEnrollmentCredential, EnrollmentProtocolError> {
        offer.verify()?;
        if offer.issued_at_unix > now_unix {
            return Err(EnrollmentProtocolError::NotYetValid);
        }
        if offer.expires_at_unix <= now_unix {
            return Err(EnrollmentProtocolError::StaleRequest);
        }
        if policy.supported_versions.is_empty()
            || policy.supported_versions.contains(&0)
            || policy
                .supported_versions
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(EnrollmentProtocolError::Malformed);
        }
        let protocol_version = offer
            .supported_versions
            .iter()
            .rev()
            .find(|version| policy.supported_versions.contains(version))
            .copied()
            .ok_or(EnrollmentProtocolError::NoCommonVersion)?;
        let capabilities: Vec<String> = offer
            .capabilities
            .iter()
            .filter(|cap| policy.allowed_capabilities.contains(cap))
            .cloned()
            .collect();
        let mut credential = DevelopmentEnrollmentCredential {
            request_id: offer.request_id.clone(),
            identity: EnrollmentIdentity {
                node_id: offer.node_id.clone(),
                public_key_fingerprint: offer.public_key_fingerprint.clone(),
            },
            node_public_key: offer.node_public_key,
            protocol_version,
            capabilities,
            serial: policy.serial.clone(),
            not_before_unix: policy.not_before_unix,
            not_after_unix: policy.not_after_unix,
            authority_signature: [0; 64],
        };
        credential.authority_signature = self
            .signing_key
            .sign(&credential.signing_bytes()?)
            .to_bytes();
        Ok(credential)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentProtocolError {
    Malformed,
    IdentityMismatch,
    InvalidSignature,
    InvalidAuthorityKey,
    OfferMismatch,
    NoCommonVersion,
    Expired,
    TimeOutOfRange,
    NotYetValid,
    StaleRequest,
    ReplayConflict,
    JournalIo,
    JournalCorrupt,
    JournalUnsafe,
    JournalFull,
    IssuerMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedOfferJournal {
    version: u32,
    issuer_fingerprint: String,
    entries: Vec<PersistedOfferEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedOfferEntry {
    node_id: String,
    request_id: String,
    offer_digest: String,
    credential: PersistedCredential,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedCredential {
    node_id: String,
    public_key_fingerprint: String,
    node_public_key_hex: String,
    request_id: String,
    protocol_version: u16,
    capabilities: Vec<String>,
    serial: String,
    not_before_unix: u64,
    not_after_unix: u64,
    authority_signature_hex: String,
}

/// Durable, single-writer idempotency journal for the offline development
/// authority. The journal is scoped to one issuer key and `(node_id,
/// request_id)`. An identical, unexpired offer returns its original credential;
/// a changed body under that key is rejected.
pub struct EnrollmentOfferReplayJournal {
    path: PathBuf,
    owner_uid: u32,
    issuer_fingerprint: String,
    entries: Vec<PersistedOfferEntry>,
    _lock: fs::File,
}

impl EnrollmentOfferReplayJournal {
    pub fn open(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        authority: &DevelopmentEnrollmentAuthority,
    ) -> Result<Self, EnrollmentProtocolError> {
        let path = path.into();
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent_md = fs::metadata(parent).map_err(|_| EnrollmentProtocolError::JournalIo)?;
        if !parent_md.is_dir()
            || parent_md.uid() != owner_uid
            || parent_md.mode() & 0o022 != 0
            || parent_md.mode() & 0o300 != 0o300
        {
            return Err(EnrollmentProtocolError::JournalUnsafe);
        }
        let lock_path = path.with_extension("offer-replay.lock");
        let lock = open_offer_lock(&lock_path, owner_uid)?;
        let issuer_fingerprint = authority.issuer_fingerprint();
        let entries = match open_offer_journal(&path, owner_uid) {
            Ok(file) => {
                let metadata = file
                    .metadata()
                    .map_err(|_| EnrollmentProtocolError::JournalIo)?;
                if metadata.len() > MAX_REPLAY_JOURNAL_BYTES {
                    return Err(EnrollmentProtocolError::JournalCorrupt);
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                file.take(MAX_REPLAY_JOURNAL_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|_| EnrollmentProtocolError::JournalIo)?;
                if bytes.len() as u64 > MAX_REPLAY_JOURNAL_BYTES {
                    return Err(EnrollmentProtocolError::JournalCorrupt);
                }
                let persisted: PersistedOfferJournal = serde_json::from_slice(&bytes)
                    .map_err(|_| EnrollmentProtocolError::JournalCorrupt)?;
                validate_offer_journal(&persisted)?;
                if persisted.issuer_fingerprint != issuer_fingerprint {
                    return Err(EnrollmentProtocolError::IssuerMismatch);
                }
                persisted.entries
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return Err(EnrollmentProtocolError::JournalIo),
        };
        let journal = Self {
            path,
            owner_uid,
            issuer_fingerprint,
            entries,
            _lock: lock,
        };
        if !journal.path.exists() {
            journal.persist(&journal.entries)?;
        }
        Ok(journal)
    }

    pub fn issue_or_retry(
        &mut self,
        authority: &DevelopmentEnrollmentAuthority,
        offer: &EnrollmentCompatibilityOffer,
        policy: &DevelopmentEnrollmentPolicy,
        now_unix: u64,
    ) -> Result<DevelopmentEnrollmentCredential, EnrollmentProtocolError> {
        if authority.issuer_fingerprint() != self.issuer_fingerprint {
            return Err(EnrollmentProtocolError::IssuerMismatch);
        }
        offer.verify()?;
        if offer.issued_at_unix > now_unix {
            return Err(EnrollmentProtocolError::NotYetValid);
        }
        if offer.expires_at_unix <= now_unix {
            return Err(EnrollmentProtocolError::StaleRequest);
        }
        let digest = offer_digest(offer)?;
        if let Some(existing) = self
            .entries
            .iter()
            .find(|entry| entry.node_id == offer.node_id.0 && entry.request_id == offer.request_id)
        {
            if existing.offer_digest != digest {
                return Err(EnrollmentProtocolError::ReplayConflict);
            }
            let credential = decode_credential(&existing.credential)?;
            credential.verify(
                authority.verifying_key(),
                offer,
                UNIX_EPOCH + std::time::Duration::from_secs(now_unix),
            )?;
            return Ok(credential);
        }
        if self.entries.len() >= MAX_REPLAY_ENTRIES {
            return Err(EnrollmentProtocolError::JournalFull);
        }
        let credential = authority.negotiate_and_issue(offer, policy, now_unix)?;
        credential.verify(
            authority.verifying_key(),
            offer,
            UNIX_EPOCH + std::time::Duration::from_secs(now_unix),
        )?;
        let entry = PersistedOfferEntry {
            node_id: offer.node_id.0.clone(),
            request_id: offer.request_id.clone(),
            offer_digest: digest,
            credential: encode_credential(&credential),
        };
        let mut entries = self.entries.clone();
        entries.push(entry);
        self.persist(&entries)?;
        self.entries = entries;
        Ok(credential)
    }

    pub fn issued_count(&self) -> usize {
        self.entries.len()
    }

    fn persist(&self, entries: &[PersistedOfferEntry]) -> Result<(), EnrollmentProtocolError> {
        let persisted = PersistedOfferJournal {
            version: REPLAY_JOURNAL_VERSION,
            issuer_fingerprint: self.issuer_fingerprint.clone(),
            entries: entries.to_vec(),
        };
        let bytes =
            serde_json::to_vec(&persisted).map_err(|_| EnrollmentProtocolError::JournalCorrupt)?;
        if bytes.len() as u64 > MAX_REPLAY_JOURNAL_BYTES {
            return Err(EnrollmentProtocolError::JournalFull);
        }
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = REPLAY_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(
            ".enrollment-offer-replay-{}-{sequence}.tmp",
            std::process::id()
        ));
        let mut options = fs::OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let mut file = options
            .open(&temporary)
            .map_err(|_| EnrollmentProtocolError::JournalIo)?;
        let result = (|| -> io::Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.path)?;
            fs::File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
            return Err(EnrollmentProtocolError::JournalIo);
        }
        let metadata = fs::metadata(&self.path).map_err(|_| EnrollmentProtocolError::JournalIo)?;
        if metadata.uid() != self.owner_uid || metadata.mode() & 0o077 != 0 {
            return Err(EnrollmentProtocolError::JournalUnsafe);
        }
        Ok(())
    }
}

fn validate_offer_journal(journal: &PersistedOfferJournal) -> Result<(), EnrollmentProtocolError> {
    if journal.version != REPLAY_JOURNAL_VERSION
        || !is_digest(&journal.issuer_fingerprint)
        || journal.entries.len() > MAX_REPLAY_ENTRIES
    {
        return Err(EnrollmentProtocolError::JournalCorrupt);
    }
    let mut seen = std::collections::BTreeSet::new();
    for entry in &journal.entries {
        validate_text(&entry.node_id)?;
        validate_text(&entry.request_id)?;
        if !is_digest(&entry.offer_digest) || !seen.insert((&entry.node_id, &entry.request_id)) {
            return Err(EnrollmentProtocolError::JournalCorrupt);
        }
        let credential = decode_credential(&entry.credential)?;
        if credential.identity.node_id.0 != entry.node_id
            || credential.request_id != entry.request_id
        {
            return Err(EnrollmentProtocolError::JournalCorrupt);
        }
    }
    Ok(())
}

fn encode_credential(value: &DevelopmentEnrollmentCredential) -> PersistedCredential {
    PersistedCredential {
        node_id: value.identity.node_id.0.clone(),
        public_key_fingerprint: value.identity.public_key_fingerprint.0.clone(),
        node_public_key_hex: hex(&value.node_public_key),
        request_id: value.request_id.clone(),
        protocol_version: value.protocol_version,
        capabilities: value.capabilities.clone(),
        serial: value.serial.clone(),
        not_before_unix: value.not_before_unix,
        not_after_unix: value.not_after_unix,
        authority_signature_hex: hex(&value.authority_signature),
    }
}
fn decode_credential(
    value: &PersistedCredential,
) -> Result<DevelopmentEnrollmentCredential, EnrollmentProtocolError> {
    Ok(DevelopmentEnrollmentCredential {
        request_id: value.request_id.clone(),
        identity: EnrollmentIdentity {
            node_id: NodeId(value.node_id.clone()),
            public_key_fingerprint: PublicKeyFingerprint(value.public_key_fingerprint.clone()),
        },
        node_public_key: array_from_hex(&value.node_public_key_hex)?,
        protocol_version: value.protocol_version,
        capabilities: value.capabilities.clone(),
        serial: value.serial.clone(),
        not_before_unix: value.not_before_unix,
        not_after_unix: value.not_after_unix,
        authority_signature: array_from_hex(&value.authority_signature_hex)?,
    })
}
fn offer_digest(offer: &EnrollmentCompatibilityOffer) -> Result<String, EnrollmentProtocolError> {
    let mut hash = Sha256::new();
    hash.update(b"ozmaos/dev-enrollment-offer-digest/v1\0");
    hash.update(offer.signing_bytes()?);
    hash.update(offer.signature);
    Ok(format!("{:x}", hash.finalize()))
}
fn authority_fingerprint(key: [u8; 32]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"ozmaos/dev-enrollment-issuer/v1\0");
    hash.update(key);
    format!("{:x}", hash.finalize())
}
fn is_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn array_from_hex<const N: usize>(value: &str) -> Result<[u8; N], EnrollmentProtocolError> {
    if value.len() != N * 2 {
        return Err(EnrollmentProtocolError::JournalCorrupt);
    }
    let mut output = [0u8; N];
    for (i, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let digit = |b: u8| -> Option<u8> {
            match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            }
        };
        output[i] = digit(chunk[0])
            .and_then(|a| digit(chunk[1]).map(|b| a * 16 + b))
            .ok_or(EnrollmentProtocolError::JournalCorrupt)?;
    }
    Ok(output)
}
fn open_offer_journal(path: &Path, owner_uid: u32) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe enrollment offer journal",
        ));
    }
    Ok(file)
}
fn open_offer_lock(path: &Path, owner_uid: u32) -> Result<fs::File, EnrollmentProtocolError> {
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options
        .open(path)
        .map_err(|_| EnrollmentProtocolError::JournalIo)?;
    let metadata = file
        .metadata()
        .map_err(|_| EnrollmentProtocolError::JournalIo)?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(EnrollmentProtocolError::JournalUnsafe);
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(EnrollmentProtocolError::JournalIo);
    }
    Ok(file)
}

pub fn sign_offer(
    node_signing_key: &SigningKey,
    request: EnrollmentOfferRequest,
) -> Result<EnrollmentCompatibilityOffer, EnrollmentProtocolError> {
    let mut offer = EnrollmentCompatibilityOffer {
        request_id: request.request_id,
        node_id: request.identity.node_id,
        public_key_fingerprint: request.identity.public_key_fingerprint,
        node_public_key: node_signing_key.verifying_key().to_bytes(),
        supported_versions: request.supported_versions,
        capabilities: request.capabilities,
        nonce: request.nonce,
        issued_at_unix: request.issued_at_unix,
        expires_at_unix: request.expires_at_unix,
        signature: [0; 64],
    };
    offer.signature = node_signing_key.sign(&offer.signing_bytes()?).to_bytes();
    Ok(offer)
}

fn fingerprint(key: [u8; 32]) -> String {
    format!("sha256:{:x}", Sha256::digest(key))
}
fn validate_text(value: &str) -> Result<(), EnrollmentProtocolError> {
    if value.is_empty() || value.len() > MAX_FIELD || value.contains('\0') {
        Err(EnrollmentProtocolError::Malformed)
    } else {
        Ok(())
    }
}
fn validate_list(values: &[String]) -> Result<(), EnrollmentProtocolError> {
    if values.len() > MAX_ITEMS {
        return Err(EnrollmentProtocolError::Malformed);
    }
    let mut prev: Option<&str> = None;
    for value in values {
        validate_text(value)?;
        if prev.is_some_and(|old| old >= value.as_str()) {
            return Err(EnrollmentProtocolError::Malformed);
        }
        prev = Some(value);
    }
    Ok(())
}
fn append_text(out: &mut Vec<u8>, value: &str) -> Result<(), EnrollmentProtocolError> {
    validate_text(value)?;
    let len = u16::try_from(value.len()).map_err(|_| EnrollmentProtocolError::Malformed)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}
fn append_text_list(out: &mut Vec<u8>, values: &[String]) -> Result<(), EnrollmentProtocolError> {
    validate_list(values)?;
    out.extend_from_slice(&(values.len() as u16).to_be_bytes());
    for value in values {
        append_text(out, value)?;
    }
    Ok(())
}
fn append_list(out: &mut Vec<u8>, values: &[u16]) -> Result<(), EnrollmentProtocolError> {
    out.extend_from_slice(&(values.len() as u16).to_be_bytes());
    for value in values {
        out.extend_from_slice(&value.to_be_bytes());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn fixture() -> (
        SigningKey,
        EnrollmentCompatibilityOffer,
        DevelopmentEnrollmentAuthority,
    ) {
        let node = SigningKey::from_bytes(&[31; 32]);
        let key = node.verifying_key().to_bytes();
        let identity = EnrollmentIdentity {
            node_id: NodeId("offline-node".into()),
            public_key_fingerprint: PublicKeyFingerprint(fingerprint(key)),
        };
        let offer = sign_offer(
            &node,
            EnrollmentOfferRequest {
                request_id: "request-1".into(),
                identity,
                supported_versions: vec![1, 2],
                capabilities: vec!["mesh.read".into(), "mesh.write".into()],
                nonce: [9; 32],
                issued_at_unix: 90,
                expires_at_unix: 190,
            },
        )
        .unwrap();
        (
            node,
            offer,
            DevelopmentEnrollmentAuthority::from_development_seed([41; 32]),
        )
    }

    fn policy(
        versions: &[u16],
        allowed: &[&str],
        serial: &str,
        not_before_unix: u64,
        not_after_unix: u64,
    ) -> DevelopmentEnrollmentPolicy {
        DevelopmentEnrollmentPolicy {
            supported_versions: versions.to_vec(),
            allowed_capabilities: allowed.iter().map(|value| (*value).into()).collect(),
            serial: serial.into(),
            not_before_unix,
            not_after_unix,
        }
    }

    #[test]
    fn negotiates_highest_common_version_and_intersected_capabilities() {
        let (_, offer, authority) = fixture();
        let credential = authority
            .negotiate_and_issue(
                &offer,
                &policy(&[1, 2], &["mesh.read"], "dev-serial", 100, 200),
                150,
            )
            .unwrap();
        assert_eq!(credential.protocol_version, 2);
        assert_eq!(credential.capabilities, vec!["mesh.read"]);
        credential
            .verify(
                authority.verifying_key(),
                &offer,
                UNIX_EPOCH + Duration::from_secs(150),
            )
            .unwrap();
    }

    #[test]
    fn rejects_version_downgrade_capability_escalation_and_wrong_request() {
        let (_, offer, authority) = fixture();
        let mut credential = authority
            .negotiate_and_issue(
                &offer,
                &policy(&[1, 2], &["mesh.read"], "dev-serial", 100, 200),
                150,
            )
            .unwrap();
        credential.protocol_version = 1;
        assert_eq!(
            credential.verify(
                authority.verifying_key(),
                &offer,
                UNIX_EPOCH + Duration::from_secs(150)
            ),
            Err(EnrollmentProtocolError::InvalidSignature)
        );
        credential = authority
            .negotiate_and_issue(
                &offer,
                &policy(&[1, 2], &["mesh.read"], "dev-serial", 100, 200),
                150,
            )
            .unwrap();
        credential.capabilities.push("root.exec".into());
        assert_eq!(
            credential.verify(
                authority.verifying_key(),
                &offer,
                UNIX_EPOCH + Duration::from_secs(150)
            ),
            Err(EnrollmentProtocolError::OfferMismatch)
        );
        credential = authority
            .negotiate_and_issue(
                &offer,
                &policy(&[1, 2], &["mesh.read"], "dev-serial", 100, 200),
                150,
            )
            .unwrap();
        let mut other = offer.clone();
        other.request_id = "request-2".into();
        assert_eq!(
            credential.verify(
                authority.verifying_key(),
                &other,
                UNIX_EPOCH + Duration::from_secs(150)
            ),
            Err(EnrollmentProtocolError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_tampered_offer_expiry_and_missing_common_version() {
        let (_, offer, authority) = fixture();
        let mut tampered = offer.clone();
        tampered.capabilities.push("root.exec".into());
        assert_eq!(
            tampered.verify(),
            Err(EnrollmentProtocolError::InvalidSignature)
        );
        assert_eq!(
            authority.negotiate_and_issue(&offer, &policy(&[3], &[], "serial", 100, 200), 150),
            Err(EnrollmentProtocolError::NoCommonVersion)
        );
        let credential = authority
            .negotiate_and_issue(&offer, &policy(&[1, 2], &[], "serial", 100, 200), 150)
            .unwrap();
        assert_eq!(
            credential.verify(
                authority.verifying_key(),
                &offer,
                UNIX_EPOCH + Duration::from_secs(200)
            ),
            Err(EnrollmentProtocolError::Expired)
        );
    }

    #[test]
    fn offer_replay_is_stable_across_reopen_and_rejects_conflict_or_staleness() {
        use std::os::unix::fs::PermissionsExt;
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let directory =
            std::env::temp_dir().join(format!("ozma-offer-replay-{}-{id}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("offers.json");
        let (node, offer, authority) = fixture();
        let uid = unsafe { libc::geteuid() };
        let mut journal = EnrollmentOfferReplayJournal::open(&path, uid, &authority).unwrap();
        let first = journal
            .issue_or_retry(
                &authority,
                &offer,
                &policy(&[1, 2], &["mesh.read"], "dev-serial", 100, 180),
                150,
            )
            .unwrap();
        drop(journal); // Simulate process loss after durable commit and before response use.

        let mut reopened = EnrollmentOfferReplayJournal::open(&path, uid, &authority).unwrap();
        let retry = reopened
            .issue_or_retry(
                &authority,
                &offer,
                &policy(&[1, 2], &["mesh.write"], "retry-ignored", 110, 185),
                160,
            )
            .unwrap();
        assert_eq!(
            retry, first,
            "an exact offer must return its original response"
        );
        assert_eq!(reopened.issued_count(), 1);

        let conflicting = sign_offer(
            &node,
            EnrollmentOfferRequest {
                request_id: offer.request_id.clone(),
                identity: EnrollmentIdentity {
                    node_id: offer.node_id.clone(),
                    public_key_fingerprint: offer.public_key_fingerprint.clone(),
                },
                supported_versions: offer.supported_versions.clone(),
                capabilities: vec!["mesh.read".into()],
                nonce: offer.nonce,
                issued_at_unix: offer.issued_at_unix,
                expires_at_unix: offer.expires_at_unix,
            },
        )
        .unwrap();
        assert_eq!(
            reopened.issue_or_retry(
                &authority,
                &conflicting,
                &policy(&[1, 2], &["mesh.read"], "other", 100, 180),
                160,
            ),
            Err(EnrollmentProtocolError::ReplayConflict)
        );
        assert_eq!(
            reopened.issue_or_retry(
                &authority,
                &offer,
                &policy(&[1, 2], &["mesh.read"], "other", 100, 180),
                190,
            ),
            Err(EnrollmentProtocolError::StaleRequest)
        );
        drop(reopened);

        let wrong_authority = DevelopmentEnrollmentAuthority::from_development_seed([42; 32]);
        assert_eq!(
            EnrollmentOfferReplayJournal::open(&path, uid, &wrong_authority).err(),
            Some(EnrollmentProtocolError::IssuerMismatch)
        );

        // A pre-rename crash may leave an orphan temporary file; the committed
        // journal remains authoritative and still returns the same credential.
        fs::write(directory.join("orphan.tmp"), b"partial").unwrap();
        let mut after_crash = EnrollmentOfferReplayJournal::open(&path, uid, &authority).unwrap();
        assert_eq!(
            after_crash
                .issue_or_retry(
                    &authority,
                    &offer,
                    &policy(&[1, 2], &["mesh.read"], "ignored", 100, 180),
                    170,
                )
                .unwrap(),
            first
        );
        drop(after_crash);
        fs::remove_dir_all(directory).unwrap();
    }
}
