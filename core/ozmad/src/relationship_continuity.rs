//! Bounded model for switching a relationship between provider backends.
//!
//! A durable transaction keeps the original session pin and observation cursor
//! while a destination is checked. Cutover is impossible until exact content
//! identity, a source stale-writer fence, and effect-drain acknowledgements
//! have all been recorded. These acknowledgements are model inputs; this module
//! does not contact or fence a real backend.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const JOURNAL_VERSION: u32 = 1;
const MAX_JOURNAL_BYTES: u64 = 1024 * 1024;

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationPin {
    pub session_id: String,
    pub cursor: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentIdentity {
    /// Opaque provider-scoped revision token. Source and destination values
    /// need not be equal for the same content.
    pub revision: String,
    /// Lowercase hexadecimal SHA-256 of the content.
    pub content_sha256: String,
}

/// Owner/item scope captured before a provider-copy transaction performs
/// reads or writes. Provider labels and item names are supplied independently
/// by the local adapter, so recovery must bind them to the transaction ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCopyBinding {
    pub owner: String,
    pub item: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Preparing,
    ReadyToCutover,
    Cutover,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelationshipTransaction {
    pub transaction_id: String,
    pub source_provider: String,
    pub destination_provider: String,
    pub pin: ObservationPin,
    /// Identity pinned at the source when this continuity attempt began.
    pub expected: ContentIdentity,
    /// Provider-scoped identity observed after destination readback.
    pub destination: Option<ContentIdentity>,
    /// CAS head revision observed at the destination before copying. It is
    /// persisted before the write and reused after restart for exact replay.
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_base_revision: Option<u64>,
    /// Exact owner/item scope captured by `copy_verified_item`. Optional for
    /// legacy journals and transactions that have not started a provider copy.
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_binding: Option<ProviderCopyBinding>,
    /// Opaque evidence supplied by a backend adapter; not itself proof that
    /// the adapter enforced the fence.
    pub stale_writer_fence: Option<String>,
    pub effects_drained: bool,
    pub phase: Phase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionError {
    InvalidInput,
    AlreadyCutover,
    ContentMismatch,
    MissingFence,
    MissingDrain,
    InvalidState,
}

#[derive(Debug)]
pub enum ContinuityJournalError {
    Io(io::Error),
    Transition(TransitionError),
    Unsafe,
    Corrupt,
    NoTransaction,
    TransactionActive,
    CommitOutcomeUnknown,
}

impl std::fmt::Display for ContinuityJournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "relationship continuity journal failed: {self:?}")
    }
}

impl std::error::Error for ContinuityJournalError {}
impl From<io::Error> for ContinuityJournalError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<TransitionError> for ContinuityJournalError {
    fn from(value: TransitionError) -> Self {
        Self::Transition(value)
    }
}

/// Result of copying and verifying one item between local item-store providers.
/// It does not represent source fencing or an authorized relationship cutover.
#[cfg(feature = "sqlite-provider")]
#[derive(Debug)]
pub enum ProviderCopyError {
    Journal(ContinuityJournalError),
    Store(crate::ozmafs::StoreError),
    ProviderMismatch,
    InvalidSourceRevision,
    DestinationBaseConflict,
    SourceIdentityMismatch,
    DestinationIdentityMismatch,
    CopyBindingMismatch,
}

#[cfg(feature = "sqlite-provider")]
impl From<ContinuityJournalError> for ProviderCopyError {
    fn from(value: ContinuityJournalError) -> Self {
        Self::Journal(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendAcknowledgement {
    pub provider: String,
    pub evidence_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedContinuityState {
    version: u32,
    transaction: Option<RelationshipTransaction>,
    effects_drain_ack: Option<BackendAcknowledgement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedContinuityEnvelope {
    state: PersistedContinuityState,
    state_sha256: String,
}

/// Private single-writer persistence for the local relationship-continuity
/// model. Acknowledgements are accepted only when they name the source
/// provider. The journal cannot contact providers or establish that an
/// acknowledgement represents an enforced backend effect.
pub struct RelationshipContinuityJournal {
    path: PathBuf,
    transaction: Option<RelationshipTransaction>,
    effects_drain_ack: Option<BackendAcknowledgement>,
    _lock: File,
}

impl RelationshipContinuityJournal {
    pub fn open(path: impl Into<PathBuf>, owner_uid: u32) -> Result<Self, ContinuityJournalError> {
        let path = path.into();
        validate_parent(&path, owner_uid)?;
        let lock = open_lock(&path.with_extension("continuity.lock"), owner_uid)?;
        let (transaction, effects_drain_ack) = match open_state(&path, owner_uid) {
            Ok(file) => {
                let metadata = file.metadata()?;
                if metadata.len() > MAX_JOURNAL_BYTES {
                    return Err(ContinuityJournalError::Corrupt);
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_JOURNAL_BYTES {
                    return Err(ContinuityJournalError::Corrupt);
                }
                let envelope: PersistedContinuityEnvelope =
                    serde_json::from_slice(&bytes).map_err(|_| ContinuityJournalError::Corrupt)?;
                validate_envelope(&envelope)?;
                (envelope.state.transaction, envelope.state.effects_drain_ack)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (None, None),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Err(ContinuityJournalError::Unsafe)
            }
            Err(error) => return Err(error.into()),
        };
        let journal = Self {
            path,
            transaction,
            effects_drain_ack,
            _lock: lock,
        };
        if !journal.path.exists() {
            journal.persist(&journal.transaction, &journal.effects_drain_ack)?;
        }
        Ok(journal)
    }

    pub fn current(&self) -> Option<&RelationshipTransaction> {
        self.transaction.as_ref()
    }

    pub fn effects_drain_ack(&self) -> Option<&BackendAcknowledgement> {
        self.effects_drain_ack.as_ref()
    }

    /// Copy one pinned revision through the local item-store contract and
    /// persist destination identity only after a pinned readback verifies the
    /// exact digest and bytes. Source and destination revision IDs are
    /// provider-scoped and may differ. The destination CAS base is persisted
    /// before writing; the transaction ID is the stable request key, so exact
    /// retry after reopening replays the original receipt. This method does
    /// not fence the source or authorize cutover.
    #[cfg(feature = "sqlite-provider")]
    pub fn copy_verified_item<S, D>(
        &mut self,
        source_provider_id: &str,
        destination_provider_id: &str,
        owner: &str,
        item: &str,
        source: &mut S,
        destination: &mut D,
    ) -> Result<crate::ozmafs::PutReceipt, ProviderCopyError>
    where
        S: crate::sqlite_item_store::ItemStoreProvider,
        D: crate::sqlite_item_store::ItemStoreProvider,
    {
        let transaction = self
            .transaction
            .as_ref()
            .ok_or(ContinuityJournalError::NoTransaction)?
            .clone();
        if transaction.phase == Phase::Cutover {
            return Err(ContinuityJournalError::Transition(TransitionError::AlreadyCutover).into());
        }
        if transaction.source_provider != source_provider_id
            || transaction.destination_provider != destination_provider_id
        {
            return Err(ProviderCopyError::ProviderMismatch);
        }
        self.prepare_copy_binding(owner, item)?;
        let transaction = self
            .transaction
            .as_ref()
            .ok_or(ContinuityJournalError::NoTransaction)?
            .clone();
        let source_revision = transaction
            .expected
            .revision
            .parse::<u64>()
            .map_err(|_| ProviderCopyError::InvalidSourceRevision)?;
        let source_value = source
            .provider_get(owner, item, Some(source_revision))
            .map_err(ProviderCopyError::Store)?;
        if source_value.revision.to_string() != transaction.expected.revision
            || source_value.digest != transaction.expected.content_sha256
            || hex(&Sha256::digest(&source_value.bytes)) != transaction.expected.content_sha256
        {
            return Err(ProviderCopyError::SourceIdentityMismatch);
        }

        let destination_base_revision = self.prepare_destination_base_revision(
            destination_provider_id,
            owner,
            item,
            destination,
        )?;
        let receipt = destination
            .provider_put(
                owner,
                item,
                &transaction.transaction_id,
                destination_base_revision,
                &source_value.bytes,
            )
            .map_err(ProviderCopyError::Store)?;
        if receipt.outcome != crate::ozmafs::ReceiptOutcome::Committed {
            return Err(ProviderCopyError::DestinationIdentityMismatch);
        }
        let destination_revision = receipt
            .revision
            .ok_or(ProviderCopyError::DestinationIdentityMismatch)?;
        let destination_value = destination
            .provider_get(owner, item, Some(destination_revision))
            .map_err(ProviderCopyError::Store)?;
        if destination_value.revision != destination_revision
            || destination_value.digest != transaction.expected.content_sha256
            || destination_value.bytes != source_value.bytes
            || hex(&Sha256::digest(&destination_value.bytes)) != transaction.expected.content_sha256
        {
            return Err(ProviderCopyError::DestinationIdentityMismatch);
        }
        self.record_destination(ContentIdentity {
            revision: destination_value.revision.to_string(),
            content_sha256: destination_value.digest,
        })?;
        Ok(receipt)
    }

    #[cfg(feature = "sqlite-provider")]
    fn prepare_copy_binding(&mut self, owner: &str, item: &str) -> Result<(), ProviderCopyError> {
        let binding = ProviderCopyBinding {
            owner: owner.to_owned(),
            item: item.to_owned(),
        };
        if !valid_text(&binding.owner, MAX_COPY_BINDING_BYTES)
            || !valid_text(&binding.item, MAX_COPY_BINDING_BYTES)
        {
            return Err(ProviderCopyError::CopyBindingMismatch);
        }
        let transaction = self
            .transaction
            .as_ref()
            .ok_or(ContinuityJournalError::NoTransaction)?;
        if let Some(existing) = &transaction.copy_binding {
            return if existing == &binding {
                Ok(())
            } else {
                Err(ProviderCopyError::CopyBindingMismatch)
            };
        }
        // Before this binding was persisted, destination-base state means an
        // older copy may already have begun under a different owner/item.
        // Its target cannot be recovered safely, so do not guess on upgrade.
        if transaction.destination_base_revision.is_some() || transaction.destination.is_some() {
            return Err(ProviderCopyError::CopyBindingMismatch);
        }
        let mut candidate = transaction.clone();
        candidate.copy_binding = Some(binding);
        self.commit(Some(candidate), self.effects_drain_ack.clone())?;
        Ok(())
    }

    #[cfg(feature = "sqlite-provider")]
    fn prepare_destination_base_revision<D>(
        &mut self,
        destination_provider_id: &str,
        owner: &str,
        item: &str,
        destination: &mut D,
    ) -> Result<u64, ProviderCopyError>
    where
        D: crate::sqlite_item_store::ItemStoreProvider,
    {
        let transaction = self
            .transaction
            .as_ref()
            .ok_or(ContinuityJournalError::NoTransaction)?;
        if transaction.phase == Phase::Cutover {
            return Err(ContinuityJournalError::Transition(TransitionError::AlreadyCutover).into());
        }
        if transaction.destination_provider != destination_provider_id {
            return Err(ProviderCopyError::ProviderMismatch);
        }
        if let Some(revision) = transaction.destination_base_revision {
            return Ok(revision);
        }
        let current = match destination.provider_get(owner, item, None) {
            Ok(value) => value.revision,
            Err(crate::ozmafs::StoreError::NotFound) => 0,
            Err(error) => return Err(ProviderCopyError::Store(error)),
        };
        let mut candidate = transaction.clone();
        candidate.destination_base_revision = Some(current);
        self.commit(Some(candidate), self.effects_drain_ack.clone())?;
        Ok(current)
    }

    pub fn begin(
        &mut self,
        transaction_id: impl Into<String>,
        source_provider: impl Into<String>,
        destination_provider: impl Into<String>,
        pin: ObservationPin,
        expected: ContentIdentity,
    ) -> Result<(), ContinuityJournalError> {
        if self
            .transaction
            .as_ref()
            .is_some_and(|transaction| transaction.phase != Phase::Cutover)
        {
            return Err(ContinuityJournalError::TransactionActive);
        }
        let transaction = RelationshipTransaction::begin(
            transaction_id,
            source_provider,
            destination_provider,
            pin,
            expected,
        )?;
        self.commit(Some(transaction), None)
    }

    pub fn record_destination(
        &mut self,
        identity: ContentIdentity,
    ) -> Result<(), ContinuityJournalError> {
        self.update(|transaction| transaction.record_destination(identity))
    }

    pub fn acknowledge_stale_writer_fence(
        &mut self,
        source_provider: &str,
        evidence_id: impl Into<String>,
    ) -> Result<(), ContinuityJournalError> {
        self.update(|transaction| {
            transaction.acknowledge_stale_writer_fence(source_provider, evidence_id)
        })
    }

    pub fn acknowledge_effects_drained(
        &mut self,
        source_provider: &str,
        evidence_id: impl Into<String>,
    ) -> Result<(), ContinuityJournalError> {
        let transaction = self
            .transaction
            .as_ref()
            .ok_or(ContinuityJournalError::NoTransaction)?;
        let acknowledgement = BackendAcknowledgement {
            provider: source_provider.to_owned(),
            evidence_id: evidence_id.into(),
        };
        if source_provider != transaction.source_provider
            || !valid_text(&acknowledgement.evidence_id, MAX_EVIDENCE_BYTES)
        {
            return Err(TransitionError::InvalidInput.into());
        }
        self.update_with_drain_ack(
            |transaction| transaction.acknowledge_effects_drained(),
            acknowledgement,
        )
    }

    pub fn cutover(&mut self) -> Result<(), ContinuityJournalError> {
        self.update(RelationshipTransaction::cutover)
    }

    fn update<F>(&mut self, update: F) -> Result<(), ContinuityJournalError>
    where
        F: FnOnce(&mut RelationshipTransaction) -> Result<(), TransitionError>,
    {
        let mut transaction = self
            .transaction
            .clone()
            .ok_or(ContinuityJournalError::NoTransaction)?;
        update(&mut transaction)?;
        self.commit(Some(transaction), self.effects_drain_ack.clone())
    }

    fn update_with_drain_ack<F>(
        &mut self,
        update: F,
        acknowledgement: BackendAcknowledgement,
    ) -> Result<(), ContinuityJournalError>
    where
        F: FnOnce(&mut RelationshipTransaction) -> Result<(), TransitionError>,
    {
        let mut transaction = self
            .transaction
            .clone()
            .ok_or(ContinuityJournalError::NoTransaction)?;
        update(&mut transaction)?;
        self.commit(Some(transaction), Some(acknowledgement))
    }

    fn commit(
        &mut self,
        transaction: Option<RelationshipTransaction>,
        effects_drain_ack: Option<BackendAcknowledgement>,
    ) -> Result<(), ContinuityJournalError> {
        self.commit_with(transaction, effects_drain_ack, |parent| {
            File::open(parent)?.sync_all()
        })
    }

    fn commit_with<F>(
        &mut self,
        transaction: Option<RelationshipTransaction>,
        effects_drain_ack: Option<BackendAcknowledgement>,
        sync_parent: F,
    ) -> Result<(), ContinuityJournalError>
    where
        F: FnOnce(&Path) -> io::Result<()>,
    {
        match self.persist_with(&transaction, &effects_drain_ack, sync_parent) {
            Ok(()) => {
                self.transaction = transaction;
                self.effects_drain_ack = effects_drain_ack;
                Ok(())
            }
            Err(ContinuityJournalError::CommitOutcomeUnknown) => {
                // The atomic rename happened; keep memory aligned with the
                // visible candidate while asking callers to inspect/reopen.
                self.transaction = transaction;
                self.effects_drain_ack = effects_drain_ack;
                Err(ContinuityJournalError::CommitOutcomeUnknown)
            }
            Err(error) => Err(error),
        }
    }

    fn persist(
        &self,
        transaction: &Option<RelationshipTransaction>,
        effects_drain_ack: &Option<BackendAcknowledgement>,
    ) -> Result<(), ContinuityJournalError> {
        self.persist_with(transaction, effects_drain_ack, |parent| {
            File::open(parent)?.sync_all()
        })
    }

    fn persist_with<F>(
        &self,
        transaction: &Option<RelationshipTransaction>,
        effects_drain_ack: &Option<BackendAcknowledgement>,
        sync_parent: F,
    ) -> Result<(), ContinuityJournalError>
    where
        F: FnOnce(&Path) -> io::Result<()>,
    {
        let state = PersistedContinuityState {
            version: JOURNAL_VERSION,
            transaction: transaction.clone(),
            effects_drain_ack: effects_drain_ack.clone(),
        };
        let state_bytes =
            serde_json::to_vec(&state).map_err(|_| ContinuityJournalError::Corrupt)?;
        let envelope = PersistedContinuityEnvelope {
            state,
            state_sha256: hex(&Sha256::digest(&state_bytes)),
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|_| ContinuityJournalError::Corrupt)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(ContinuityJournalError::Corrupt);
        }
        let parent = parent_dir(&self.path);
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(
            ".relationship-continuity-{}-{sequence}.tmp",
            std::process::id()
        ));
        let result = (|| -> io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            let mut file = options.open(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temp, &self.path)?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&temp);
            return Err(error.into());
        }
        sync_parent(parent).map_err(|_| ContinuityJournalError::CommitOutcomeUnknown)?;
        Ok(())
    }
}

fn validate_envelope(envelope: &PersistedContinuityEnvelope) -> Result<(), ContinuityJournalError> {
    if envelope.state.version != JOURNAL_VERSION {
        return Err(ContinuityJournalError::Corrupt);
    }
    let bytes = serde_json::to_vec(&envelope.state).map_err(|_| ContinuityJournalError::Corrupt)?;
    if hex(&Sha256::digest(&bytes)) != envelope.state_sha256 {
        return Err(ContinuityJournalError::Corrupt);
    }
    match (
        &envelope.state.transaction,
        &envelope.state.effects_drain_ack,
    ) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(ContinuityJournalError::Corrupt),
        (Some(transaction), acknowledgement) => {
            if !transaction.valid_state()
                || transaction.effects_drained != acknowledgement.is_some()
                || acknowledgement.as_ref().is_some_and(|ack| {
                    ack.provider != transaction.source_provider
                        || !valid_text(&ack.evidence_id, MAX_EVIDENCE_BYTES)
                })
            {
                return Err(ContinuityJournalError::Corrupt);
            }
            Ok(())
        }
    }
}

fn validate_parent(path: &Path, owner_uid: u32) -> Result<(), ContinuityJournalError> {
    let parent = parent_dir(path);
    let metadata = fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink() {
        return Err(ContinuityJournalError::Unsafe);
    }
    if !metadata.is_dir() {
        return Err(ContinuityJournalError::Unsafe);
    }
    #[cfg(unix)]
    if metadata.uid() != owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.mode() & 0o300 != 0o300
    {
        return Err(ContinuityJournalError::Unsafe);
    }
    #[cfg(not(unix))]
    let _ = owner_uid;
    Ok(())
}

fn open_state(path: &Path, owner_uid: u32) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a regular file",
        ));
    }
    #[cfg(unix)]
    if metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 || metadata.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal is not private",
        ));
    }
    #[cfg(not(unix))]
    let _ = owner_uid;
    Ok(file)
}

fn open_lock(path: &Path, owner_uid: u32) -> Result<File, ContinuityJournalError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != owner_uid
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err(ContinuityJournalError::Unsafe);
        }
        // SAFETY: flock receives a live descriptor owned by `file`.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    #[cfg(not(unix))]
    let _ = owner_uid;
    Ok(file)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

const MAX_ID_BYTES: usize = 128;
const MAX_PIN_BYTES: usize = 256;
const MAX_REVISION_BYTES: usize = 256;
const MAX_EVIDENCE_BYTES: usize = 256;
const MAX_COPY_BINDING_BYTES: usize = 256;

impl RelationshipTransaction {
    pub fn begin(
        transaction_id: impl Into<String>,
        source_provider: impl Into<String>,
        destination_provider: impl Into<String>,
        pin: ObservationPin,
        expected: ContentIdentity,
    ) -> Result<Self, TransitionError> {
        let transaction = Self {
            transaction_id: transaction_id.into(),
            source_provider: source_provider.into(),
            destination_provider: destination_provider.into(),
            pin,
            expected,
            destination: None,
            destination_base_revision: None,
            copy_binding: None,
            stale_writer_fence: None,
            effects_drained: false,
            phase: Phase::Preparing,
        };
        if !valid_text(&transaction.transaction_id, MAX_ID_BYTES)
            || !valid_text(&transaction.source_provider, MAX_ID_BYTES)
            || !valid_text(&transaction.destination_provider, MAX_ID_BYTES)
            || transaction.source_provider == transaction.destination_provider
            || !valid_text(&transaction.pin.session_id, MAX_PIN_BYTES)
            || !valid_text(&transaction.pin.cursor, MAX_PIN_BYTES)
            || !valid_text(&transaction.expected.revision, MAX_REVISION_BYTES)
            || !valid_digest(&transaction.expected.content_sha256)
        {
            return Err(TransitionError::InvalidInput);
        }
        Ok(transaction)
    }

    pub fn record_destination(&mut self, identity: ContentIdentity) -> Result<(), TransitionError> {
        self.ensure_open()?;
        if !valid_text(&identity.revision, MAX_REVISION_BYTES)
            || identity.content_sha256 != self.expected.content_sha256
            || !valid_digest(&identity.content_sha256)
        {
            return Err(TransitionError::ContentMismatch);
        }
        self.destination = Some(identity);
        self.refresh_phase();
        Ok(())
    }

    pub fn acknowledge_stale_writer_fence(
        &mut self,
        source_provider: &str,
        evidence_id: impl Into<String>,
    ) -> Result<(), TransitionError> {
        self.ensure_open()?;
        let evidence_id = evidence_id.into();
        if source_provider != self.source_provider || !valid_text(&evidence_id, MAX_EVIDENCE_BYTES)
        {
            return Err(TransitionError::InvalidInput);
        }
        self.stale_writer_fence = Some(evidence_id);
        self.refresh_phase();
        Ok(())
    }

    pub fn acknowledge_effects_drained(&mut self) -> Result<(), TransitionError> {
        self.ensure_open()?;
        self.effects_drained = true;
        self.refresh_phase();
        Ok(())
    }

    pub fn cutover(&mut self) -> Result<(), TransitionError> {
        self.ensure_open()?;
        if !self.valid_state() {
            return Err(TransitionError::InvalidState);
        }
        if self
            .destination
            .as_ref()
            .is_none_or(|destination| destination.content_sha256 != self.expected.content_sha256)
        {
            return Err(TransitionError::ContentMismatch);
        }
        if self.stale_writer_fence.is_none() {
            return Err(TransitionError::MissingFence);
        }
        if !self.effects_drained {
            return Err(TransitionError::MissingDrain);
        }
        self.phase = Phase::Cutover;
        Ok(())
    }

    fn ensure_open(&self) -> Result<(), TransitionError> {
        if self.phase == Phase::Cutover {
            return Err(TransitionError::AlreadyCutover);
        }
        if self.valid_state() {
            Ok(())
        } else {
            Err(TransitionError::InvalidState)
        }
    }

    /// Check a value restored from persistence before trusting its acknowledgements.
    pub fn valid_state(&self) -> bool {
        if !valid_text(&self.transaction_id, MAX_ID_BYTES)
            || !valid_text(&self.source_provider, MAX_ID_BYTES)
            || !valid_text(&self.destination_provider, MAX_ID_BYTES)
            || self.source_provider == self.destination_provider
            || !valid_text(&self.pin.session_id, MAX_PIN_BYTES)
            || !valid_text(&self.pin.cursor, MAX_PIN_BYTES)
            || !valid_text(&self.expected.revision, MAX_REVISION_BYTES)
            || !valid_digest(&self.expected.content_sha256)
            || self.copy_binding.as_ref().is_some_and(|binding| {
                !valid_text(&binding.owner, MAX_COPY_BINDING_BYTES)
                    || !valid_text(&binding.item, MAX_COPY_BINDING_BYTES)
            })
            || self.destination.as_ref().is_some_and(|identity| {
                !valid_text(&identity.revision, MAX_REVISION_BYTES)
                    || identity.content_sha256 != self.expected.content_sha256
                    || !valid_digest(&identity.content_sha256)
            })
            || self
                .stale_writer_fence
                .as_ref()
                .is_some_and(|evidence| !valid_text(evidence, MAX_EVIDENCE_BYTES))
        {
            return false;
        }
        let ready =
            self.destination.as_ref().is_some_and(|destination| {
                destination.content_sha256 == self.expected.content_sha256
            }) && self.stale_writer_fence.is_some()
                && self.effects_drained;
        match self.phase {
            Phase::Preparing => !ready,
            Phase::ReadyToCutover => ready,
            Phase::Cutover => ready,
        }
    }

    fn refresh_phase(&mut self) {
        self.phase =
            if self.destination.as_ref().is_some_and(|destination| {
                destination.content_sha256 == self.expected.content_sha256
            }) && self.stale_writer_fence.is_some()
                && self.effects_drained
            {
                Phase::ReadyToCutover
            } else {
                Phase::Preparing
            };
    }
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    fn identity(revision: &str, digest: &str) -> ContentIdentity {
        ContentIdentity {
            revision: revision.into(),
            content_sha256: digest.into(),
        }
    }
    fn transaction() -> RelationshipTransaction {
        RelationshipTransaction::begin(
            "tx-7",
            "provider-a",
            "provider-b",
            ObservationPin {
                session_id: "session-2".into(),
                cursor: "cursor-9".into(),
            },
            identity("rev-12", DIGEST),
        )
        .unwrap()
    }

    fn private_dir() -> PathBuf {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "ozma-relationship-continuity-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    fn open_journal(path: &Path) -> RelationshipContinuityJournal {
        RelationshipContinuityJournal::open(path, unsafe { libc::geteuid() }).unwrap()
    }

    fn begin_journal(journal: &mut RelationshipContinuityJournal) {
        journal
            .begin(
                "tx-durable",
                "provider-source",
                "provider-destination",
                ObservationPin {
                    session_id: "session-pinned".into(),
                    cursor: "cursor-pinned".into(),
                },
                identity("revision-42", DIGEST),
            )
            .unwrap();
    }

    #[test]
    fn cutover_requires_exact_content_fence_and_drain_and_keeps_pin() {
        let mut tx = transaction();
        assert_eq!(tx.cutover(), Err(TransitionError::ContentMismatch));
        assert_eq!(
            tx.record_destination(identity(
                "rev-11",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            )),
            Err(TransitionError::ContentMismatch)
        );
        tx.record_destination(identity("destination-rev-7", DIGEST))
            .unwrap();
        assert_eq!(tx.cutover(), Err(TransitionError::MissingFence));
        tx.acknowledge_stale_writer_fence("provider-a", "fence-4")
            .unwrap();
        assert_eq!(tx.cutover(), Err(TransitionError::MissingDrain));
        tx.acknowledge_effects_drained().unwrap();
        assert_eq!(tx.phase, Phase::ReadyToCutover);
        let original_pin = tx.pin.clone();
        tx.cutover().unwrap();
        assert_eq!(tx.phase, Phase::Cutover);
        assert_eq!(tx.pin, original_pin);
        assert_eq!(
            tx.record_destination(identity("rev-12", DIGEST)),
            Err(TransitionError::AlreadyCutover)
        );
    }

    #[test]
    fn interruptions_preserve_safe_resumable_state() {
        let mut tx = transaction();
        tx.record_destination(identity("rev-12", DIGEST)).unwrap();
        let encoded = serde_json::to_vec(&tx).unwrap();
        let mut resumed: RelationshipTransaction = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(resumed.phase, Phase::Preparing);
        resumed
            .acknowledge_stale_writer_fence("provider-a", "fence-4")
            .unwrap();
        let mut resumed: RelationshipTransaction =
            serde_json::from_slice(&serde_json::to_vec(&resumed).unwrap()).unwrap();
        resumed.acknowledge_effects_drained().unwrap();
        resumed.cutover().unwrap();
        let post_cutover: RelationshipTransaction =
            serde_json::from_slice(&serde_json::to_vec(&resumed).unwrap()).unwrap();
        assert_eq!(post_cutover.phase, Phase::Cutover);
        assert_eq!(post_cutover.pin.cursor, "cursor-9");
    }

    #[test]
    fn fence_must_name_source_and_digest_is_lowercase_sha256() {
        let mut tx = transaction();
        assert_eq!(
            tx.acknowledge_stale_writer_fence("provider-b", "fence"),
            Err(TransitionError::InvalidInput)
        );
        assert_eq!(
            RelationshipTransaction::begin(
                "x",
                "a",
                "b",
                ObservationPin {
                    session_id: "s".into(),
                    cursor: "c".into()
                },
                identity("r", &"A".repeat(64))
            ),
            Err(TransitionError::InvalidInput)
        );
    }

    #[test]
    fn rejects_unbounded_or_control_character_state() {
        assert_eq!(
            RelationshipTransaction::begin(
                "x",
                "a",
                "b",
                ObservationPin {
                    session_id: "s".into(),
                    cursor: "c\n".into()
                },
                identity("r", DIGEST),
            ),
            Err(TransitionError::InvalidInput)
        );
        let mut tx = transaction();
        tx.pin.cursor = "c".repeat(MAX_PIN_BYTES + 1);
        assert_eq!(
            tx.acknowledge_effects_drained(),
            Err(TransitionError::InvalidState)
        );
    }

    #[test]
    fn post_cutover_vector_is_stable() {
        let mut tx = transaction();
        tx.destination_base_revision = Some(7);
        tx.record_destination(identity("destination-rev-99", DIGEST))
            .unwrap();
        tx.acknowledge_stale_writer_fence("provider-a", "fence-4")
            .unwrap();
        tx.acknowledge_effects_drained().unwrap();
        tx.cutover().unwrap();
        let actual = serde_json::to_string(&tx).unwrap();
        let expected =
            include_str!("../../../docs/test-vectors/relationship-continuity-v1.json").trim();
        assert_eq!(actual, expected);
    }

    #[test]
    fn durable_journal_reopens_exact_destination_revision_and_digest() {
        let directory = private_dir();
        let path = directory.join("continuity.json");
        let mut journal = open_journal(&path);
        begin_journal(&mut journal);
        assert!(matches!(
            journal.record_destination(identity(
                "destination-revision-17",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            )),
            Err(ContinuityJournalError::Transition(
                TransitionError::ContentMismatch
            ))
        ));
        journal
            .record_destination(identity("destination-revision-17", DIGEST))
            .unwrap();
        drop(journal);

        let reopened = open_journal(&path);
        let transaction = reopened.current().unwrap();
        assert_eq!(transaction.phase, Phase::Preparing);
        assert_eq!(transaction.pin.session_id, "session-pinned");
        assert_eq!(transaction.pin.cursor, "cursor-pinned");
        assert_eq!(transaction.expected.revision, "revision-42");
        assert_eq!(transaction.expected.content_sha256, DIGEST);
        assert_eq!(
            transaction.destination.as_ref(),
            Some(&identity("destination-revision-17", DIGEST))
        );
        assert!(reopened.effects_drain_ack().is_none());
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn missing_or_mismatched_fence_and_drain_ack_keep_reopened_state_held() {
        let directory = private_dir();
        let path = directory.join("continuity.json");
        let mut journal = open_journal(&path);
        begin_journal(&mut journal);
        journal
            .record_destination(identity("revision-42", DIGEST))
            .unwrap();
        assert!(matches!(
            journal.cutover(),
            Err(ContinuityJournalError::Transition(
                TransitionError::MissingFence
            ))
        ));
        assert!(matches!(
            journal.acknowledge_stale_writer_fence("provider-destination", "fence-wrong-side"),
            Err(ContinuityJournalError::Transition(
                TransitionError::InvalidInput
            ))
        ));
        assert!(matches!(
            journal.acknowledge_effects_drained("provider-destination", "drain-wrong-side"),
            Err(ContinuityJournalError::Transition(
                TransitionError::InvalidInput
            ))
        ));
        assert!(journal.current().unwrap().stale_writer_fence.is_none());
        assert!(!journal.current().unwrap().effects_drained);

        journal
            .acknowledge_stale_writer_fence("provider-source", "fence-source-1")
            .unwrap();
        assert!(matches!(
            journal.cutover(),
            Err(ContinuityJournalError::Transition(
                TransitionError::MissingDrain
            ))
        ));
        drop(journal);

        let mut reopened = open_journal(&path);
        assert_eq!(reopened.current().unwrap().phase, Phase::Preparing);
        assert_eq!(
            reopened.current().unwrap().stale_writer_fence.as_deref(),
            Some("fence-source-1")
        );
        assert!(matches!(
            reopened.acknowledge_effects_drained("provider-destination", "drain-wrong-side"),
            Err(ContinuityJournalError::Transition(
                TransitionError::InvalidInput
            ))
        ));
        assert!(matches!(
            reopened.cutover(),
            Err(ContinuityJournalError::Transition(
                TransitionError::MissingDrain
            ))
        ));

        reopened
            .acknowledge_effects_drained("provider-source", "drain-source-1")
            .unwrap();
        assert_eq!(reopened.current().unwrap().phase, Phase::ReadyToCutover);
        assert_eq!(
            reopened.effects_drain_ack(),
            Some(&BackendAcknowledgement {
                provider: "provider-source".into(),
                evidence_id: "drain-source-1".into(),
            })
        );
        reopened.cutover().unwrap();
        drop(reopened);

        let final_state = open_journal(&path);
        assert_eq!(final_state.current().unwrap().phase, Phase::Cutover);
        assert_eq!(final_state.current().unwrap().pin.cursor, "cursor-pinned");
        assert_eq!(
            final_state.effects_drain_ack().unwrap().evidence_id,
            "drain-source-1"
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn second_provider_hop_requires_fresh_pins_and_source_acknowledgements() {
        let directory = private_dir();
        let path = directory.join("continuity.json");
        let mut journal = open_journal(&path);
        begin_journal(&mut journal);
        journal
            .record_destination(identity("revision-42", DIGEST))
            .unwrap();
        journal
            .acknowledge_stale_writer_fence("provider-source", "fence-source-to-destination")
            .unwrap();
        journal
            .acknowledge_effects_drained("provider-source", "drain-source-to-destination")
            .unwrap();
        journal.cutover().unwrap();
        drop(journal);

        let mut journal = open_journal(&path);
        assert_eq!(journal.current().unwrap().phase, Phase::Cutover);
        assert_eq!(
            journal.effects_drain_ack().unwrap().evidence_id,
            "drain-source-to-destination"
        );
        let next_pin = ObservationPin {
            session_id: "session-after-migration".into(),
            cursor: "cursor-after-migration".into(),
        };
        let next_identity = identity(
            "revision-43",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        );
        journal
            .begin(
                "tx-second-hop",
                "provider-destination",
                "provider-final",
                next_pin.clone(),
                next_identity.clone(),
            )
            .unwrap();

        let transaction = journal.current().unwrap();
        assert_eq!(transaction.phase, Phase::Preparing);
        assert_eq!(transaction.pin, next_pin);
        assert_eq!(transaction.expected, next_identity);
        assert!(transaction.stale_writer_fence.is_none());
        assert!(!transaction.effects_drained);
        assert!(journal.effects_drain_ack().is_none());
        journal.record_destination(next_identity.clone()).unwrap();
        assert!(matches!(
            journal.acknowledge_stale_writer_fence("provider-source", "wrong-hop-fence"),
            Err(ContinuityJournalError::Transition(
                TransitionError::InvalidInput
            ))
        ));
        journal
            .acknowledge_stale_writer_fence("provider-destination", "fence-destination-to-final")
            .unwrap();
        assert!(matches!(
            journal.cutover(),
            Err(ContinuityJournalError::Transition(
                TransitionError::MissingDrain
            ))
        ));
        drop(journal);

        let mut reopened = open_journal(&path);
        let transaction = reopened.current().unwrap();
        assert_eq!(transaction.phase, Phase::Preparing);
        assert_eq!(transaction.source_provider, "provider-destination");
        assert_eq!(transaction.destination_provider, "provider-final");
        assert_eq!(transaction.pin.cursor, "cursor-after-migration");
        assert_eq!(
            transaction.stale_writer_fence.as_deref(),
            Some("fence-destination-to-final")
        );
        assert!(!transaction.effects_drained);
        assert!(reopened.effects_drain_ack().is_none());
        reopened
            .acknowledge_effects_drained("provider-destination", "drain-destination-to-final")
            .unwrap();
        reopened.cutover().unwrap();
        assert_eq!(
            reopened.current().unwrap().pin.cursor,
            "cursor-after-migration"
        );
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn post_rename_parent_sync_failure_reopens_as_terminal_cutover() {
        let directory = private_dir();
        let path = directory.join("continuity.json");
        let mut journal = open_journal(&path);
        begin_journal(&mut journal);
        journal
            .record_destination(identity("revision-42", DIGEST))
            .unwrap();
        journal
            .acknowledge_stale_writer_fence("provider-source", "fence-source-1")
            .unwrap();
        journal
            .acknowledge_effects_drained("provider-source", "drain-source-1")
            .unwrap();

        let mut candidate = journal.current().unwrap().clone();
        candidate.cutover().unwrap();
        let acknowledgement = journal.effects_drain_ack().cloned();
        assert!(matches!(
            journal.commit_with(Some(candidate.clone()), acknowledgement, |_parent| {
                Err(io::Error::other(
                    "injected parent sync failure after rename",
                ))
            }),
            Err(ContinuityJournalError::CommitOutcomeUnknown)
        ));
        assert_eq!(journal.current(), Some(&candidate));
        drop(journal);

        let mut reopened = open_journal(&path);
        assert_eq!(reopened.current(), Some(&candidate));
        assert_eq!(reopened.current().unwrap().phase, Phase::Cutover);
        assert_eq!(
            reopened.effects_drain_ack().unwrap().evidence_id,
            "drain-source-1"
        );
        assert!(matches!(
            reopened.cutover(),
            Err(ContinuityJournalError::Transition(
                TransitionError::AlreadyCutover
            ))
        ));
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(feature = "sqlite-provider")]
    #[test]
    fn provider_copy_verifies_local_bytes_and_replays_after_reopen() {
        use crate::sqlite_item_store::{ItemStoreProvider, SqliteItemStore};

        let directory = private_dir();
        let source_path = directory.join("source");
        let destination_path = directory.join("destination.sqlite");
        let journal_path = directory.join("continuity.json");
        let bytes = b"pinned local document revision";

        let mut source = crate::ozmafs::LocalItemStore::open(&source_path).unwrap();
        let seed = source.put("owner", "doc", "seed", 0, bytes).unwrap();
        assert_eq!(seed.revision, Some(1));
        let source_value = source.get("owner", "doc", seed.revision).unwrap();
        let expected = ContentIdentity {
            revision: source_value.revision.to_string(),
            content_sha256: source_value.digest.clone(),
        };
        let mut destination = SqliteItemStore::open(&destination_path).unwrap();
        let old_destination = destination
            .provider_put("owner", "doc", "destination-seed", 0, b"old destination")
            .unwrap();
        assert_eq!(old_destination.revision, Some(1));
        let mut journal = open_journal(&journal_path);
        journal
            .begin(
                "copy-transaction",
                "local-source",
                "sqlite-destination",
                ObservationPin {
                    session_id: "session-pinned".into(),
                    cursor: "cursor-pinned".into(),
                },
                expected.clone(),
            )
            .unwrap();

        // Model a process exit after the destination committed but before the
        // continuity journal could record destination verification.
        journal.prepare_copy_binding("owner", "doc").unwrap();
        assert_eq!(
            journal
                .prepare_destination_base_revision(
                    "sqlite-destination",
                    "owner",
                    "doc",
                    &mut destination,
                )
                .unwrap(),
            1
        );
        let committed = destination
            .provider_put("owner", "doc", "copy-transaction", 1, bytes)
            .unwrap();
        assert_eq!(committed.revision, Some(2));
        drop(source);
        drop(destination);
        drop(journal);

        let mut source = crate::ozmafs::LocalItemStore::open(&source_path).unwrap();
        let mut destination = SqliteItemStore::open(&destination_path).unwrap();
        let mut journal = open_journal(&journal_path);
        let replayed = journal
            .copy_verified_item(
                "local-source",
                "sqlite-destination",
                "owner",
                "doc",
                &mut source,
                &mut destination,
            )
            .unwrap();
        assert_eq!(replayed, committed);
        assert_eq!(
            destination.provider_lookup_receipt("owner", "copy-transaction"),
            Some(committed)
        );
        let source_after = source.provider_get("owner", "doc", Some(1)).unwrap();
        let destination_after = destination.provider_get("owner", "doc", Some(2)).unwrap();
        assert_eq!(source_after.bytes, bytes);
        assert_eq!(destination_after.bytes, bytes);
        assert_eq!(source_after.digest, destination_after.digest);
        let transaction = journal.current().unwrap();
        assert_eq!(transaction.expected, expected.clone());
        assert_eq!(transaction.expected.revision, "1");
        assert_eq!(
            transaction.copy_binding,
            Some(ProviderCopyBinding {
                owner: "owner".into(),
                item: "doc".into(),
            })
        );
        assert_eq!(transaction.destination_base_revision, Some(1));
        assert_eq!(
            transaction.destination,
            Some(ContentIdentity {
                revision: "2".into(),
                content_sha256: expected.content_sha256,
            })
        );
        assert!(matches!(
            journal.cutover(),
            Err(ContinuityJournalError::Transition(
                TransitionError::MissingFence
            ))
        ));
        drop(source);
        drop(destination);
        drop(journal);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(feature = "sqlite-provider")]
    #[test]
    fn provider_copy_transaction_cannot_be_retargeted_to_another_owner_or_item() {
        use crate::sqlite_item_store::{ItemStoreProvider, SqliteItemStore};

        let directory = private_dir();
        let source_path = directory.join("source");
        let destination_path = directory.join("destination.sqlite");
        let journal_path = directory.join("continuity.json");
        let bytes = b"same bytes do not make another relationship the same item";

        let mut source = crate::ozmafs::LocalItemStore::open(&source_path).unwrap();
        let first = source
            .put("owner-a", "doc-a", "source-a", 0, bytes)
            .unwrap();
        source
            .put("owner-b", "doc-b", "source-b", 0, bytes)
            .unwrap();
        let source_value = source.get("owner-a", "doc-a", first.revision).unwrap();
        let expected = ContentIdentity {
            revision: source_value.revision.to_string(),
            content_sha256: source_value.digest,
        };
        let mut destination = SqliteItemStore::open(&destination_path).unwrap();
        let existing = destination
            .provider_put(
                "owner-b",
                "doc-b",
                "destination-seed",
                0,
                b"must remain untouched",
            )
            .unwrap();
        assert_eq!(existing.revision, Some(1));

        let mut journal = open_journal(&journal_path);
        journal
            .begin(
                "copy-binding-transaction",
                "local-source",
                "sqlite-destination",
                ObservationPin {
                    session_id: "session-pinned".into(),
                    cursor: "cursor-pinned".into(),
                },
                expected,
            )
            .unwrap();
        journal
            .copy_verified_item(
                "local-source",
                "sqlite-destination",
                "owner-a",
                "doc-a",
                &mut source,
                &mut destination,
            )
            .unwrap();
        let transaction = journal.current().unwrap();
        assert_eq!(
            transaction.copy_binding,
            Some(ProviderCopyBinding {
                owner: "owner-a".into(),
                item: "doc-a".into(),
            })
        );

        assert!(matches!(
            journal.copy_verified_item(
                "local-source",
                "sqlite-destination",
                "owner-b",
                "doc-b",
                &mut source,
                &mut destination,
            ),
            Err(ProviderCopyError::CopyBindingMismatch)
        ));
        assert_eq!(
            destination
                .provider_get("owner-b", "doc-b", Some(1))
                .unwrap()
                .bytes,
            b"must remain untouched"
        );
        drop(source);
        drop(destination);
        drop(journal);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(feature = "sqlite-provider")]
    #[test]
    fn provider_copy_refuses_legacy_progress_without_a_persisted_binding() {
        use crate::sqlite_item_store::SqliteItemStore;

        let directory = private_dir();
        let source_path = directory.join("source");
        let destination_path = directory.join("destination.sqlite");
        let journal_path = directory.join("continuity.json");
        let bytes = b"legacy partial copy";
        let mut source = crate::ozmafs::LocalItemStore::open(&source_path).unwrap();
        let source_receipt = source.put("owner", "doc", "seed", 0, bytes).unwrap();
        let source_value = source.get("owner", "doc", source_receipt.revision).unwrap();
        let mut destination = SqliteItemStore::open(&destination_path).unwrap();
        let mut journal = open_journal(&journal_path);
        journal
            .begin(
                "legacy-partial-copy",
                "local-source",
                "sqlite-destination",
                ObservationPin {
                    session_id: "session-pinned".into(),
                    cursor: "cursor-pinned".into(),
                },
                ContentIdentity {
                    revision: source_value.revision.to_string(),
                    content_sha256: source_value.digest,
                },
            )
            .unwrap();
        let mut progressed = journal.current().unwrap().clone();
        progressed.destination_base_revision = Some(1);
        journal
            .commit(Some(progressed), journal.effects_drain_ack.clone())
            .unwrap();

        assert!(matches!(
            journal.copy_verified_item(
                "local-source",
                "sqlite-destination",
                "owner",
                "doc",
                &mut source,
                &mut destination,
            ),
            Err(ProviderCopyError::CopyBindingMismatch)
        ));
        assert!(journal.current().unwrap().copy_binding.is_none());
        drop(source);
        drop(destination);
        drop(journal);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(feature = "sqlite-provider")]
    #[test]
    fn legacy_v1_snapshot_reopens_and_resumes_with_persisted_sqlite_base() {
        use crate::sqlite_item_store::{ItemStoreProvider, SqliteItemStore};

        let directory = private_dir();
        let source_path = directory.join("source");
        let destination_path = directory.join("destination.sqlite");
        let journal_path = directory.join("continuity.json");
        let payload = b"legacy journal payload";
        fs::write(
            &journal_path,
            include_bytes!("../../../docs/test-vectors/relationship-continuity-v1-legacy.json"),
        )
        .unwrap();
        fs::set_permissions(&journal_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut source = crate::ozmafs::LocalItemStore::open(&source_path).unwrap();
        source.put("owner", "doc", "seed-1", 0, b"old-1").unwrap();
        source.put("owner", "doc", "seed-2", 1, b"old-2").unwrap();
        source.put("owner", "doc", "seed-3", 2, payload).unwrap();
        let mut destination = SqliteItemStore::open(&destination_path).unwrap();
        destination
            .provider_put("owner", "doc", "destination-seed", 0, b"old destination")
            .unwrap();

        let mut journal = open_journal(&journal_path);
        let legacy = journal.current().unwrap();
        assert_eq!(legacy.transaction_id, "legacy-copy");
        assert_eq!(legacy.pin.cursor, "legacy-cursor");
        assert_eq!(legacy.expected.revision, "3");
        assert_eq!(legacy.destination_base_revision, None);
        assert_eq!(legacy.destination, None);
        assert!(journal.effects_drain_ack().is_none());

        let receipt = journal
            .copy_verified_item(
                "local-source",
                "sqlite-destination",
                "owner",
                "doc",
                &mut source,
                &mut destination,
            )
            .unwrap();
        assert_eq!(receipt.revision, Some(2));
        let transaction = journal.current().unwrap();
        assert_eq!(transaction.expected.revision, "3");
        assert_eq!(transaction.destination_base_revision, Some(1));
        assert_eq!(
            transaction.copy_binding,
            Some(ProviderCopyBinding {
                owner: "owner".into(),
                item: "doc".into(),
            })
        );
        assert_eq!(
            transaction.destination,
            Some(identity(
                "2",
                "5832581eadb5420f5348c8dbde6cfc17628c238911ff493478a6af5ed94b7922",
            ))
        );
        drop(journal);
        drop(source);
        drop(destination);

        let reopened = open_journal(&journal_path);
        let transaction = reopened.current().unwrap();
        assert_eq!(transaction.pin.cursor, "legacy-cursor");
        assert_eq!(transaction.expected.revision, "3");
        assert_eq!(transaction.destination_base_revision, Some(1));
        assert_eq!(transaction.destination.as_ref().unwrap().revision, "2");
        assert_eq!(
            transaction.destination.as_ref().unwrap().content_sha256,
            "5832581eadb5420f5348c8dbde6cfc17628c238911ff493478a6af5ed94b7922"
        );
        drop(reopened);

        let mut destination = SqliteItemStore::open(&destination_path).unwrap();
        assert_eq!(
            destination.provider_lookup_receipt("owner", "legacy-copy"),
            Some(receipt)
        );
        assert_eq!(
            destination
                .provider_get("owner", "doc", Some(2))
                .unwrap()
                .bytes,
            payload
        );
        drop(destination);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn journal_rejects_corrupt_snapshot_checksum() {
        let directory = private_dir();
        let path = directory.join("continuity.json");
        let mut journal = open_journal(&path);
        begin_journal(&mut journal);
        drop(journal);
        let mut envelope: PersistedContinuityEnvelope =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let replacement = if envelope.state_sha256.starts_with('0') {
            "1"
        } else {
            "0"
        };
        envelope.state_sha256.replace_range(0..1, replacement);
        fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        assert!(matches!(
            RelationshipContinuityJournal::open(&path, unsafe { libc::geteuid() }),
            Err(ContinuityJournalError::Corrupt)
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn journal_rejects_malformed_snapshot() {
        let directory = private_dir();
        let path = directory.join("continuity.json");
        fs::write(&path, b"{not-json").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            RelationshipContinuityJournal::open(&path, unsafe { libc::geteuid() }),
            Err(ContinuityJournalError::Corrupt)
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn concurrent_open_is_rejected_by_single_writer_lock() {
        let directory = private_dir();
        let path = directory.join("continuity.json");
        let journal = open_journal(&path);
        assert!(RelationshipContinuityJournal::open(&path, unsafe { libc::geteuid() }).is_err());
        drop(journal);
        assert!(RelationshipContinuityJournal::open(&path, unsafe { libc::geteuid() }).is_ok());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn journal_and_lock_must_not_have_hard_links() {
        let directory = private_dir();
        let path = directory.join("continuity.json");
        let journal = open_journal(&path);
        drop(journal);
        let state_link = directory.join("state-link");
        fs::hard_link(&path, &state_link).unwrap();
        assert!(matches!(
            RelationshipContinuityJournal::open(&path, unsafe { libc::geteuid() }),
            Err(ContinuityJournalError::Unsafe)
        ));
        fs::remove_file(state_link).unwrap();

        let lock_path = path.with_extension("continuity.lock");
        let lock_link = directory.join("lock-link");
        fs::hard_link(&lock_path, &lock_link).unwrap();
        assert!(matches!(
            RelationshipContinuityJournal::open(&path, unsafe { libc::geteuid() }),
            Err(ContinuityJournalError::Unsafe)
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn journal_rejects_symlink_parent_directory() {
        let directory = private_dir();
        let real_parent = directory.join("real");
        fs::create_dir(&real_parent).unwrap();
        fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o700)).unwrap();
        let linked_parent = directory.join("linked");
        std::os::unix::fs::symlink(&real_parent, &linked_parent).unwrap();
        let path = linked_parent.join("continuity.json");
        assert!(matches!(
            RelationshipContinuityJournal::open(&path, unsafe { libc::geteuid() }),
            Err(ContinuityJournalError::Unsafe)
        ));
        fs::remove_dir_all(directory).unwrap();
    }
}
