//! Single-node OzmaFS item-store reference provider.
//!
//! The provider stores immutable SHA-256 addressed bytes and atomically updates
//! item heads with compare-and-swap and durable idempotency receipts. It is
//! single-writer and claims process-crash recovery only on a local filesystem
//! that honors file and directory sync. Its bounded open leases are
//! process-local and do not survive broker restart. It does not implement
//! caller authentication, catalog/search, Git, backup, power-loss durability,
//! or multi-node fencing.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub use ozmaos_core_runtime_services::{
    FileEntry, FileEntryChange, FileEntryChangeKind, FileEntryFeedCursor, FileEntryFeedPage,
    FileEntrySnapshotCursor, FileEntrySnapshotPage,
};

const FORMAT: u32 = 1;
const MAX_STATE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ITEM_BYTES: usize = 1024 * 1024;
const MAX_STORE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ITEMS: usize = 2048;
const MAX_REVISIONS: usize = 8192;
const MAX_RECEIPTS: usize = 4096;
const MAX_ID_BYTES: usize = 128;
const MAX_CHECKPOINT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_VIEW_PAGE: usize = 128;
const MAX_FILE_ENTRIES_PER_OWNER: usize = 16_384;
const MAX_FILE_ENTRIES_TOTAL: usize = 16_384;
const MAX_FILE_ENTRY_CHANGES_PER_OWNER: usize = 65_536;
const MAX_FILE_ENTRY_CHANGES_TOTAL: usize = 65_536;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublishStage {
    BlobTempWritten,
    BlobTempSynced,
    BlobRenamed,
    BlobDirectorySynced,
    CatalogTempWritten,
    CatalogTempSynced,
    CatalogRenamed,
    CatalogDirectorySynced,
}

#[cfg(test)]
fn terminate_file_entry_crash_test_at(stage: PublishStage) {
    const STAGE_ENV: &str = "OZMAFS_FILE_ENTRY_CRASH_STAGE";
    if std::env::var(STAGE_ENV).ok().as_deref() == Some(format!("{stage:?}").as_str()) {
        // The child test asks the real public mutation route to terminate at
        // this publication callback. Exit without running destructors.
        unsafe { libc::_exit(73) }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    Io(String),
    Invalid(&'static str),
    CorruptState,
    RequestIdConflict,
    Conflict { current_revision: u64 },
    QuotaExceeded,
    NotFound,
    HandleClosed,
    IncarnationMismatch,
    InvalidPosition,
    LeaseDenied,
    LeaseExpired,
    LeaseTableFull,
    ClockRegression,
    EntryPathExists,
    EntryNotFound,
}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

fn ensure_private_owned_directory(root: &Path, error: &'static str) -> Result<(), StoreError> {
    match fs::symlink_metadata(root) {
        Ok(metadata)
            if !metadata.file_type().is_dir() || metadata.uid() != unsafe { libc::geteuid() } =>
        {
            return Err(StoreError::Invalid(error));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir_all(root)?,
        Err(error) => return Err(error.into()),
    }
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    let metadata = fs::symlink_metadata(root)?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(StoreError::Invalid(error));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutReceipt {
    pub request_id: String,
    pub revision: Option<u64>,
    pub outcome: ReceiptOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptOutcome {
    Committed,
    Conflict { current_revision: u64 },
    QuotaExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemValue {
    pub revision: u64,
    pub digest: String,
    pub bytes: Vec<u8>,
}

/// An immutable item-head projection at one owner-scoped commit sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotEntry {
    pub item: String,
    pub revision: u64,
    pub digest: String,
    pub bytes: u64,
}

/// Cursor for paging one stable snapshot. Keep it with the snapshot sequence;
/// callers must not substitute a cursor from another owner or snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCursor {
    pub owner: String,
    pub sequence: u64,
    pub after_item: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotPage {
    pub sequence: u64,
    pub entries: Vec<SnapshotEntry>,
    pub next: Option<SnapshotCursor>,
}

/// Owner-local committed change. `sequence` is compacted within an owner so
/// activity by other owners is not disclosed through global revision gaps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedEntry {
    pub sequence: u64,
    pub item: String,
    pub revision: u64,
    pub digest: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedPage {
    pub entries: Vec<FeedEntry>,
    pub next_sequence: u64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Persisted {
    format: u32,
    next_revision: u64,
    stored_bytes: u64,
    items: Vec<ItemRecord>,
    receipts: Vec<ReceiptRecord>,
    #[serde(default)]
    file_entries: Vec<FileEntryRecord>,
    #[serde(default)]
    file_entry_changes: Vec<FileEntryChangeRecord>,
    #[serde(default)]
    file_entry_receipts: Vec<FileEntryMutationReceiptRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntryRecord {
    owner: String,
    entry_id: u64,
    path: String,
    item: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntryChangeRecord {
    owner: String,
    change: FileEntryChange,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntryMutationReceiptRecord {
    owner: String,
    request_id: String,
    fingerprint: String,
    response: FileEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemRecord {
    owner: String,
    item: String,
    head: u64,
    revisions: Vec<RevisionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevisionRecord {
    revision: u64,
    digest: String,
    bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptRecord {
    owner: String,
    request_id: String,
    fingerprint: String,
    /// Payload bytes represented by this retained request receipt. Legacy
    /// catalogs predate this field and are read as zero-charge receipts.
    #[serde(default)]
    payload_bytes: u64,
    receipt: PutReceipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointManifest {
    format: u32,
    catalog_sha256: String,
    blobs: Vec<CheckpointBlob>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointBlob {
    digest: String,
    bytes: u64,
}

/// Open one private, single-writer store. The lock is held for the lifetime of
/// the handle; a second process cannot concurrently update the same catalog.
pub struct LocalItemStore {
    root: PathBuf,
    state: Persisted,
    logical_payload_limit: u64,
    file_entry_owner_limit: usize,
    file_entry_global_limit: usize,
    file_entry_change_owner_limit: usize,
    file_entry_change_global_limit: usize,
    _lock: File,
}

impl LocalItemStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        let root = root.as_ref();
        ensure_private_owned_directory(root, "store root must be a real owned private directory")?;
        let blobs = root.join("blobs");
        fs::create_dir_all(&blobs)?;
        fs::set_permissions(&blobs, fs::Permissions::from_mode(0o700))?;
        let lock_path = root.join("writer.lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(lock_path)?;
        let lock_metadata = lock.metadata()?;
        if !lock_metadata.is_file()
            || lock_metadata.uid() != unsafe { libc::geteuid() }
            || lock_metadata.mode() & 0o077 != 0
        {
            return Err(StoreError::Invalid("writer lock must be owned and private"));
        }
        // SAFETY: lock owns a live descriptor; flock takes no pointer arguments.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(StoreError::Io("another item-store writer is active".into()));
        }
        let state_path = root.join("catalog-v1.json");
        let state = match fs::metadata(&state_path) {
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o077 != 0
                    || metadata.len() > MAX_STATE_BYTES
                {
                    return Err(StoreError::CorruptState);
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                    .open(&state_path)?
                    .take(MAX_STATE_BYTES + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_STATE_BYTES {
                    return Err(StoreError::CorruptState);
                }
                let state: Persisted =
                    serde_json::from_slice(&bytes).map_err(|_| StoreError::CorruptState)?;
                validate_state(&state)?;
                state
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Persisted {
                format: FORMAT,
                next_revision: 1,
                stored_bytes: 0,
                items: Vec::new(),
                receipts: Vec::new(),
                file_entries: Vec::new(),
                file_entry_changes: Vec::new(),
                file_entry_receipts: Vec::new(),
            },
            Err(error) => return Err(error.into()),
        };
        recover_unreferenced_blobs(&blobs, &state)?;
        recover_catalog_temporaries(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            state,
            logical_payload_limit: MAX_STORE_BYTES,
            file_entry_owner_limit: MAX_FILE_ENTRIES_PER_OWNER,
            file_entry_global_limit: MAX_FILE_ENTRIES_TOTAL,
            file_entry_change_owner_limit: MAX_FILE_ENTRY_CHANGES_PER_OWNER,
            file_entry_change_global_limit: MAX_FILE_ENTRY_CHANGES_TOTAL,
            _lock: lock,
        })
    }

    pub(crate) fn canonical_root(&self) -> Result<PathBuf, StoreError> {
        fs::canonicalize(&self.root).map_err(StoreError::from)
    }

    /// Commit bytes against the expected head revision (`0` means absent).
    /// Both successful and terminal conflict/quota outcomes are receipted.
    pub fn put(
        &mut self,
        owner: &str,
        item: &str,
        request_id: &str,
        expected_revision: u64,
        bytes: &[u8],
    ) -> Result<PutReceipt, StoreError> {
        self.put_with_hook(
            owner,
            item,
            request_id,
            expected_revision,
            bytes,
            |_| Ok(()),
        )
    }

    fn put_with_hook(
        &mut self,
        owner: &str,
        item: &str,
        request_id: &str,
        expected_revision: u64,
        bytes: &[u8],
        mut after_stage: impl FnMut(PublishStage) -> Result<(), StoreError>,
    ) -> Result<PutReceipt, StoreError> {
        validate_id(owner, "owner")?;
        validate_id(item, "item")?;
        validate_id(request_id, "request id")?;
        if bytes.len() > MAX_ITEM_BYTES {
            return Err(StoreError::Invalid("item bytes exceed limit"));
        }
        let digest = format!("{:x}", Sha256::digest(bytes));
        let fingerprint = fingerprint(owner, item, expected_revision, &digest, bytes.len() as u64);
        if let Some(old) = self
            .state
            .receipts
            .iter()
            .find(|r| r.owner == owner && r.request_id == request_id)
        {
            return if old.fingerprint == fingerprint {
                receipt_result(&old.receipt)
            } else {
                Err(StoreError::RequestIdConflict)
            };
        }
        if self.state.receipts.len() >= MAX_RECEIPTS {
            return Err(StoreError::QuotaExceeded);
        }
        let item_index = self
            .state
            .items
            .iter()
            .position(|r| r.owner == owner && r.item == item);
        let current = item_index.map(|i| self.state.items[i].head).unwrap_or(0);
        if expected_revision != current {
            return self.persist_terminal_receipt(
                owner,
                request_id,
                fingerprint,
                bytes.len() as u64,
                PutReceipt {
                    request_id: request_id.into(),
                    revision: None,
                    outcome: ReceiptOutcome::Conflict {
                        current_revision: current,
                    },
                },
            );
        }
        let receipt_payload_bytes = self
            .state
            .receipts
            .iter()
            .map(|receipt| receipt.payload_bytes)
            .fold(0u64, u64::saturating_add);
        if self
            .state
            .stored_bytes
            .saturating_add(receipt_payload_bytes)
            .saturating_add((bytes.len() as u64).saturating_mul(2))
            > self.logical_payload_limit
            || (item_index.is_none() && self.state.items.len() >= MAX_ITEMS)
            || self
                .state
                .items
                .iter()
                .map(|i| i.revisions.len())
                .sum::<usize>()
                >= MAX_REVISIONS
        {
            return self.persist_terminal_receipt(
                owner,
                request_id,
                fingerprint,
                bytes.len() as u64,
                PutReceipt {
                    request_id: request_id.into(),
                    revision: None,
                    outcome: ReceiptOutcome::QuotaExceeded,
                },
            );
        }

        let blob_path = self.root.join("blobs").join(&digest);
        match fs::symlink_metadata(&blob_path) {
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o077 != 0
                {
                    return Err(StoreError::CorruptState);
                }
                let existing = read_blob(&blob_path)?;
                if existing != bytes {
                    return Err(StoreError::CorruptState);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let temp = self.root.join("blobs").join(format!(
                    ".blob-{}-{}",
                    std::process::id(),
                    TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
                ));
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                    .open(&temp)?;
                file.write_all(bytes)?;
                after_stage(PublishStage::BlobTempWritten)?;
                file.sync_all()?;
                after_stage(PublishStage::BlobTempSynced)?;
                fs::rename(&temp, &blob_path)?;
                after_stage(PublishStage::BlobRenamed)?;
                File::open(self.root.join("blobs"))?.sync_all()?;
                after_stage(PublishStage::BlobDirectorySynced)?;
            }
            Err(error) => return Err(error.into()),
        }
        let revision = self.state.next_revision;
        let receipt = PutReceipt {
            request_id: request_id.into(),
            revision: Some(revision),
            outcome: ReceiptOutcome::Committed,
        };
        let mut next = self.state.clone();
        next.next_revision = revision.checked_add(1).ok_or(StoreError::CorruptState)?;
        next.stored_bytes += bytes.len() as u64;
        let record = RevisionRecord {
            revision,
            digest,
            bytes: bytes.len() as u64,
        };
        if let Some(index) = item_index {
            next.items[index].head = revision;
            next.items[index].revisions.push(record);
        } else {
            next.items.push(ItemRecord {
                owner: owner.into(),
                item: item.into(),
                head: revision,
                revisions: vec![record],
            });
        }
        next.receipts.push(ReceiptRecord {
            owner: owner.into(),
            request_id: request_id.into(),
            fingerprint,
            payload_bytes: bytes.len() as u64,
            receipt: receipt.clone(),
        });
        self.persist_state_with_hook(next, &mut after_stage)?;
        Ok(receipt)
    }

    /// Read a pinned revision, or the current head when `revision` is `None`.
    pub fn get(
        &self,
        owner: &str,
        item: &str,
        revision: Option<u64>,
    ) -> Result<ItemValue, StoreError> {
        validate_id(owner, "owner")?;
        validate_id(item, "item")?;
        let record = self
            .state
            .items
            .iter()
            .find(|r| r.owner == owner && r.item == item)
            .ok_or(StoreError::NotFound)?;
        let selected = revision.unwrap_or(record.head);
        let version = record
            .revisions
            .iter()
            .find(|v| v.revision == selected)
            .ok_or(StoreError::NotFound)?;
        let blob_path = self.root.join("blobs").join(&version.digest);
        let bytes = read_blob(&blob_path)?;
        if bytes.len() as u64 != version.bytes
            || format!("{:x}", Sha256::digest(&bytes)) != version.digest
        {
            return Err(StoreError::CorruptState);
        }
        Ok(ItemValue {
            revision: selected,
            digest: version.digest.clone(),
            bytes,
        })
    }

    pub fn lookup_receipt(&self, owner: &str, request_id: &str) -> Option<PutReceipt> {
        self.state
            .receipts
            .iter()
            .find(|r| r.owner == owner && r.request_id == request_id)
            .map(|r| r.receipt.clone())
    }

    /// Page a stable, read-only view of an owner's item heads. The sequence
    /// counts only that owner's committed revisions; subsequent writes by this
    /// or other owners do not change earlier pages. Entries are sorted by item.
    pub fn snapshot(
        &self,
        owner: &str,
        cursor: Option<&SnapshotCursor>,
        limit: usize,
    ) -> Result<SnapshotPage, StoreError> {
        validate_id(owner, "owner")?;
        validate_view_limit(limit)?;
        let changes = owner_changes(&self.state, owner);
        let current_sequence = changes.len() as u64;
        let sequence = cursor.map(|c| c.sequence).unwrap_or(current_sequence);
        if sequence > current_sequence {
            return Err(StoreError::Invalid(
                "snapshot cursor sequence is ahead of the owner feed",
            ));
        }
        let cutoff = if sequence == 0 {
            0
        } else {
            changes[sequence as usize - 1].1.revision
        };
        if let Some(cursor) = cursor {
            if cursor.owner != owner {
                return Err(StoreError::Invalid(
                    "snapshot cursor belongs to another owner",
                ));
            }
            validate_id(&cursor.after_item, "snapshot cursor item")?;
            let anchored = self.state.items.iter().any(|item| {
                item.owner == owner
                    && item.item == cursor.after_item
                    && item
                        .revisions
                        .iter()
                        .any(|revision| revision.revision <= cutoff)
            });
            if !anchored {
                return Err(StoreError::Invalid(
                    "snapshot cursor item is not in this snapshot",
                ));
            }
        }
        let mut entries = Vec::new();
        for item in self.state.items.iter().filter(|r| r.owner == owner) {
            if cursor.is_some_and(|c| item.item <= c.after_item) {
                continue;
            }
            if let Some(revision) = item.revisions.iter().rev().find(|r| r.revision <= cutoff) {
                entries.push(SnapshotEntry {
                    item: item.item.clone(),
                    revision: revision.revision,
                    digest: revision.digest.clone(),
                    bytes: revision.bytes,
                });
            }
        }
        entries.sort_by(|a, b| a.item.cmp(&b.item));
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        let next = if has_more {
            entries.last().map(|last| SnapshotCursor {
                owner: owner.to_owned(),
                sequence,
                after_item: last.item.clone(),
            })
        } else {
            None
        };
        Ok(SnapshotPage {
            sequence,
            entries,
            next,
        })
    }

    /// Read a bounded page of committed changes after an owner-local sequence.
    /// The sequence is stable across unrelated owners and can be resumed after
    /// reopening the provider because all revisions are retained.
    pub fn committed_feed(
        &self,
        owner: &str,
        after_sequence: u64,
        limit: usize,
    ) -> Result<FeedPage, StoreError> {
        validate_id(owner, "owner")?;
        validate_view_limit(limit)?;
        let changes = owner_changes(&self.state, owner);
        if after_sequence > changes.len() as u64 {
            return Err(StoreError::Invalid(
                "feed cursor is ahead of the owner feed",
            ));
        }
        let start = after_sequence as usize;
        let end = start.saturating_add(limit).min(changes.len());
        let entries: Vec<_> = changes[start..end]
            .iter()
            .enumerate()
            .map(|(offset, (item, revision))| FeedEntry {
                sequence: start as u64 + offset as u64 + 1,
                item: item.clone(),
                revision: revision.revision,
                digest: revision.digest.clone(),
                bytes: revision.bytes,
            })
            .collect();
        Ok(FeedPage {
            next_sequence: end as u64,
            has_more: end < changes.len(),
            entries,
        })
    }

    /// Add a canonical logical path for an existing item. `replace` removes an
    /// occupied destination identity and creates a fresh identity. Item bytes
    /// remain in the authoritative revision/blob store.
    pub fn create_file_entry(
        &mut self,
        owner: &str,
        path: &str,
        item: &str,
        replace: bool,
    ) -> Result<FileEntry, StoreError> {
        self.create_file_entry_inner(owner, path, item, replace, None)
    }

    /// Create a logical entry with a durable owner-scoped idempotency key.
    /// Exact retries return the original response even if the entry has since
    /// moved or the referenced item's head has advanced.
    pub fn create_file_entry_with_request(
        &mut self,
        owner: &str,
        request_id: &str,
        path: &str,
        item: &str,
        replace: bool,
    ) -> Result<FileEntry, StoreError> {
        self.create_file_entry_inner(owner, path, item, replace, Some(request_id))
    }

    fn create_file_entry_inner(
        &mut self,
        owner: &str,
        path: &str,
        item: &str,
        replace: bool,
        request_id: Option<&str>,
    ) -> Result<FileEntry, StoreError> {
        validate_id(owner, "owner")?;
        validate_id(item, "item")?;
        let path = canonical_entry_path(path)?;
        let request_fingerprint = if let Some(request_id) = request_id {
            validate_id(request_id, "request id")?;
            let digest = file_entry_request_fingerprint("create", owner, &[&path, item], replace);
            if let Some(receipt) = self.file_entry_mutation_receipt(owner, request_id, &digest)? {
                return Ok(receipt);
            }
            if self.state.file_entry_receipts.len() >= MAX_RECEIPTS {
                return Err(StoreError::QuotaExceeded);
            }
            Some((request_id, digest))
        } else {
            None
        };
        let item_record = self
            .state
            .items
            .iter()
            .find(|record| record.owner == owner && record.item == item)
            .ok_or(StoreError::NotFound)?;
        let item_revision = item_record.head;
        let existing = self
            .state
            .file_entries
            .iter()
            .find(|entry| entry.owner == owner && entry.path == path)
            .cloned();
        if existing.is_some() && !replace {
            return Err(StoreError::EntryPathExists);
        }
        let owner_entry_count = self
            .state
            .file_entries
            .iter()
            .filter(|entry| entry.owner == owner)
            .count();
        if existing.is_none()
            && (owner_entry_count >= self.file_entry_owner_limit
                || self.state.file_entries.len() >= self.file_entry_global_limit)
        {
            return Err(StoreError::QuotaExceeded);
        }
        let replaced_entry_id = existing.as_ref().map(|entry| entry.entry_id);
        let entry_id = next_local_entry_id(&self.state, owner)?;
        let mut next = self.state.clone();
        if let Some(displaced) = &existing {
            next.file_entries
                .retain(|entry| entry.owner != owner || entry.entry_id != displaced.entry_id);
        }
        next.file_entries.push(FileEntryRecord {
            owner: owner.to_owned(),
            entry_id,
            path: path.to_owned(),
            item: item.to_owned(),
        });
        append_local_entry_change(
            &mut next,
            owner,
            self.file_entry_change_owner_limit,
            self.file_entry_change_global_limit,
            FileEntryChange {
                sequence: 0,
                kind: if replaced_entry_id.is_some() {
                    FileEntryChangeKind::Replaced
                } else {
                    FileEntryChangeKind::Created
                },
                entry_id,
                old_path: None,
                path: path.to_owned(),
                item: item.to_owned(),
                item_revision,
                replaced_entry_id,
            },
        )?;
        let response = FileEntry {
            entry_id,
            path: path.to_owned(),
            item: item.to_owned(),
            item_revision,
        };
        if let Some((request_id, fingerprint)) = request_fingerprint {
            next.file_entry_receipts
                .push(FileEntryMutationReceiptRecord {
                    owner: owner.to_owned(),
                    request_id: request_id.to_owned(),
                    fingerprint,
                    response: response.clone(),
                });
        }
        self.persist_state(next)?;
        Ok(response)
    }

    /// Move or rename a logical entry. Its identity is preserved. Replacing an
    /// occupied destination removes that destination identity atomically.
    pub fn move_file_entry(
        &mut self,
        owner: &str,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<FileEntry, StoreError> {
        self.move_file_entry_inner(owner, from, to, replace, None)
    }

    /// Move a logical entry with a durable owner-scoped idempotency key.
    pub fn move_file_entry_with_request(
        &mut self,
        owner: &str,
        request_id: &str,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<FileEntry, StoreError> {
        self.move_file_entry_inner(owner, from, to, replace, Some(request_id))
    }

    fn move_file_entry_inner(
        &mut self,
        owner: &str,
        from: &str,
        to: &str,
        replace: bool,
        request_id: Option<&str>,
    ) -> Result<FileEntry, StoreError> {
        validate_id(owner, "owner")?;
        let from = canonical_entry_path(from)?;
        let to = canonical_entry_path(to)?;
        let request_fingerprint = if let Some(request_id) = request_id {
            validate_id(request_id, "request id")?;
            let digest = file_entry_request_fingerprint("move", owner, &[&from, &to], replace);
            if let Some(receipt) = self.file_entry_mutation_receipt(owner, request_id, &digest)? {
                return Ok(receipt);
            }
            if self.state.file_entry_receipts.len() >= MAX_RECEIPTS {
                return Err(StoreError::QuotaExceeded);
            }
            Some((request_id, digest))
        } else {
            None
        };
        let source = self
            .state
            .file_entries
            .iter()
            .find(|entry| entry.owner == owner && entry.path == from)
            .cloned()
            .ok_or(StoreError::EntryNotFound)?;
        let item_revision = self
            .state
            .items
            .iter()
            .find(|record| record.owner == owner && record.item == source.item)
            .map(|record| record.head)
            .ok_or(StoreError::CorruptState)?;
        if from == to {
            let response = FileEntry {
                entry_id: source.entry_id,
                path: from.to_owned(),
                item: source.item,
                item_revision,
            };
            if let Some((request_id, fingerprint)) = request_fingerprint {
                let mut next = self.state.clone();
                next.file_entry_receipts
                    .push(FileEntryMutationReceiptRecord {
                        owner: owner.to_owned(),
                        request_id: request_id.to_owned(),
                        fingerprint,
                        response: response.clone(),
                    });
                self.persist_state(next)?;
            }
            return Ok(response);
        }
        let destination = self
            .state
            .file_entries
            .iter()
            .find(|entry| entry.owner == owner && entry.path == to)
            .cloned();
        if destination.is_some() && !replace {
            return Err(StoreError::EntryPathExists);
        }
        let mut next = self.state.clone();
        if let Some(displaced) = &destination {
            next.file_entries
                .retain(|entry| entry.owner != owner || entry.entry_id != displaced.entry_id);
        }
        let Some(moving) = next
            .file_entries
            .iter_mut()
            .find(|entry| entry.owner == owner && entry.entry_id == source.entry_id)
        else {
            return Err(StoreError::CorruptState);
        };
        moving.path = to.to_owned();
        append_local_entry_change(
            &mut next,
            owner,
            self.file_entry_change_owner_limit,
            self.file_entry_change_global_limit,
            FileEntryChange {
                sequence: 0,
                kind: if destination.is_some() {
                    FileEntryChangeKind::Replaced
                } else {
                    FileEntryChangeKind::Moved
                },
                entry_id: source.entry_id,
                old_path: Some(from.to_owned()),
                path: to.to_owned(),
                item: source.item.clone(),
                item_revision,
                replaced_entry_id: destination.map(|entry| entry.entry_id),
            },
        )?;
        let response = FileEntry {
            entry_id: source.entry_id,
            path: to.to_owned(),
            item: source.item,
            item_revision,
        };
        if let Some((request_id, fingerprint)) = request_fingerprint {
            next.file_entry_receipts
                .push(FileEntryMutationReceiptRecord {
                    owner: owner.to_owned(),
                    request_id: request_id.to_owned(),
                    fingerprint,
                    response: response.clone(),
                });
        }
        self.persist_state(next)?;
        Ok(response)
    }

    fn file_entry_mutation_receipt(
        &self,
        owner: &str,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<Option<FileEntry>, StoreError> {
        let Some(receipt) = self
            .state
            .file_entry_receipts
            .iter()
            .find(|receipt| receipt.owner == owner && receipt.request_id == request_id)
        else {
            return Ok(None);
        };
        if receipt.fingerprint != fingerprint {
            return Err(StoreError::RequestIdConflict);
        }
        Ok(Some(receipt.response.clone()))
    }

    /// Resolve one logical path within the caller's owner and return the
    /// current item head revision. This performs no host filesystem access.
    pub fn lookup_file_entry(&self, owner: &str, path: &str) -> Result<FileEntry, StoreError> {
        validate_id(owner, "owner")?;
        let path = canonical_entry_path(path)?;
        let entry = self
            .state
            .file_entries
            .iter()
            .find(|entry| entry.owner == owner && entry.path == path)
            .ok_or(StoreError::EntryNotFound)?;
        let item_revision = self
            .state
            .items
            .iter()
            .find(|record| record.owner == owner && record.item == entry.item)
            .map(|record| record.head)
            .ok_or(StoreError::CorruptState)?;
        Ok(FileEntry {
            entry_id: entry.entry_id,
            path: entry.path.clone(),
            item: entry.item.clone(),
            item_revision,
        })
    }

    /// Owner-scoped bounded change feed. A new entry mutation invalidates a
    /// continuation cursor; content changes remain in `committed_feed`.
    pub fn file_entry_feed(
        &self,
        owner: &str,
        cursor: Option<&FileEntryFeedCursor>,
        limit: usize,
    ) -> Result<FileEntryFeedPage, StoreError> {
        validate_id(owner, "owner")?;
        validate_view_limit(limit)?;
        let changes: Vec<_> = self
            .state
            .file_entry_changes
            .iter()
            .filter(|record| record.owner == owner)
            .map(|record| record.change.clone())
            .collect();
        let watermark = changes.len() as u64;
        let after = if let Some(cursor) = cursor {
            if cursor.owner != owner || cursor.watermark != watermark {
                return Err(StoreError::InvalidPosition);
            }
            if cursor.after_sequence > watermark {
                return Err(StoreError::InvalidPosition);
            }
            cursor.after_sequence as usize
        } else {
            0
        };
        let end = after.saturating_add(limit).min(changes.len());
        let entries = changes[after..end].to_vec();
        let next = if end < changes.len() {
            entries.last().map(|entry| FileEntryFeedCursor {
                owner: owner.to_owned(),
                watermark,
                after_sequence: entry.sequence,
            })
        } else {
            None
        };
        Ok(FileEntryFeedPage {
            watermark,
            entries,
            next,
        })
    }

    /// Page the current owner-scoped path-to-item graph. The entry sequence
    /// tracks path changes and the content sequence tracks that owner's item
    /// revisions. Either changing invalidates a continuation cursor.
    pub fn file_entry_snapshot(
        &self,
        owner: &str,
        cursor: Option<&FileEntrySnapshotCursor>,
        limit: usize,
    ) -> Result<FileEntrySnapshotPage, StoreError> {
        validate_id(owner, "owner")?;
        validate_view_limit(limit)?;
        let entry_sequence = self
            .state
            .file_entry_changes
            .iter()
            .filter(|record| record.owner == owner)
            .count() as u64;
        let content_sequence = owner_changes(&self.state, owner).len() as u64;
        let after_path = if let Some(cursor) = cursor {
            if cursor.owner != owner
                || cursor.entry_sequence != entry_sequence
                || cursor.content_sequence != content_sequence
                || canonical_entry_path(&cursor.after_path).ok() != Some(cursor.after_path.as_str())
            {
                return Err(StoreError::InvalidPosition);
            }
            Some(cursor.after_path.as_str())
        } else {
            None
        };

        let mut entries = self
            .state
            .file_entries
            .iter()
            .filter(|entry| {
                entry.owner == owner && after_path.is_none_or(|path| entry.path.as_str() > path)
            })
            .map(|entry| {
                let item_revision = self
                    .state
                    .items
                    .iter()
                    .find(|item| item.owner == owner && item.item == entry.item)
                    .map(|item| item.head)
                    .ok_or(StoreError::CorruptState)?;
                Ok(FileEntry {
                    entry_id: entry.entry_id,
                    path: entry.path.clone(),
                    item: entry.item.clone(),
                    item_revision,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        let next = if has_more {
            entries.last().map(|entry| FileEntrySnapshotCursor {
                owner: owner.to_owned(),
                entry_sequence,
                content_sequence,
                after_path: entry.path.clone(),
            })
        } else {
            None
        };
        Ok(FileEntrySnapshotPage {
            entry_sequence,
            content_sequence,
            entries,
            next,
        })
    }

    /// Export a consistent, immutable checkpoint to a new private directory.
    /// The store's writer lock and this handle's snapshot keep catalog and
    /// blobs consistent. The checkpoint is copied and verified before its
    /// directory is published with one rename. It is a process-crash-safe
    /// export on filesystems honoring sync; it does not qualify power loss or
    /// the destination's independent failure domain.
    pub fn export_checkpoint(&self, destination: impl AsRef<Path>) -> Result<(), StoreError> {
        let destination = destination.as_ref();
        if destination.exists() {
            return Err(StoreError::Invalid("checkpoint destination already exists"));
        }
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let temporary = parent.join(format!(
            ".ozmafs-checkpoint-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&temporary)?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o700))?;
        let result = (|| {
            let blobs_dir = temporary.join("blobs");
            fs::create_dir(&blobs_dir)?;
            fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o700))?;
            let catalog = serde_json::to_vec(&self.state).map_err(|_| StoreError::CorruptState)?;
            let mut entries = BTreeMap::<String, u64>::new();
            for item in &self.state.items {
                for version in &item.revisions {
                    entries.insert(version.digest.clone(), version.bytes);
                }
            }
            let mut manifest_blobs = Vec::with_capacity(entries.len());
            for (digest, expected_size) in entries {
                let bytes = read_blob(&self.root.join("blobs").join(&digest))?;
                if bytes.len() as u64 != expected_size
                    || format!("{:x}", Sha256::digest(&bytes)) != digest
                {
                    return Err(StoreError::CorruptState);
                }
                let mut output = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                    .open(blobs_dir.join(&digest))?;
                output.write_all(&bytes)?;
                output.sync_all()?;
                manifest_blobs.push(CheckpointBlob {
                    digest,
                    bytes: expected_size,
                });
            }
            write_private_synced(&temporary.join("catalog-v1.json"), &catalog)?;
            let manifest = CheckpointManifest {
                format: 1,
                catalog_sha256: format!("{:x}", Sha256::digest(&catalog)),
                blobs: manifest_blobs,
            };
            let manifest_bytes =
                serde_json::to_vec(&manifest).map_err(|_| StoreError::CorruptState)?;
            if manifest_bytes.len() as u64 > MAX_STATE_BYTES {
                return Err(StoreError::Invalid("checkpoint manifest capacity"));
            }
            write_private_synced(&temporary.join("checkpoint-v1.json"), &manifest_bytes)?;
            File::open(&blobs_dir)?.sync_all()?;
            File::open(&temporary)?.sync_all()?;
            rename_noreplace(&temporary, destination)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&temporary);
        }
        result
    }

    /// Verify a checkpoint before an external restore tool publishes it.
    /// This checks private ownership, catalog structure, the exact blob set,
    /// lengths and content digests; it does not authenticate the checkpoint's
    /// origin or supply a restore operation.
    pub fn verify_checkpoint(path: impl AsRef<Path>) -> Result<(), StoreError> {
        let path = path.as_ref();
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(StoreError::CorruptState);
        }
        let blobs_path = path.join("blobs");
        let blobs_metadata = fs::symlink_metadata(&blobs_path)?;
        if !blobs_metadata.is_dir()
            || blobs_metadata.uid() != unsafe { libc::geteuid() }
            || blobs_metadata.mode() & 0o077 != 0
        {
            return Err(StoreError::CorruptState);
        }
        let manifest_bytes = read_private_file(&path.join("checkpoint-v1.json"), MAX_STATE_BYTES)?;
        let manifest: CheckpointManifest =
            serde_json::from_slice(&manifest_bytes).map_err(|_| StoreError::CorruptState)?;
        if manifest.format != 1 || manifest.blobs.len() > MAX_REVISIONS {
            return Err(StoreError::CorruptState);
        }
        let catalog = read_private_file(&path.join("catalog-v1.json"), MAX_STATE_BYTES)?;
        if format!("{:x}", Sha256::digest(&catalog)) != manifest.catalog_sha256 {
            return Err(StoreError::CorruptState);
        }
        let state: Persisted =
            serde_json::from_slice(&catalog).map_err(|_| StoreError::CorruptState)?;
        validate_state(&state)?;
        let mut referenced = BTreeMap::<String, u64>::new();
        for item in &state.items {
            for revision in &item.revisions {
                referenced.insert(revision.digest.clone(), revision.bytes);
            }
        }
        let mut listed = BTreeMap::new();
        for blob in &manifest.blobs {
            if blob.digest.len() != 64
                || !blob.digest.bytes().all(|b| b.is_ascii_hexdigit())
                || listed.insert(blob.digest.clone(), blob.bytes).is_some()
            {
                return Err(StoreError::CorruptState);
            }
        }
        if listed != referenced {
            return Err(StoreError::CorruptState);
        }
        let mut total = 0u64;
        for (digest, size) in listed {
            total = total.checked_add(size).ok_or(StoreError::CorruptState)?;
            if total > MAX_CHECKPOINT_BYTES {
                return Err(StoreError::CorruptState);
            }
            let blob = read_private_file(&path.join("blobs").join(&digest), MAX_ITEM_BYTES as u64)?;
            if blob.len() as u64 != size || format!("{:x}", Sha256::digest(&blob)) != digest {
                return Err(StoreError::CorruptState);
            }
        }
        let actual: BTreeSet<String> = fs::read_dir(&blobs_path)?
            .map(|entry| {
                entry?
                    .file_name()
                    .into_string()
                    .map_err(|_| StoreError::CorruptState)
            })
            .collect::<Result<_, StoreError>>()?;
        if actual != referenced.keys().cloned().collect() {
            return Err(StoreError::CorruptState);
        }
        Ok(())
    }

    fn persist_terminal_receipt(
        &mut self,
        owner: &str,
        request_id: &str,
        fingerprint: String,
        payload_bytes: u64,
        receipt: PutReceipt,
    ) -> Result<PutReceipt, StoreError> {
        let mut next = self.state.clone();
        next.receipts.push(ReceiptRecord {
            owner: owner.into(),
            request_id: request_id.into(),
            fingerprint,
            payload_bytes,
            receipt: receipt.clone(),
        });
        self.persist_state(next)?;
        receipt_result(&receipt)
    }

    fn persist_state(&mut self, next: Persisted) -> Result<(), StoreError> {
        self.persist_state_with_hook(next, &mut |_| Ok(()))
    }

    fn persist_state_with_hook(
        &mut self,
        next: Persisted,
        after_stage: &mut impl FnMut(PublishStage) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec(&next).map_err(|_| StoreError::CorruptState)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(StoreError::Invalid("catalog capacity exhausted"));
        }
        let temporary = self.root.join(format!(
            ".catalog-{}-{}.tmp",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        after_stage(PublishStage::CatalogTempWritten)?;
        #[cfg(test)]
        terminate_file_entry_crash_test_at(PublishStage::CatalogTempWritten);
        file.sync_all()?;
        after_stage(PublishStage::CatalogTempSynced)?;
        #[cfg(test)]
        terminate_file_entry_crash_test_at(PublishStage::CatalogTempSynced);
        fs::rename(&temporary, self.root.join("catalog-v1.json"))?;
        after_stage(PublishStage::CatalogRenamed)?;
        #[cfg(test)]
        terminate_file_entry_crash_test_at(PublishStage::CatalogRenamed);
        File::open(&self.root)?.sync_all()?;
        after_stage(PublishStage::CatalogDirectorySynced)?;
        #[cfg(test)]
        terminate_file_entry_crash_test_at(PublishStage::CatalogDirectorySynced);
        self.state = next;
        Ok(())
    }

    /// Restore a verified checkpoint into a destination that does not exist.
    /// The complete store is staged beside the destination, reopened through
    /// the normal store validator, and published with one no-replace rename.
    /// This provides process-crash-safe publication on filesystems honoring
    /// sync; it does not qualify power loss or authenticate checkpoint origin.
    pub fn restore_checkpoint(
        checkpoint: impl AsRef<Path>,
        destination: impl AsRef<Path>,
    ) -> Result<(), StoreError> {
        let checkpoint = checkpoint.as_ref();
        let destination = destination.as_ref();
        Self::verify_checkpoint(checkpoint)?;
        if fs::symlink_metadata(destination).is_ok() {
            return Err(StoreError::Invalid(
                "restore destination must not already exist",
            ));
        }
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent_metadata = fs::symlink_metadata(parent)?;
        let parent_is_sticky_shared = parent_metadata.mode() & 0o1000 != 0;
        if !parent_metadata.is_dir()
            || parent_metadata.file_type().is_symlink()
            || (parent_metadata.uid() != unsafe { libc::geteuid() } && !parent_is_sticky_shared)
            || (parent_metadata.mode() & 0o022 != 0 && !parent_is_sticky_shared)
        {
            return Err(StoreError::Invalid(
                "restore parent must be an owned private or sticky directory",
            ));
        }
        let temporary = parent.join(format!(
            ".ozmafs-restore-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&temporary)?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o700))?;
        let result = (|| {
            let blobs = temporary.join("blobs");
            fs::create_dir(&blobs)?;
            fs::set_permissions(&blobs, fs::Permissions::from_mode(0o700))?;
            let manifest_bytes =
                read_private_file(&checkpoint.join("checkpoint-v1.json"), MAX_STATE_BYTES)?;
            let manifest: CheckpointManifest =
                serde_json::from_slice(&manifest_bytes).map_err(|_| StoreError::CorruptState)?;
            let catalog = read_private_file(&checkpoint.join("catalog-v1.json"), MAX_STATE_BYTES)?;
            if format!("{:x}", Sha256::digest(&catalog)) != manifest.catalog_sha256 {
                return Err(StoreError::CorruptState);
            }
            write_private_synced(&temporary.join("catalog-v1.json"), &catalog)?;
            for blob in manifest.blobs {
                let bytes = read_private_file(
                    &checkpoint.join("blobs").join(&blob.digest),
                    MAX_ITEM_BYTES as u64,
                )?;
                if bytes.len() as u64 != blob.bytes
                    || format!("{:x}", Sha256::digest(&bytes)) != blob.digest
                {
                    return Err(StoreError::CorruptState);
                }
                write_private_synced(&blobs.join(&blob.digest), &bytes)?;
            }
            let lock = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(temporary.join("writer.lock"))?;
            lock.sync_all()?;
            File::open(&blobs)?.sync_all()?;
            File::open(&temporary)?.sync_all()?;
            // Reopen the staged state with the production parser and recovery
            // logic before making it visible at the requested destination.
            drop(Self::open(&temporary)?);
            rename_noreplace(&temporary, destination)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&temporary);
        }
        result
    }
}

/// Reclaim blob files left between durable blob publication and catalog
/// commit, and temporary files left by an interrupted publication. The
/// catalog is authoritative because writes publish the catalog only after
/// syncing the blob. The caller holds the exclusive store lock.
fn recover_unreferenced_blobs(blobs: &Path, state: &Persisted) -> Result<(), StoreError> {
    let referenced: std::collections::BTreeSet<&str> = state
        .items
        .iter()
        .flat_map(|item| {
            item.revisions
                .iter()
                .map(|revision| revision.digest.as_str())
        })
        .collect();
    let mut removed = false;
    for entry in fs::read_dir(blobs)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| StoreError::CorruptState)?;
        let temporary = name.starts_with(".blob-");
        let valid_digest = name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit());
        if !temporary && !valid_digest {
            return Err(StoreError::CorruptState);
        }
        if !temporary && referenced.contains(name.as_str()) {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(StoreError::CorruptState);
        }
        fs::remove_file(entry.path())?;
        removed = true;
    }
    if removed {
        File::open(blobs)?.sync_all()?;
    }
    Ok(())
}

/// Remove only catalog publication temporaries created by `persist_state`.
/// The caller holds the store's exclusive writer lock. Unknown root entries
/// are left untouched; matching entries must be owned private regular files.
fn recover_catalog_temporaries(root: &Path) -> Result<(), StoreError> {
    let mut removed = false;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| StoreError::CorruptState)?;
        if !is_catalog_temporary_name(&name) {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(StoreError::CorruptState);
        }
        fs::remove_file(entry.path())?;
        removed = true;
    }
    if removed {
        File::open(root)?.sync_all()?;
    }
    Ok(())
}

fn is_catalog_temporary_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".catalog-") else {
        return false;
    };
    let Some((pid, sequence)) = rest.strip_suffix(".tmp").and_then(|v| v.split_once('-')) else {
        return false;
    };
    !pid.is_empty()
        && !sequence.is_empty()
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && sequence.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether an open item handle keeps reading its initial revision or follows
/// revisions observed through that same handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenMode {
    Pinned,
    Following,
}

/// Opaque, broker-incarnation-scoped handle plus the initial observation
/// position. The handle registry is memory-only, so restart closes all opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenToken {
    pub handle_id: String,
    pub incarnation: String,
    pub initial_revision: u64,
    pub position: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ItemChange {
    pub revision: u64,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObserveBatch {
    pub changes: Vec<ItemChange>,
    pub position: u64,
    pub has_more: bool,
}

#[derive(Debug, Clone)]
struct OpenState {
    owner: String,
    item: String,
    mode: OpenMode,
    pinned_revision: u64,
    current_revision: u64,
    position: u64,
}

/// Bounded, process-local open state for the local item provider. The caller
/// must pass an owner from trusted broker context; this API does not
/// authenticate the owner string.
pub struct LocalOpenSession {
    incarnation: String,
    next_handle: u64,
    max_handles: usize,
    handles: BTreeMap<String, OpenState>,
}

impl LocalOpenSession {
    pub fn new(max_handles: usize) -> Result<Self, StoreError> {
        if max_handles == 0 || max_handles > 4096 {
            return Err(StoreError::Invalid("open handle capacity"));
        }
        let mut random = [0u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        Ok(Self::with_incarnation(hex(&random), max_handles))
    }

    fn with_incarnation(incarnation: String, max_handles: usize) -> Self {
        Self {
            incarnation,
            next_handle: 1,
            max_handles,
            handles: BTreeMap::new(),
        }
    }

    pub fn incarnation(&self) -> &str {
        &self.incarnation
    }

    /// Open an existing item and capture its initial revision and the current
    /// store-wide sequence while the caller holds the single-writer store.
    pub fn open(
        &mut self,
        store: &LocalItemStore,
        owner: &str,
        item: &str,
        mode: OpenMode,
    ) -> Result<(OpenToken, ItemValue), StoreError> {
        if self.handles.len() >= self.max_handles {
            return Err(StoreError::Invalid("open handle capacity exhausted"));
        }
        let value = store.get(owner, item, None)?;
        let position = store.state.next_revision.saturating_sub(1);
        let sequence = self.next_handle;
        self.next_handle = sequence.checked_add(1).ok_or(StoreError::CorruptState)?;
        let handle_id = format!("{}-{sequence}", self.incarnation);
        self.handles.insert(
            handle_id.clone(),
            OpenState {
                owner: owner.into(),
                item: item.into(),
                mode,
                pinned_revision: value.revision,
                current_revision: value.revision,
                position,
            },
        );
        Ok((
            OpenToken {
                handle_id,
                incarnation: self.incarnation.clone(),
                initial_revision: value.revision,
                position,
            },
            value,
        ))
    }

    /// Pinned handles stay on their opening revision. Following handles move
    /// only after `observe` returns a committed change.
    pub fn read(&self, store: &LocalItemStore, token: &OpenToken) -> Result<ItemValue, StoreError> {
        let state = self.checked_handle(token)?;
        let revision = match state.mode {
            OpenMode::Pinned => state.pinned_revision,
            OpenMode::Following => state.current_revision,
        };
        store.get(&state.owner, &state.item, Some(revision))
    }

    /// Return a bounded change batch for this item and advance the open's
    /// observation position. Unrelated commits advance the watermark without
    /// fabricating item changes.
    pub fn observe(
        &mut self,
        store: &LocalItemStore,
        token: &OpenToken,
        limit: usize,
    ) -> Result<ObserveBatch, StoreError> {
        if limit == 0 || limit > 128 {
            return Err(StoreError::Invalid("observation batch limit"));
        }
        let state = self.checked_handle(token)?.clone();
        let watermark = store.state.next_revision.saturating_sub(1);
        if state.position > watermark {
            return Err(StoreError::InvalidPosition);
        }
        let record = store
            .state
            .items
            .iter()
            .find(|record| record.owner == state.owner && record.item == state.item)
            .ok_or(StoreError::NotFound)?;
        let pending: Vec<_> = record
            .revisions
            .iter()
            .filter(|revision| revision.revision > state.position)
            .take(limit + 1)
            .map(|revision| ItemChange {
                revision: revision.revision,
                digest: revision.digest.clone(),
            })
            .collect();
        let has_more = pending.len() > limit;
        let changes: Vec<_> = pending.into_iter().take(limit).collect();
        let next_position = if has_more {
            changes
                .last()
                .map(|change| change.revision)
                .unwrap_or(state.position)
        } else {
            watermark
        };
        let live = self
            .handles
            .get_mut(&token.handle_id)
            .ok_or(StoreError::HandleClosed)?;
        live.position = next_position;
        if live.mode == OpenMode::Following {
            if let Some(change) = changes.last() {
                live.current_revision = change.revision;
            }
        }
        Ok(ObserveBatch {
            changes,
            position: next_position,
            has_more,
        })
    }

    pub fn close(&mut self, token: &OpenToken) -> Result<(), StoreError> {
        self.checked_handle(token)?;
        self.handles.remove(&token.handle_id);
        Ok(())
    }

    fn checked_handle(&self, token: &OpenToken) -> Result<&OpenState, StoreError> {
        if token.incarnation != self.incarnation {
            return Err(StoreError::IncarnationMismatch);
        }
        self.handles
            .get(&token.handle_id)
            .ok_or(StoreError::HandleClosed)
    }
}

const MAX_OPEN_LEASES: usize = 1024;
const MAX_OPEN_LEASE_TTL_MS: u64 = 5 * 60 * 1000;
const MAX_OBSERVE_RECEIPTS: usize = 4096;
const MAX_DURABLE_SESSION_REVOCATIONS: usize = 8192;
const MAX_DURABLE_LEASE_STATE_BYTES: u64 = 2 * 1024 * 1024;
const DURABLE_LEASE_FORMAT: u32 = 1;

/// Opaque open lease handle. The token does not carry caller authority: every
/// operation must also present the caller and owner obtained by the trusted
/// broker. Tokens are scoped to one in-memory broker incarnation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenLeaseToken {
    pub(crate) lease_id: String,
    pub(crate) incarnation: String,
}

/// Trusted host inputs for one open-lease acquisition.
pub struct OpenLeaseRequest<'a> {
    pub caller: &'a str,
    pub owner: &'a str,
    pub item: &'a str,
    pub mode: OpenMode,
    pub now_ms: u64,
    pub ttl_ms: u64,
}

/// Trusted inputs for one idempotent observation batch.
pub struct ObserveLeaseRequest<'a> {
    pub caller: &'a str,
    pub owner: &'a str,
    pub now_ms: u64,
    pub request_id: &'a str,
    pub limit: usize,
}

impl OpenLeaseToken {
    pub fn handle_id(&self) -> &str {
        &self.lease_id
    }

    pub fn incarnation(&self) -> &str {
        &self.incarnation
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenLeaseRecord {
    caller: String,
    owner: String,
    deadline_ms: u64,
    open: OpenToken,
}

/// Bounded, memory-only lease wrapper around `LocalOpenSession`.
///
/// Caller and owner values are opaque host-authenticated scope identifiers;
/// this manager does not authenticate them. Monotonic time is supplied by the
/// embedding broker so expiry is deterministic in tests and runtime. Reopen
/// or broker restart creates a new incarnation and invalidates all leases.
pub struct LocalOpenLeaseManager {
    opens: LocalOpenSession,
    next_lease: u64,
    max_leases: usize,
    last_now_ms: Option<u64>,
    leases: BTreeMap<String, OpenLeaseRecord>,
    expired_leases: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableLeaseState {
    format: u32,
    generation: u64,
    active_leases: Vec<DurableLeaseRecord>,
    invalidated_on_restart: Vec<DurableLeaseRecord>,
    revoked_sessions: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableLeaseRecord {
    lease_id: String,
    caller: String,
    owner: String,
    deadline_ms: u64,
}

/// Single-writer journal for open-lease metadata. On reopen it advances the
/// durable generation and retires every old lease because `LocalOpenSession`
/// handles cannot survive a Supervisor process restart. Tokens from the old
/// incarnation are therefore never reanimated from the journal.
pub struct DurableOpenLeaseManager {
    root: PathBuf,
    manager: LocalOpenLeaseManager,
    observation_receipts: BTreeMap<String, ObserveReceipt>,
    max_observation_receipts: usize,
    state: DurableLeaseState,
    _lock: File,
    unavailable: bool,
    clock_origin: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObserveReceipt {
    caller: String,
    owner: String,
    token: OpenLeaseToken,
    limit: usize,
    batch: ObserveBatch,
}

impl LocalOpenLeaseManager {
    pub fn new(max_leases: usize) -> Result<Self, StoreError> {
        if max_leases == 0 || max_leases > MAX_OPEN_LEASES {
            return Err(StoreError::Invalid("open lease capacity"));
        }
        Ok(Self {
            opens: LocalOpenSession::new(max_leases)?,
            next_lease: 1,
            max_leases,
            last_now_ms: None,
            leases: BTreeMap::new(),
            expired_leases: BTreeSet::new(),
        })
    }

    #[cfg(test)]
    fn with_incarnation(incarnation: String, max_leases: usize) -> Result<Self, StoreError> {
        if max_leases == 0 || max_leases > MAX_OPEN_LEASES {
            return Err(StoreError::Invalid("open lease capacity"));
        }
        Ok(Self {
            opens: LocalOpenSession::with_incarnation(incarnation, max_leases),
            next_lease: 1,
            max_leases,
            last_now_ms: None,
            leases: BTreeMap::new(),
            expired_leases: BTreeSet::new(),
        })
    }

    pub fn incarnation(&self) -> &str {
        self.opens.incarnation()
    }

    /// Open an item and mint a bounded lease for one trusted caller scope.
    pub fn acquire(
        &mut self,
        store: &LocalItemStore,
        request: OpenLeaseRequest<'_>,
    ) -> Result<(OpenLeaseToken, ItemValue), StoreError> {
        let OpenLeaseRequest {
            caller,
            owner,
            item,
            mode,
            now_ms,
            ttl_ms,
        } = request;
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        validate_id(caller, "caller")?;
        validate_id(owner, "owner")?;
        validate_lease_ttl(ttl_ms)?;
        if self.leases.len() >= self.max_leases {
            return Err(StoreError::LeaseTableFull);
        }
        let deadline_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(StoreError::Invalid("lease deadline overflow"))?;
        let sequence = self.next_lease;
        let next_sequence = sequence.checked_add(1).ok_or(StoreError::CorruptState)?;
        let (open, value) = self.opens.open(store, owner, item, mode)?;
        self.next_lease = next_sequence;
        let lease_id = format!("{}-lease-{sequence}", self.opens.incarnation());
        let token = OpenLeaseToken {
            lease_id: lease_id.clone(),
            incarnation: self.opens.incarnation().to_owned(),
        };
        self.leases.insert(
            lease_id,
            OpenLeaseRecord {
                caller: caller.into(),
                owner: owner.into(),
                deadline_ms,
                open,
            },
        );
        Ok((token, value))
    }

    /// Renew an unexpired lease from the current monotonic time.
    pub fn renew(
        &mut self,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<u64, StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        validate_lease_ttl(ttl_ms)?;
        let record = self.checked_lease(token, caller, owner, now_ms)?;
        let deadline_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(StoreError::Invalid("lease deadline overflow"))?;
        let live = self
            .leases
            .get_mut(&record.0)
            .ok_or(StoreError::HandleClosed)?;
        live.deadline_ms = deadline_ms;
        Ok(deadline_ms)
    }

    pub fn read(
        &mut self,
        store: &LocalItemStore,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
    ) -> Result<ItemValue, StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        let (_, open) = self.checked_lease(token, caller, owner, now_ms)?;
        self.opens.read(store, &open)
    }

    pub fn observe(
        &mut self,
        store: &LocalItemStore,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
        limit: usize,
    ) -> Result<ObserveBatch, StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        let (_, open) = self.checked_lease(token, caller, owner, now_ms)?;
        self.opens.observe(store, &open, limit)
    }

    pub fn release(
        &mut self,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        let (lease_id, open) = self.checked_lease(token, caller, owner, now_ms)?;
        self.opens.close(&open)?;
        self.leases.remove(&lease_id);
        Ok(())
    }

    /// Revoke a lease from trusted host policy without requiring the app
    /// caller to present its scope. This is not a remote authorization API.
    pub fn revoke(&mut self, token: &OpenLeaseToken, now_ms: u64) -> Result<(), StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        self.check_incarnation(token)?;
        let record = self
            .leases
            .remove(&token.lease_id)
            .ok_or(StoreError::HandleClosed)?;
        self.opens.close(&record.open)
    }

    /// Revoke every open lease minted for one host-authenticated caller.
    ///
    /// The caller identifier must come from trusted broker/session state, not
    /// from the app request. This supports session teardown or policy revocation
    /// without requiring the app to enumerate or release its individual lease
    /// tokens. Other callers' leases remain active.
    pub fn revoke_caller(&mut self, caller: &str, now_ms: u64) -> Result<usize, StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)?;
        validate_id(caller, "caller")?;
        let lease_ids = self
            .leases
            .iter()
            .filter(|(_, record)| record.caller == caller)
            .map(|(lease_id, _)| lease_id.clone())
            .collect::<Vec<_>>();
        for lease_id in &lease_ids {
            if let Some(record) = self.leases.remove(lease_id) {
                self.opens.close(&record.open)?;
            }
        }
        Ok(lease_ids.len())
    }

    /// Expire due leases and close their local handles. Returns the number
    /// removed; callers should invoke this periodically as well as on access.
    pub fn reap_expired(&mut self, now_ms: u64) -> Result<usize, StoreError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms)
    }

    fn advance_time(&mut self, now_ms: u64) -> Result<(), StoreError> {
        if self.last_now_ms.is_some_and(|last| now_ms < last) {
            return Err(StoreError::ClockRegression);
        }
        self.last_now_ms = Some(now_ms);
        Ok(())
    }

    fn expire_due(&mut self, now_ms: u64) -> Result<usize, StoreError> {
        let expired: Vec<_> = self
            .leases
            .iter()
            .filter(|(_, record)| record.deadline_ms <= now_ms)
            .map(|(lease_id, _)| lease_id.clone())
            .collect();
        for lease_id in &expired {
            if let Some(record) = self.leases.remove(lease_id) {
                self.opens.close(&record.open)?;
                self.expired_leases.insert(lease_id.clone());
            }
        }
        while self.expired_leases.len() > MAX_OPEN_LEASES {
            if let Some(oldest) = self.expired_leases.iter().next().cloned() {
                self.expired_leases.remove(&oldest);
            }
        }
        Ok(expired.len())
    }

    fn check_incarnation(&self, token: &OpenLeaseToken) -> Result<(), StoreError> {
        if token.incarnation != self.opens.incarnation() {
            return Err(StoreError::IncarnationMismatch);
        }
        Ok(())
    }

    fn checked_lease(
        &self,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
    ) -> Result<(String, OpenToken), StoreError> {
        self.check_incarnation(token)?;
        let record = self.leases.get(&token.lease_id).ok_or_else(|| {
            if self.expired_leases.contains(&token.lease_id) {
                StoreError::LeaseExpired
            } else {
                StoreError::HandleClosed
            }
        })?;
        if record.deadline_ms <= now_ms {
            return Err(StoreError::LeaseExpired);
        }
        if record.caller != caller || record.owner != owner {
            return Err(StoreError::LeaseDenied);
        }
        Ok((token.lease_id.clone(), record.open.clone()))
    }
}

impl DurableOpenLeaseManager {
    /// Open the single-writer lease journal and begin a new process
    /// incarnation. Any leases persisted by an earlier Supervisor process are
    /// retained as invalidation evidence, not restored as open handles.
    pub fn open(root: impl AsRef<Path>, max_leases: usize) -> Result<Self, StoreError> {
        if max_leases == 0 || max_leases > MAX_OPEN_LEASES {
            return Err(StoreError::Invalid("open lease capacity"));
        }
        let root = root.as_ref();
        ensure_private_owned_directory(root, "lease root must be a real owned private directory")?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(root.join("writer.lock"))?;
        let lock_metadata = lock.metadata()?;
        if !lock_metadata.is_file()
            || lock_metadata.uid() != unsafe { libc::geteuid() }
            || lock_metadata.mode() & 0o077 != 0
        {
            return Err(StoreError::Invalid("lease lock must be owned and private"));
        }
        // SAFETY: lock owns a live descriptor; flock takes no pointer arguments.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(StoreError::Io("another lease manager is active".into()));
        }
        let state_path = root.join("leases-v1.json");
        let mut state = match fs::symlink_metadata(&state_path) {
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o077 != 0
                    || metadata.len() > MAX_DURABLE_LEASE_STATE_BYTES
                {
                    return Err(StoreError::CorruptState);
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                    .open(&state_path)?
                    .take(MAX_DURABLE_LEASE_STATE_BYTES + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_DURABLE_LEASE_STATE_BYTES {
                    return Err(StoreError::CorruptState);
                }
                let state: DurableLeaseState =
                    serde_json::from_slice(&bytes).map_err(|_| StoreError::CorruptState)?;
                validate_durable_lease_state(&state)?;
                state
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => DurableLeaseState {
                format: DURABLE_LEASE_FORMAT,
                generation: 0,
                active_leases: Vec::new(),
                invalidated_on_restart: Vec::new(),
                revoked_sessions: BTreeMap::new(),
            },
            Err(error) => return Err(error.into()),
        };
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or(StoreError::CorruptState)?;
        state.invalidated_on_restart = std::mem::take(&mut state.active_leases);
        let mut manager = LocalOpenLeaseManager::new(max_leases)?;
        // Process-monotonic time cannot be resumed after restart. Tokens are
        // invalidated by the new incarnation and the clock begins afresh.
        manager.last_now_ms = None;
        let mut result = Self {
            root: root.to_path_buf(),
            manager,
            observation_receipts: BTreeMap::new(),
            max_observation_receipts: MAX_OBSERVE_RECEIPTS,
            state,
            _lock: lock,
            unavailable: false,
            clock_origin: Instant::now(),
        };
        result.persist()?;
        Ok(result)
    }

    pub fn generation(&self) -> u64 {
        self.state.generation
    }

    /// Monotonic timestamp for broker services sharing this manager. A new
    /// manager generation starts at zero; prior deadlines are never resumed.
    pub fn now_ms(&self) -> u64 {
        self.clock_origin
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64
    }

    pub fn incarnation(&self) -> &str {
        self.manager.incarnation()
    }

    /// Has this authenticated broker session been durably revoked? Callers
    /// must persist this revocation before removing the session authority.
    pub fn session_revoked(&self, caller: &str) -> bool {
        self.state.revoked_sessions.contains_key(caller)
    }

    pub fn acquire(
        &mut self,
        store: &LocalItemStore,
        request: OpenLeaseRequest<'_>,
    ) -> Result<(OpenLeaseToken, ItemValue), StoreError> {
        self.ensure_available()?;
        if self.state.revoked_sessions.contains_key(request.caller) {
            return Err(StoreError::LeaseDenied);
        }
        let result = self.manager.acquire(store, request);
        self.finish_operation(result)
    }

    pub fn renew(
        &mut self,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<u64, StoreError> {
        self.ensure_available()?;
        let result = self.manager.renew(token, caller, owner, now_ms, ttl_ms);
        self.finish_operation(result)
    }

    pub fn read(
        &mut self,
        store: &LocalItemStore,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
    ) -> Result<ItemValue, StoreError> {
        self.ensure_available()?;
        let result = self.manager.read(store, token, caller, owner, now_ms);
        self.finish_operation(result)
    }

    pub fn observe(
        &mut self,
        store: &LocalItemStore,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
        limit: usize,
    ) -> Result<ObserveBatch, StoreError> {
        self.ensure_available()?;
        let result = self
            .manager
            .observe(store, token, caller, owner, now_ms, limit);
        self.finish_operation(result)
    }

    /// Observe revisions using the broker request ID as an in-incarnation
    /// idempotency key. Exact retries return the original batch without
    /// advancing the handle again. Receipts are scoped to the active lease
    /// and are discarded when that handle expires or closes.
    pub fn observe_with_receipt(
        &mut self,
        store: &LocalItemStore,
        token: &OpenLeaseToken,
        request: ObserveLeaseRequest<'_>,
    ) -> Result<ObserveBatch, StoreError> {
        self.ensure_available()?;
        let ObserveLeaseRequest {
            caller,
            owner,
            now_ms,
            request_id,
            limit,
        } = request;
        validate_id(request_id, "request id")?;
        if let Err(error) = self.manager.advance_time(now_ms) {
            return self.finish_operation(Err(error));
        }
        if let Err(error) = self.manager.expire_due(now_ms) {
            return self.finish_operation(Err(error));
        }
        if let Err(error) = self.manager.checked_lease(token, caller, owner, now_ms) {
            return self.finish_operation(Err(error));
        }
        self.prune_observation_receipts();

        if let Some(receipt) = self.observation_receipts.get(request_id) {
            if receipt.caller != caller
                || receipt.owner != owner
                || receipt.token != *token
                || receipt.limit != limit
            {
                return self.finish_operation(Err(StoreError::RequestIdConflict));
            }
            return self.finish_operation(Ok(receipt.batch.clone()));
        }
        if self.observation_receipts.len() >= self.max_observation_receipts {
            return self.finish_operation(Err(StoreError::LeaseTableFull));
        }

        let batch = match self
            .manager
            .observe(store, token, caller, owner, now_ms, limit)
        {
            Ok(batch) => batch,
            Err(error) => return self.finish_operation(Err(error)),
        };
        self.observation_receipts.insert(
            request_id.to_owned(),
            ObserveReceipt {
                caller: caller.to_owned(),
                owner: owner.to_owned(),
                token: token.clone(),
                limit,
                batch: batch.clone(),
            },
        );
        self.finish_operation(Ok(batch))
    }

    pub fn release(
        &mut self,
        token: &OpenLeaseToken,
        caller: &str,
        owner: &str,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        self.ensure_available()?;
        let result = self.manager.release(token, caller, owner, now_ms);
        self.finish_operation(result)
    }

    pub fn revoke_session(&mut self, caller: &str, now_ms: u64) -> Result<usize, StoreError> {
        self.ensure_available()?;
        validate_id(caller, "caller")?;
        if !self.state.revoked_sessions.contains_key(caller)
            && self.state.revoked_sessions.len() >= MAX_DURABLE_SESSION_REVOCATIONS
        {
            return Err(StoreError::LeaseTableFull);
        }
        let result = self.manager.revoke_caller(caller, now_ms);
        let revoked = match result {
            Ok(revoked) => revoked,
            Err(error) => return self.finish_operation(Err(error)),
        };
        self.state
            .revoked_sessions
            .insert(caller.to_owned(), self.state.generation);
        self.finish_operation(Ok(revoked))
    }

    pub fn revoke(&mut self, token: &OpenLeaseToken, now_ms: u64) -> Result<(), StoreError> {
        self.ensure_available()?;
        let result = self.manager.revoke(token, now_ms);
        self.finish_operation(result)
    }

    pub fn reap_expired(&mut self, now_ms: u64) -> Result<usize, StoreError> {
        self.ensure_available()?;
        let result = self.manager.reap_expired(now_ms);
        self.finish_operation(result)
    }

    /// Durably revoke every active caller. SessionAuthority uses this before
    /// disabling a registry during host shutdown or recovery failure.
    pub fn revoke_all_sessions(&mut self, now_ms: u64) -> Result<usize, StoreError> {
        self.ensure_available()?;
        let callers = self
            .manager
            .leases
            .values()
            .map(|record| record.caller.clone())
            .collect::<BTreeSet<_>>();
        let mut revoked = 0usize;
        for caller in callers {
            revoked += self.revoke_session(&caller, now_ms)?;
        }
        Ok(revoked)
    }

    pub fn active_lease_count(&self) -> usize {
        self.manager.leases.len()
    }

    pub fn invalidated_on_restart_count(&self) -> usize {
        self.state.invalidated_on_restart.len()
    }

    fn ensure_available(&self) -> Result<(), StoreError> {
        if self.unavailable {
            Err(StoreError::CorruptState)
        } else {
            Ok(())
        }
    }

    fn finish_operation<T>(&mut self, result: Result<T, StoreError>) -> Result<T, StoreError> {
        self.prune_observation_receipts();
        if let Err(error) = self.persist() {
            self.unavailable = true;
            return Err(error);
        }
        result
    }

    fn prune_observation_receipts(&mut self) {
        let active_leases = self.manager.leases.keys().cloned().collect::<BTreeSet<_>>();
        self.observation_receipts
            .retain(|_, receipt| active_leases.contains(receipt.token.handle_id()));
    }

    fn persist(&mut self) -> Result<(), StoreError> {
        self.state.active_leases = self
            .manager
            .leases
            .iter()
            .map(|(lease_id, record)| DurableLeaseRecord {
                lease_id: lease_id.clone(),
                caller: record.caller.clone(),
                owner: record.owner.clone(),
                deadline_ms: record.deadline_ms,
            })
            .collect();
        validate_durable_lease_state(&self.state)?;
        let bytes = serde_json::to_vec(&self.state).map_err(|_| StoreError::CorruptState)?;
        if bytes.len() as u64 > MAX_DURABLE_LEASE_STATE_BYTES {
            return Err(StoreError::LeaseTableFull);
        }
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = self
            .root
            .join(format!(".leases-{}-{sequence}.tmp", std::process::id()));
        let result = (|| -> Result<(), StoreError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, self.root.join("leases-v1.json"))?;
            File::open(&self.root)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

fn validate_durable_lease_state(state: &DurableLeaseState) -> Result<(), StoreError> {
    if state.format != DURABLE_LEASE_FORMAT
        || state.generation == 0
        || state.active_leases.len() > MAX_OPEN_LEASES
        || state.invalidated_on_restart.len() > MAX_OPEN_LEASES
        || state.revoked_sessions.len() > MAX_DURABLE_SESSION_REVOCATIONS
    {
        return Err(StoreError::CorruptState);
    }
    let mut lease_ids = BTreeSet::new();
    for record in state
        .active_leases
        .iter()
        .chain(state.invalidated_on_restart.iter())
    {
        validate_id(&record.lease_id, "lease id").map_err(|_| StoreError::CorruptState)?;
        validate_id(&record.caller, "caller").map_err(|_| StoreError::CorruptState)?;
        validate_id(&record.owner, "owner").map_err(|_| StoreError::CorruptState)?;
        if record.deadline_ms == 0 || !lease_ids.insert(record.lease_id.as_str()) {
            return Err(StoreError::CorruptState);
        }
    }
    for (caller, generation) in &state.revoked_sessions {
        validate_id(caller, "caller").map_err(|_| StoreError::CorruptState)?;
        if *generation == 0 || *generation > state.generation {
            return Err(StoreError::CorruptState);
        }
        if state
            .active_leases
            .iter()
            .any(|record| record.caller == *caller)
        {
            return Err(StoreError::CorruptState);
        }
    }
    Ok(())
}

fn validate_lease_ttl(ttl_ms: u64) -> Result<(), StoreError> {
    if ttl_ms == 0 || ttl_ms > MAX_OPEN_LEASE_TTL_MS {
        return Err(StoreError::Invalid("lease ttl"));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    result
}

fn receipt_result(receipt: &PutReceipt) -> Result<PutReceipt, StoreError> {
    match receipt.outcome {
        ReceiptOutcome::Committed => Ok(receipt.clone()),
        ReceiptOutcome::Conflict { current_revision } => {
            Err(StoreError::Conflict { current_revision })
        }
        ReceiptOutcome::QuotaExceeded => Err(StoreError::QuotaExceeded),
    }
}

fn read_blob(path: &Path) -> Result<Vec<u8>, StoreError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_ITEM_BYTES as u64
    {
        return Err(StoreError::CorruptState);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?
        .take(MAX_ITEM_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn write_private_synced(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn rename_noreplace(source: &Path, destination: &Path) -> Result<(), StoreError> {
    let source = std::ffi::CString::new(source.as_os_str().as_bytes())
        .map_err(|_| StoreError::Invalid("checkpoint path"))?;
    let destination = std::ffi::CString::new(destination.as_os_str().as_bytes())
        .map_err(|_| StoreError::Invalid("checkpoint path"))?;
    // SAFETY: both paths are NUL-terminated and remain live for the call.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error().into())
    }
}

fn read_private_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, StoreError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > max_bytes
    {
        return Err(StoreError::CorruptState);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(StoreError::CorruptState);
    }
    Ok(bytes)
}

pub(crate) fn validate_id(value: &str, field: &'static str) -> Result<(), StoreError> {
    if value.is_empty()
        || value.len() > MAX_ID_BYTES
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-:@".contains(&b))
    {
        return Err(StoreError::Invalid(field));
    }
    Ok(())
}

pub(crate) fn canonical_entry_path(path: &str) -> Result<&str, StoreError> {
    if path.len() > 4096
        || path == "/"
        || !path.starts_with('/')
        || path
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'\\')
    {
        return Err(StoreError::Invalid("logical entry path is not canonical"));
    }
    if path[1..].split('/').any(|component| {
        component.is_empty() || component == "." || component == ".." || component.len() > 255
    }) {
        return Err(StoreError::Invalid("logical entry path is not canonical"));
    }
    Ok(path)
}

fn next_local_entry_id(state: &Persisted, owner: &str) -> Result<u64, StoreError> {
    let current_max = state
        .file_entries
        .iter()
        .filter(|entry| entry.owner == owner)
        .map(|entry| entry.entry_id)
        .chain(
            state
                .file_entry_changes
                .iter()
                .filter(|record| record.owner == owner)
                .flat_map(|record| {
                    std::iter::once(record.change.entry_id).chain(record.change.replaced_entry_id)
                }),
        )
        .max()
        .unwrap_or(0);
    current_max.checked_add(1).ok_or(StoreError::CorruptState)
}

fn append_local_entry_change(
    state: &mut Persisted,
    owner: &str,
    owner_limit: usize,
    global_limit: usize,
    mut change: FileEntryChange,
) -> Result<(), StoreError> {
    let owner_count = state
        .file_entry_changes
        .iter()
        .filter(|record| record.owner == owner)
        .count();
    if owner_count >= owner_limit || state.file_entry_changes.len() >= global_limit {
        return Err(StoreError::QuotaExceeded);
    }
    change.sequence = owner_count as u64 + 1;
    state.file_entry_changes.push(FileEntryChangeRecord {
        owner: owner.to_owned(),
        change,
    });
    Ok(())
}

fn validate_view_limit(limit: usize) -> Result<(), StoreError> {
    if limit == 0 || limit > MAX_VIEW_PAGE {
        return Err(StoreError::Invalid(
            "view page limit is outside the supported range",
        ));
    }
    Ok(())
}

fn owner_changes<'a>(state: &'a Persisted, owner: &str) -> Vec<(String, &'a RevisionRecord)> {
    let mut changes: Vec<_> = state
        .items
        .iter()
        .filter(|item| item.owner == owner)
        .flat_map(|item| {
            item.revisions
                .iter()
                .map(move |revision| (item.item.clone(), revision))
        })
        .collect();
    changes.sort_by_key(|(_, revision)| revision.revision);
    changes
}

fn fingerprint(owner: &str, item: &str, expected: u64, digest: &str, size: u64) -> String {
    let mut hash = Sha256::new();
    for value in [owner.as_bytes(), item.as_bytes(), digest.as_bytes()] {
        hash.update((value.len() as u32).to_be_bytes());
        hash.update(value);
    }
    hash.update(expected.to_be_bytes());
    hash.update(size.to_be_bytes());
    format!("{:x}", hash.finalize())
}

fn file_entry_request_fingerprint(
    operation: &str,
    owner: &str,
    arguments: &[&str],
    replace: bool,
) -> String {
    let mut hash = Sha256::new();
    for value in std::iter::once(operation)
        .chain(std::iter::once(owner))
        .chain(arguments.iter().copied())
    {
        hash.update((value.len() as u32).to_be_bytes());
        hash.update(value.as_bytes());
    }
    hash.update([u8::from(replace)]);
    format!("{:x}", hash.finalize())
}

fn validate_state(state: &Persisted) -> Result<(), StoreError> {
    if state.format != FORMAT
        || state.next_revision == 0
        || state.items.len() > MAX_ITEMS
        || state.receipts.len() > MAX_RECEIPTS
        || state.stored_bytes > MAX_STORE_BYTES
        || state.file_entries.len() > MAX_FILE_ENTRIES_TOTAL
        || state.file_entry_changes.len() > MAX_FILE_ENTRY_CHANGES_TOTAL
        || state.file_entry_receipts.len() > MAX_RECEIPTS
    {
        return Err(StoreError::CorruptState);
    }
    let mut item_keys = std::collections::BTreeSet::new();
    let mut receipts = std::collections::BTreeSet::new();
    let mut versions = std::collections::BTreeSet::new();
    let mut entry_paths = std::collections::BTreeSet::new();
    let mut entry_ids = std::collections::BTreeSet::new();
    let mut entry_sequences = BTreeMap::<&str, u64>::new();
    let mut file_entry_receipts = std::collections::BTreeSet::new();
    let mut total = 0u64;
    for item in &state.items {
        validate_id(&item.owner, "owner").map_err(|_| StoreError::CorruptState)?;
        validate_id(&item.item, "item").map_err(|_| StoreError::CorruptState)?;
        if !item_keys.insert((item.owner.as_str(), item.item.as_str())) || item.revisions.is_empty()
        {
            return Err(StoreError::CorruptState);
        }
        for revision in &item.revisions {
            if revision.revision == 0
                || revision.revision >= state.next_revision
                || revision.bytes > MAX_ITEM_BYTES as u64
                || revision.digest.len() != 64
                || !revision.digest.bytes().all(|b| b.is_ascii_hexdigit())
                || !versions.insert(revision.revision)
            {
                return Err(StoreError::CorruptState);
            }
            total = total
                .checked_add(revision.bytes)
                .ok_or(StoreError::CorruptState)?;
        }
        if item.revisions.last().map(|v| v.revision) != Some(item.head) {
            return Err(StoreError::CorruptState);
        }
    }
    for receipt in &state.receipts {
        validate_id(&receipt.owner, "owner").map_err(|_| StoreError::CorruptState)?;
        validate_id(&receipt.request_id, "request id").map_err(|_| StoreError::CorruptState)?;
        if receipt.fingerprint.len() != 64
            || !receipt.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
            || receipt.receipt.request_id != receipt.request_id
            || !receipts.insert((receipt.owner.as_str(), receipt.request_id.as_str()))
        {
            return Err(StoreError::CorruptState);
        }
    }
    for entry in &state.file_entries {
        validate_id(&entry.owner, "owner").map_err(|_| StoreError::CorruptState)?;
        validate_id(&entry.item, "item").map_err(|_| StoreError::CorruptState)?;
        if entry.entry_id == 0
            || canonical_entry_path(&entry.path).is_err()
            || !entry_paths.insert((entry.owner.as_str(), entry.path.as_str()))
            || !entry_ids.insert((entry.owner.as_str(), entry.entry_id))
            || !state
                .items
                .iter()
                .any(|item| item.owner == entry.owner && item.item == entry.item)
        {
            return Err(StoreError::CorruptState);
        }
    }
    for record in &state.file_entry_changes {
        validate_id(&record.owner, "owner").map_err(|_| StoreError::CorruptState)?;
        let change = &record.change;
        let expected_sequence = entry_sequences.entry(&record.owner).or_default();
        *expected_sequence += 1;
        if change.sequence != *expected_sequence
            || change.entry_id == 0
            || canonical_entry_path(&change.path).is_err()
            || change
                .old_path
                .as_deref()
                .is_some_and(|path| canonical_entry_path(path).is_err())
            || change.item_revision == 0
            || !versions.contains(&change.item_revision)
            || !state.items.iter().any(|item| {
                item.owner == record.owner
                    && item.item == change.item
                    && item
                        .revisions
                        .iter()
                        .any(|revision| revision.revision == change.item_revision)
            })
            || change
                .replaced_entry_id
                .is_some_and(|replaced_id| replaced_id == change.entry_id || replaced_id == 0)
        {
            return Err(StoreError::CorruptState);
        }
    }
    for receipt in &state.file_entry_receipts {
        validate_id(&receipt.owner, "owner").map_err(|_| StoreError::CorruptState)?;
        validate_id(&receipt.request_id, "request id").map_err(|_| StoreError::CorruptState)?;
        if receipt.fingerprint.len() != 64
            || !receipt
                .fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || receipt.response.entry_id == 0
            || canonical_entry_path(&receipt.response.path).is_err()
            || validate_id(&receipt.response.item, "item").is_err()
            || receipt.response.item_revision == 0
            || !file_entry_receipts.insert((receipt.owner.as_str(), receipt.request_id.as_str()))
        {
            return Err(StoreError::CorruptState);
        }
    }
    if total != state.stored_bytes {
        return Err(StoreError::CorruptState);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_store() -> PathBuf {
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("ozmafs-{}-{id}-{sequence}", std::process::id()))
    }

    fn open_item_store_retry(path: impl AsRef<Path>) -> Result<LocalItemStore, StoreError> {
        crate::test_support::retry_fork_inherited_lock(
            || super::LocalItemStore::open(path.as_ref()),
            |error| matches!(error, StoreError::Io(message) if message == "another item-store writer is active"),
        )
    }

    fn open_lease_manager_retry(
        path: impl AsRef<Path>,
        max_leases: usize,
    ) -> Result<DurableOpenLeaseManager, StoreError> {
        crate::test_support::retry_fork_inherited_lock(
            || super::DurableOpenLeaseManager::open(path.as_ref(), max_leases),
            |error| matches!(error, StoreError::Io(message) if message == "another lease manager is active"),
        )
    }

    fn lease_request<'a>(
        caller: &'a str,
        owner: &'a str,
        item: &'a str,
        mode: OpenMode,
        now_ms: u64,
        ttl_ms: u64,
    ) -> OpenLeaseRequest<'a> {
        OpenLeaseRequest {
            caller,
            owner,
            item,
            mode,
            now_ms,
            ttl_ms,
        }
    }

    fn observe_lease_request<'a>(
        caller: &'a str,
        owner: &'a str,
        now_ms: u64,
        request_id: &'a str,
        limit: usize,
    ) -> ObserveLeaseRequest<'a> {
        ObserveLeaseRequest {
            caller,
            owner,
            now_ms,
            request_id,
            limit,
        }
    }

    #[test]
    fn checkpoint_exports_referenced_history_and_detects_blob_corruption() {
        let root = temp_store();
        let checkpoint = root.with_extension("checkpoint");
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("owner", "doc", "r1", 0, b"first").unwrap();
        store.put("owner", "doc", "r2", 1, b"second").unwrap();
        store.export_checkpoint(&checkpoint).unwrap();
        LocalItemStore::verify_checkpoint(&checkpoint).unwrap();
        drop(store);
        fs::write(
            checkpoint
                .join("blobs")
                .join(format!("{:x}", Sha256::digest(b"first"))),
            b"wrong",
        )
        .unwrap();
        assert_eq!(
            LocalItemStore::verify_checkpoint(&checkpoint),
            Err(StoreError::CorruptState)
        );
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(checkpoint).unwrap();
    }

    #[test]
    fn checkpoint_restore_publishes_a_reopened_store_only_after_verification() {
        let root = temp_store();
        let checkpoint = root.with_extension("restore-checkpoint");
        let destination = root.with_extension("restored");
        let mut store = open_item_store_retry(&root).unwrap();
        let first = store.put("owner", "doc", "r1", 0, b"first").unwrap();
        let second = store.put("owner", "doc", "r2", 1, b"second").unwrap();
        store.export_checkpoint(&checkpoint).unwrap();
        drop(store);

        LocalItemStore::restore_checkpoint(&checkpoint, &destination).unwrap();
        let restored = open_item_store_retry(&destination).unwrap();
        assert_eq!(
            restored.get("owner", "doc", Some(1)).unwrap().bytes,
            b"first"
        );
        assert_eq!(restored.get("owner", "doc", None).unwrap().bytes, b"second");
        assert_eq!(restored.lookup_receipt("owner", "r1"), Some(first));
        assert_eq!(restored.lookup_receipt("owner", "r2"), Some(second));
        drop(restored);
        assert!(matches!(
            LocalItemStore::restore_checkpoint(&checkpoint, &destination),
            Err(StoreError::Invalid(
                "restore destination must not already exist"
            ))
        ));

        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(checkpoint).unwrap();
        fs::remove_dir_all(destination).unwrap();
    }

    #[test]
    fn checkpoint_restore_does_not_publish_corrupt_input() {
        let root = temp_store();
        let checkpoint = root.with_extension("bad-restore-checkpoint");
        let destination = root.with_extension("bad-restored");
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("owner", "doc", "r1", 0, b"first").unwrap();
        store.export_checkpoint(&checkpoint).unwrap();
        drop(store);
        fs::write(
            checkpoint
                .join("blobs")
                .join(format!("{:x}", Sha256::digest(b"first"))),
            b"corrupt",
        )
        .unwrap();

        assert_eq!(
            LocalItemStore::restore_checkpoint(&checkpoint, &destination),
            Err(StoreError::CorruptState)
        );
        assert!(!destination.exists());

        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(checkpoint).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_restore_rejects_existing_symlink_and_symlink_parent() {
        use std::os::unix::fs::symlink;

        let root = temp_store();
        let checkpoint = root.with_extension("restore-link-checkpoint");
        let destination = root.with_extension("restore-link-destination");
        let outside = root.with_extension("restore-link-outside");
        let linked_parent = root.with_extension("restore-link-parent");
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("owner", "doc", "r1", 0, b"verified").unwrap();
        store.export_checkpoint(&checkpoint).unwrap();
        drop(store);

        fs::write(&outside, b"leave untouched").unwrap();
        symlink(&outside, &destination).unwrap();
        assert!(matches!(
            LocalItemStore::restore_checkpoint(&checkpoint, &destination),
            Err(StoreError::Invalid(
                "restore destination must not already exist"
            ))
        ));
        assert_eq!(fs::read(&outside).unwrap(), b"leave untouched");
        assert!(fs::symlink_metadata(&destination)
            .unwrap()
            .file_type()
            .is_symlink());

        symlink(&outside, &linked_parent).unwrap();
        let nested_destination = linked_parent.join("restored");
        assert!(matches!(
            LocalItemStore::restore_checkpoint(&checkpoint, &nested_destination),
            Err(StoreError::Invalid(
                "restore parent must be an owned private or sticky directory"
            ))
        ));
        assert!(!outside.with_file_name("restored").exists());
        assert_eq!(fs::read(&outside).unwrap(), b"leave untouched");

        fs::remove_file(linked_parent).unwrap();
        fs::remove_file(destination).unwrap();
        fs::remove_file(outside).unwrap();
        fs::remove_dir_all(checkpoint).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn commits_cas_receipts_and_pinned_reads_across_reopen() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        let first = store.put("app-a", "doc", "req-1", 0, b"alpha").unwrap();
        assert_eq!(first.revision, Some(1));
        assert_eq!(
            store.put("app-a", "doc", "req-1", 0, b"alpha").unwrap(),
            first
        );
        let second = store.put("app-a", "doc", "req-2", 1, b"beta").unwrap();
        assert_eq!(second.revision, Some(2));
        assert_eq!(store.get("app-a", "doc", Some(1)).unwrap().bytes, b"alpha");
        drop(store);
        let store = open_item_store_retry(&root).unwrap();
        assert_eq!(store.get("app-a", "doc", None).unwrap().bytes, b"beta");
        assert_eq!(store.lookup_receipt("app-a", "req-2"), Some(second));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shared_storage_vector_matches_local_provider_observables() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/storage-provider-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let item = vector["scope"]["item"].as_str().unwrap();
        let initial = &vector["initial"];
        let put = &vector["put"];
        let replay = &vector["replay"];
        let stale = &vector["stale_put"];
        let decode = |field: &serde_json::Value| {
            let hex = field.as_str().unwrap();
            let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
            assert!(remainder.is_empty());
            pairs
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };

        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        let empty = store.snapshot(owner, None, 1).unwrap();
        assert_eq!(empty.sequence, initial["head_revision"].as_u64().unwrap());
        assert!(empty.entries.is_empty());
        assert!(matches!(
            store.get(owner, item, None),
            Err(StoreError::NotFound)
        ));

        let payload = decode(&put["payload_hex"]);
        let committed = store
            .put(
                owner,
                item,
                put["request_id"].as_str().unwrap(),
                put["expected_revision"].as_u64().unwrap(),
                &payload,
            )
            .unwrap();
        assert_eq!(put["outcome"], "committed");
        assert_eq!(committed.outcome, ReceiptOutcome::Committed);
        assert_eq!(committed.revision, Some(put["revision"].as_u64().unwrap()));
        let value = store.get(owner, item, None).unwrap();
        assert_eq!(value.revision, put["revision"].as_u64().unwrap());
        assert_eq!(value.digest, put["sha256"].as_str().unwrap());
        assert_eq!(value.bytes, payload);
        assert_eq!(vector["process_reopen_before_replay"], true);
        drop(store);
        let mut store = open_item_store_retry(&root).unwrap();
        assert_eq!(store.get(owner, item, None).unwrap().bytes, payload);

        let replayed = store
            .put(
                owner,
                item,
                replay["request_id"].as_str().unwrap(),
                replay["expected_revision"].as_u64().unwrap(),
                &decode(&replay["payload_hex"]),
            )
            .unwrap();
        assert_eq!(replay["outcome"], "committed");
        assert_eq!(replayed, committed);
        assert_eq!(
            replayed.revision,
            Some(replay["revision"].as_u64().unwrap())
        );
        assert_eq!(
            store.get(owner, item, None).unwrap().digest,
            replay["sha256"].as_str().unwrap()
        );

        let conflict = store
            .put(
                owner,
                item,
                stale["request_id"].as_str().unwrap(),
                stale["expected_revision"].as_u64().unwrap(),
                &decode(&stale["payload_hex"]),
            )
            .unwrap_err();
        assert_eq!(stale["outcome"], "conflict");
        assert_eq!(
            conflict,
            StoreError::Conflict {
                current_revision: stale["current_revision"].as_u64().unwrap()
            }
        );
        assert_eq!(
            format!("{:x}", Sha256::digest(decode(&stale["payload_hex"]))),
            stale["sha256"].as_str().unwrap()
        );
        assert_eq!(
            store
                .lookup_receipt(owner, stale["request_id"].as_str().unwrap())
                .unwrap()
                .outcome,
            ReceiptOutcome::Conflict {
                current_revision: stale["current_revision"].as_u64().unwrap()
            }
        );
        let unchanged = store.get(owner, item, None).unwrap();
        assert_eq!(
            unchanged.revision,
            stale["current_revision"].as_u64().unwrap()
        );
        assert_eq!(unchanged.bytes, payload);
        assert_eq!(
            store.snapshot(owner, None, 1).unwrap().sequence,
            stale["current_revision"].as_u64().unwrap()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn receipt_capacity_matches_shared_vector_and_retries_after_reclaim() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/ozmafs-receipt-capacity-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        assert_eq!(
            vector["receipt_capacity"].as_u64(),
            Some(MAX_RECEIPTS as u64)
        );
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let item = vector["scope"]["item"].as_str().unwrap();
        let seed = &vector["seed_commit"];
        let replay = &vector["exact_replay"];
        let unseen = &vector["unseen_put"];
        let decode = |field: &serde_json::Value| {
            field
                .as_str()
                .unwrap()
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        let committed = store
            .put(
                owner,
                item,
                seed["request_id"].as_str().unwrap(),
                seed["expected_revision"].as_u64().unwrap(),
                &decode(&seed["payload_hex"]),
            )
            .unwrap();
        assert_eq!(committed.revision, Some(1));
        let filler = &vector["fixture_receipts"];
        for index in 0..filler["count"].as_u64().unwrap() {
            let request_id = format!("{}{index}", filler["request_id_prefix"].as_str().unwrap());
            store.state.receipts.push(ReceiptRecord {
                owner: owner.to_owned(),
                request_id: request_id.clone(),
                fingerprint: "0".repeat(64),
                payload_bytes: 0,
                receipt: PutReceipt {
                    request_id,
                    revision: None,
                    outcome: ReceiptOutcome::Conflict {
                        current_revision: 0,
                    },
                },
            });
        }
        let full = store.state.clone();
        store.persist_state(full.clone()).unwrap();
        assert_eq!(vector["denial_state_unchanged"], true);
        assert_eq!(full.receipts.len(), vector["full_state"]["receipt_count"]);
        assert_eq!(full.items.len(), vector["full_state"]["item_count"]);
        assert_eq!(
            full.items
                .iter()
                .map(|entry| entry.revisions.len())
                .sum::<usize>(),
            vector["full_state"]["revision_count"]
        );
        assert_eq!(
            full.stored_bytes,
            vector["full_state"]["stored_payload_bytes"]
        );
        assert_eq!(
            store
                .put(
                    owner,
                    item,
                    replay["request_id"].as_str().unwrap(),
                    replay["expected_revision"].as_u64().unwrap(),
                    &decode(&replay["payload_hex"]),
                )
                .unwrap(),
            committed
        );
        let unseen_item = unseen["item"].as_str().unwrap();
        let unseen_id = unseen["request_id"].as_str().unwrap();
        let unseen_bytes = decode(&unseen["payload_hex"]);
        assert_eq!(
            store.put(owner, unseen_item, unseen_id, 0, &unseen_bytes),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(
            serde_json::to_value(&store.state).unwrap(),
            serde_json::to_value(&full).unwrap()
        );
        drop(store);
        let mut reopened = open_item_store_retry(&root).unwrap();
        assert_eq!(
            serde_json::to_value(&reopened.state).unwrap(),
            serde_json::to_value(&full).unwrap()
        );
        assert_eq!(
            reopened.put(owner, unseen_item, unseen_id, 0, &unseen_bytes),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(
            serde_json::to_value(&reopened.state).unwrap(),
            serde_json::to_value(&full).unwrap()
        );
        let reclaim_id = vector["reclaim_fixture_request_id"].as_str().unwrap();
        let mut reclaimed = reopened.state.clone();
        reclaimed
            .receipts
            .retain(|receipt| receipt.request_id != reclaim_id);
        assert_eq!(
            reclaimed.receipts.len(),
            vector["reclaimed_state"]["receipt_count"]
        );
        assert_eq!(
            reclaimed.items.len(),
            vector["reclaimed_state"]["item_count"]
        );
        assert_eq!(
            reclaimed.stored_bytes,
            vector["reclaimed_state"]["stored_payload_bytes"]
        );
        reopened.persist_state(reclaimed).unwrap();
        let after_reclaim = reopened
            .put(owner, unseen_item, unseen_id, 0, &unseen_bytes)
            .unwrap();
        assert_eq!(
            after_reclaim.revision,
            Some(
                vector["unseen_put"]["post_reclaim_revision"]
                    .as_u64()
                    .unwrap()
            )
        );
        assert_eq!(
            reopened.get(owner, unseen_item, None).unwrap().bytes,
            unseen_bytes
        );
        assert_eq!(
            reopened.state.receipts.len(),
            vector["post_reclaim_state"]["receipt_count"]
        );
        assert_eq!(
            reopened.state.items.len(),
            vector["post_reclaim_state"]["item_count"]
        );
        assert_eq!(
            reopened
                .state
                .items
                .iter()
                .map(|entry| entry.revisions.len())
                .sum::<usize>(),
            vector["post_reclaim_state"]["revision_count"]
        );
        assert_eq!(
            reopened.state.stored_bytes,
            vector["post_reclaim_state"]["stored_payload_bytes"]
        );
        drop(reopened);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn logical_byte_capacity_matches_shared_vector_and_replays_quota_receipt_after_reopen() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/ozmafs-byte-capacity-v1.json"
        ))
        .unwrap();
        let owner = vector["scope"]["owner"].as_str().unwrap();
        let decode = |hex: &str| {
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.logical_payload_limit = vector["logical_byte_limit"].as_u64().unwrap();
        for commit in vector["commits"].as_array().unwrap() {
            let receipt = store
                .put_with_hook(
                    owner,
                    vector["scope"]["item"].as_str().unwrap(),
                    commit["request_id"].as_str().unwrap(),
                    commit["expected_revision"].as_u64().unwrap(),
                    &decode(commit["payload_hex"].as_str().unwrap()),
                    |_| Ok(()),
                )
                .unwrap();
            assert_eq!(receipt.revision, commit["revision"].as_u64());
        }
        let conflict = &vector["conflict_put"];
        assert_eq!(
            store.put_with_hook(
                owner,
                vector["scope"]["item"].as_str().unwrap(),
                conflict["request_id"].as_str().unwrap(),
                conflict["expected_revision"].as_u64().unwrap(),
                &decode(conflict["payload_hex"].as_str().unwrap()),
                |_| Ok(()),
            ),
            Err(StoreError::Conflict {
                current_revision: 2
            })
        );
        let after_conflict = &vector["after_conflict"];
        let prior_receipt_bytes = store
            .state
            .receipts
            .iter()
            .map(|r| r.payload_bytes)
            .sum::<u64>();
        assert_eq!(
            store.state.stored_bytes,
            after_conflict["revision_payload_bytes"].as_u64().unwrap()
        );
        assert_eq!(
            store.state.receipts.len() as u64,
            after_conflict["receipt_count"].as_u64().unwrap()
        );
        assert_eq!(
            prior_receipt_bytes,
            after_conflict["receipt_payload_bytes"].as_u64().unwrap()
        );
        assert_eq!(
            store.state.stored_bytes + prior_receipt_bytes,
            after_conflict["logical_charged_bytes"].as_u64().unwrap()
        );
        let overflow = &vector["overflow_put"];
        assert_eq!(
            store.put_with_hook(
                owner,
                overflow["item"].as_str().unwrap(),
                overflow["request_id"].as_str().unwrap(),
                overflow["expected_revision"].as_u64().unwrap(),
                &decode(overflow["payload_hex"].as_str().unwrap()),
                |_| Ok(()),
            ),
            Err(StoreError::QuotaExceeded)
        );
        let after = &vector["after_denial"];
        let receipt_bytes = store
            .state
            .receipts
            .iter()
            .map(|r| r.payload_bytes)
            .sum::<u64>();
        assert_eq!(
            store
                .state
                .items
                .iter()
                .map(|i| i.revisions.len())
                .sum::<usize>() as u64,
            after["revision_count"].as_u64().unwrap()
        );
        assert_eq!(
            store.state.stored_bytes,
            after["revision_payload_bytes"].as_u64().unwrap()
        );
        assert_eq!(
            store.state.receipts.len() as u64,
            after["receipt_count"].as_u64().unwrap()
        );
        assert_eq!(
            receipt_bytes,
            after["receipt_payload_bytes"].as_u64().unwrap()
        );
        assert_eq!(
            store.state.stored_bytes + receipt_bytes,
            after["logical_charged_bytes"].as_u64().unwrap()
        );
        drop(store);

        let mut reopened = open_item_store_retry(&root).unwrap();
        assert_eq!(
            reopened.put(
                owner,
                overflow["item"].as_str().unwrap(),
                overflow["request_id"].as_str().unwrap(),
                overflow["expected_revision"].as_u64().unwrap(),
                &decode(overflow["payload_hex"].as_str().unwrap()),
            ),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(
            reopened.state.stored_bytes,
            after["revision_payload_bytes"].as_u64().unwrap()
        );
        assert_eq!(
            reopened.state.receipts.len() as u64,
            after["receipt_count"].as_u64().unwrap()
        );
        let mut legacy_receipt = ReceiptRecord {
            owner: owner.to_owned(),
            request_id: "legacy-receipt".into(),
            fingerprint: "0".repeat(64),
            payload_bytes: 7,
            receipt: PutReceipt {
                request_id: "legacy-receipt".into(),
                revision: None,
                outcome: ReceiptOutcome::Conflict {
                    current_revision: 0,
                },
            },
        };
        let mut legacy_json = serde_json::to_value(&legacy_receipt).unwrap();
        legacy_json.as_object_mut().unwrap().remove("payload_bytes");
        legacy_receipt = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy_receipt.payload_bytes, 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn snapshot_pages_are_stable_and_owner_scoped() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("alice", "alpha", "a1", 0, b"a1").unwrap();
        store.put("bob", "secret", "b1", 0, b"hidden").unwrap();
        store.put("alice", "zeta", "a2", 0, b"z1").unwrap();
        let first = store.snapshot("alice", None, 1).unwrap();
        assert_eq!(first.sequence, 2);
        assert_eq!(first.entries[0].item, "alpha");
        let cursor = first.next.unwrap();
        store.put("alice", "zeta", "a3", 3, b"z2").unwrap();
        let second = store.snapshot("alice", Some(&cursor), 1).unwrap();
        assert_eq!(second.sequence, 2);
        assert_eq!(second.entries[0].item, "zeta");
        assert_eq!(second.entries[0].revision, 3);
        let owner_mismatch = SnapshotCursor {
            owner: "bob".into(),
            ..cursor
        };
        assert!(matches!(
            store.snapshot("alice", Some(&owner_mismatch), 1),
            Err(StoreError::Invalid(_))
        ));
        let invalid_anchor = SnapshotCursor {
            owner: "alice".into(),
            sequence: 2,
            after_item: "missing".into(),
        };
        assert!(matches!(
            store.snapshot("alice", Some(&invalid_anchor), 1),
            Err(StoreError::Invalid(_))
        ));
        assert_eq!(
            store.snapshot("alice", None, 0).unwrap_err(),
            StoreError::Invalid("view page limit is outside the supported range")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn committed_feed_resumes_with_compact_owner_sequences() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("alice", "doc", "a1", 0, b"one").unwrap();
        store.put("bob", "doc", "b1", 0, b"private").unwrap();
        store.put("alice", "doc", "a2", 1, b"two").unwrap();
        let page = store.committed_feed("alice", 0, 1).unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].sequence, 1);
        assert!(page.has_more);
        let next = store
            .committed_feed("alice", page.next_sequence, 1)
            .unwrap();
        assert_eq!(next.entries[0].sequence, 2);
        assert!(!next.has_more);
        assert_eq!(
            store.committed_feed("alice", 3, 1).unwrap_err(),
            StoreError::Invalid("feed cursor is ahead of the owner feed")
        );
        drop(store);
        let reopened = open_item_store_retry(&root).unwrap();
        assert_eq!(
            reopened.committed_feed("alice", 1, 1).unwrap().entries[0].revision,
            3
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn file_entry_change_capacity_matches_shared_vector_without_partial_state() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-change-capacity-v1.json"
        ))
        .unwrap();
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.file_entry_change_owner_limit =
            vector["per_owner_change_capacity"].as_u64().unwrap() as usize;
        store.file_entry_change_global_limit =
            vector["global_change_capacity"].as_u64().unwrap() as usize;
        let decode = |hex: &str| {
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        for item in vector["items"].as_array().unwrap() {
            let owner = item["owner"].as_str().unwrap();
            let key = item["item"].as_str().unwrap();
            store
                .put(
                    owner,
                    key,
                    &format!("seed-{owner}"),
                    0,
                    &decode(item["payload_hex"].as_str().unwrap()),
                )
                .unwrap();
        }
        for entry in vector["accepted_entries"].as_array().unwrap() {
            store
                .create_file_entry(
                    entry["owner"].as_str().unwrap(),
                    entry["path"].as_str().unwrap(),
                    entry["item"].as_str().unwrap(),
                    false,
                )
                .unwrap();
        }
        let snapshot = |store: &LocalItemStore| {
            (
                serde_json::to_vec(&store.state).unwrap(),
                store
                    .get("change-owner-a", "change-item-a", None)
                    .unwrap()
                    .bytes,
                store
                    .get("change-owner-b", "change-item-b", None)
                    .unwrap()
                    .bytes,
            )
        };
        let before_owner_denial = snapshot(&store);
        let denial = &vector["owner_capacity_denial"];
        assert_eq!(
            store.create_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                false
            ),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(snapshot(&store), before_owner_denial);
        let fill = &vector["global_fill_entry"];
        store
            .create_file_entry(
                fill["owner"].as_str().unwrap(),
                fill["path"].as_str().unwrap(),
                fill["item"].as_str().unwrap(),
                false,
            )
            .unwrap();
        let before_global_denial = snapshot(&store);
        let denial = &vector["global_capacity_denial"];
        assert_eq!(
            store.create_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                false
            ),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(snapshot(&store), before_global_denial);
        for owner in ["change-owner-a", "change-owner-b"] {
            let feed = store.file_entry_feed(owner, None, 8).unwrap();
            let paths: Vec<_> = feed
                .entries
                .iter()
                .map(|entry| entry.path.as_str())
                .collect();
            let sequences: Vec<_> = feed.entries.iter().map(|entry| entry.sequence).collect();
            assert_eq!(
                paths,
                vector["final_state"][if owner == "change-owner-a" {
                    "owner_a_paths"
                } else {
                    "owner_b_paths"
                }]
                .as_array()
                .unwrap()
                .iter()
                .map(|path| path.as_str().unwrap())
                .collect::<Vec<_>>()
            );
            assert_eq!(
                sequences,
                vector["final_state"][if owner == "change-owner-a" {
                    "owner_a_sequences"
                } else {
                    "owner_b_sequences"
                }]
                .as_array()
                .unwrap()
                .iter()
                .map(|sequence| sequence.as_u64().unwrap())
                .collect::<Vec<_>>()
            );
        }
        drop(store);
        let reopened = open_item_store_retry(&root).unwrap();
        assert_eq!(snapshot(&reopened), before_global_denial);
        assert_eq!(
            reopened.state.file_entries.len(),
            vector["final_state"]["entry_count"].as_u64().unwrap() as usize
        );
        assert_eq!(
            reopened.state.file_entry_changes.len(),
            vector["final_state"]["change_count"].as_u64().unwrap() as usize
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn file_entry_capacity_matches_shared_vector_without_partial_state() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/file-entry-capacity-v1.json"
        ))
        .unwrap();
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.file_entry_owner_limit =
            vector["per_owner_entry_capacity"].as_u64().unwrap() as usize;
        store.file_entry_global_limit = vector["global_entry_capacity"].as_u64().unwrap() as usize;
        store.file_entry_change_owner_limit =
            vector["per_owner_change_capacity"].as_u64().unwrap() as usize;
        store.file_entry_change_global_limit =
            vector["global_change_capacity"].as_u64().unwrap() as usize;
        let decode = |hex: &str| {
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        for item in vector["items"].as_array().unwrap() {
            let owner = item["owner"].as_str().unwrap();
            let key = item["item"].as_str().unwrap();
            store
                .put(
                    owner,
                    key,
                    &format!("seed-{owner}"),
                    0,
                    &decode(item["payload_hex"].as_str().unwrap()),
                )
                .unwrap();
        }
        for entry in vector["accepted_entries"].as_array().unwrap() {
            store
                .create_file_entry(
                    entry["owner"].as_str().unwrap(),
                    entry["path"].as_str().unwrap(),
                    entry["item"].as_str().unwrap(),
                    false,
                )
                .unwrap();
        }
        let snapshot = |store: &LocalItemStore| {
            (
                serde_json::to_vec(&store.state).unwrap(),
                store
                    .get("entry-owner-a", "entry-item-a", None)
                    .unwrap()
                    .bytes,
                store
                    .get("entry-owner-b", "entry-item-b", None)
                    .unwrap()
                    .bytes,
            )
        };
        let before_owner_denial = snapshot(&store);
        let denial = &vector["owner_capacity_denial"];
        assert_eq!(
            store.create_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                false
            ),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(snapshot(&store), before_owner_denial);
        let fill = &vector["global_fill_entry"];
        store
            .create_file_entry(
                fill["owner"].as_str().unwrap(),
                fill["path"].as_str().unwrap(),
                fill["item"].as_str().unwrap(),
                false,
            )
            .unwrap();
        let before_global_denial = snapshot(&store);
        let denial = &vector["global_capacity_denial"];
        assert_eq!(
            store.create_file_entry(
                denial["owner"].as_str().unwrap(),
                denial["path"].as_str().unwrap(),
                denial["item"].as_str().unwrap(),
                false
            ),
            Err(StoreError::QuotaExceeded)
        );
        assert_eq!(snapshot(&store), before_global_denial);
        for owner in ["entry-owner-a", "entry-owner-b"] {
            let feed = store.file_entry_feed(owner, None, 8).unwrap();
            let paths: Vec<_> = feed
                .entries
                .iter()
                .map(|entry| entry.path.as_str())
                .collect();
            let sequences: Vec<_> = feed.entries.iter().map(|entry| entry.sequence).collect();
            assert_eq!(
                paths,
                vector["final_state"][if owner == "entry-owner-a" {
                    "owner_a_paths"
                } else {
                    "owner_b_paths"
                }]
                .as_array()
                .unwrap()
                .iter()
                .map(|path| path.as_str().unwrap())
                .collect::<Vec<_>>()
            );
            assert_eq!(
                sequences,
                vector["final_state"][if owner == "entry-owner-a" {
                    "owner_a_sequences"
                } else {
                    "owner_b_sequences"
                }]
                .as_array()
                .unwrap()
                .iter()
                .map(|sequence| sequence.as_u64().unwrap())
                .collect::<Vec<_>>()
            );
        }
        drop(store);
        let reopened = open_item_store_retry(&root).unwrap();
        assert_eq!(snapshot(&reopened), before_global_denial);
        assert_eq!(
            reopened.state.file_entries.len(),
            vector["final_state"]["entry_count"].as_u64().unwrap() as usize
        );
        assert_eq!(
            reopened.state.file_entry_changes.len(),
            vector["final_state"]["change_count"].as_u64().unwrap() as usize
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn file_entry_request_receipts_replay_exact_response_and_conflict_on_reuse() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("owner", "item", "put-1", 0, b"one").unwrap();
        let created = store
            .create_file_entry_with_request("owner", "entry-create-1", "/a", "item", false)
            .unwrap();
        store
            .move_file_entry_with_request("owner", "entry-move-1", "/a", "/b", false)
            .unwrap();
        store.put("owner", "item", "put-2", 1, b"two").unwrap();
        assert_eq!(
            store.create_file_entry_with_request("owner", "entry-create-1", "/a", "item", false),
            Ok(created.clone())
        );
        assert_eq!(
            store.create_file_entry_with_request(
                "owner",
                "entry-create-1",
                "/other",
                "item",
                false
            ),
            Err(StoreError::RequestIdConflict)
        );
        drop(store);
        let mut reopened = open_item_store_retry(&root).unwrap();
        assert_eq!(
            reopened.create_file_entry_with_request("owner", "entry-create-1", "/a", "item", false),
            Ok(created)
        );
        let moved = reopened
            .move_file_entry_with_request("owner", "entry-move-1", "/a", "/b", false)
            .unwrap();
        assert_eq!(moved.path, "/b");
        assert_eq!(moved.item_revision, 1);
        assert_eq!(
            reopened.move_file_entry_with_request("owner", "entry-move-1", "/a", "/c", false),
            Err(StoreError::RequestIdConflict)
        );
        assert_eq!(
            reopened
                .file_entry_feed("owner", None, 8)
                .unwrap()
                .entries
                .len(),
            2
        );
        drop(reopened);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn local_file_entry_graph_persists_moves_replacements_and_old_catalogs() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("alice", "note", "note-v1", 0, b"alpha").unwrap();
        store
            .put("alice", "other", "other-v1", 0, b"bravo")
            .unwrap();
        store.put("bob", "note", "bob-v1", 0, b"private").unwrap();

        let original = store
            .create_file_entry("alice", "/docs/note.txt", "note", false)
            .unwrap();
        let bob = store
            .create_file_entry("bob", "/docs/note.txt", "note", false)
            .unwrap();
        assert_eq!(
            store.lookup_file_entry("alice", "/docs/note.txt").unwrap(),
            original
        );
        assert_eq!(
            store.lookup_file_entry("bob", "/docs/note.txt").unwrap(),
            bob
        );
        assert!(matches!(
            store.lookup_file_entry("bob", "/docs/missing.txt"),
            Err(StoreError::EntryNotFound)
        ));
        assert!(matches!(
            store.lookup_file_entry("alice", "/docs/../private"),
            Err(StoreError::Invalid(_))
        ));

        let moved = store
            .move_file_entry("alice", "/docs/note.txt", "/archive/note.txt", false)
            .unwrap();
        assert_eq!(moved.entry_id, original.entry_id);
        let displaced = store
            .create_file_entry("alice", "/archive/target.txt", "other", false)
            .unwrap();
        assert!(matches!(
            store.move_file_entry("alice", "/archive/note.txt", "/archive/target.txt", false),
            Err(StoreError::EntryPathExists)
        ));
        let replaced = store
            .move_file_entry("alice", "/archive/note.txt", "/archive/target.txt", true)
            .unwrap();
        assert_eq!(replaced.entry_id, original.entry_id);
        assert!(matches!(
            store.lookup_file_entry("alice", "/archive/note.txt"),
            Err(StoreError::EntryNotFound)
        ));
        store
            .put(
                "alice",
                "note",
                "note-v2",
                original.item_revision,
                b"updated bytes",
            )
            .unwrap();
        assert_eq!(
            store
                .lookup_file_entry("alice", "/archive/target.txt")
                .unwrap()
                .item_revision,
            4
        );

        let first = store.file_entry_feed("alice", None, 1).unwrap();
        assert_eq!(first.entries.len(), 1);
        assert_eq!(first.entries[0].item_revision, original.item_revision);
        let stale = first.next.unwrap();
        store
            .create_file_entry("alice", "/archive/another.txt", "note", false)
            .unwrap();
        assert!(matches!(
            store.file_entry_feed("alice", Some(&stale), 1),
            Err(StoreError::InvalidPosition)
        ));
        let changes = store.file_entry_feed("alice", None, 8).unwrap();
        assert_eq!(changes.entries.len(), 5);
        assert_eq!(
            changes.entries[3].replaced_entry_id,
            Some(displaced.entry_id)
        );
        assert_eq!(store.file_entry_feed("bob", None, 8).unwrap().watermark, 1);
        drop(store);

        let persisted = open_item_store_retry(&root).unwrap();
        assert_eq!(
            persisted
                .lookup_file_entry("alice", "/archive/target.txt")
                .unwrap()
                .entry_id,
            original.entry_id
        );
        assert_eq!(
            persisted
                .file_entry_feed("alice", None, 8)
                .unwrap()
                .watermark,
            5
        );
        drop(persisted);

        // Simulate a catalog written before entry metadata was introduced.
        // The missing serde-defaulted fields load as empty and survive a new
        // entry mutation in the existing atomically-published catalog.
        let catalog = root.join("catalog-v1.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&catalog).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("file_entries");
        value.as_object_mut().unwrap().remove("file_entry_changes");
        fs::write(&catalog, serde_json::to_vec(&value).unwrap()).unwrap();
        let mut reopened = open_item_store_retry(&root).unwrap();
        assert_eq!(
            reopened.get("alice", "note", None).unwrap().bytes,
            b"updated bytes"
        );
        assert!(reopened
            .file_entry_feed("alice", None, 8)
            .unwrap()
            .entries
            .is_empty());
        let new = reopened
            .create_file_entry("alice", "/legacy/new.txt", "note", false)
            .unwrap();
        drop(reopened);
        let reopened = open_item_store_retry(&root).unwrap();
        assert_eq!(
            reopened
                .lookup_file_entry("alice", "/legacy/new.txt")
                .unwrap(),
            new
        );
        let feed = reopened.file_entry_feed("alice", None, 8).unwrap();
        assert_eq!(feed.watermark, 1);
        assert_eq!(feed.entries[0].entry_id, new.entry_id);
        assert_eq!(feed.entries[0].item_revision, 4);
        assert_eq!(
            reopened
                .committed_feed("alice", 0, 8)
                .unwrap()
                .entries
                .last()
                .unwrap()
                .revision,
            4
        );
        let catalog: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("catalog-v1.json")).unwrap()).unwrap();
        let serialized_entries = serde_json::to_vec(&catalog["file_entries"]).unwrap();
        assert!(!String::from_utf8_lossy(&serialized_entries).contains("updated bytes"));
        drop(reopened);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_revision_is_a_stable_terminal_receipt() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("app-a", "doc", "req-1", 0, b"alpha").unwrap();
        assert_eq!(
            store.put("app-a", "doc", "req-stale", 0, b"other"),
            Err(StoreError::Conflict {
                current_revision: 1
            })
        );
        assert_eq!(
            store.put("app-a", "doc", "req-stale", 0, b"other"),
            Err(StoreError::Conflict {
                current_revision: 1
            })
        );
        assert_eq!(
            store.put("app-a", "doc", "req-stale", 1, b"other"),
            Err(StoreError::RequestIdConflict)
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn owner_scoping_and_digest_verification_are_enforced() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("app-a", "doc", "req-1", 0, b"alpha").unwrap();
        assert_eq!(store.get("app-b", "doc", None), Err(StoreError::NotFound));
        let item = store.get("app-a", "doc", None).unwrap();
        fs::write(root.join("blobs").join(item.digest), b"tampered").unwrap();
        assert_eq!(
            store.get("app-a", "doc", None),
            Err(StoreError::CorruptState)
        );
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn store_and_lease_manager_reject_symlink_roots_without_chmodding_targets() {
        use std::os::unix::fs::symlink;

        let parent = temp_store();
        fs::create_dir(&parent).unwrap();
        let target = parent.join("target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let link = parent.join("link");
        symlink(&target, &link).unwrap();

        assert_eq!(
            open_item_store_retry(&link).err(),
            Some(StoreError::Invalid(
                "store root must be a real owned private directory"
            ))
        );
        assert_eq!(
            open_lease_manager_retry(&link, 2).err(),
            Some(StoreError::Invalid(
                "lease root must be a real owned private directory"
            ))
        );
        assert_eq!(
            fs::metadata(&target).unwrap().mode() & 0o777,
            0o755,
            "rejecting the symlink must not change its target permissions"
        );
        fs::remove_file(link).unwrap();
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn reopen_reclaims_blobs_left_before_catalog_commit() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        let committed = store.put("app-a", "doc", "req-1", 0, b"kept").unwrap();
        drop(store);

        // Model a crash after blob publication but before the catalog commit.
        let orphan = root
            .join("blobs")
            .join(format!("{:x}", Sha256::digest(b"orphan")));
        fs::write(&orphan, b"orphan").unwrap();
        fs::set_permissions(&orphan, fs::Permissions::from_mode(0o600)).unwrap();
        let temporary = root.join("blobs/.blob-interrupted");
        fs::write(&temporary, b"partial").unwrap();
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600)).unwrap();

        let reopened = open_item_store_retry(&root).unwrap();
        assert!(!orphan.exists());
        assert!(!temporary.exists());
        assert_eq!(
            reopened
                .get("app-a", "doc", committed.revision)
                .unwrap()
                .bytes,
            b"kept"
        );
        drop(reopened);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn put_publication_cut_matrix_recovers_receipt_or_allows_exact_retry() {
        let stages = [
            PublishStage::BlobTempWritten,
            PublishStage::BlobTempSynced,
            PublishStage::BlobRenamed,
            PublishStage::BlobDirectorySynced,
            PublishStage::CatalogTempWritten,
            PublishStage::CatalogTempSynced,
            PublishStage::CatalogRenamed,
            PublishStage::CatalogDirectorySynced,
        ];
        for cut in stages {
            let root = temp_store();
            let mut store = open_item_store_retry(&root).unwrap();
            let result = store.put_with_hook("alice", "doc", "write-1", 0, b"payload", |stage| {
                if stage == cut {
                    Err(StoreError::Io("injected process cut".into()))
                } else {
                    Ok(())
                }
            });
            assert_eq!(
                result,
                Err(StoreError::Io("injected process cut".into())),
                "cut at {cut:?}"
            );
            drop(store);

            let committed = matches!(
                cut,
                PublishStage::CatalogRenamed | PublishStage::CatalogDirectorySynced
            );
            let mut reopened = open_item_store_retry(&root).unwrap();
            assert_eq!(
                reopened
                    .get("alice", "doc", None)
                    .ok()
                    .map(|value| value.bytes),
                committed.then(|| b"payload".to_vec()),
                "visible state after {cut:?}"
            );
            assert_eq!(
                reopened.lookup_receipt("alice", "write-1").is_some(),
                committed,
                "receipt visibility after {cut:?}"
            );
            assert!(fs::read_dir(&root).unwrap().all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".catalog-")));
            assert!(fs::read_dir(root.join("blobs")).unwrap().all(|entry| {
                let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                committed && name == format!("{:x}", Sha256::digest(b"payload"))
            }));

            if !committed {
                let retry = reopened
                    .put("alice", "doc", "write-1", 0, b"payload")
                    .unwrap();
                assert_eq!(retry.revision, Some(1), "retry after {cut:?}");
                assert_eq!(reopened.lookup_receipt("alice", "write-1"), Some(retry));
            } else {
                let replay = reopened
                    .put("alice", "doc", "write-1", 0, b"payload")
                    .unwrap();
                assert_eq!(replay.revision, Some(1), "replay after {cut:?}");
            }
            drop(reopened);
            fs::remove_dir_all(root).unwrap();
        }
    }

    const FILE_ENTRY_CRASH_ROOT: &str = "OZMAFS_FILE_ENTRY_CRASH_ROOT";
    const FILE_ENTRY_CRASH_OPERATION: &str = "OZMAFS_FILE_ENTRY_CRASH_OPERATION";
    const FILE_ENTRY_CRASH_STAGE: &str = "OZMAFS_FILE_ENTRY_CRASH_STAGE";
    const FILE_ENTRY_CRASH_EXIT: i32 = 73;

    fn seed_file_entry_crash_case(root: &Path, operation: &str) -> LocalItemStore {
        let mut store = open_item_store_retry(root).unwrap();
        store
            .put("alice", "primary", "content-primary", 0, b"primary")
            .unwrap();
        store
            .put("alice", "secondary", "content-secondary", 0, b"secondary")
            .unwrap();
        store
            .put("alice", "tertiary", "content-tertiary", 0, b"tertiary")
            .unwrap();
        store
            .put("bob", "foreign", "content-foreign", 0, b"foreign")
            .unwrap();
        match operation {
            "create" | "create_request" => {
                store
                    .create_file_entry("alice", "/docs/original", "primary", false)
                    .unwrap();
                store
                    .create_file_entry("bob", "/docs/foreign", "foreign", false)
                    .unwrap();
            }
            "replace" => {
                store
                    .create_file_entry("alice", "/docs/target", "primary", false)
                    .unwrap();
                store
                    .create_file_entry("bob", "/docs/foreign", "foreign", false)
                    .unwrap();
            }
            "move" | "move_request" => {
                store
                    .create_file_entry("alice", "/docs/source", "primary", false)
                    .unwrap();
                store
                    .create_file_entry("bob", "/docs/foreign", "foreign", false)
                    .unwrap();
            }
            "move_replace" => {
                store
                    .create_file_entry("alice", "/docs/source", "primary", false)
                    .unwrap();
                store
                    .create_file_entry("alice", "/docs/destination", "secondary", false)
                    .unwrap();
                store
                    .create_file_entry("bob", "/docs/foreign", "foreign", false)
                    .unwrap();
            }
            _ => panic!("unknown file-entry crash operation {operation}"),
        }
        store
    }

    fn apply_file_entry_crash_operation(store: &mut LocalItemStore, operation: &str) {
        match operation {
            "create" => {
                store
                    .create_file_entry("alice", "/docs/new", "secondary", false)
                    .unwrap();
            }
            "replace" => {
                store
                    .create_file_entry("alice", "/docs/target", "tertiary", true)
                    .unwrap();
            }
            "move" => {
                store
                    .move_file_entry("alice", "/docs/source", "/archive/source", false)
                    .unwrap();
            }
            "move_replace" => {
                store
                    .move_file_entry("alice", "/docs/source", "/docs/destination", true)
                    .unwrap();
            }
            "create_request" => {
                store
                    .create_file_entry_with_request(
                        "alice",
                        "crash-request-1",
                        "/docs/new",
                        "secondary",
                        false,
                    )
                    .unwrap();
            }
            "move_request" => {
                store
                    .move_file_entry_with_request(
                        "alice",
                        "crash-request-1",
                        "/docs/source",
                        "/archive/source",
                        false,
                    )
                    .unwrap();
            }
            _ => panic!("unknown file-entry crash operation {operation}"),
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct FileEntryCrashObservables {
        alice_items: SnapshotPage,
        bob_items: SnapshotPage,
        values: Vec<ItemValue>,
        receipts: Vec<Option<PutReceipt>>,
        alice_entries: FileEntrySnapshotPage,
        alice_changes: FileEntryFeedPage,
        bob_entries: FileEntrySnapshotPage,
        bob_changes: FileEntryFeedPage,
    }

    fn file_entry_crash_observables(store: &LocalItemStore) -> FileEntryCrashObservables {
        FileEntryCrashObservables {
            alice_items: store.snapshot("alice", None, 128).unwrap(),
            bob_items: store.snapshot("bob", None, 128).unwrap(),
            values: ["primary", "secondary", "tertiary", "foreign"]
                .into_iter()
                .map(|item| {
                    let owner = if item == "foreign" { "bob" } else { "alice" };
                    store.get(owner, item, None).unwrap()
                })
                .collect(),
            receipts: [
                ("alice", "content-primary"),
                ("alice", "content-secondary"),
                ("alice", "content-tertiary"),
                ("bob", "content-foreign"),
            ]
            .into_iter()
            .map(|(owner, request)| store.lookup_receipt(owner, request))
            .collect(),
            alice_entries: store.file_entry_snapshot("alice", None, 128).unwrap(),
            alice_changes: store.file_entry_feed("alice", None, 128).unwrap(),
            bob_entries: store.file_entry_snapshot("bob", None, 128).unwrap(),
            bob_changes: store.file_entry_feed("bob", None, 128).unwrap(),
        }
    }

    #[test]
    fn file_entry_crash_child_probe() {
        let Some(root) = std::env::var_os(FILE_ENTRY_CRASH_ROOT) else {
            return;
        };
        let operation = std::env::var(FILE_ENTRY_CRASH_OPERATION).unwrap();
        let mut store = LocalItemStore::open(root).unwrap();
        apply_file_entry_crash_operation(&mut store, &operation);
        unsafe { libc::_exit(74) }
    }

    #[test]
    fn file_entry_public_mutations_recover_across_process_termination_cuts() {
        let stages = [
            PublishStage::CatalogTempWritten,
            PublishStage::CatalogTempSynced,
            PublishStage::CatalogRenamed,
            PublishStage::CatalogDirectorySynced,
        ];
        let operations = [
            "create",
            "replace",
            "move",
            "move_replace",
            "create_request",
            "move_request",
        ];
        for operation in operations {
            let baseline_root = temp_store();
            let baseline_store = seed_file_entry_crash_case(&baseline_root, operation);
            let baseline = file_entry_crash_observables(&baseline_store);
            drop(baseline_store);

            let expected_root = temp_store();
            let mut expected_store = seed_file_entry_crash_case(&expected_root, operation);
            apply_file_entry_crash_operation(&mut expected_store, operation);
            let expected = file_entry_crash_observables(&expected_store);
            drop(expected_store);

            for cut in stages {
                let root = temp_store();
                drop(seed_file_entry_crash_case(&root, operation));
                let stage_name = format!("{cut:?}");
                let child = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("--exact")
                    .arg("ozmafs::tests::file_entry_crash_child_probe")
                    .env(FILE_ENTRY_CRASH_ROOT, &root)
                    .env(FILE_ENTRY_CRASH_OPERATION, operation)
                    .env(FILE_ENTRY_CRASH_STAGE, &stage_name)
                    .status()
                    .unwrap();
                assert_eq!(
                    child.code(),
                    Some(FILE_ENTRY_CRASH_EXIT),
                    "{operation} cut at {cut:?}"
                );

                let mut reopened = open_item_store_retry(&root).unwrap();
                let committed = matches!(
                    cut,
                    PublishStage::CatalogRenamed | PublishStage::CatalogDirectorySynced
                );
                assert_eq!(
                    file_entry_crash_observables(&reopened),
                    if committed {
                        expected.clone()
                    } else {
                        baseline.clone()
                    },
                    "reopened entries/feed after {operation} cut at {cut:?}"
                );
                assert!(
                    fs::read_dir(&root).unwrap().all(|entry| {
                        !entry
                            .unwrap()
                            .file_name()
                            .to_string_lossy()
                            .starts_with(".catalog-")
                    }),
                    "catalog temporary leaked after {operation} cut at {cut:?}"
                );
                if operation.ends_with("_request") {
                    let first = if operation == "create_request" {
                        reopened
                            .create_file_entry_with_request(
                                "alice",
                                "crash-request-1",
                                "/docs/new",
                                "secondary",
                                false,
                            )
                            .unwrap()
                    } else {
                        reopened
                            .move_file_entry_with_request(
                                "alice",
                                "crash-request-1",
                                "/docs/source",
                                "/archive/source",
                                false,
                            )
                            .unwrap()
                    };
                    let before_replay = file_entry_crash_observables(&reopened);
                    let replay = if operation == "create_request" {
                        reopened
                            .create_file_entry_with_request(
                                "alice",
                                "crash-request-1",
                                "/docs/new",
                                "secondary",
                                false,
                            )
                            .unwrap()
                    } else {
                        reopened
                            .move_file_entry_with_request(
                                "alice",
                                "crash-request-1",
                                "/docs/source",
                                "/archive/source",
                                false,
                            )
                            .unwrap()
                    };
                    assert_eq!(
                        first, replay,
                        "exact retry after {operation} cut at {cut:?}"
                    );
                    assert_eq!(file_entry_crash_observables(&reopened), before_replay);
                }
                drop(reopened);
                fs::remove_dir_all(root).unwrap();
            }
            fs::remove_dir_all(baseline_root).unwrap();
            fs::remove_dir_all(expected_root).unwrap();
        }
    }

    #[test]
    fn pinned_and_following_opens_capture_committed_changes_without_a_second_watch() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("app-a", "doc", "req-1", 0, b"A").unwrap();
        let mut session = LocalOpenSession::with_incarnation("boot-a".into(), 8);
        let (pinned, initial) = session
            .open(&store, "app-a", "doc", OpenMode::Pinned)
            .unwrap();
        let (following, _) = session
            .open(&store, "app-a", "doc", OpenMode::Following)
            .unwrap();
        assert_eq!(initial.bytes, b"A");

        // A commit after open is delivered by observing the existing handle.
        store.put("app-a", "doc", "req-2", 1, b"B").unwrap();
        let changes = session.observe(&store, &following, 8).unwrap();
        assert_eq!(changes.changes.len(), 1);
        assert_eq!(changes.changes[0].revision, 2);
        assert_eq!(session.read(&store, &following).unwrap().bytes, b"B");
        assert_eq!(session.read(&store, &pinned).unwrap().bytes, b"A");

        session.close(&following).unwrap();
        assert_eq!(
            session.read(&store, &following),
            Err(StoreError::HandleClosed)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn open_race_starts_at_committed_head_and_old_incarnation_is_closed() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("app-a", "doc", "req-1", 0, b"A").unwrap();

        // If save wins the single-writer ordering before open, the initial
        // handle observes B and its cursor starts after B, with no missed gap.
        store.put("app-a", "doc", "req-2", 1, b"B").unwrap();
        let mut first = LocalOpenSession::with_incarnation("boot-a".into(), 4);
        let (token, value) = first
            .open(&store, "app-a", "doc", OpenMode::Following)
            .unwrap();
        assert_eq!(value.bytes, b"B");
        assert_eq!(token.initial_revision, 2);
        assert!(first.observe(&store, &token, 4).unwrap().changes.is_empty());

        let after_restart = LocalOpenSession::with_incarnation("boot-b".into(), 4);
        assert_eq!(
            after_restart.read(&store, &token),
            Err(StoreError::IncarnationMismatch)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn open_observation_is_bounded_and_paginates_changes() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("app-a", "doc", "req-1", 0, b"A").unwrap();
        let mut session = LocalOpenSession::with_incarnation("boot-a".into(), 4);
        let (token, _) = session
            .open(&store, "app-a", "doc", OpenMode::Following)
            .unwrap();
        store.put("app-a", "doc", "req-2", 1, b"B").unwrap();
        store.put("app-a", "doc", "req-3", 2, b"C").unwrap();
        let first = session.observe(&store, &token, 1).unwrap();
        assert_eq!(first.changes.len(), 1);
        assert!(first.has_more);
        assert_eq!(first.position, 2);
        let second = session.observe(&store, &token, 1).unwrap();
        assert_eq!(second.changes.len(), 1);
        assert!(!second.has_more);
        assert_eq!(second.changes[0].revision, 3);
        assert_eq!(session.read(&store, &token).unwrap().bytes, b"C");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn open_lease_scopes_owner_and_caller_and_supports_following_observe() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("app-a", "doc", "req-1", 0, b"A").unwrap();
        let mut leases = LocalOpenLeaseManager::with_incarnation("boot-a".into(), 4).unwrap();
        let (token, initial) = leases
            .acquire(
                &store,
                lease_request("session-a", "app-a", "doc", OpenMode::Following, 10, 20),
            )
            .unwrap();
        let (pinned, _) = leases
            .acquire(
                &store,
                lease_request("session-a", "app-a", "doc", OpenMode::Pinned, 10, 20),
            )
            .unwrap();
        assert_eq!(initial.bytes, b"A");
        assert_eq!(
            leases.read(&store, &token, "session-b", "app-a", 11),
            Err(StoreError::LeaseDenied)
        );
        assert_eq!(
            leases.read(&store, &token, "session-a", "app-b", 11),
            Err(StoreError::LeaseDenied)
        );
        store.put("app-a", "doc", "req-2", 1, b"B").unwrap();
        let batch = leases
            .observe(&store, &token, "session-a", "app-a", 12, 8)
            .unwrap();
        assert_eq!(batch.changes[0].revision, 2);
        assert_eq!(
            leases
                .read(&store, &token, "session-a", "app-a", 13)
                .unwrap()
                .bytes,
            b"B"
        );
        assert_eq!(
            leases
                .read(&store, &pinned, "session-a", "app-a", 13)
                .unwrap()
                .bytes,
            b"A"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn open_lease_renewal_extends_from_now_and_expiry_closes_handle() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("app-a", "doc", "req-1", 0, b"A").unwrap();
        let mut leases = LocalOpenLeaseManager::with_incarnation("boot-a".into(), 2).unwrap();
        let (token, _) = leases
            .acquire(
                &store,
                lease_request("session-a", "app-a", "doc", OpenMode::Pinned, 10, 20),
            )
            .unwrap();
        assert_eq!(leases.renew(&token, "session-a", "app-a", 25, 30), Ok(55));
        assert_eq!(leases.reap_expired(54), Ok(0));
        assert_eq!(leases.reap_expired(55), Ok(1));
        assert_eq!(
            leases.read(&store, &token, "session-a", "app-a", 55),
            Err(StoreError::LeaseExpired)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn open_lease_release_and_host_revoke_close_handles() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("app-a", "doc", "req-1", 0, b"A").unwrap();
        let mut leases = LocalOpenLeaseManager::with_incarnation("boot-a".into(), 2).unwrap();
        let (released, _) = leases
            .acquire(
                &store,
                lease_request("session-a", "app-a", "doc", OpenMode::Pinned, 10, 20),
            )
            .unwrap();
        leases.release(&released, "session-a", "app-a", 11).unwrap();
        assert_eq!(
            leases.read(&store, &released, "session-a", "app-a", 12),
            Err(StoreError::HandleClosed)
        );
        let (revoked, _) = leases
            .acquire(
                &store,
                lease_request("session-a", "app-a", "doc", OpenMode::Pinned, 12, 20),
            )
            .unwrap();
        leases.revoke(&revoked, 13).unwrap();
        assert_eq!(
            leases.read(&store, &revoked, "session-a", "app-a", 14),
            Err(StoreError::HandleClosed)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn open_lease_caller_revocation_closes_all_scoped_handles_only() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("app-a", "doc", "req-a", 0, b"A").unwrap();
        store.put("app-b", "doc", "req-b", 0, b"B").unwrap();
        let mut leases = LocalOpenLeaseManager::with_incarnation("boot-a".into(), 4).unwrap();
        let (first, _) = leases
            .acquire(
                &store,
                lease_request("session-a", "app-a", "doc", OpenMode::Pinned, 10, 20),
            )
            .unwrap();
        let (second, _) = leases
            .acquire(
                &store,
                lease_request("session-a", "app-b", "doc", OpenMode::Pinned, 10, 20),
            )
            .unwrap();
        let (other_session, _) = leases
            .acquire(
                &store,
                lease_request("session-b", "app-a", "doc", OpenMode::Pinned, 10, 20),
            )
            .unwrap();

        assert_eq!(leases.revoke_caller("session-a", 11), Ok(2));
        assert_eq!(
            leases.read(&store, &first, "session-a", "app-a", 12),
            Err(StoreError::HandleClosed)
        );
        assert_eq!(
            leases.read(&store, &second, "session-a", "app-b", 12),
            Err(StoreError::HandleClosed)
        );
        assert_eq!(
            leases
                .read(&store, &other_session, "session-b", "app-a", 12)
                .unwrap()
                .bytes,
            b"A"
        );
        assert_eq!(leases.revoke_caller("session-a", 13), Ok(0));
        assert_eq!(
            leases.revoke_caller("session-b", 12),
            Err(StoreError::ClockRegression)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn durable_leases_revoke_with_session_and_stale_handles_fail_after_restart() {
        let root = temp_store();
        let item_root = root.join("items");
        let lease_root = root.join("leases");
        let mut store = open_item_store_retry(&item_root).unwrap();
        store.put("app-a", "doc", "write-1", 0, b"hello").unwrap();
        let mut leases = open_lease_manager_retry(&lease_root, 4).unwrap();
        let app_context = crate::app_session::AppSessionContext {
            app_instance: "app-instance-1".into(),
            session: "user-session-1".into(),
            owner: "app-a".into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: None,
        };
        let peer = crate::broker::PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        let sessions = crate::app_session::SessionAuthority::new(
            crate::app_session::SessionRegistry::default(),
        );
        sessions
            .bind_verified(
                peer,
                app_context.clone(),
                vec![crate::broker::Operation::OzmaFsGet],
            )
            .unwrap();
        let (revoked_token, _) = leases
            .acquire(
                &store,
                lease_request(
                    &app_context.app_instance,
                    "app-a",
                    "doc",
                    OpenMode::Pinned,
                    10,
                    100,
                ),
            )
            .unwrap();
        let (restart_token, _) = leases
            .acquire(
                &store,
                lease_request("app-instance-2", "app-a", "doc", OpenMode::Pinned, 10, 100),
            )
            .unwrap();
        let (expiring_token, _) = leases
            .acquire(
                &store,
                lease_request("app-instance-3", "app-a", "doc", OpenMode::Pinned, 10, 2),
            )
            .unwrap();
        assert_eq!(leases.active_lease_count(), 3);
        sessions
            .revoke_pid_with_open_leases(peer.pid, &mut leases, 11)
            .unwrap();
        assert!(leases.session_revoked(&app_context.app_instance));
        let mut revoked_authority = sessions.clone();
        assert_eq!(
            crate::broker::RequestAuthorizer::preflight(&mut revoked_authority, peer),
            Err(crate::broker::BrokerFault::Denied)
        );
        assert_eq!(leases.active_lease_count(), 2);
        assert_eq!(
            leases.read(
                &store,
                &revoked_token,
                &app_context.app_instance,
                "app-a",
                11
            ),
            Err(StoreError::HandleClosed)
        );
        assert_eq!(
            leases.acquire(
                &store,
                lease_request(
                    &app_context.app_instance,
                    "app-a",
                    "doc",
                    OpenMode::Pinned,
                    11,
                    100,
                )
            ),
            Err(StoreError::LeaseDenied)
        );
        assert_eq!(leases.reap_expired(13), Ok(1));
        assert_eq!(
            leases.read(&store, &expiring_token, "app-instance-3", "app-a", 13),
            Err(StoreError::LeaseExpired)
        );
        assert_eq!(
            leases.renew(&restart_token, "app-instance-2", "app-a", 12, 100),
            Err(StoreError::ClockRegression)
        );
        drop(leases);

        let mut reopened = open_lease_manager_retry(&lease_root, 4).unwrap();
        assert_eq!(reopened.generation(), 2);
        assert_eq!(reopened.active_lease_count(), 0);
        assert_eq!(reopened.invalidated_on_restart_count(), 1);
        assert!(reopened.session_revoked(&app_context.app_instance));
        assert_eq!(
            reopened.read(&store, &restart_token, "app-instance-2", "app-a", 1),
            Err(StoreError::IncarnationMismatch)
        );
        assert_eq!(
            reopened.acquire(
                &store,
                lease_request(
                    &app_context.app_instance,
                    "app-a",
                    "doc",
                    OpenMode::Pinned,
                    1,
                    100,
                )
            ),
            Err(StoreError::LeaseDenied)
        );
        drop(reopened);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn durable_observe_receipts_replay_exact_batches_and_fail_closed_at_capacity() {
        let root = temp_store();
        let item_root = root.join("items");
        let lease_root = root.join("leases");
        let mut store = open_item_store_retry(&item_root).unwrap();
        store.put("app-a", "doc", "write-1", 0, b"A").unwrap();
        let mut leases = open_lease_manager_retry(&lease_root, 4).unwrap();
        leases.max_observation_receipts = 2;
        let (token, _) = leases
            .acquire(
                &store,
                lease_request("session-a", "app-a", "doc", OpenMode::Following, 10, 100),
            )
            .unwrap();
        let (other_token, _) = leases
            .acquire(
                &store,
                lease_request("session-a", "app-a", "doc", OpenMode::Following, 10, 100),
            )
            .unwrap();
        store.put("app-a", "doc", "write-2", 1, b"B").unwrap();
        store.put("app-a", "doc", "write-3", 2, b"C").unwrap();
        store.put("app-a", "doc", "write-4", 3, b"D").unwrap();

        let first = leases
            .observe_with_receipt(
                &store,
                &token,
                observe_lease_request("session-a", "app-a", 11, "observe-1", 1),
            )
            .unwrap();
        assert_eq!(first.changes[0].revision, 2);
        assert_eq!(first.position, 2);
        assert!(first.has_more);
        assert_eq!(
            leases
                .observe_with_receipt(
                    &store,
                    &token,
                    observe_lease_request("session-a", "app-a", 12, "observe-1", 1),
                )
                .unwrap(),
            first
        );
        assert_eq!(
            leases.observe_with_receipt(
                &store,
                &token,
                observe_lease_request("session-a", "app-a", 12, "observe-1", 2),
            ),
            Err(StoreError::RequestIdConflict)
        );
        assert_eq!(
            leases.observe_with_receipt(
                &store,
                &other_token,
                observe_lease_request("session-a", "app-a", 12, "observe-1", 1),
            ),
            Err(StoreError::RequestIdConflict)
        );
        assert_eq!(
            leases
                .read(&store, &token, "session-a", "app-a", 12)
                .unwrap()
                .bytes,
            b"B"
        );

        let second = leases
            .observe_with_receipt(
                &store,
                &token,
                observe_lease_request("session-a", "app-a", 13, "observe-2", 1),
            )
            .unwrap();
        assert_eq!(second.changes[0].revision, 3);
        assert!(second.has_more);
        assert_eq!(
            leases
                .read(&store, &token, "session-a", "app-a", 13)
                .unwrap()
                .bytes,
            b"C"
        );
        assert_eq!(
            leases.observe_with_receipt(
                &store,
                &token,
                observe_lease_request("session-a", "app-a", 14, "observe-3", 1),
            ),
            Err(StoreError::LeaseTableFull)
        );
        assert_eq!(
            leases
                .read(&store, &token, "session-a", "app-a", 14)
                .unwrap()
                .bytes,
            b"C"
        );

        leases.release(&token, "session-a", "app-a", 15).unwrap();
        assert!(leases.observation_receipts.is_empty());
        drop(leases);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn attached_lease_manager_reacts_to_ordinary_session_revocation() {
        use std::sync::{Arc, Mutex};

        let root = temp_store();
        let item_root = root.join("items");
        let lease_root = root.join("leases");
        let mut store = open_item_store_retry(&item_root).unwrap();
        store.put("app-a", "doc", "write-1", 0, b"hello").unwrap();
        let manager = Arc::new(Mutex::new(
            open_lease_manager_retry(&lease_root, 4).unwrap(),
        ));
        let caller = "app-instance-attached";
        let (token, _) = {
            let mut manager = manager.lock().unwrap();
            let now_ms = manager.now_ms();
            manager
                .acquire(
                    &store,
                    lease_request(caller, "app-a", "doc", OpenMode::Pinned, now_ms, 60_000),
                )
                .unwrap()
        };
        let peer = crate::broker::PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        let sessions = crate::app_session::SessionAuthority::new(
            crate::app_session::SessionRegistry::default(),
        );
        sessions
            .bind_verified(
                peer,
                crate::app_session::AppSessionContext {
                    app_instance: caller.into(),
                    session: "session-attached".into(),
                    owner: "app-a".into(),
                    artifact_sha256: None,
                    session_log_limits: None,
                    settings: None,
                },
                vec![crate::broker::Operation::OzmaFsGet],
            )
            .unwrap();
        sessions
            .attach_durable_open_leases(Arc::clone(&manager))
            .unwrap();
        sessions.revoke_pid(peer.pid).unwrap();
        let mut authority = sessions.clone();
        assert_eq!(
            crate::broker::RequestAuthorizer::preflight(&mut authority, peer),
            Err(crate::broker::BrokerFault::Denied)
        );
        {
            let mut manager = manager.lock().unwrap();
            assert!(manager.session_revoked(caller));
            assert_eq!(manager.active_lease_count(), 0);
            let now_ms = manager.now_ms();
            assert_eq!(
                manager.read(&store, &token, caller, "app-a", now_ms),
                Err(StoreError::HandleClosed)
            );
        }
        drop(authority);
        drop(sessions);
        drop(manager);
        let reopened = open_lease_manager_retry(&lease_root, 4).unwrap();
        assert!(reopened.session_revoked(caller));
        drop(reopened);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn open_lease_rejects_other_incarnation_and_table_exhaustion() {
        let root = temp_store();
        let mut store = open_item_store_retry(&root).unwrap();
        store.put("app-a", "doc", "req-1", 0, b"A").unwrap();
        let mut leases = LocalOpenLeaseManager::with_incarnation("boot-a".into(), 1).unwrap();
        let (token, _) = leases
            .acquire(
                &store,
                lease_request("session-a", "app-a", "doc", OpenMode::Pinned, 10, 20),
            )
            .unwrap();
        assert_eq!(
            leases.acquire(
                &store,
                lease_request("session-b", "app-a", "doc", OpenMode::Pinned, 11, 20)
            ),
            Err(StoreError::LeaseTableFull)
        );
        let mut restarted = LocalOpenLeaseManager::with_incarnation("boot-b".into(), 1).unwrap();
        assert_eq!(
            restarted.read(&store, &token, "session-a", "app-a", 12),
            Err(StoreError::IncarnationMismatch)
        );
        assert_eq!(leases.reap_expired(11), Ok(0));
        assert_eq!(leases.reap_expired(9), Err(StoreError::ClockRegression));
        fs::remove_dir_all(root).unwrap();
    }
}
