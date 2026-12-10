//! Checkpoint publication to a separately mounted local filesystem.
//!
//! This is a bounded local target adapter, not an independent physical failure
//! domain. It rejects source/target paths on the same device, verifies a whole
//! checkpoint before publication, retains prior snapshots, and records a
//! monotonic private watermark journal. It does not authenticate the journal,
//! qualify power loss, or provide remote fencing.

use crate::ozmafs::{LocalItemStore, StoreError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const FORMAT: u32 = 1;
const MAX_JOURNAL_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RECEIPTS: usize = 4096;
const MAX_CATALOG_BYTES: u64 = 8 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointTargetError {
    Io(String),
    Store(StoreError),
    InvalidTarget(&'static str),
    SameFilesystem,
    SourceIdentityMismatch,
    StaleWatermark { current: u64, latest: u64 },
    ReplayedWatermark(u64),
    WatermarkConflict(u64),
    NoCheckpoint,
    CorruptJournal,
    ReceiptCapacity,
}

impl From<io::Error> for CheckpointTargetError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<StoreError> for CheckpointTargetError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointWatermarkReceipt {
    pub source_identity: String,
    pub source_watermark: u64,
    pub checkpoint_digest: String,
    pub snapshot_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WatermarkJournal {
    format: u32,
    source_identity: String,
    receipts: Vec<CheckpointWatermarkReceipt>,
}

#[derive(Debug, Deserialize)]
struct CatalogWatermark {
    format: u32,
    next_revision: u64,
}

/// A single-writer checkpoint target rooted on an already-mounted private
/// directory. The source store is bound by its device and directory inode.
#[derive(Debug)]
pub struct FilesystemCheckpointTarget {
    root: PathBuf,
    source_identity: String,
    journal: WatermarkJournal,
    _lock: File,
}

impl FilesystemCheckpointTarget {
    /// Open an existing private target directory after checking its device
    /// differs from the source store device. No target files are written until
    /// after this check succeeds.
    pub fn open(
        source: &LocalItemStore,
        target_root: impl AsRef<Path>,
    ) -> Result<Self, CheckpointTargetError> {
        let source_root = source.canonical_root()?;
        let source_metadata = fs::metadata(&source_root)?;
        if !source_metadata.is_dir() {
            return Err(CheckpointTargetError::InvalidTarget(
                "source store root is not a directory",
            ));
        }
        let source_device = source_metadata.dev();
        let source_identity = source_identity(source_metadata.dev(), source_metadata.ino());

        let target_root = target_root.as_ref();
        let target_metadata = fs::symlink_metadata(target_root)?;
        if !target_metadata.is_dir()
            || target_metadata.file_type().is_symlink()
            || target_metadata.uid() != unsafe { libc::geteuid() }
            || target_metadata.mode() & 0o077 != 0
        {
            return Err(CheckpointTargetError::InvalidTarget(
                "target root must be a real owned private directory",
            ));
        }
        if target_metadata.dev() == source_device {
            return Err(CheckpointTargetError::SameFilesystem);
        }
        let root = fs::canonicalize(target_root)?;
        let checked_metadata = fs::metadata(&root)?;
        if checked_metadata.dev() != target_metadata.dev()
            || checked_metadata.dev() == source_device
        {
            return Err(CheckpointTargetError::SameFilesystem);
        }

        let lock_path = root.join("target.lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&lock_path)?;
        let lock_metadata = lock.metadata()?;
        if !lock_metadata.is_file()
            || lock_metadata.uid() != unsafe { libc::geteuid() }
            || lock_metadata.mode() & 0o077 != 0
        {
            return Err(CheckpointTargetError::InvalidTarget(
                "target lock must be owned and private",
            ));
        }
        // SAFETY: the file descriptor remains live for the target lifetime.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(CheckpointTargetError::Io(
                "another checkpoint target writer is active".into(),
            ));
        }

        // A process can stop while LocalItemStore is exporting a checkpoint
        // into this target. The target lock proves no exporter is currently
        // using those names, so remove only private real directories created
        // by this adapter before accepting new publications.
        cleanup_staging_directories(&root)?;

        let snapshots = root.join("snapshots");
        match fs::symlink_metadata(&snapshots) {
            Ok(metadata)
                if !metadata.is_dir()
                    || metadata.file_type().is_symlink()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o077 != 0 =>
            {
                return Err(CheckpointTargetError::InvalidTarget(
                    "snapshot directory must be owned and private",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&snapshots)?;
                fs::set_permissions(&snapshots, fs::Permissions::from_mode(0o700))?;
                File::open(&root)?.sync_all()?;
            }
            Err(error) => return Err(error.into()),
        }

        let journal_path = root.join("watermark-v1.json");
        let journal = match read_private_file_optional(&journal_path, MAX_JOURNAL_BYTES)? {
            Some(bytes) => {
                let journal: WatermarkJournal = serde_json::from_slice(&bytes)
                    .map_err(|_| CheckpointTargetError::CorruptJournal)?;
                validate_journal(&journal)?;
                if journal.source_identity != source_identity {
                    return Err(CheckpointTargetError::SourceIdentityMismatch);
                }
                journal
            }
            None => WatermarkJournal {
                format: FORMAT,
                source_identity: source_identity.clone(),
                receipts: Vec::new(),
            },
        };

        Ok(Self {
            root,
            source_identity,
            journal,
            _lock: lock,
        })
    }

    pub fn receipts(&self) -> &[CheckpointWatermarkReceipt] {
        &self.journal.receipts
    }

    pub fn latest_receipt(&self) -> Option<&CheckpointWatermarkReceipt> {
        self.journal.receipts.last()
    }

    /// Export, verify, publish, then append a durable monotonic watermark
    /// receipt. The source watermark is the catalog's latest global revision.
    /// A crash after snapshot rename but before journal replacement leaves an
    /// unacknowledged immutable snapshot that an exact retry can adopt.
    pub fn publish(
        &mut self,
        source: &mut LocalItemStore,
    ) -> Result<CheckpointWatermarkReceipt, CheckpointTargetError> {
        self.ensure_source(source)?;
        let source_watermark = read_source_watermark(source)?;
        if let Some(latest) = self.latest_receipt() {
            if source_watermark < latest.source_watermark {
                return Err(CheckpointTargetError::StaleWatermark {
                    current: source_watermark,
                    latest: latest.source_watermark,
                });
            }
            if source_watermark == latest.source_watermark {
                return Err(CheckpointTargetError::ReplayedWatermark(source_watermark));
            }
        }
        if self.journal.receipts.len() >= MAX_RECEIPTS {
            return Err(CheckpointTargetError::ReceiptCapacity);
        }

        let snapshot_name = format!("{source_watermark:020}");
        let published = self.root.join("snapshots").join(&snapshot_name);
        let staging = self.root.join(format!(
            ".staging-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        source.export_checkpoint(&staging)?;
        let result = (|| {
            LocalItemStore::verify_checkpoint(&staging)?;
            let catalog_watermark = read_checkpoint_watermark(&staging)?;
            if catalog_watermark != source_watermark {
                return Err(CheckpointTargetError::CorruptJournal);
            }
            let digest = checkpoint_digest(&staging)?;
            if published.exists() {
                LocalItemStore::verify_checkpoint(&published)?;
                if read_checkpoint_watermark(&published)? != source_watermark
                    || checkpoint_digest(&published)? != digest
                {
                    return Err(CheckpointTargetError::WatermarkConflict(source_watermark));
                }
                fs::remove_dir_all(&staging)?;
            } else {
                rename_noreplace(&staging, &published)?;
                File::open(published.parent().expect("snapshot parent"))?.sync_all()?;
            }
            Ok(digest)
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&staging);
        }
        let checkpoint_digest = result?;

        let receipt = CheckpointWatermarkReceipt {
            source_identity: self.source_identity.clone(),
            source_watermark,
            checkpoint_digest,
            snapshot_name,
        };
        let mut next = self.journal.clone();
        next.receipts.push(receipt.clone());
        self.persist_journal(next)?;
        Ok(receipt)
    }

    /// Restore only the latest receipt after rechecking its digest and the
    /// normal checkpoint verifier. The destination must not already exist.
    pub fn restore_latest(
        &self,
        destination: impl AsRef<Path>,
    ) -> Result<CheckpointWatermarkReceipt, CheckpointTargetError> {
        let receipt = self
            .latest_receipt()
            .cloned()
            .ok_or(CheckpointTargetError::NoCheckpoint)?;
        let checkpoint = self.root.join("snapshots").join(&receipt.snapshot_name);
        LocalItemStore::verify_checkpoint(&checkpoint)?;
        if checkpoint_digest(&checkpoint)? != receipt.checkpoint_digest {
            return Err(CheckpointTargetError::CorruptJournal);
        }
        LocalItemStore::restore_checkpoint(checkpoint, destination)?;
        Ok(receipt)
    }

    fn ensure_source(&self, source: &LocalItemStore) -> Result<(), CheckpointTargetError> {
        let source_root = source.canonical_root()?;
        let metadata = fs::metadata(source_root)?;
        if source_identity(metadata.dev(), metadata.ino()) != self.source_identity {
            return Err(CheckpointTargetError::SourceIdentityMismatch);
        }
        let target = fs::metadata(&self.root)?;
        if target.dev() == metadata.dev() {
            return Err(CheckpointTargetError::SameFilesystem);
        }
        Ok(())
    }

    fn persist_journal(&mut self, next: WatermarkJournal) -> Result<(), CheckpointTargetError> {
        validate_journal(&next)?;
        let bytes = serde_json::to_vec(&next).map_err(|_| CheckpointTargetError::CorruptJournal)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(CheckpointTargetError::ReceiptCapacity);
        }
        let temporary = self.root.join(format!(
            ".watermark-{}-{}.tmp",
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
        file.sync_all()?;
        fs::rename(&temporary, self.root.join("watermark-v1.json"))?;
        File::open(&self.root)?.sync_all()?;
        self.journal = next;
        Ok(())
    }
}

fn cleanup_staging_directories(root: &Path) -> Result<(), CheckpointTargetError> {
    let mut removed = false;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(".staging-") {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(CheckpointTargetError::InvalidTarget(
                "stale staging entry must be an owned private directory",
            ));
        }
        fs::remove_dir_all(entry.path())?;
        removed = true;
    }
    if removed {
        File::open(root)?.sync_all()?;
    }
    Ok(())
}

fn source_identity(device: u64, inode: u64) -> String {
    let mut hash = Sha256::new();
    hash.update(b"ozmafs-source-store-v1\0");
    hash.update(device.to_be_bytes());
    hash.update(inode.to_be_bytes());
    format!("{:x}", hash.finalize())
}

fn read_source_watermark(source: &LocalItemStore) -> Result<u64, CheckpointTargetError> {
    let path = source.canonical_root()?.join("catalog-v1.json");
    let Some(bytes) = read_private_file_optional(&path, MAX_CATALOG_BYTES)? else {
        return Ok(0);
    };
    let catalog: CatalogWatermark =
        serde_json::from_slice(&bytes).map_err(|_| CheckpointTargetError::CorruptJournal)?;
    if catalog.format != 1 || catalog.next_revision == 0 {
        return Err(CheckpointTargetError::CorruptJournal);
    }
    Ok(catalog.next_revision - 1)
}

fn read_checkpoint_watermark(path: &Path) -> Result<u64, CheckpointTargetError> {
    let bytes = read_private_file(&path.join("catalog-v1.json"), MAX_CATALOG_BYTES)?;
    let catalog: CatalogWatermark =
        serde_json::from_slice(&bytes).map_err(|_| CheckpointTargetError::CorruptJournal)?;
    if catalog.format != 1 || catalog.next_revision == 0 {
        return Err(CheckpointTargetError::CorruptJournal);
    }
    Ok(catalog.next_revision - 1)
}

fn checkpoint_digest(path: &Path) -> Result<String, CheckpointTargetError> {
    let manifest = read_private_file(&path.join("checkpoint-v1.json"), MAX_CATALOG_BYTES)?;
    Ok(format!("{:x}", Sha256::digest(manifest)))
}

fn read_private_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, CheckpointTargetError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > max_bytes
    {
        return Err(CheckpointTargetError::CorruptJournal);
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    options
        .open(path)?
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(CheckpointTargetError::CorruptJournal);
    }
    Ok(bytes)
}

fn read_private_file_optional(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, CheckpointTargetError> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_private_file(path, max_bytes).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn validate_journal(journal: &WatermarkJournal) -> Result<(), CheckpointTargetError> {
    if journal.format != FORMAT
        || journal.source_identity.len() != 64
        || !journal
            .source_identity
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || journal.receipts.len() > MAX_RECEIPTS
    {
        return Err(CheckpointTargetError::CorruptJournal);
    }
    let mut previous = None;
    for receipt in &journal.receipts {
        if receipt.source_identity != journal.source_identity
            || receipt.checkpoint_digest.len() != 64
            || !receipt
                .checkpoint_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || receipt.snapshot_name != format!("{:020}", receipt.source_watermark)
            || previous.is_some_and(|value| receipt.source_watermark <= value)
        {
            return Err(CheckpointTargetError::CorruptJournal);
        }
        previous = Some(receipt.source_watermark);
    }
    Ok(())
}

fn rename_noreplace(from: &Path, to: &Path) -> Result<(), CheckpointTargetError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let from = std::ffi::CString::new(from.as_os_str().as_bytes())
            .map_err(|_| CheckpointTargetError::InvalidTarget("checkpoint path"))?;
        let to = std::ffi::CString::new(to.as_os_str().as_bytes())
            .map_err(|_| CheckpointTargetError::InvalidTarget("checkpoint path"))?;
        // SAFETY: both C strings are valid for this call and AT_FDCWD is used
        // only with the fully specified paths above.
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (from, to);
        Err(CheckpointTargetError::InvalidTarget(
            "no-replace checkpoint publication requires Linux renameat2",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ozmafs::LocalItemStore;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ozmafs-target-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn shm_root(label: &str) -> Option<PathBuf> {
        let parent = Path::new("/dev/shm");
        if !parent.is_dir() {
            return None;
        }
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            "ozmafs-target-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).ok()?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).ok()?;
        Some(path)
    }

    #[test]
    fn same_filesystem_is_rejected_before_target_writes() {
        let root = temp_root("same-device");
        let source_path = root.join("source");
        fs::create_dir(&source_path).unwrap();
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o700)).unwrap();
        let source = LocalItemStore::open(&source_path).unwrap();
        let target_path = root.join("target");
        fs::create_dir(&target_path).unwrap();
        fs::set_permissions(&target_path, fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            FilesystemCheckpointTarget::open(&source, &target_path).unwrap_err(),
            CheckpointTargetError::SameFilesystem
        );
        assert!(!target_path.join("target.lock").exists());
        drop(source);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn opening_target_reclaims_private_staging_left_by_interrupted_export() {
        let Some(target_path) = shm_root("staging-recovery") else {
            return;
        };
        let root = temp_root("staging-recovery-source");
        let source_path = root.join("source");
        fs::create_dir(&source_path).unwrap();
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o700)).unwrap();
        let source = LocalItemStore::open(&source_path).unwrap();
        if fs::metadata(&source_path).unwrap().dev() == fs::metadata(&target_path).unwrap().dev() {
            drop(source);
            fs::remove_dir_all(root).unwrap();
            fs::remove_dir_all(target_path).unwrap();
            return;
        }

        let stale = target_path.join(".staging-123-7");
        fs::create_dir(&stale).unwrap();
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(stale.join("partial"), b"incomplete checkpoint").unwrap();

        let target = FilesystemCheckpointTarget::open(&source, &target_path).unwrap();
        assert!(!stale.exists());
        assert!(target.receipts().is_empty());
        drop(target);
        drop(source);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(target_path).unwrap();
    }

    #[test]
    fn separate_filesystem_target_keeps_monotonic_snapshots_and_restores_latest() {
        let Some(target_path) = shm_root("monotonic") else {
            return;
        };
        let root = temp_root("source");
        let source_path = root.join("source");
        fs::create_dir(&source_path).unwrap();
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o700)).unwrap();
        let mut source = LocalItemStore::open(&source_path).unwrap();
        if fs::metadata(&source_path).unwrap().dev() == fs::metadata(&target_path).unwrap().dev() {
            drop(source);
            fs::remove_dir_all(root).unwrap();
            fs::remove_dir_all(target_path).unwrap();
            return;
        }
        let first_commit = source.put("owner", "doc", "r1", 0, b"first").unwrap();
        let mut target = FilesystemCheckpointTarget::open(&source, &target_path).unwrap();
        let first = target.publish(&mut source).unwrap();
        assert_eq!(first.source_watermark, 1);
        assert_eq!(target.receipts(), std::slice::from_ref(&first));
        let first_snapshot = target_path.join("snapshots").join(&first.snapshot_name);
        LocalItemStore::verify_checkpoint(&first_snapshot).unwrap();
        assert_eq!(
            target.publish(&mut source).unwrap_err(),
            CheckpointTargetError::ReplayedWatermark(1)
        );

        let second_commit = source.put("owner", "doc", "r2", 1, b"second").unwrap();
        let second = target.publish(&mut source).unwrap();
        assert_eq!(second.source_watermark, 2);
        assert!(first_snapshot.is_dir());
        assert_eq!(target.receipts().len(), 2);

        // Restore from the target after closing the source provider.
        drop(source);
        let restore_path = root.join("restored");
        assert_eq!(target.restore_latest(&restore_path).unwrap(), second);
        let restored = LocalItemStore::open(&restore_path).unwrap();
        assert_eq!(
            restored.get("owner", "doc", Some(1)).unwrap().bytes,
            b"first"
        );
        assert_eq!(restored.get("owner", "doc", None).unwrap().bytes, b"second");
        assert_eq!(restored.lookup_receipt("owner", "r1"), Some(first_commit));
        assert_eq!(restored.lookup_receipt("owner", "r2"), Some(second_commit));
        drop(restored);
        drop(target);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(target_path).unwrap();
    }

    #[test]
    fn stale_watermark_is_rejected_without_publishing() {
        let Some(target_path) = shm_root("stale") else {
            return;
        };
        let root = temp_root("stale-source");
        let source_path = root.join("source");
        fs::create_dir(&source_path).unwrap();
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o700)).unwrap();
        let mut source = LocalItemStore::open(&source_path).unwrap();
        if fs::metadata(&source_path).unwrap().dev() == fs::metadata(&target_path).unwrap().dev() {
            drop(source);
            fs::remove_dir_all(root).unwrap();
            fs::remove_dir_all(target_path).unwrap();
            return;
        }
        source.put("owner", "doc", "r1", 0, b"value").unwrap();
        let mut target = FilesystemCheckpointTarget::open(&source, &target_path).unwrap();
        let mut journal = target.journal.clone();
        journal.receipts.push(CheckpointWatermarkReceipt {
            source_identity: target.source_identity.clone(),
            source_watermark: 100,
            checkpoint_digest: "a".repeat(64),
            snapshot_name: format!("{:020}", 100),
        });
        target.persist_journal(journal).unwrap();

        assert_eq!(
            target.publish(&mut source).unwrap_err(),
            CheckpointTargetError::StaleWatermark {
                current: 1,
                latest: 100,
            }
        );
        assert_eq!(
            fs::read_dir(target_path.join("snapshots")).unwrap().count(),
            0
        );
        drop(target);
        drop(source);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(target_path).unwrap();
    }

    #[test]
    fn exact_retry_adopts_verified_snapshot_left_before_receipt_commit() {
        let Some(target_path) = shm_root("orphan") else {
            return;
        };
        let root = temp_root("orphan-source");
        let source_path = root.join("source");
        fs::create_dir(&source_path).unwrap();
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o700)).unwrap();
        let mut source = LocalItemStore::open(&source_path).unwrap();
        if fs::metadata(&source_path).unwrap().dev() == fs::metadata(&target_path).unwrap().dev() {
            drop(source);
            fs::remove_dir_all(root).unwrap();
            fs::remove_dir_all(target_path).unwrap();
            return;
        }
        source.put("owner", "doc", "r1", 0, b"value").unwrap();
        let snapshots = target_path.join("snapshots");
        fs::create_dir(&snapshots).unwrap();
        fs::set_permissions(&snapshots, fs::Permissions::from_mode(0o700)).unwrap();
        let orphan = snapshots.join(format!("{:020}", 1));
        source.export_checkpoint(&orphan).unwrap();

        // Model interruption after the immutable snapshot was published but
        // before its target journal receipt became durable. Reopening must
        // discover and verify the orphan before exact retry adopts it.
        let target = FilesystemCheckpointTarget::open(&source, &target_path).unwrap();
        drop(target);
        let mut target = FilesystemCheckpointTarget::open(&source, &target_path).unwrap();
        let receipt = target.publish(&mut source).unwrap();
        assert_eq!(receipt.source_watermark, 1);
        assert_eq!(target.receipts(), std::slice::from_ref(&receipt));
        LocalItemStore::verify_checkpoint(orphan).unwrap();

        drop(target);
        let target = FilesystemCheckpointTarget::open(&source, &target_path).unwrap();
        assert_eq!(target.receipts(), std::slice::from_ref(&receipt));
        let restore_path = root.join("orphan-restored");
        assert_eq!(target.restore_latest(&restore_path).unwrap(), receipt);
        let restored = LocalItemStore::open(&restore_path).unwrap();
        assert_eq!(restored.get("owner", "doc", None).unwrap().bytes, b"value");
        drop(restored);
        drop(target);
        drop(source);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(target_path).unwrap();
    }

    #[test]
    fn conflicting_snapshot_at_same_watermark_is_not_adopted() {
        let Some(target_path) = shm_root("conflict") else {
            return;
        };
        let root = temp_root("conflict-source");
        let source_path = root.join("source");
        let other_path = root.join("other");
        fs::create_dir(&source_path).unwrap();
        fs::create_dir(&other_path).unwrap();
        for path in [&source_path, &other_path] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut source = LocalItemStore::open(&source_path).unwrap();
        let mut other = LocalItemStore::open(&other_path).unwrap();
        if fs::metadata(&source_path).unwrap().dev() == fs::metadata(&target_path).unwrap().dev() {
            drop(source);
            drop(other);
            fs::remove_dir_all(root).unwrap();
            fs::remove_dir_all(target_path).unwrap();
            return;
        }
        source.put("owner", "doc", "r1", 0, b"source").unwrap();
        other.put("owner", "doc", "r1", 0, b"different").unwrap();
        let snapshots = target_path.join("snapshots");
        fs::create_dir(&snapshots).unwrap();
        fs::set_permissions(&snapshots, fs::Permissions::from_mode(0o700)).unwrap();
        let conflicting = snapshots.join(format!("{:020}", 1));
        other.export_checkpoint(&conflicting).unwrap();

        let mut target = FilesystemCheckpointTarget::open(&source, &target_path).unwrap();
        assert_eq!(
            target.publish(&mut source).unwrap_err(),
            CheckpointTargetError::WatermarkConflict(1)
        );
        assert!(target.receipts().is_empty());
        LocalItemStore::verify_checkpoint(conflicting).unwrap();

        drop(target);
        drop(other);
        drop(source);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(target_path).unwrap();
    }

    #[test]
    fn restore_refuses_a_modified_checkpoint_before_creating_destination() {
        let Some(target_path) = shm_root("tamper") else {
            return;
        };
        let root = temp_root("tamper-source");
        let source_path = root.join("source");
        fs::create_dir(&source_path).unwrap();
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o700)).unwrap();
        let mut source = LocalItemStore::open(&source_path).unwrap();
        if fs::metadata(&source_path).unwrap().dev() == fs::metadata(&target_path).unwrap().dev() {
            drop(source);
            fs::remove_dir_all(root).unwrap();
            fs::remove_dir_all(target_path).unwrap();
            return;
        }
        source.put("owner", "doc", "r1", 0, b"secret").unwrap();
        let mut target = FilesystemCheckpointTarget::open(&source, &target_path).unwrap();
        let receipt = target.publish(&mut source).unwrap();
        let blob = target_path
            .join("snapshots")
            .join(&receipt.snapshot_name)
            .join("blobs")
            .join(format!("{:x}", Sha256::digest(b"secret")));
        fs::write(&blob, b"corrupt").unwrap();
        let restore_path = root.join("restored");
        assert!(target.restore_latest(&restore_path).is_err());
        assert!(!restore_path.exists());
        drop(target);
        drop(source);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(target_path).unwrap();
    }
}
