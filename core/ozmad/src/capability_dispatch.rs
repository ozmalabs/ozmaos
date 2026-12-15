//! Versioned identity mapping for controller capability dispatches.
//!
//! This is a data-model scaffold, not a transport or lifecycle implementation.
//! In particular, SDK service-dispatch lease identity and OzmaOS resource
//! reservation identity are separate fields and must not be substituted.

use crate::workload::WorkloadId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_ID_BYTES: usize = 128;
const DISPATCH_STORE_VERSION: u32 = 1;
const MAX_DISPATCH_STORE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DISPATCH_RECORDS: usize = 4096;
const MAX_DISPATCH_RECEIPTS: usize = 8192;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualifiedRef {
    pub mesh: String,
    pub id: String,
}

impl QualifiedRef {
    pub fn validate(&self) -> Result<(), DispatchRecordError> {
        validate_component(&self.mesh, "mesh")?;
        validate_component(&self.id, "qualified id")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkLeaseScopeKind {
    Principal,
    Session,
    Instance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdkServiceDispatchLease {
    pub lease_id: String,
    pub scope_kind: SdkLeaseScopeKind,
    pub scope: QualifiedRef,
}

impl SdkServiceDispatchLease {
    fn validate(&self) -> Result<(), DispatchRecordError> {
        validate_component(&self.lease_id, "SDK lease id")?;
        self.scope.validate()
    }
}

/// Durable mapping keys belonging to distinct authority and lifecycle domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityDispatchRecord {
    pub schema_version: u32,
    pub dispatch_id: String,
    pub manifest_digest: String,
    pub template_id: String,
    pub principal: QualifiedRef,
    pub instance: QualifiedRef,
    pub session: QualifiedRef,
    pub sdk_lease: SdkServiceDispatchLease,
    pub ozma_workload_id: String,
    pub ozma_resource_lease_id: String,
}

impl CapabilityDispatchRecord {
    pub fn validate(&self) -> Result<(), DispatchRecordError> {
        if self.schema_version != 1 {
            return Err(DispatchRecordError::UnsupportedVersion);
        }
        validate_component(&self.dispatch_id, "dispatch id")?;
        validate_digest(&self.manifest_digest)?;
        validate_component(&self.template_id, "template id")?;
        self.principal.validate()?;
        self.instance.validate()?;
        self.session.validate()?;
        self.sdk_lease.validate()?;
        WorkloadId::parse(self.ozma_workload_id.clone())
            .map_err(|_| DispatchRecordError::Invalid("Ozma workload id"))?;
        validate_component(&self.ozma_resource_lease_id, "Ozma resource lease id")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchRecordError {
    UnsupportedVersion,
    Invalid(&'static str),
}

impl std::fmt::Display for DispatchRecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion => f.write_str("unsupported dispatch record version"),
            Self::Invalid(field) => write!(f, "invalid capability dispatch {field}"),
        }
    }
}

impl std::error::Error for DispatchRecordError {}

#[derive(Debug)]
pub enum DispatchStoreError {
    Io(io::Error),
    DurabilityUncertain(io::Error),
    Corrupt,
    Unsafe,
    Full,
    InvalidRecord(DispatchRecordError),
    InvalidRequestId,
    RequestIdReuse,
    DispatchIdConflict,
    RevisionExhausted,
}

impl std::fmt::Display for DispatchStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "capability dispatch store I/O failed: {error}"),
            Self::DurabilityUncertain(error) => write!(
                f,
                "capability dispatch snapshot was renamed but directory sync failed: {error}"
            ),
            Self::Corrupt => f.write_str("capability dispatch store is corrupt"),
            Self::Unsafe => f.write_str("capability dispatch store path is unsafe"),
            Self::Full => f.write_str("capability dispatch store is full"),
            Self::InvalidRecord(error) => write!(f, "invalid capability dispatch record: {error}"),
            Self::InvalidRequestId => f.write_str("invalid capability dispatch request ID"),
            Self::RequestIdReuse => f.write_str("capability dispatch request ID was reused"),
            Self::DispatchIdConflict => f.write_str("capability dispatch ID already exists"),
            Self::RevisionExhausted => f.write_str("capability dispatch store revision exhausted"),
        }
    }
}

impl std::error::Error for DispatchStoreError {}

impl From<io::Error> for DispatchStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DispatchRequestKey {
    principal_mesh: String,
    principal_id: String,
    instance_mesh: String,
    instance_id: String,
    request_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DispatchReceipt {
    key: DispatchRequestKey,
    request_digest: String,
    dispatch_id: String,
    revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedDispatchSnapshot {
    format_version: u32,
    revision: u64,
    records: Vec<CapabilityDispatchRecord>,
    receipts: Vec<DispatchReceipt>,
}

type DispatchRecords = BTreeMap<String, CapabilityDispatchRecord>;
type DispatchReceipts = BTreeMap<DispatchRequestKey, DispatchReceipt>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchPrepareReply {
    pub revision: u64,
    pub replayed: bool,
}

/// Single-writer, process-crash durable store for the controller-to-Ozmad
/// identity mapping. This stores prepared mappings only; it does not perform
/// launch, readiness, readmission, authorization, or lease effects.
pub struct CapabilityDispatchStore {
    path: PathBuf,
    revision: u64,
    records: DispatchRecords,
    receipts: DispatchReceipts,
    #[cfg(unix)]
    _lock: File,
}

impl CapabilityDispatchStore {
    /// Open an existing store or create a new one beneath an existing private
    /// directory. On Unix the parent must be owned by the current user and not
    /// writable by group/other; a nonblocking advisory lock allows one writer.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DispatchStoreError> {
        let path = path.as_ref().to_path_buf();
        validate_dispatch_store_parent(&path)?;
        #[cfg(unix)]
        let lock = open_dispatch_store_lock(&path)?;

        let (revision, records, receipts) = match open_dispatch_store_file(&path) {
            Ok(file) => {
                validate_dispatch_store_file(&file)?;
                let metadata = file.metadata()?;
                if metadata.len() > MAX_DISPATCH_STORE_BYTES {
                    return Err(DispatchStoreError::Corrupt);
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                file.take(MAX_DISPATCH_STORE_BYTES + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_DISPATCH_STORE_BYTES {
                    return Err(DispatchStoreError::Corrupt);
                }
                let persisted: PersistedDispatchSnapshot =
                    serde_json::from_slice(&bytes).map_err(|_| DispatchStoreError::Corrupt)?;
                let (records, receipts) = validate_dispatch_snapshot(&persisted)?;
                (persisted.revision, records, receipts)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                (0, BTreeMap::new(), BTreeMap::new())
            }
            Err(error) => return Err(error.into()),
        };

        Ok(Self {
            path,
            revision,
            records,
            receipts,
            #[cfg(unix)]
            _lock: lock,
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn get(&self, dispatch_id: &str) -> Option<&CapabilityDispatchRecord> {
        self.records.get(dispatch_id)
    }

    /// Persist one prepared identity mapping before any provider-side effect.
    /// Exact retries are keyed by qualified principal, qualified instance,
    /// and request ID. A changed body under that key conflicts. The digest is
    /// computed from this typed request and the full record.
    pub fn prepare(
        &mut self,
        request_id: &str,
        record: CapabilityDispatchRecord,
    ) -> Result<DispatchPrepareReply, DispatchStoreError> {
        record
            .validate()
            .map_err(DispatchStoreError::InvalidRecord)?;
        validate_request_id(request_id).map_err(|_| DispatchStoreError::InvalidRequestId)?;
        let key = DispatchRequestKey {
            principal_mesh: record.principal.mesh.clone(),
            principal_id: record.principal.id.clone(),
            instance_mesh: record.instance.mesh.clone(),
            instance_id: record.instance.id.clone(),
            request_id: request_id.to_owned(),
        };
        let request_digest = dispatch_request_digest(request_id, &record)?;
        if let Some(receipt) = self.receipts.get(&key) {
            if receipt.request_digest != request_digest {
                return Err(DispatchStoreError::RequestIdReuse);
            }
            if let PersistOutcome::RenamedBeforeDirectorySync(error) =
                self.persist(self.revision, &self.records, &self.receipts)?
            {
                return Err(DispatchStoreError::DurabilityUncertain(error));
            }
            return Ok(DispatchPrepareReply {
                revision: receipt.revision,
                replayed: true,
            });
        }
        if self.records.contains_key(&record.dispatch_id) {
            return Err(DispatchStoreError::DispatchIdConflict);
        }
        if self.records.len() >= MAX_DISPATCH_RECORDS
            || self.receipts.len() >= MAX_DISPATCH_RECEIPTS
        {
            return Err(DispatchStoreError::Full);
        }
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(DispatchStoreError::RevisionExhausted)?;
        let receipt = DispatchReceipt {
            key: key.clone(),
            request_digest,
            dispatch_id: record.dispatch_id.clone(),
            revision,
        };
        let mut records = self.records.clone();
        let mut receipts = self.receipts.clone();
        records.insert(record.dispatch_id.clone(), record);
        receipts.insert(key, receipt);
        let persist_outcome = self.persist(revision, &records, &receipts)?;
        self.revision = revision;
        self.records = records;
        self.receipts = receipts;
        if let PersistOutcome::RenamedBeforeDirectorySync(error) = persist_outcome {
            return Err(DispatchStoreError::DurabilityUncertain(error));
        }
        Ok(DispatchPrepareReply {
            revision,
            replayed: false,
        })
    }

    fn persist(
        &self,
        revision: u64,
        records: &DispatchRecords,
        receipts: &DispatchReceipts,
    ) -> Result<PersistOutcome, DispatchStoreError> {
        let persisted = PersistedDispatchSnapshot {
            format_version: DISPATCH_STORE_VERSION,
            revision,
            records: records.values().cloned().collect(),
            receipts: receipts.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| DispatchStoreError::Corrupt)?;
        if bytes.len() as u64 > MAX_DISPATCH_STORE_BYTES {
            return Err(DispatchStoreError::Full);
        }
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(
            ".capability-dispatch-{}-{sequence}.tmp",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let result = (|| -> io::Result<()> {
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &self.path)?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary);
            return Err(error.into());
        }
        match File::open(parent).and_then(|directory| directory.sync_all()) {
            Ok(()) => Ok(PersistOutcome::Durable),
            Err(error) => Ok(PersistOutcome::RenamedBeforeDirectorySync(error)),
        }
    }
}

fn dispatch_request_digest(
    request_id: &str,
    record: &CapabilityDispatchRecord,
) -> Result<String, DispatchStoreError> {
    #[derive(Serialize)]
    struct TypedPrepare<'a> {
        operation: &'static str,
        request_id: &'a str,
        record: &'a CapabilityDispatchRecord,
    }
    let bytes = serde_json::to_vec(&TypedPrepare {
        operation: "prepare",
        request_id,
        record,
    })
    .map_err(|_| DispatchStoreError::Corrupt)?;
    let digest = Sha256::digest(bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn validate_request_id(request_id: &str) -> Result<(), DispatchStoreError> {
    if request_id.is_empty()
        || request_id.len() > MAX_ID_BYTES
        || !request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(DispatchStoreError::InvalidRequestId);
    }
    Ok(())
}

enum PersistOutcome {
    Durable,
    RenamedBeforeDirectorySync(io::Error),
}

fn validate_dispatch_snapshot(
    persisted: &PersistedDispatchSnapshot,
) -> Result<(DispatchRecords, DispatchReceipts), DispatchStoreError> {
    if persisted.format_version != DISPATCH_STORE_VERSION
        || persisted.records.len() > MAX_DISPATCH_RECORDS
        || persisted.receipts.len() > MAX_DISPATCH_RECEIPTS
        || persisted.records.len() != persisted.receipts.len()
    {
        return Err(DispatchStoreError::Corrupt);
    }
    let mut records = BTreeMap::new();
    for record in &persisted.records {
        record.validate().map_err(|_| DispatchStoreError::Corrupt)?;
        if records
            .insert(record.dispatch_id.clone(), record.clone())
            .is_some()
        {
            return Err(DispatchStoreError::Corrupt);
        }
    }
    let mut receipts = BTreeMap::new();
    let mut receipt_dispatch_ids = BTreeSet::new();
    for receipt in &persisted.receipts {
        validate_request_id(&receipt.key.request_id).map_err(|_| DispatchStoreError::Corrupt)?;
        validate_component(&receipt.key.principal_mesh, "principal mesh")
            .map_err(|_| DispatchStoreError::Corrupt)?;
        validate_component(&receipt.key.principal_id, "principal id")
            .map_err(|_| DispatchStoreError::Corrupt)?;
        validate_component(&receipt.key.instance_mesh, "instance mesh")
            .map_err(|_| DispatchStoreError::Corrupt)?;
        validate_component(&receipt.key.instance_id, "instance id")
            .map_err(|_| DispatchStoreError::Corrupt)?;
        validate_digest(&receipt.request_digest).map_err(|_| DispatchStoreError::Corrupt)?;
        if receipt.revision == 0
            || receipt.revision > persisted.revision
            || !records.contains_key(&receipt.dispatch_id)
            || !receipt_dispatch_ids.insert(receipt.dispatch_id.clone())
            || receipts
                .insert(receipt.key.clone(), receipt.clone())
                .is_some()
        {
            return Err(DispatchStoreError::Corrupt);
        }
        let record = records
            .get(&receipt.dispatch_id)
            .ok_or(DispatchStoreError::Corrupt)?;
        if receipt.key.principal_mesh != record.principal.mesh
            || receipt.key.principal_id != record.principal.id
            || receipt.key.instance_mesh != record.instance.mesh
            || receipt.key.instance_id != record.instance.id
        {
            return Err(DispatchStoreError::Corrupt);
        }
        if dispatch_request_digest(&receipt.key.request_id, record)? != receipt.request_digest {
            return Err(DispatchStoreError::Corrupt);
        }
    }
    if persisted.revision < records.len() as u64 {
        return Err(DispatchStoreError::Corrupt);
    }
    Ok((records, receipts))
}

fn validate_dispatch_store_parent(path: &Path) -> Result<(), DispatchStoreError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent).map_err(DispatchStoreError::Io)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(DispatchStoreError::Unsafe);
    }
    #[cfg(unix)]
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err(DispatchStoreError::Unsafe);
    }
    Ok(())
}

fn open_dispatch_store_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    options.open(path)
}

#[cfg(unix)]
fn validate_dispatch_store_file(file: &File) -> Result<(), DispatchStoreError> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(DispatchStoreError::Unsafe);
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_dispatch_store_file(_file: &File) -> Result<(), DispatchStoreError> {
    Ok(())
}

#[cfg(unix)]
fn open_dispatch_store_lock(path: &Path) -> Result<File, DispatchStoreError> {
    let mut lock_name = path.as_os_str().to_os_string();
    lock_name.push(".lock");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(lock_name)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(DispatchStoreError::Unsafe);
    }
    // SAFETY: `file` owns the descriptor and flock takes no pointers.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(DispatchStoreError::Io(io::Error::last_os_error()));
    }
    Ok(file)
}

fn validate_component(value: &str, field: &'static str) -> Result<(), DispatchRecordError> {
    if value.is_empty()
        || value.len() > MAX_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(DispatchRecordError::Invalid(field));
    }
    Ok(())
}

fn validate_digest(value: &str) -> Result<(), DispatchRecordError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(DispatchRecordError::Invalid("manifest digest"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

    fn fixture_dir() -> PathBuf {
        let id = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ozma-capability-dispatch-{}-{id}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        path
    }

    fn record() -> CapabilityDispatchRecord {
        CapabilityDispatchRecord {
            schema_version: 1,
            dispatch_id: "dispatch-1".into(),
            manifest_digest: "a".repeat(64),
            template_id: "grid.read".into(),
            principal: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "user-1".into(),
            },
            instance: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "instance-1".into(),
            },
            session: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "session-1".into(),
            },
            sdk_lease: SdkServiceDispatchLease {
                lease_id: "sdk-lease-1".into(),
                scope_kind: SdkLeaseScopeKind::Session,
                scope: QualifiedRef {
                    mesh: "mesh-a".into(),
                    id: "session-1".into(),
                },
            },
            ozma_workload_id: "workload-1".into(),
            ozma_resource_lease_id: "resource-lease-9".into(),
        }
    }

    #[test]
    fn keeps_sdk_and_ozma_lease_identities_separate() {
        let record = record();
        record.validate().unwrap();
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["sdk_lease"]["lease_id"], "sdk-lease-1");
        assert_eq!(value["ozma_resource_lease_id"], "resource-lease-9");
        assert_ne!(
            value["sdk_lease"]["lease_id"],
            value["ozma_resource_lease_id"]
        );
        assert_eq!(value["principal"]["mesh"], "mesh-a");
        assert_eq!(value["session"]["id"], "session-1");
    }

    #[test]
    fn rejects_unqualified_or_legacy_principal_and_scope_ids() {
        let mut unqualified = record();
        unqualified.principal.mesh.clear();
        assert_eq!(
            unqualified.validate(),
            Err(DispatchRecordError::Invalid("mesh"))
        );

        let mut legacy = record();
        legacy.principal.id = "legacy:subject".into();
        assert_eq!(
            legacy.validate(),
            Err(DispatchRecordError::Invalid("qualified id"))
        );

        let mut scope = record();
        scope.sdk_lease.scope.id = "session@mesh-a".into();
        assert_eq!(
            scope.validate(),
            Err(DispatchRecordError::Invalid("qualified id"))
        );
    }

    #[test]
    fn rejects_unknown_versions_and_unknown_fields() {
        let mut newer = record();
        newer.schema_version = 2;
        assert_eq!(
            newer.validate(),
            Err(DispatchRecordError::UnsupportedVersion)
        );

        let mut value = serde_json::to_value(record()).unwrap();
        value["sdk_lease"]["flattened_identity"] = serde_json::json!("wrong");
        assert!(serde_json::from_value::<CapabilityDispatchRecord>(value).is_err());
    }

    #[test]
    fn prepared_record_and_exact_receipt_survive_reopen() {
        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        let mut store = CapabilityDispatchStore::open(&path).unwrap();
        let first = store.prepare("request-1", record()).unwrap();
        assert_eq!(first.revision, 1);
        assert!(!first.replayed);
        drop(store);

        let mut reopened = CapabilityDispatchStore::open(&path).unwrap();
        assert_eq!(reopened.get("dispatch-1"), Some(&record()));
        let retry = reopened.prepare("request-1", record()).unwrap();
        assert_eq!(retry.revision, 1);
        assert!(retry.replayed);
        assert_eq!(reopened.revision(), 1);
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn changed_content_with_same_scoped_request_id_conflicts() {
        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        let mut store = CapabilityDispatchStore::open(&path).unwrap();
        store.prepare("request-1", record()).unwrap();
        let mut changed = record();
        changed.ozma_resource_lease_id = "resource-lease-10".into();
        assert!(matches!(
            store.prepare("request-1", changed),
            Err(DispatchStoreError::RequestIdReuse)
        ));
        assert_eq!(store.revision(), 1);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn corrupt_snapshot_fails_closed() {
        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        fs::write(&path, b"{not-json").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            CapabilityDispatchStore::open(&path),
            Err(DispatchStoreError::Corrupt)
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn store_refuses_group_or_world_readable_snapshot() {
        use std::os::unix::fs::PermissionsExt;

        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        fs::write(&path, b"{}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            CapabilityDispatchStore::open(&path),
            Err(DispatchStoreError::Unsafe)
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn store_holds_single_writer_lock_for_its_lifetime() {
        let dir = fixture_dir();
        let path = dir.join("dispatch.json");
        let store = CapabilityDispatchStore::open(&path).unwrap();
        assert!(matches!(
            CapabilityDispatchStore::open(&path),
            Err(DispatchStoreError::Io(error))
                if error.kind() == io::ErrorKind::WouldBlock
        ));
        drop(store);
        assert!(CapabilityDispatchStore::open(&path).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn store_refuses_symlink_snapshot() {
        let dir = fixture_dir();
        let target = dir.join("target.json");
        let path = dir.join("dispatch.json");
        fs::write(&target, b"{}").unwrap();
        use std::os::unix::fs::{symlink, PermissionsExt};
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, &path).unwrap();
        assert!(matches!(
            CapabilityDispatchStore::open(&path),
            Err(DispatchStoreError::Io(error)) if error.raw_os_error() == Some(libc::ELOOP)
        ));
        fs::remove_dir_all(dir).unwrap();
    }
}
