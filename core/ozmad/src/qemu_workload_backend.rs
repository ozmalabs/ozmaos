//! Development-only VM workload adapter backed by the owned QEMU guest manager.
//!
//! Artifact selection comes only from this trusted in-process registry. The
//! digest pins the QEMU executable, kernel, initramfs, command line, and guest
//! resource settings. This adapter does not claim guest isolation or host-side
//! CPU/memory enforcement.

use crate::qemu_guest_manager::{GuestPhase, QemuGuestConfig, QemuGuestManager};
use crate::workload::{
    BackendCapabilities, BackendKind, DesiredPhase, EnforcementLevel, FailureCode, ObservedPhase,
    WorkloadBackend, WorkloadCapability, WorkloadDesired, WorkloadError, WorkloadId,
    WorkloadObserved,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const JOURNAL_FORMAT: u32 = 1;
const MAX_JOURNAL_BYTES: u64 = 1024 * 1024;
static TEMP_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct QemuVmArtifact {
    digest: String,
    qemu: PathBuf,
    kernel: PathBuf,
    initramfs: PathBuf,
    state_root: PathBuf,
    kernel_cmdline: String,
    memory_mib: u32,
    vcpus: u8,
}

impl QemuVmArtifact {
    /// Register trusted, locally owned immutable guest inputs under a computed bundle digest.
    pub fn new(config: QemuGuestConfig) -> Result<Self, WorkloadError> {
        let artifact = Self {
            digest: String::new(),
            qemu: config.qemu,
            kernel: config.kernel,
            initramfs: config.initramfs,
            state_root: config.state_root,
            kernel_cmdline: config.kernel_cmdline,
            memory_mib: config.memory_mib,
            vcpus: config.vcpus,
        };
        let digest = bundle_digest(&artifact)?;
        Ok(Self { digest, ..artifact })
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    fn config(&self, guest_id: String) -> QemuGuestConfig {
        QemuGuestConfig {
            id: guest_id,
            qemu: self.qemu.clone(),
            kernel: self.kernel.clone(),
            initramfs: self.initramfs.clone(),
            state_root: self.state_root.clone(),
            kernel_cmdline: self.kernel_cmdline.clone(),
            memory_mib: self.memory_mib,
            vcpus: self.vcpus,
        }
    }

    fn verify(&self) -> Result<(), WorkloadError> {
        let actual = bundle_digest(self)?;
        if actual != self.digest {
            return Err(WorkloadError::Backend("VM artifact digest mismatch".into()));
        }
        Ok(())
    }
}

/// Registry-backed QEMU adapter for local development workloads.
pub struct QemuVmWorkloadBackend {
    disposable: bool,
    journal_path: PathBuf,
    _writer_lock: File,
    artifacts: BTreeMap<String, QemuVmArtifact>,
    records: BTreeMap<WorkloadId, VmRecord>,
    managers: BTreeMap<WorkloadId, QemuGuestManager>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VmRecord {
    id: String,
    revision: u64,
    artifact_digest: String,
    phase: VmRecordPhase,
    guest_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum VmRecordPhase {
    Starting,
    Running,
    Stopping,
    Stopped,
    Uncertain,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VmJournal {
    format: u32,
    records: Vec<VmRecord>,
}

impl QemuVmWorkloadBackend {
    pub fn open(
        journal_path: impl Into<PathBuf>,
        artifacts: impl IntoIterator<Item = QemuVmArtifact>,
    ) -> Result<Self, WorkloadError> {
        let journal_path = journal_path.into();
        let parent = journal_path
            .parent()
            .ok_or(WorkloadError::Invalid("VM journal path"))?;
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o022 != 0
        {
            return Err(WorkloadError::Backend(
                "VM journal parent must be private and locally owned".into(),
            ));
        }
        let lock_path = journal_path.with_extension("lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(lock_path)?;
        let lock_metadata = lock.metadata()?;
        if !lock_metadata.is_file()
            || lock_metadata.uid() != unsafe { libc::geteuid() }
            || lock_metadata.mode() & 0o077 != 0
        {
            return Err(WorkloadError::Backend(
                "VM journal lock must be private and locally owned".into(),
            ));
        }
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(WorkloadError::Backend("VM journal is already open".into()));
        }
        let mut catalog = BTreeMap::new();
        for artifact in artifacts {
            artifact.verify()?;
            if catalog.insert(artifact.digest.clone(), artifact).is_some() {
                return Err(WorkloadError::Invalid("duplicate VM artifact digest"));
            }
        }
        let records = load_records(&journal_path)?;
        Ok(Self {
            disposable: false,
            journal_path,
            _writer_lock: lock,
            artifacts: catalog,
            records,
            managers: BTreeMap::new(),
        })
    }

    fn persist(&self) -> Result<(), WorkloadError> {
        let bytes = serde_json::to_vec(&VmJournal {
            format: JOURNAL_FORMAT,
            records: self.records.values().cloned().collect(),
        })
        .map_err(|_| WorkloadError::CorruptState)?;
        let parent = self.journal_path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temp = parent.join(format!(
            ".vm-workloads-{}-{sequence}.tmp",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut file = options.open(&temp)?;
        let result = (|| -> io::Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temp, &self.journal_path)?;
            File::open(parent)?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result.map_err(WorkloadError::Io)
    }

    fn artifact(&self, digest: &str) -> Result<&QemuVmArtifact, WorkloadError> {
        self.artifacts
            .get(&digest.to_ascii_lowercase())
            .ok_or_else(|| WorkloadError::Backend("VM artifact is not registered".into()))
    }

    fn manager(&mut self, id: &WorkloadId) -> Result<&mut QemuGuestManager, WorkloadError> {
        if !self.managers.contains_key(id) {
            let record = self.records.get(id).ok_or(WorkloadError::MissingWorkload)?;
            let artifact = self.artifact(&record.artifact_digest)?.clone();
            let manager = QemuGuestManager::reopen(artifact.config(record.guest_id.clone()))
                .map_err(guest_error)?;
            self.managers.insert(id.clone(), manager);
        }
        Ok(self.managers.get_mut(id).unwrap())
    }
}

impl WorkloadBackend for QemuVmWorkloadBackend {
    fn capabilities(&self) -> BackendCapabilities {
        let mut capabilities = BackendCapabilities::default();
        // The local registry pins the exact inputs and they are re-hashed
        // immediately before every launch. No VM resource or isolation claim
        // is made by this development adapter.
        capabilities.declare(
            WorkloadCapability::TrustedArtifactVerification,
            EnforcementLevel::Hard,
        );
        capabilities
    }

    fn inspect(&mut self, id: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
        let Some(record) = self.records.get(id).cloned() else {
            return Ok(WorkloadObserved::absent());
        };
        match record.phase {
            VmRecordPhase::Stopped => Ok(WorkloadObserved {
                phase: ObservedPhase::Stopped,
                applied_revision: Some(record.revision),
                failure: None,
            }),
            VmRecordPhase::Uncertain => Ok(lost()),
            VmRecordPhase::Starting | VmRecordPhase::Running | VmRecordPhase::Stopping => {
                match self.manager(id) {
                    Ok(manager) if manager.phase() == GuestPhase::Running => Ok(WorkloadObserved {
                        phase: ObservedPhase::Running,
                        applied_revision: Some(record.revision),
                        failure: None,
                    }),
                    Ok(manager) if manager.phase() == GuestPhase::Stopped => Ok(WorkloadObserved {
                        phase: ObservedPhase::Stopped,
                        applied_revision: Some(record.revision),
                        failure: None,
                    }),
                    Ok(_) => Ok(lost()),
                    Err(_) => Ok(lost()),
                }
            }
        }
    }

    fn apply(&mut self, desired: &WorkloadDesired) -> Result<(), WorkloadError> {
        desired.validate()?;
        if desired.backend != BackendKind::VirtualMachine {
            return Err(WorkloadError::Backend("VM backend kind mismatch".into()));
        }
        if desired.phase == DesiredPhase::Prepared {
            let observed = self.inspect(&desired.id)?;
            if (observed.phase == ObservedPhase::Absent && observed.applied_revision.is_none())
                || observed.phase == ObservedPhase::Stopped
            {
                return Ok(());
            }
            return Err(WorkloadError::Lost);
        }
        match desired.phase {
            DesiredPhase::Prepared => Err(WorkloadError::Lost),
            DesiredPhase::Running => {
                let artifact = self.artifact(&desired.artifact_digest)?.clone();
                artifact.verify()?;
                if let Some(existing) = self.records.get(&desired.id).cloned() {
                    if existing.revision == desired.revision
                        && existing.artifact_digest == desired.artifact_digest
                        && existing.phase == VmRecordPhase::Running
                    {
                        if self.manager(&desired.id)?.phase() == GuestPhase::Running {
                            return Ok(());
                        }
                        return Err(WorkloadError::Lost);
                    }
                    if existing.phase != VmRecordPhase::Stopped {
                        self.manager(&desired.id)?.stop().map_err(guest_error)?;
                        self.managers.remove(&desired.id);
                    }
                }
                let guest_id = guest_id(&desired.id, desired.revision);
                let record = VmRecord {
                    id: desired.id.as_str().to_owned(),
                    revision: desired.revision,
                    artifact_digest: desired.artifact_digest.to_ascii_lowercase(),
                    phase: VmRecordPhase::Starting,
                    guest_id: guest_id.clone(),
                };
                self.records.insert(desired.id.clone(), record);
                self.persist()?;
                let config = artifact.config(guest_id);
                let manager = if self.disposable {
                    QemuGuestManager::start_disposable(config)
                } else {
                    QemuGuestManager::start(config)
                }
                .map_err(guest_error)?;
                self.managers.insert(desired.id.clone(), manager);
                self.records.get_mut(&desired.id).unwrap().phase = VmRecordPhase::Running;
                self.persist()
            }
            DesiredPhase::Stopped => {
                let Some(record) = self.records.get(&desired.id).cloned() else {
                    self.records.insert(
                        desired.id.clone(),
                        VmRecord {
                            id: desired.id.as_str().to_owned(),
                            revision: desired.revision,
                            artifact_digest: desired.artifact_digest.to_ascii_lowercase(),
                            phase: VmRecordPhase::Stopped,
                            guest_id: guest_id(&desired.id, desired.revision),
                        },
                    );
                    return self.persist();
                };
                self.records.get_mut(&desired.id).unwrap().phase = VmRecordPhase::Stopping;
                self.records.get_mut(&desired.id).unwrap().revision = desired.revision;
                self.persist()?;
                if record.phase != VmRecordPhase::Stopped {
                    let result = self.manager(&desired.id)?.stop();
                    if let Err(error) = result {
                        self.records.get_mut(&desired.id).unwrap().phase = VmRecordPhase::Uncertain;
                        let _ = self.persist();
                        return Err(guest_error(error));
                    }
                }
                self.managers.remove(&desired.id);
                self.records.get_mut(&desired.id).unwrap().phase = VmRecordPhase::Stopped;
                self.persist()
            }
        }
    }
}

/// Reconcile one explicitly admitted, disposable development bundle in a fresh
/// private directory. No adoption, retries or application grants are supported.
pub fn reconcile_disposable(
    artifact: QemuVmArtifact,
    requirements: crate::workload::WorkloadRequirements,
) -> Result<Vec<u8>, WorkloadError> {
    use crate::workload::{reconcile_workload, LocalWorkloadStore};
    let root = artifact.state_root.clone();
    let digest = artifact.digest.clone();
    let id = WorkloadId::parse("appimage")?;
    let mut backend = QemuVmWorkloadBackend::open(root.join("vm.json"), [artifact])?;
    let mut store = LocalWorkloadStore::open(root.join("desired.json"))?;
    if !backend.records.is_empty() || store.snapshot().revision() != 0 {
        return Err(WorkloadError::Invalid("disposable state already used"));
    }
    backend.disposable = true;
    store.set_desired_with_requirements(
        id.clone(),
        BackendKind::VirtualMachine,
        DesiredPhase::Running,
        &digest,
        requirements,
    )?;
    // Include cold TCG firmware and kernel startup in the outer deadline.
    // The guest independently limits AppRun to eight seconds.
    let deadline = Instant::now() + Duration::from_secs(60);
    let started = reconcile_workload(&mut store, &mut backend, &id);
    // Reap even when persisting the post-start observation failed. Never
    // attempt to adopt or kill a process from a previous invocation.
    let Some(manager) = backend.managers.get_mut(&id) else {
        started?;
        return Err(WorkloadError::Lost);
    };
    let result = manager.finish_disposable(if started.is_ok() {
        deadline
    } else {
        Instant::now()
    });
    if manager.phase() != GuestPhase::Stopped {
        return Err(WorkloadError::Lost);
    }
    store.set_desired(
        id.clone(),
        BackendKind::VirtualMachine,
        DesiredPhase::Stopped,
        digest,
    )?;
    reconcile_workload(&mut store, &mut backend, &id)?;
    started?;
    result.map_err(guest_error)
}

fn load_records(path: &Path) -> Result<BTreeMap<WorkloadId, VmRecord>, WorkloadError> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_JOURNAL_BYTES
    {
        return Err(WorkloadError::CorruptState);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
    let journal: VmJournal =
        serde_json::from_slice(&bytes).map_err(|_| WorkloadError::CorruptState)?;
    if journal.format != JOURNAL_FORMAT {
        return Err(WorkloadError::CorruptState);
    }
    let mut records = BTreeMap::new();
    for record in journal.records {
        let id = WorkloadId::parse(record.id.clone())?;
        if record.revision == 0
            || !valid_digest(&record.artifact_digest)
            || record.guest_id.len() > 64
            || records.insert(id, record).is_some()
        {
            return Err(WorkloadError::CorruptState);
        }
    }
    Ok(records)
}

fn bundle_digest(artifact: &QemuVmArtifact) -> Result<String, WorkloadError> {
    let data = serde_json::to_vec(&(
        "ozma.qemu-vm-artifact/1",
        digest_file(&artifact.qemu)?,
        digest_file(&artifact.kernel)?,
        digest_file(&artifact.initramfs)?,
        &artifact.kernel_cmdline,
        artifact.memory_mib,
        artifact.vcpus,
    ))
    .map_err(|_| WorkloadError::Invalid("VM artifact bundle"))?;
    Ok(format!("{:x}", Sha256::digest(data)))
}

fn digest_file(path: &Path) -> Result<String, WorkloadError> {
    if !path.is_absolute() {
        return Err(WorkloadError::Backend(
            "VM input path must be absolute".into(),
        ));
    }
    let owner_uid = unsafe { libc::geteuid() };
    let components = path.components().collect::<Vec<_>>();
    let mut current = PathBuf::new();
    for (index, component) in components.iter().enumerate() {
        match component {
            std::path::Component::RootDir | std::path::Component::Normal(_) => {
                current.push(component.as_os_str());
            }
            _ => {
                return Err(WorkloadError::Backend(
                    "VM input path contains a non-canonical component".into(),
                ));
            }
        }
        let metadata = fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() {
            return Err(WorkloadError::Backend(
                "VM input path traverses a symbolic link".into(),
            ));
        }
        if index + 1 == components.len() {
            if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o222 != 0 {
                return Err(WorkloadError::Backend(
                    "VM input is not a locally owned immutable file".into(),
                ));
            }
        } else if !metadata.is_dir()
            || (metadata.uid() != owner_uid && metadata.uid() != 0)
            || (metadata.mode() & 0o022 != 0
                && !(metadata.uid() == 0 && metadata.mode() & 0o1000 != 0))
        {
            return Err(WorkloadError::Backend(
                "VM input path has an untrusted directory".into(),
            ));
        }
    }
    if components.is_empty() {
        return Err(WorkloadError::Backend("VM input path is empty".into()));
    }
    let bytes = fs::read(path)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn guest_id(id: &WorkloadId, revision: u64) -> String {
    let digest = Sha256::digest(format!("{}:{revision}", id.as_str()).as_bytes());
    format!("w-{}", hex_digest(&digest)[..40].to_owned())
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn lost() -> WorkloadObserved {
    WorkloadObserved {
        phase: ObservedPhase::Lost,
        applied_revision: None,
        failure: Some(FailureCode::Unknown),
    }
}

fn guest_error(error: impl std::fmt::Display) -> WorkloadError {
    WorkloadError::Backend(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn artifact_fixture() -> (PathBuf, QemuVmArtifact) {
        let root = std::env::temp_dir().join(format!(
            "ozma-qemu-vm-backend-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let kernel = root.join("kernel");
        let initramfs = root.join("initramfs");
        let qemu = root.join("qemu-fixture");
        fs::write(&kernel, b"provisional kernel").unwrap();
        fs::write(&initramfs, b"provisional initramfs").unwrap();
        fs::set_permissions(&kernel, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&initramfs, fs::Permissions::from_mode(0o444)).unwrap();
        fs::copy(std::env::current_exe().unwrap(), &qemu).unwrap();
        fs::set_permissions(&qemu, fs::Permissions::from_mode(0o555)).unwrap();
        let artifact = QemuVmArtifact::new(QemuGuestConfig {
            id: "unused-template-id".into(),
            qemu,
            kernel,
            initramfs,
            state_root: root.join("guests"),
            kernel_cmdline: "console=ttyS0".into(),
            memory_mib: 256,
            vcpus: 1,
        })
        .unwrap();
        (root, artifact)
    }

    #[test]
    fn disposable_denies_unsupported_requirements_before_launch() {
        let (root, artifact) = artifact_fixture();
        fs::create_dir(&artifact.state_root).unwrap();
        fs::set_permissions(&artifact.state_root, fs::Permissions::from_mode(0o700)).unwrap();
        let mut requirements = crate::workload::WorkloadRequirements::default();
        requirements
            .require_hard
            .insert(WorkloadCapability::NetworkIsolation);
        assert!(reconcile_disposable(artifact.clone(), requirements).is_err());
        let store =
            crate::workload::LocalWorkloadStore::open(artifact.state_root.join("desired.json"))
                .unwrap();
        assert_eq!(
            store
                .snapshot()
                .observed(&WorkloadId::parse("appimage").unwrap())
                .unwrap()
                .failure,
            Some(FailureCode::ResourceDenied)
        );
        assert!(!artifact.state_root.join("vm.json").exists());
        assert!(matches!(
            reconcile_disposable(artifact, Default::default()),
            Err(WorkloadError::Invalid("disposable state already used"))
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn local_bundle_digest_pins_all_guest_inputs() {
        use std::os::unix::fs::symlink;
        let (root, artifact) = artifact_fixture();
        assert_eq!(artifact.digest().len(), 64);
        artifact.verify().unwrap();
        let linked_root = root.join("linked-root");
        symlink(&root, &linked_root).unwrap();
        assert!(digest_file(&linked_root.join("kernel")).is_err());
        fs::set_permissions(&artifact.initramfs, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&artifact.initramfs, b"changed after registration").unwrap();
        assert!(artifact.verify().is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn qemu_backend_advertises_only_artifact_verification() {
        let (root, artifact) = artifact_fixture();
        let state = root.join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let backend =
            QemuVmWorkloadBackend::open(state.join("workloads.json"), [artifact]).unwrap();
        assert_eq!(
            backend
                .capabilities()
                .enforcement(WorkloadCapability::TrustedArtifactVerification),
            EnforcementLevel::Hard
        );
        assert_eq!(
            backend
                .capabilities()
                .enforcement(WorkloadCapability::CpuMemoryLimits),
            EnforcementLevel::Unsupported
        );
        drop(backend);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn invalid_desired_record_is_rejected_before_artifact_lookup() {
        let root = std::env::temp_dir().join(format!(
            "ozma-qemu-vm-backend-invalid-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let mut backend = QemuVmWorkloadBackend::open(root.join("workloads.json"), []).unwrap();
        let desired = WorkloadDesired {
            id: WorkloadId::parse("invalid-artifact").unwrap(),
            revision: 1,
            backend: BackendKind::VirtualMachine,
            phase: DesiredPhase::Running,
            artifact_digest: "invalid".into(),
            requirements: Default::default(),
            admission_reservation_id: None,
        };
        assert!(matches!(
            backend.apply(&desired),
            Err(WorkloadError::Invalid("artifact digest"))
        ));
        assert!(backend.records.is_empty());
        drop(backend);
        fs::remove_dir_all(root).unwrap();
    }
}
