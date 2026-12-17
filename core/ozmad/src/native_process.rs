//! Linux native-process backend with a local immutable-artifact registry.
//!
//! The default mode uses process groups for best-effort stop. An explicitly
//! configured cgroup mode adds descendant cleanup, resource limits, and a
//! per-workload UID, but does not provide namespace, seccomp, MAC, or general
//! filesystem/network isolation.
//! An unresolved launch or a process found after backend restart is reported
//! as `Lost`; this backend never signals a PID or process group it did not
//! create and retain in the current process.

use crate::cgroup_v2::{CgroupManager, Limits, WorkloadCgroup, WorkloadUidAllocator};
use crate::workload::{
    BackendCapabilities, BackendKind, DesiredPhase, FailureCode, LaunchSecret, ObservedPhase,
    WorkloadBackend, WorkloadDesired, WorkloadError, WorkloadId, WorkloadObserved,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

// Unpublished development journal. Format 2 adds process identity and trusted
// dispatch/fencing binding; no v1 compatibility path is required.
const JOURNAL_FORMAT: u32 = 3;
const MAX_JOURNAL_BYTES: u64 = 1024 * 1024;
const MAX_REGISTERED_ARGS: usize = 256;
const MAX_ARGUMENT_BYTES: usize = 4096;
const MAX_ARGUMENT_TOTAL_BYTES: usize = 32 * 1024;
const MAX_ENVIRONMENT_BYTES: usize = 16 * 1024;
const DEFAULT_STOP_GRACE: Duration = Duration::from_millis(300);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone)]
pub struct RegisteredArtifact {
    digest: String,
    executable: PathBuf,
    arguments: Vec<String>,
    environment: BTreeMap<String, String>,
}

/// Trusted lifecycle binding required before a cgroup process can be held as
/// an adoption candidate. This must come from authorized O1 context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdoptionBinding {
    pub dispatch_id: String,
    pub generation: u64,
    pub fencing_epoch: u64,
}

impl AdoptionBinding {
    fn validate(&self) -> Result<(), WorkloadError> {
        let valid_id = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        };
        if !valid_id(&self.dispatch_id) || self.generation == 0 || self.fencing_epoch == 0 {
            return Err(WorkloadError::Invalid("adoption binding"));
        }
        Ok(())
    }
}

impl RegisteredArtifact {
    /// Register an executable from trusted local configuration. Remote
    /// workload requests select only the digest; they cannot supply paths,
    /// arguments, or environment values.
    pub fn new(
        digest: impl Into<String>,
        executable: impl Into<PathBuf>,
        arguments: Vec<String>,
        environment: BTreeMap<String, String>,
    ) -> Result<Self, WorkloadError> {
        let digest = digest.into().to_ascii_lowercase();
        if !valid_digest(&digest) {
            return Err(WorkloadError::Invalid("registered artifact digest"));
        }
        if arguments.len() > MAX_REGISTERED_ARGS
            || arguments
                .iter()
                .any(|arg| arg.len() > MAX_ARGUMENT_BYTES || arg.contains('\0'))
            || arguments.iter().map(String::len).sum::<usize>() > MAX_ARGUMENT_TOTAL_BYTES
        {
            return Err(WorkloadError::Invalid("registered arguments"));
        }
        let mut env_bytes = 0usize;
        for (key, value) in &environment {
            if !valid_env_key(key) || key.starts_with("OZMA_") || value.contains('\0') {
                return Err(WorkloadError::Invalid("registered environment"));
            }
            env_bytes = env_bytes
                .saturating_add(key.len())
                .saturating_add(value.len());
        }
        if env_bytes > MAX_ENVIRONMENT_BYTES {
            return Err(WorkloadError::Invalid("registered environment"));
        }
        let executable = executable.into();
        if !executable.is_absolute() {
            return Err(WorkloadError::Invalid("registered executable path"));
        }
        Ok(Self {
            digest,
            executable,
            arguments,
            environment,
        })
    }

    /// Verify a trusted static artifact at configuration load time. Starts
    /// still reopen and verify the file immediately before execution.
    pub fn verify(&self, expected_owner_uid: u32) -> Result<(), WorkloadError> {
        let executable = open_verified_executable(self, expected_owner_uid)?;
        if executable.metadata()?.mode() & 0o001 == 0 {
            return Err(WorkloadError::Backend(
                "contained artifact must be executable by its assigned UID".into(),
            ));
        }
        Ok(())
    }
}

/// Immutable set of locally approved programs. The owner UID is a policy
/// input; production callers should use the trusted image/package owner.
#[derive(Debug)]
pub struct ArtifactRegistry {
    expected_owner_uid: u32,
    artifacts: BTreeMap<String, RegisteredArtifact>,
}

impl ArtifactRegistry {
    pub fn new(expected_owner_uid: u32) -> Self {
        Self {
            expected_owner_uid,
            artifacts: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, artifact: RegisteredArtifact) -> Result<(), WorkloadError> {
        if self.artifacts.contains_key(&artifact.digest) {
            return Err(WorkloadError::Invalid("duplicate registered artifact"));
        }
        self.artifacts.insert(artifact.digest.clone(), artifact);
        Ok(())
    }

    fn get(&self, digest: &str) -> Result<&RegisteredArtifact, WorkloadError> {
        self.artifacts
            .get(&digest.to_ascii_lowercase())
            .ok_or_else(|| WorkloadError::Backend("artifact is not locally registered".into()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum JournalState {
    Launching,
    Running,
    Stopping,
    Stopped,
    StartFailed,
    Exited,
    Uncertain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalRecord {
    workload_id: String,
    revision: u64,
    artifact_digest: String,
    state: JournalState,
    pid: Option<u32>,
    identity: Option<AdoptionIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdoptionIdentity {
    boot_id: String,
    pid_start_time: u64,
    workload_uid: u32,
    workload_gid: u32,
    cgroup_leaf: String,
    binding: Option<AdoptionBinding>,
    reconnect_handle_digest: Option<String>,
    adoption_receipt: Option<AdoptionReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdoptionReceipt {
    version: u32,
    receipt_digest: String,
    binding: AdoptionBinding,
    capability_binding_digest: String,
    peer_pid: u32,
    reconnect_handle_digest: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedJournal {
    format: u32,
    records: Vec<JournalRecord>,
    reclamation_samples: BTreeMap<String, PersistedReclamationSamples>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedReclamationSamples {
    fence_revision: u64,
    before: crate::cgroup_v2::MemorySample,
    after: crate::cgroup_v2::MemorySample,
}

struct ActiveChild {
    child: Child,
    revision: u64,
    cgroup: Option<WorkloadCgroup>,
}

#[cfg_attr(not(feature = "qemu-smoke"), allow(dead_code))]
struct HeldRecovery {
    pid: u32,
    pidfd: File,
    cgroup: WorkloadCgroup,
}

struct AdoptedProcess {
    pid: u32,
    pidfd: File,
    cgroup: WorkloadCgroup,
    revision: u64,
}

struct CgroupLaunchConfig {
    manager: CgroupManager,
    uid_allocator: WorkloadUidAllocator,
    limits: Limits,
}

pub struct NativeProcessBackend {
    journal_path: PathBuf,
    // Held for the backend lifetime so a second supervisor cannot inspect,
    // adopt, or control the same cgroup while this owner is alive.
    _owner_lock: File,
    // Separate journals can still target one delegated cgroup root, so that
    // namespace has its own host-wide exclusion lock as well.
    _cgroup_owner_lock: Option<File>,
    registry: ArtifactRegistry,
    records: BTreeMap<WorkloadId, JournalRecord>,
    active: BTreeMap<WorkloadId, ActiveChild>,
    adopted: BTreeMap<WorkloadId, AdoptedProcess>,
    pending_launches: BTreeMap<WorkloadId, LaunchSecret>,
    pending_adoption_bindings: BTreeMap<WorkloadId, AdoptionBinding>,
    recovered_uncertain: BTreeSet<WorkloadId>,
    reclamation_samples: BTreeMap<WorkloadId, PersistedReclamationSamples>,
    // A fully identity-checked process can be held by pidfd while recovery
    // waits for the separate worker reconnect/adoption proof. Holding it does
    // not grant a worker session or permit effects.
    held_recovery: BTreeMap<WorkloadId, HeldRecovery>,
    stop_grace: Duration,
    cgroup: Option<CgroupLaunchConfig>,
    #[cfg(feature = "qemu-smoke")]
    allow_uncontained_development_apply: bool,
    #[cfg(test)]
    allow_uncontained_test_launch: bool,
}

impl NativeProcessBackend {
    /// Apply the synthetic O1 development endpoint's host launch without a
    /// containment adapter. Artifact verification remains mandatory and this
    /// path refuses any caller that explicitly requires hard containment.
    #[cfg(feature = "qemu-smoke")]
    pub(crate) fn apply_uncontained_development(
        &mut self,
        desired: &WorkloadDesired,
    ) -> Result<(), WorkloadError> {
        if desired
            .requirements
            .require_hard
            .contains(&crate::workload::WorkloadCapability::ProcessTreeContainment)
        {
            return Err(WorkloadError::Backend(
                "uncontained development apply cannot satisfy explicit containment".into(),
            ));
        }
        if self
            .capabilities()
            .enforcement(crate::workload::WorkloadCapability::ProcessTreeContainment)
            != crate::workload::EnforcementLevel::Unsupported
        {
            return Err(WorkloadError::Backend(
                "uncontained development apply requires unsupported containment".into(),
            ));
        }
        self.allow_uncontained_development_apply = true;
        let result = WorkloadBackend::apply(self, desired);
        self.allow_uncontained_development_apply = false;
        result
    }

    /// Bind the next launch to trusted dispatch generation and fencing state.
    /// Adoption remains disabled unless this is durably recorded before start.
    pub fn bind_adoption_context(
        &mut self,
        id: &WorkloadId,
        binding: AdoptionBinding,
    ) -> Result<(), WorkloadError> {
        binding.validate()?;
        if self.active.contains_key(id)
            || self
                .records
                .get(id)
                .is_some_and(|record| record.pid.is_some())
        {
            return Err(WorkloadError::Backend(
                "adoption binding conflicts with workload state".into(),
            ));
        }
        if self
            .pending_adoption_bindings
            .get(id)
            .is_some_and(|current| current != &binding)
        {
            return Err(WorkloadError::Backend(
                "adoption binding conflicts with pending launch".into(),
            ));
        }
        self.pending_adoption_bindings.insert(id.clone(), binding);
        Ok(())
    }

    /// Compare the persisted launch binding with current trusted dispatch
    /// state. A match is necessary for recovery but does not authenticate the
    /// worker or activate its session; the caller must still require a fresh
    /// reconnect proof and durable adoption receipt.
    pub fn recovery_binding_matches(
        &self,
        id: &WorkloadId,
        current: &AdoptionBinding,
    ) -> Result<bool, WorkloadError> {
        current.validate()?;
        Ok(
            (self.held_recovery.contains_key(id) || self.adopted.contains_key(id))
                && self
                    .records
                    .get(id)
                    .and_then(|record| record.identity.as_ref())
                    .and_then(|identity| identity.binding.as_ref())
                    == Some(current),
        )
    }

    /// Commit a durable receipt after the worker reconnect listener has
    /// authenticated the presented reconnect credential and supplied kernel
    /// peer credentials. This records proof but deliberately leaves the
    /// workload held/Lost until owner transfer and resource readmission are
    /// composed by the caller.
    pub fn commit_recovery_adoption_receipt(
        &mut self,
        id: &WorkloadId,
        proof: &crate::capability_worker_channel::AuthenticatedWorkerReconnect,
    ) -> Result<String, WorkloadError> {
        let current = AdoptionBinding {
            dispatch_id: proof.binding.dispatch_id.clone(),
            generation: proof.binding.generation,
            fencing_epoch: proof.binding.resource_fencing_epoch,
        };
        current.validate()?;
        let held_candidate =
            self.held_recovery.contains_key(id) && self.recovered_uncertain.contains(id);
        let already_adopted = self.adopted.contains_key(id);
        if !held_candidate && !already_adopted {
            return Err(WorkloadError::Lost);
        }
        let record = self
            .records
            .get(id)
            .cloned()
            .ok_or(WorkloadError::CorruptState)?;
        let identity = record
            .identity
            .as_ref()
            .ok_or(WorkloadError::CorruptState)?;
        let expected_digest = identity
            .reconnect_handle_digest
            .as_deref()
            .ok_or(WorkloadError::Lost)?;
        if record.pid != Some(proof.peer_pid)
            || identity.binding.as_ref() != Some(&current)
            || proof.binding.workload_id != id.as_str()
            || !valid_digest(expected_digest)
            || proof.reconnect_handle_digest != expected_digest
        {
            return Err(WorkloadError::Lost);
        }
        let Some(_candidate) = self.validate_recovery_candidate(id)? else {
            return Err(WorkloadError::Lost);
        };
        let launch_binding_bytes =
            serde_json::to_vec(&proof.binding).map_err(|_| WorkloadError::CorruptState)?;
        let capability_binding_digest = format!("{:x}", Sha256::digest(&launch_binding_bytes));
        let receipt_digest = adoption_receipt_digest(
            id,
            record.revision,
            &current,
            proof.peer_pid,
            expected_digest,
            &capability_binding_digest,
        );
        if let Some(existing) = identity.adoption_receipt.as_ref() {
            return if existing.receipt_digest == receipt_digest
                && existing.binding == current
                && existing.peer_pid == proof.peer_pid
            {
                Ok(receipt_digest)
            } else {
                Err(WorkloadError::Lost)
            };
        }
        let mut updated = record.clone();
        updated
            .identity
            .as_mut()
            .ok_or(WorkloadError::CorruptState)?
            .adoption_receipt = Some(AdoptionReceipt {
            version: 1,
            receipt_digest: receipt_digest.clone(),
            binding: current,
            capability_binding_digest,
            peer_pid: proof.peer_pid,
            reconnect_handle_digest: expected_digest.to_owned(),
        });
        self.write_record(id, updated)?;
        Ok(receipt_digest)
    }

    /// Transfer the pidfd-pinned worker into backend ownership only after the
    /// O1 owner has committed the adoption receipt and revalidated the exact
    /// current resource lease. The journal is committed before the candidate
    /// leaves the held state, so a crash reopens as Uncertain and is checked
    /// again rather than spawning a replacement.
    pub(crate) fn activate_recovery_adoption(
        &mut self,
        id: &WorkloadId,
        receipt_digest: &str,
        readmission: &crate::mesh_local_admission::ResourceLeaseReadmissionProof,
    ) -> Result<(), WorkloadError> {
        let binding = &readmission.binding;
        let lease = &readmission.lease;
        binding.validate().map_err(|_| WorkloadError::Lost)?;
        if binding.workload_id != id.as_str()
            || binding.resource_lease_id != lease.lease_id
            || binding.resource_fencing_epoch != lease.fencing_token
            || lease.expires_at_ms <= readmission.readmitted_at_ms
            || !matches!(lease.phase, crate::resource_graph_lease::LeasePhase::Active)
        {
            return Err(WorkloadError::Lost);
        }
        if let Some(adopted) = self.adopted.get(id) {
            let record = self.records.get(id).ok_or(WorkloadError::CorruptState)?;
            let receipt = record
                .identity
                .as_ref()
                .and_then(|identity| identity.adoption_receipt.as_ref())
                .ok_or(WorkloadError::CorruptState)?;
            return if adopted.pid == receipt.peer_pid
                && receipt.receipt_digest == receipt_digest
                && adopted.revision == record.revision
            {
                Ok(())
            } else {
                Err(WorkloadError::Lost)
            };
        }
        let record = self
            .records
            .get(id)
            .cloned()
            .ok_or(WorkloadError::CorruptState)?;
        let identity = record
            .identity
            .as_ref()
            .ok_or(WorkloadError::CorruptState)?;
        let receipt = identity
            .adoption_receipt
            .as_ref()
            .ok_or(WorkloadError::Lost)?;
        let binding_digest = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(binding).map_err(|_| WorkloadError::CorruptState)?)
        );
        if receipt.receipt_digest != receipt_digest
            || receipt.capability_binding_digest != binding_digest
            || receipt.binding.dispatch_id != binding.dispatch_id
            || receipt.binding.generation != binding.generation
            || receipt.binding.fencing_epoch != binding.resource_fencing_epoch
            || record.pid != Some(receipt.peer_pid)
            || lease.workload_digest != record.artifact_digest
            || !self.held_recovery.contains_key(id)
            || !self.recovered_uncertain.contains(id)
        {
            return Err(WorkloadError::Lost);
        }
        let held = self.held_recovery.get(id).ok_or(WorkloadError::Lost)?;
        if held.pid != receipt.peer_pid || !pidfd_is_live(&held.pidfd)? {
            return Err(WorkloadError::Lost);
        }
        let mut updated = record.clone();
        updated.state = JournalState::Running;
        self.write_record(id, updated)?;
        let held = self.held_recovery.remove(id).ok_or(WorkloadError::Lost)?;
        self.recovered_uncertain.remove(id);
        self.adopted.insert(
            id.clone(),
            AdoptedProcess {
                pid: held.pid,
                pidfd: held.pidfd,
                cgroup: held.cgroup,
                revision: record.revision,
            },
        );
        Ok(())
    }

    pub fn open(
        journal_path: impl Into<PathBuf>,
        registry: ArtifactRegistry,
    ) -> Result<Self, WorkloadError> {
        Self::open_with_stop_grace(journal_path, registry, DEFAULT_STOP_GRACE)
    }

    /// Allow uncontained process-group launches in narrowly scoped tests.
    /// This does not alter the backend's advertised enforcement capabilities.
    #[cfg(test)]
    pub(crate) fn allow_uncontained_launch_for_test(&mut self) {
        self.allow_uncontained_test_launch = true;
    }

    fn open_with_stop_grace(
        journal_path: impl Into<PathBuf>,
        registry: ArtifactRegistry,
        stop_grace: Duration,
    ) -> Result<Self, WorkloadError> {
        let journal_path = journal_path.into();
        let owner_lock = open_owner_lock(&journal_path)?;
        let mut reclamation_samples = BTreeMap::new();
        let mut records = match open_journal(&journal_path) {
            Ok(file) => {
                let metadata = file.metadata()?;
                if !metadata.is_file()
                    || metadata.mode() & 0o077 != 0
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.len() > MAX_JOURNAL_BYTES
                {
                    return Err(WorkloadError::CorruptState);
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_JOURNAL_BYTES {
                    return Err(WorkloadError::CorruptState);
                }
                let persisted: PersistedJournal =
                    serde_json::from_slice(&bytes).map_err(|_| WorkloadError::CorruptState)?;
                if persisted.format != JOURNAL_FORMAT {
                    return Err(WorkloadError::CorruptState);
                }
                for (workload_id, samples) in persisted.reclamation_samples {
                    let id = WorkloadId::parse(workload_id.clone())
                        .map_err(|_| WorkloadError::CorruptState)?;
                    if id.as_str() != workload_id
                        || validate_reclamation_samples(&samples.before, &samples.after).is_err()
                        || reclamation_samples.insert(id, samples).is_some()
                    {
                        return Err(WorkloadError::CorruptState);
                    }
                }
                let mut records = BTreeMap::new();
                for record in persisted.records {
                    validate_record(&record)?;
                    let id = WorkloadId::parse(record.workload_id.clone())
                        .map_err(|_| WorkloadError::CorruptState)?;
                    if records.insert(id, record).is_some() {
                        return Err(WorkloadError::CorruptState);
                    }
                }
                if reclamation_samples.iter().any(|(id, samples)| {
                    records.get(id).is_none_or(|record| {
                        record.state != JournalState::Stopped
                            || record.revision != samples.fence_revision
                    })
                }) {
                    return Err(WorkloadError::CorruptState);
                }
                records
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error.into()),
        };
        let recovered_uncertain = records
            .iter_mut()
            .filter_map(|(id, record)| match record.state {
                JournalState::Launching | JournalState::Running | JournalState::Stopping => {
                    record.state = JournalState::Uncertain;
                    Some(id.clone())
                }
                JournalState::Uncertain => Some(id.clone()),
                JournalState::Stopped | JournalState::StartFailed | JournalState::Exited => None,
            })
            .collect();
        Ok(Self {
            journal_path,
            _owner_lock: owner_lock,
            _cgroup_owner_lock: None,
            registry,
            records,
            active: BTreeMap::new(),
            adopted: BTreeMap::new(),
            pending_launches: BTreeMap::new(),
            pending_adoption_bindings: BTreeMap::new(),
            recovered_uncertain,
            reclamation_samples,
            held_recovery: BTreeMap::new(),
            stop_grace,
            cgroup: None,
            #[cfg(test)]
            allow_uncontained_test_launch: false,
            #[cfg(feature = "qemu-smoke")]
            allow_uncontained_development_apply: false,
        })
    }

    /// Enable hard cgroup containment and per-workload identity for launches.
    /// The caller must supply a private, delegated manager and a reserved UID
    /// range. This mode requires root plus SETUID, SETGID, and SETPCAP.
    pub fn open_with_cgroups(
        journal_path: impl Into<PathBuf>,
        registry: ArtifactRegistry,
        manager: CgroupManager,
        uid_allocator: WorkloadUidAllocator,
        limits: Limits,
    ) -> Result<Self, WorkloadError> {
        require_cgroup_privileges()?;
        limits.validate()?;
        let mut backend = Self::open(journal_path, registry)?;
        backend.hold_cgroup_owner_lock(&manager, &default_cgroup_owner_lock_dir()?)?;
        backend.cgroup = Some(CgroupLaunchConfig {
            manager,
            uid_allocator,
            limits,
        });
        backend.recover_cgroup_ownership()?;
        Ok(backend)
    }

    fn hold_cgroup_owner_lock(
        &mut self,
        manager: &CgroupManager,
        lock_dir: &Path,
    ) -> io::Result<()> {
        self._cgroup_owner_lock = Some(open_cgroup_owner_lock(manager, lock_dir)?);
        Ok(())
    }

    fn recover_cgroup_ownership(&mut self) -> Result<(), WorkloadError> {
        let stale: Vec<String> = self
            .recovered_uncertain
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        for id in stale {
            let workload_id =
                WorkloadId::parse(id.clone()).map_err(|_| WorkloadError::CorruptState)?;
            match self.validate_recovery_candidate(&workload_id) {
                Ok(Some(candidate)) => {
                    self.held_recovery.insert(workload_id, candidate);
                    continue;
                }
                Ok(None) | Err(_) => {
                    // Failed identity proof is not authority to kill a live
                    // previous owner. Keep populated or unreadable cgroups
                    // intact and leave the workload Lost.
                    let manager = &self.cgroup.as_ref().unwrap().manager;
                    if let Ok(cgroup) = manager.open_existing(&cgroup_leaf(&id)) {
                        if matches!(cgroup.is_populated(), Ok(false)) {
                            let _ = cgroup.remove_if_empty();
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_recovery_candidate(
        &self,
        id: &WorkloadId,
    ) -> Result<Option<HeldRecovery>, WorkloadError> {
        let Some(record) = self.records.get(id) else {
            return Ok(None);
        };
        let (Some(pid), Some(identity), Some(config)) =
            (record.pid, record.identity.as_ref(), self.cgroup.as_ref())
        else {
            return Ok(None);
        };
        if identity.boot_id != current_boot_id()? {
            return Ok(None);
        }
        let Some(binding) = identity.binding.as_ref() else {
            return Ok(None);
        };
        binding.validate()?;
        let cgroup = match config.manager.open_existing(&identity.cgroup_leaf) {
            Ok(cgroup) => cgroup,
            Err(_) => return Ok(None),
        };
        let members = cgroup.process_ids()?;
        if !members.contains(&pid) || process_start_time(pid)? != identity.pid_start_time {
            return Ok(None);
        }
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        let process_metadata = match fs::metadata(&proc_dir) {
            Ok(metadata) => metadata,
            Err(_) => return Ok(None),
        };
        let status = fs::read_to_string(proc_dir.join("status"))?;
        let uid = status
            .lines()
            .find_map(|line| {
                line.strip_prefix("Uid:")
                    .and_then(|v| v.split_whitespace().next())
            })
            .and_then(|value| value.parse::<u32>().ok());
        let gid = status
            .lines()
            .find_map(|line| {
                line.strip_prefix("Gid:")
                    .and_then(|v| v.split_whitespace().next())
            })
            .and_then(|value| value.parse::<u32>().ok());
        if uid != Some(identity.workload_uid)
            || gid != Some(identity.workload_gid)
            || process_metadata.uid() != identity.workload_uid
        {
            return Ok(None);
        }
        let artifact = self.registry.get(&record.artifact_digest)?;
        let mut executable = match File::open(proc_dir.join("exe")) {
            Ok(file) => file,
            Err(_) => return Ok(None),
        };
        let mut hasher = Sha256::new();
        let mut buffer = [0; 32 * 1024];
        loop {
            let read = executable.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        if format!("{:x}", hasher.finalize()) != artifact.digest {
            return Ok(None);
        }
        // pidfd pins this exact kernel process across subsequent PID reuse.
        // SAFETY: pidfd_open has no pointer parameters; successful result is
        // immediately wrapped as an owned descriptor.
        let raw_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
        if raw_fd < 0 {
            return Ok(None);
        }
        let pidfd = unsafe { File::from_raw_fd(raw_fd) };
        // PID may have exited and been reused between the initial /proc
        // reads and pidfd_open. Revalidate through the pinned numeric PID and
        // kernel cgroup membership before retaining this candidate.
        if process_start_time(pid)? != identity.pid_start_time
            || !cgroup.process_ids()?.contains(&pid)
        {
            return Ok(None);
        }
        // Re-open and hash the executable after pidfd acquisition so an exec
        // between the first digest check and pidfd_open cannot be adopted.
        let mut pinned_executable = match File::open(proc_dir.join("exe")) {
            Ok(file) => file,
            Err(_) => return Ok(None),
        };
        let mut pinned_hasher = Sha256::new();
        let mut pinned_buffer = [0; 32 * 1024];
        loop {
            let read = pinned_executable.read(&mut pinned_buffer)?;
            if read == 0 {
                break;
            }
            pinned_hasher.update(&pinned_buffer[..read]);
        }
        if format!("{:x}", pinned_hasher.finalize()) != artifact.digest {
            return Ok(None);
        }
        let mut poll = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 0) } != 0 || poll.revents != 0 {
            return Ok(None);
        }
        Ok(Some(HeldRecovery { pid, pidfd, cgroup }))
    }

    /// Confirm that `pid` is the still-running direct child retained for this
    /// workload. Keeping the Child unreaped prevents PID reuse from satisfying
    /// the check after the process exits. This is suitable for binding a
    /// worker hello to the exact process Ozmad started; it intentionally does
    /// not authorize descendants in the same process group or cgroup.
    pub fn is_live_direct_worker(
        &mut self,
        id: &WorkloadId,
        pid: u32,
    ) -> Result<bool, WorkloadError> {
        if let Some(active) = self.active.get_mut(id) {
            if active.child.id() != pid {
                return Ok(false);
            }
            return Ok(active.child.try_wait()?.is_none());
        }
        self.adopted
            .get(id)
            .filter(|adopted| adopted.pid == pid)
            .map(|adopted| pidfd_is_live(&adopted.pidfd))
            .transpose()
            .map(|value| value.unwrap_or(false))
    }

    /// Return the durable binding and reconnect-secret digest for exactly one
    /// pidfd-held recovery candidate whose direct PID is the authenticated
    /// socket peer. This does not transfer ownership or issue a session.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn recovery_candidate_for_peer(
        &self,
        peer_pid: u32,
    ) -> Option<(WorkloadId, AdoptionBinding, String)> {
        self.records.keys().find_map(|id| {
            let (pid, pidfd, cgroup) = if let Some(held) = self.held_recovery.get(id) {
                (held.pid, &held.pidfd, &held.cgroup)
            } else {
                let adopted = self.adopted.get(id)?;
                (adopted.pid, &adopted.pidfd, &adopted.cgroup)
            };
            if pid != peer_pid
                || !pidfd_is_live(pidfd).unwrap_or(false)
                || !cgroup
                    .process_ids()
                    .is_ok_and(|processes| processes.contains(&peer_pid))
            {
                return None;
            }
            let identity = self.records.get(id)?.identity.as_ref()?;
            let binding = identity.binding.clone()?;
            let reconnect_digest = identity.reconnect_handle_digest.clone()?;
            Some((id.clone(), binding, reconnect_digest))
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn is_recovery_candidate_direct_worker(
        &self,
        id: &WorkloadId,
        peer_pid: u32,
        binding: &crate::capability_launch::CapabilityLaunchBinding,
    ) -> bool {
        self.recovery_candidate_for_peer(peer_pid)
            .is_some_and(|(candidate_id, candidate, _)| {
                candidate_id == *id
                    && candidate.dispatch_id == binding.dispatch_id
                    && candidate.generation == binding.generation
                    && candidate.fencing_epoch == binding.resource_fencing_epoch
            })
    }

    fn persist(&self) -> Result<(), WorkloadError> {
        let persisted = PersistedJournal {
            format: JOURNAL_FORMAT,
            records: self.records.values().cloned().collect(),
            reclamation_samples: self
                .reclamation_samples
                .iter()
                .map(|(id, samples)| (id.as_str().to_owned(), samples.clone()))
                .collect(),
        };
        let bytes = serde_json::to_vec(&persisted).map_err(|_| WorkloadError::CorruptState)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(WorkloadError::Invalid("native process journal size"));
        }
        persist_journal(&self.journal_path, &bytes).map_err(WorkloadError::Io)
    }

    fn write_record(
        &mut self,
        id: &WorkloadId,
        record: JournalRecord,
    ) -> Result<(), WorkloadError> {
        validate_record(&record)?;
        self.records.insert(id.clone(), record);
        self.persist()
    }

    fn start(
        &mut self,
        desired: &WorkloadDesired,
        launch_secret: Option<LaunchSecret>,
    ) -> Result<(), WorkloadError> {
        let digest = desired.artifact_digest.to_ascii_lowercase();
        let artifact = self.registry.get(&digest)?.clone();
        let executable = open_verified_executable(&artifact, self.registry.expected_owner_uid)?;
        let contained = if let Some(config) = self.cgroup.as_mut() {
            if executable.metadata()?.mode() & 0o001 == 0 {
                return Err(WorkloadError::Backend(
                    "contained artifact must be executable by its assigned UID".into(),
                ));
            }
            let identity = config.uid_allocator.allocate(desired.id.as_str())?;
            Some(identity)
        } else {
            None
        };
        let fd = executable.as_raw_fd();
        let executable_path = format!("/proc/self/fd/{fd}");

        // Persist the intent before creating a process. If the supervisor dies
        // after this record, startup reports Lost rather than launching again.
        self.write_record(
            &desired.id,
            JournalRecord {
                workload_id: desired.id.as_str().to_owned(),
                revision: desired.revision,
                artifact_digest: digest,
                state: JournalState::Launching,
                pid: None,
                identity: None,
            },
        )?;

        let contained = if let Some(identity) = contained {
            let config = self.cgroup.as_ref().expect("contained mode configured");
            match create_clean_workload_cgroup(&config.manager, desired.id.as_str(), config.limits)
            {
                Ok(cgroup) => Some((identity, cgroup)),
                Err(error) => {
                    self.write_record(
                        &desired.id,
                        JournalRecord {
                            workload_id: desired.id.as_str().to_owned(),
                            revision: desired.revision,
                            artifact_digest: artifact.digest,
                            state: JournalState::StartFailed,
                            pid: None,
                            identity: None,
                        },
                    )?;
                    return Err(error.into());
                }
            }
        } else {
            None
        };

        // A capability handle is one-shot and remains only in memory. The
        // process receives it through its initial environment; it is never
        // added to the workload journal or static artifact configuration.
        let mut command = Command::new(executable_path);
        command
            .args(&artifact.arguments)
            .env_clear()
            .envs(&artifact.environment)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(secret) = launch_secret.as_ref() {
            command.envs(secret.environment());
        }
        // Keep the already-verified executable descriptor open across exec so
        // replacing the registered path cannot swap the launched inode.
        // SAFETY: this hook only clears FD_CLOEXEC on the descriptor opened
        // above; the descriptor remains owned by `executable` in the parent.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut launch_identity = None;
        let child = match if let Some((workload_identity, cgroup)) = contained {
            let binding = self.pending_adoption_bindings.get(&desired.id).cloned();
            let workload_id = desired.id.clone();
            let revision = desired.revision;
            let artifact_digest = artifact.digest.clone();
            spawn_contained(command, fd, workload_identity, cgroup, |pid| {
                let identity = AdoptionIdentity {
                    boot_id: current_boot_id().map_err(workload_error_to_io)?,
                    pid_start_time: process_start_time(pid).map_err(workload_error_to_io)?,
                    workload_uid: workload_identity.uid,
                    workload_gid: workload_identity.gid,
                    cgroup_leaf: cgroup_leaf(workload_id.as_str()),
                    binding,
                    reconnect_handle_digest: launch_secret
                        .as_ref()
                        .and_then(LaunchSecret::reconnect_handle_digest),
                    adoption_receipt: None,
                };
                // Store the candidate before writing: persist may report an
                // error after rename, so callers must treat commit outcome as
                // uncertain and must never start a replacement blindly.
                launch_identity = Some(identity.clone());
                self.write_record(
                    &workload_id,
                    JournalRecord {
                        workload_id: workload_id.as_str().to_owned(),
                        revision,
                        artifact_digest,
                        state: JournalState::Launching,
                        pid: Some(pid),
                        identity: Some(identity),
                    },
                )
                .map_err(workload_error_to_io)
            })
        } else {
            command.spawn().map(|child| (child, None))
        } {
            Ok((child, cgroup)) => (child, cgroup),
            Err(error) => {
                self.pending_adoption_bindings.remove(&desired.id);
                if launch_identity.is_some() {
                    self.recovered_uncertain.insert(desired.id.clone());
                } else {
                    self.write_record(
                        &desired.id,
                        JournalRecord {
                            workload_id: desired.id.as_str().to_owned(),
                            revision: desired.revision,
                            artifact_digest: artifact.digest,
                            state: JournalState::StartFailed,
                            pid: None,
                            identity: None,
                        },
                    )?;
                }
                return Err(WorkloadError::Backend(format!(
                    "process spawn failed: {error}"
                )));
            }
        };
        let (child, cgroup) = child;
        let pid = child.id();
        self.active.insert(
            desired.id.clone(),
            ActiveChild {
                child,
                revision: desired.revision,
                cgroup,
            },
        );
        let identity = if self.cgroup.is_some() {
            Some(launch_identity.ok_or(WorkloadError::CorruptState)?)
        } else {
            None
        };
        let record = JournalRecord {
            workload_id: desired.id.as_str().to_owned(),
            revision: desired.revision,
            artifact_digest: artifact.digest.clone(),
            state: JournalState::Running,
            pid: Some(pid),
            identity,
        };
        if let Err(error) = self.write_record(&desired.id, record) {
            // We still own this Child handle, so terminate only its group while
            // its leader remains unreaped. If confirmation fails, leave an
            // uncertain journal entry and never retry automatically.
            let stopped = self
                .stop_owned_child(&desired.id, desired.revision)
                .unwrap_or(false);
            if stopped {
                let _ = self.write_record(
                    &desired.id,
                    JournalRecord {
                        workload_id: desired.id.as_str().to_owned(),
                        revision: desired.revision,
                        artifact_digest: artifact.digest,
                        state: JournalState::Exited,
                        pid: None,
                        identity: None,
                    },
                );
            } else {
                self.recovered_uncertain.insert(desired.id.clone());
            }
            self.pending_adoption_bindings.remove(&desired.id);
            return Err(error);
        }
        self.pending_adoption_bindings.remove(&desired.id);
        Ok(())
    }

    pub(crate) fn reclamation_samples(
        &self,
        id: &WorkloadId,
        fence_revision: u64,
    ) -> Option<(
        crate::cgroup_v2::MemorySample,
        crate::cgroup_v2::MemorySample,
    )> {
        let samples = self.reclamation_samples.get(id)?;
        (samples.fence_revision == fence_revision)
            .then(|| (samples.before.clone(), samples.after.clone()))
    }

    pub(crate) fn clear_reclamation_samples(
        &mut self,
        id: &WorkloadId,
    ) -> Result<(), WorkloadError> {
        let Some(samples) = self.reclamation_samples.remove(id) else {
            return Ok(());
        };
        if let Err(error) = self.persist() {
            self.reclamation_samples.insert(id.clone(), samples);
            return Err(error);
        }
        Ok(())
    }

    fn stop_owned_child(
        &mut self,
        id: &WorkloadId,
        stopped_revision: u64,
    ) -> Result<bool, WorkloadError> {
        self.reclamation_samples.remove(id);
        if self.adopted.contains_key(id) {
            let (alive, populated) = {
                let adopted = self.adopted.get(id).ok_or(WorkloadError::CorruptState)?;
                let alive = pidfd_is_live(&adopted.pidfd)?;
                let populated = if alive {
                    true
                } else {
                    adopted.cgroup.is_populated()?
                };
                (alive, populated)
            };
            if !alive {
                if !populated {
                    let adopted = self.adopted.get(id).ok_or(WorkloadError::CorruptState)?;
                    adopted.cgroup.remove_if_empty_in_place()?;
                    self.mark_stopped(id, stopped_revision)?;
                    return Ok(true);
                }
                self.mark_uncertain(id, stopped_revision)?;
                return Ok(false);
            }
            let adopted = self.adopted.remove(id).ok_or(WorkloadError::Lost)?;
            let transition = JournalRecord {
                workload_id: id.as_str().to_owned(),
                revision: stopped_revision,
                artifact_digest: self
                    .records
                    .get(id)
                    .map(|record| record.artifact_digest.clone())
                    .ok_or(WorkloadError::CorruptState)?,
                state: JournalState::Stopping,
                pid: Some(adopted.pid),
                identity: self
                    .records
                    .get(id)
                    .and_then(|record| record.identity.clone()),
            };
            if let Err(error) = self.write_record(id, transition) {
                self.adopted.insert(id.clone(), adopted);
                return Err(error);
            }
            let before_sample = adopted.cgroup.sample_memory().ok();
            if let Err(error) = adopted.cgroup.kill_members_and_wait(Duration::from_secs(5)) {
                self.adopted.insert(id.clone(), adopted);
                self.mark_uncertain(id, stopped_revision)?;
                return Err(WorkloadError::Backend(format!(
                    "adopted cgroup stop failed: {error}"
                )));
            }
            let after_sample = adopted.cgroup.sample_memory().ok();
            if let (Some(before), Some(after)) = (before_sample, after_sample) {
                let samples = (before, after);
                if validate_reclamation_samples(&samples.0, &samples.1).is_ok() {
                    self.reclamation_samples.insert(
                        id.clone(),
                        PersistedReclamationSamples {
                            fence_revision: stopped_revision,
                            before: samples.0,
                            after: samples.1,
                        },
                    );
                }
            }
            self.mark_stopped(id, stopped_revision)?;
            if let Err(error) = adopted.cgroup.remove_if_empty_in_place() {
                return Err(error.into());
            }
            return Ok(true);
        }
        let Some(mut active) = self.active.remove(id) else {
            return Ok(false);
        };
        if let Some(cgroup) = active.cgroup.take() {
            let transition = JournalRecord {
                workload_id: id.as_str().to_owned(),
                revision: stopped_revision,
                artifact_digest: self
                    .records
                    .get(id)
                    .map(|record| record.artifact_digest.clone())
                    .ok_or(WorkloadError::CorruptState)?,
                state: JournalState::Stopping,
                pid: Some(active.child.id()),
                identity: self
                    .records
                    .get(id)
                    .and_then(|record| record.identity.clone()),
            };
            let journal_transition_error = self.write_record(id, transition).err();
            let before_sample = cgroup.sample_memory().ok();
            let result = cgroup.kill_and_reap_timeout(&mut active.child, Duration::from_secs(5));
            match result {
                Ok(_) => {
                    let after_sample = cgroup.sample_memory().ok();
                    if let (Some(before), Some(after)) = (before_sample, after_sample) {
                        if validate_reclamation_samples(&before, &after).is_ok() {
                            self.reclamation_samples.insert(
                                id.clone(),
                                PersistedReclamationSamples {
                                    fence_revision: stopped_revision,
                                    before,
                                    after,
                                },
                            );
                        }
                    }
                    self.mark_stopped(id, stopped_revision)?;
                    cgroup.remove_if_empty()?;
                    if let Some(error) = journal_transition_error {
                        return Err(error);
                    }
                    return Ok(true);
                }
                Err(error) => {
                    self.mark_uncertain(id, active.revision)?;
                    return Err(WorkloadError::Backend(format!(
                        "cgroup workload cleanup failed: {error}"
                    )));
                }
            }
        }
        let pid = active.child.id() as libc::pid_t;
        if active.child.try_wait()?.is_some() {
            if process_group_exists(pid) {
                self.mark_uncertain(id, active.revision)?;
                return Ok(false);
            }
            self.mark_stopped(id, active.revision)?;
            return Ok(true);
        }
        let transition_record = JournalRecord {
            workload_id: id.as_str().to_owned(),
            revision: active.revision,
            artifact_digest: self
                .records
                .get(id)
                .map(|record| record.artifact_digest.clone())
                .ok_or(WorkloadError::CorruptState)?,
            state: JournalState::Stopping,
            pid: Some(pid as u32),
            identity: self
                .records
                .get(id)
                .and_then(|record| record.identity.clone()),
        };
        // Failure to update the journal must not make us discard the live
        // Child handle without attempting a safe stop. The older durable
        // Launching/Running record still causes Lost on the next restart.
        let journal_transition_error = self.write_record(id, transition_record).err();
        if let Err(error) = signal_owned_group(pid, libc::SIGTERM) {
            self.recovered_uncertain.insert(id.clone());
            let _ = self.mark_uncertain(id, active.revision);
            return Err(WorkloadError::Backend(format!(
                "cannot signal owned group: {error}"
            )));
        }
        let deadline = Instant::now() + self.stop_grace;
        loop {
            if active.child.try_wait()?.is_some() {
                let group_gone = !process_group_exists(pid);
                if group_gone {
                    self.mark_stopped(id, active.revision)?;
                    if let Some(error) = journal_transition_error {
                        return Err(error);
                    }
                    return Ok(true);
                }
                self.mark_uncertain(id, active.revision)?;
                return Ok(false);
            }
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(POLL_INTERVAL);
        }
        // While the unreaped group leader remains our child, its PID cannot be
        // reused. If it exited during the race, do not signal the numeric PGID.
        if active.child.try_wait()?.is_some() {
            self.mark_uncertain(id, active.revision)?;
            return Ok(false);
        }
        if let Err(error) = signal_owned_group(pid, libc::SIGKILL) {
            self.recovered_uncertain.insert(id.clone());
            let _ = self.mark_uncertain(id, active.revision);
            return Err(WorkloadError::Backend(format!(
                "cannot escalate owned group: {error}"
            )));
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if active.child.try_wait()?.is_some() {
                if !process_group_exists(pid) {
                    self.mark_stopped(id, active.revision)?;
                    return Ok(true);
                }
                self.mark_uncertain(id, active.revision)?;
                return Ok(false);
            }
            if Instant::now() >= deadline {
                self.mark_uncertain(id, active.revision)?;
                return Ok(false);
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn mark_stopped(&mut self, id: &WorkloadId, revision: u64) -> Result<(), WorkloadError> {
        let mut record = self
            .records
            .get(id)
            .cloned()
            .ok_or(WorkloadError::CorruptState)?;
        record.revision = revision;
        record.state = JournalState::Stopped;
        record.pid = None;
        record.identity = None;
        self.recovered_uncertain.remove(id);
        self.held_recovery.remove(id);
        self.adopted.remove(id);
        self.write_record(id, record)
    }

    fn mark_uncertain(&mut self, id: &WorkloadId, revision: u64) -> Result<(), WorkloadError> {
        // Set the in-memory guard first. A journal I/O failure must never let
        // this backend instance create a replacement owner after uncertainty.
        self.recovered_uncertain.insert(id.clone());
        let mut record = self
            .records
            .get(id)
            .cloned()
            .ok_or(WorkloadError::CorruptState)?;
        record.revision = revision;
        record.state = JournalState::Uncertain;
        self.write_record(id, record)
    }
}

fn open_owner_lock(journal_path: &Path) -> Result<File, WorkloadError> {
    validate_journal_parent(journal_path)?;
    let mut lock_path = journal_path.as_os_str().to_os_string();
    lock_path.push(".owner-lock");
    let lock_path = PathBuf::from(lock_path);
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(lock_path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(WorkloadError::CorruptState);
    }
    // SAFETY: flock operates on the live descriptor owned by `file`.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(WorkloadError::Backend(
            "another native workload owner holds the journal lock".into(),
        ));
    }
    Ok(file)
}

fn default_cgroup_owner_lock_dir() -> io::Result<PathBuf> {
    let runtime_dir = Path::new("/run/ozmaos");
    let lock_dir = runtime_dir.join("locks");
    for path in [runtime_dir, lock_dir.as_path()] {
        match fs::create_dir(path) {
            Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(0o700))?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cgroup owner-lock directory must be private and service-owned",
            ));
        }
    }
    Ok(lock_dir)
}

fn open_cgroup_owner_lock(manager: &CgroupManager, lock_dir: &Path) -> io::Result<File> {
    let (device, inode) = manager.owner_lock_identity();
    let path = lock_dir.join(format!("cgroup-{device:x}-{inode:x}.owner-lock"));
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cgroup owner-lock must be a private single-link service file",
        ));
    }
    // SAFETY: flock operates on the live descriptor owned by `file`.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "another native workload owner holds the cgroup-root lock",
        ));
    }
    Ok(file)
}

impl WorkloadBackend for NativeProcessBackend {
    fn bind_adoption_context(
        &mut self,
        id: &WorkloadId,
        dispatch_id: &str,
        generation: u64,
        fencing_epoch: u64,
    ) -> Result<(), WorkloadError> {
        NativeProcessBackend::bind_adoption_context(
            self,
            id,
            AdoptionBinding {
                dispatch_id: dispatch_id.to_owned(),
                generation,
                fencing_epoch,
            },
        )
    }

    fn capabilities(&self) -> BackendCapabilities {
        // Process groups support best-effort stop, not descendant containment
        // or hard resource and security isolation. Do not advertise hard
        // capabilities based on local process ownership alone. The trusted
        // artifact capability is hard because `start` reopens the locally
        // registered executable and verifies owner, mode, and SHA-256 before
        // creating a child.
        let mut capabilities = BackendCapabilities::default();
        capabilities.declare(
            crate::workload::WorkloadCapability::TrustedArtifactVerification,
            crate::workload::EnforcementLevel::Hard,
        );
        if self.cgroup.is_some() {
            capabilities.declare(
                crate::workload::WorkloadCapability::ProcessTreeContainment,
                crate::workload::EnforcementLevel::Hard,
            );
            capabilities.declare(
                crate::workload::WorkloadCapability::CpuMemoryLimits,
                crate::workload::EnforcementLevel::Hard,
            );
        }
        capabilities
    }

    fn inspect(&mut self, id: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
        if self.adopted.contains_key(id) {
            let adopted = self.adopted.get(id).ok_or(WorkloadError::CorruptState)?;
            let record = self.records.get(id).ok_or(WorkloadError::CorruptState)?;
            let alive = pidfd_is_live(&adopted.pidfd)?
                && adopted.cgroup.process_ids()?.contains(&adopted.pid);
            if !alive {
                let revision = adopted.revision;
                self.mark_uncertain(id, revision)?;
                return Ok(WorkloadObserved {
                    phase: ObservedPhase::Lost,
                    applied_revision: Some(revision),
                    failure: Some(FailureCode::Unknown),
                });
            }
            return Ok(WorkloadObserved {
                phase: ObservedPhase::Running,
                applied_revision: Some(record.revision),
                failure: None,
            });
        }
        if self.recovered_uncertain.contains(id) {
            let revision = self.records.get(id).map(|record| record.revision);
            return Ok(WorkloadObserved {
                phase: ObservedPhase::Lost,
                applied_revision: revision,
                failure: Some(FailureCode::Unknown),
            });
        }
        if self.active.contains_key(id) {
            let exited = self.active.get_mut(id).unwrap().child.try_wait()?.is_some();
            if exited {
                let mut active = self.active.remove(id).unwrap();
                let revision = active.revision;
                let pid = active.child.id() as libc::pid_t;
                if let Some(cgroup) = active.cgroup.take() {
                    if let Err(_error) = cgroup
                        .kill_members_and_wait(Duration::from_secs(5))
                        .and_then(|()| cgroup.remove_if_empty())
                    {
                        self.mark_uncertain(id, revision)?;
                        return Ok(WorkloadObserved {
                            phase: ObservedPhase::Lost,
                            applied_revision: Some(revision),
                            failure: Some(FailureCode::Unknown),
                        });
                    }
                    if let Some(record) = self.records.get_mut(id) {
                        record.state = JournalState::Exited;
                        record.pid = None;
                    }
                    self.persist()?;
                    return Ok(WorkloadObserved {
                        phase: ObservedPhase::Failed,
                        applied_revision: Some(revision),
                        failure: Some(FailureCode::ProcessExited),
                    });
                }
                if process_group_exists(pid) {
                    if let Some(record) = self.records.get_mut(id) {
                        record.state = JournalState::Uncertain;
                        record.pid = Some(pid as u32);
                    }
                    self.recovered_uncertain.insert(id.clone());
                    self.persist()?;
                    return Ok(WorkloadObserved {
                        phase: ObservedPhase::Lost,
                        applied_revision: Some(revision),
                        failure: Some(FailureCode::Unknown),
                    });
                }
                if let Some(record) = self.records.get_mut(id) {
                    record.state = JournalState::Exited;
                    record.pid = None;
                }
                self.persist()?;
                return Ok(WorkloadObserved {
                    phase: ObservedPhase::Failed,
                    applied_revision: Some(revision),
                    failure: Some(FailureCode::ProcessExited),
                });
            }
            let active = self.active.get(id).ok_or(WorkloadError::CorruptState)?;
            return Ok(WorkloadObserved {
                phase: ObservedPhase::Running,
                applied_revision: Some(active.revision),
                failure: None,
            });
        }
        match self.records.get(id) {
            Some(record) if record.state == JournalState::Stopped => Ok(WorkloadObserved {
                phase: ObservedPhase::Stopped,
                applied_revision: Some(record.revision),
                failure: None,
            }),
            Some(record) if record.state == JournalState::Exited => Ok(WorkloadObserved {
                phase: ObservedPhase::Failed,
                applied_revision: Some(record.revision),
                failure: Some(FailureCode::ProcessExited),
            }),
            Some(record) if record.state == JournalState::StartFailed => Ok(WorkloadObserved {
                phase: ObservedPhase::Failed,
                applied_revision: Some(record.revision),
                failure: Some(FailureCode::StartFailed),
            }),
            Some(_) => Ok(WorkloadObserved {
                phase: ObservedPhase::Lost,
                applied_revision: None,
                failure: Some(FailureCode::Unknown),
            }),
            None => Ok(WorkloadObserved::absent()),
        }
    }

    fn prepare_launch(
        &mut self,
        id: &WorkloadId,
        secret: LaunchSecret,
    ) -> Result<(), WorkloadError> {
        if self.active.contains_key(id)
            || self.recovered_uncertain.contains(id)
            || self.pending_launches.contains_key(id)
        {
            return Err(WorkloadError::Backend(
                "launch authority conflicts with existing workload state".into(),
            ));
        }
        self.pending_launches.insert(id.clone(), secret);
        Ok(())
    }

    fn cancel_launch(&mut self, id: &WorkloadId) -> Result<(), WorkloadError> {
        self.pending_launches.remove(id);
        Ok(())
    }

    fn apply(&mut self, desired: &WorkloadDesired) -> Result<(), WorkloadError> {
        desired.validate()?;
        if desired.backend != BackendKind::NativeProcess {
            return Err(WorkloadError::Backend(
                "native-process backend received another backend kind".into(),
            ));
        }
        if self.recovered_uncertain.contains(&desired.id) {
            return Err(WorkloadError::Lost);
        }
        if desired.phase == DesiredPhase::Prepared {
            let observed = self.inspect(&desired.id)?;
            if (observed.phase == crate::workload::ObservedPhase::Absent
                && observed.applied_revision.is_none())
                || observed.phase == crate::workload::ObservedPhase::Stopped
            {
                return Ok(());
            }
            return Err(WorkloadError::Lost);
        }
        let launch_secret = match desired.phase {
            DesiredPhase::Prepared => None,
            DesiredPhase::Running => self.pending_launches.remove(&desired.id),
            DesiredPhase::Stopped => {
                self.pending_launches.remove(&desired.id);
                None
            }
        };
        if desired.phase == DesiredPhase::Running {
            #[cfg(test)]
            let allow_test_bypass = self.allow_uncontained_test_launch;
            #[cfg(not(test))]
            let allow_test_bypass = false;
            #[cfg(feature = "qemu-smoke")]
            let allow_test_bypass = allow_test_bypass || self.allow_uncontained_development_apply;
            if !allow_test_bypass {
                self.capabilities()
                    .check_requirements(&crate::workload::effective_requirements(desired))?;
            }
        }
        match desired.phase {
            DesiredPhase::Prepared => Err(WorkloadError::Lost),
            DesiredPhase::Running => {
                if self.adopted.contains_key(&desired.id) {
                    if self
                        .adopted
                        .get(&desired.id)
                        .is_some_and(|adopted| adopted.revision == desired.revision)
                    {
                        return match self.inspect(&desired.id)?.phase {
                            ObservedPhase::Running => Ok(()),
                            _ => Err(WorkloadError::Lost),
                        };
                    }
                    if !self.stop_owned_child(&desired.id, desired.revision)? {
                        return Err(WorkloadError::Lost);
                    }
                }
                if self.active.contains_key(&desired.id) {
                    let active = self.active.get_mut(&desired.id).unwrap();
                    if active.revision == desired.revision {
                        if active.child.try_wait()?.is_none() {
                            return Ok(());
                        }
                        let mut active = self.active.remove(&desired.id).unwrap();
                        let pid = active.child.id() as libc::pid_t;
                        if let Some(cgroup) = active.cgroup.take() {
                            if cgroup
                                .kill_members_and_wait(Duration::from_secs(5))
                                .and_then(|()| cgroup.remove_if_empty())
                                .is_err()
                            {
                                self.mark_uncertain(&desired.id, active.revision)?;
                                return Err(WorkloadError::Lost);
                            }
                            if let Some(record) = self.records.get_mut(&desired.id) {
                                record.state = JournalState::Exited;
                                record.pid = None;
                            }
                            self.persist()?;
                            return Err(WorkloadError::Backend(
                                "process exited; restart requires a new desired revision".into(),
                            ));
                        }
                        if process_group_exists(pid) {
                            self.recovered_uncertain.insert(desired.id.clone());
                            if let Some(record) = self.records.get_mut(&desired.id) {
                                record.state = JournalState::Uncertain;
                                record.pid = Some(pid as u32);
                            }
                            self.persist()?;
                            return Err(WorkloadError::Lost);
                        }
                        if let Some(record) = self.records.get_mut(&desired.id) {
                            record.state = JournalState::Exited;
                            record.pid = None;
                        }
                        self.persist()?;
                        return Err(WorkloadError::Backend(
                            "process exited; restart requires a new desired revision".into(),
                        ));
                    }
                    if !self.stop_owned_child(&desired.id, desired.revision)? {
                        return Err(WorkloadError::Lost);
                    }
                }
                if self.records.get(&desired.id).is_some_and(|record| {
                    matches!(
                        record.state,
                        JournalState::Exited | JournalState::StartFailed
                    ) && record.revision == desired.revision
                }) {
                    return Err(WorkloadError::Backend(
                        "failed revision cannot be restarted without a new desired revision".into(),
                    ));
                }
                self.start(desired, launch_secret)
            }
            DesiredPhase::Stopped => {
                if self.active.contains_key(&desired.id) || self.adopted.contains_key(&desired.id) {
                    if !self.stop_owned_child(&desired.id, desired.revision)? {
                        return Err(WorkloadError::Lost);
                    }
                } else if self.records.get(&desired.id).is_some_and(|record| {
                    matches!(
                        record.state,
                        JournalState::Launching
                            | JournalState::Running
                            | JournalState::Stopping
                            | JournalState::Uncertain
                    )
                }) {
                    return Err(WorkloadError::Lost);
                } else {
                    let digest = self
                        .records
                        .get(&desired.id)
                        .map(|record| record.artifact_digest.clone())
                        .unwrap_or_else(|| desired.artifact_digest.to_ascii_lowercase());
                    self.write_record(
                        &desired.id,
                        JournalRecord {
                            workload_id: desired.id.as_str().to_owned(),
                            revision: desired.revision,
                            artifact_digest: digest,
                            state: JournalState::Stopped,
                            pid: None,
                            identity: None,
                        },
                    )?;
                }
                self.mark_stopped(&desired.id, desired.revision)
            }
        }
    }
}

fn spawn_contained(
    mut command: Command,
    executable_fd: std::os::fd::RawFd,
    identity: crate::cgroup_v2::WorkloadIdentity,
    cgroup: WorkloadCgroup,
    before_release: impl FnOnce(u32) -> io::Result<()>,
) -> io::Result<(Child, Option<WorkloadCgroup>)> {
    let cap_last = fs::read_to_string("/proc/sys/kernel/cap_last_cap")?
        .trim()
        .parse::<u32>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid cap_last_cap"))?;
    let barrier = crate::cgroup_v2::ChildStartBarrier::new()?;
    let mut pid_pipe = [-1; 2];
    if unsafe { libc::pipe2(pid_pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (pid_read_fd, pid_write_fd) = (pid_pipe[0], pid_pipe[1]);
    let writer_closed = Arc::new(AtomicBool::new(false));
    let spawn_writer_closed = Arc::clone(&writer_closed);
    // SAFETY: this descriptor is transferred into the reader File.
    let mut pid_reader = unsafe { File::from_raw_fd(pid_read_fd) };
    #[cfg(test)]
    let skip_privilege_drop =
        identity.uid == unsafe { libc::geteuid() } && identity.gid == unsafe { libc::getegid() };
    #[cfg(not(test))]
    let skip_privilege_drop = false;
    unsafe {
        command.pre_exec(move || report_child_pid(pid_read_fd, pid_write_fd));
    }
    barrier.install(&mut command);
    unsafe {
        command.pre_exec(move || {
            if !skip_privilege_drop {
                drop_privileges(identity.uid, identity.gid, cap_last)?;
            }
            let flags = libc::fcntl(executable_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(executable_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let spawn_thread = std::thread::spawn(move || {
        let result = command.spawn();
        if result.is_err() && !spawn_writer_closed.swap(true, Ordering::AcqRel) {
            unsafe { libc::close(pid_write_fd) };
        }
        result
    });
    let mut pid_bytes = [0u8; 4];
    if let Err(error) = pid_reader.read_exact(&mut pid_bytes) {
        return Err(abort_contained_spawn(
            spawn_thread,
            cgroup,
            io::Error::other(format!("PID handoff failed: {error}")),
        ));
    }
    let child_pid = u32::from_ne_bytes(pid_bytes);
    if !writer_closed.swap(true, Ordering::AcqRel) {
        unsafe { libc::close(pid_write_fd) };
    }
    if let Err(error) = cgroup.place_pid(child_pid) {
        drop(barrier);
        return Err(abort_contained_spawn(spawn_thread, cgroup, error));
    }
    if let Err(error) = before_release(child_pid) {
        drop(barrier);
        return Err(abort_contained_spawn(spawn_thread, cgroup, error));
    }
    if let Err(error) = barrier.release() {
        return Err(abort_contained_spawn(spawn_thread, cgroup, error));
    }
    let spawn_result = match spawn_thread.join() {
        Ok(result) => result,
        Err(_) => {
            let cleanup = cgroup
                .kill_members_and_wait(Duration::from_secs(5))
                .and_then(|()| cgroup.remove_if_empty());
            return Err(combine_launch_cleanup_error(
                io::Error::other("spawn thread panicked after barrier release"),
                cleanup,
            ));
        }
    };
    let child = match spawn_result {
        Ok(child) => child,
        Err(error) => {
            return Err(abort_contained_spawn_after_join(
                cgroup,
                error,
                Err(io::Error::other("child exec failed")),
            ));
        }
    };
    if child.id() != child_pid {
        let mut child = child;
        let error = io::Error::other("pre-exec PID handoff mismatch");
        let cleanup = cgroup
            .kill_and_reap_timeout(&mut child, Duration::from_secs(5))
            .and_then(|_| cgroup.remove_if_empty());
        return Err(combine_launch_cleanup_error(error, cleanup));
    }
    Ok((child, Some(cgroup)))
}

fn abort_contained_spawn(
    spawn_thread: thread::JoinHandle<io::Result<Child>>,
    cgroup: WorkloadCgroup,
    reason: io::Error,
) -> io::Error {
    let spawn_result = match spawn_thread.join() {
        Ok(result) => result,
        Err(_) => Err(io::Error::other("spawn thread panicked")),
    };
    abort_contained_spawn_after_join(cgroup, reason, spawn_result)
}

fn abort_contained_spawn_after_join(
    cgroup: WorkloadCgroup,
    reason: io::Error,
    spawn_result: io::Result<Child>,
) -> io::Error {
    let cleanup = match spawn_result {
        Ok(mut child) => cgroup
            .kill_and_reap_timeout(&mut child, Duration::from_secs(5))
            .map(|_| ()),
        Err(_) => cgroup.kill_members_and_wait(Duration::from_secs(5)),
    }
    .and_then(|()| cgroup.remove_if_empty());
    combine_launch_cleanup_error(reason, cleanup)
}

fn combine_launch_cleanup_error(reason: io::Error, cleanup: io::Result<()>) -> io::Error {
    match cleanup {
        Ok(()) => reason,
        Err(cleanup_error) => io::Error::other(format!(
            "{reason}; cgroup cleanup is unconfirmed: {cleanup_error}"
        )),
    }
}

fn report_child_pid(read_fd: i32, write_fd: i32) -> io::Result<()> {
    unsafe { libc::close(read_fd) };
    let bytes = (unsafe { libc::getpid() } as u32).to_ne_bytes();
    let written =
        unsafe { libc::write(write_fd, bytes.as_ptr().cast::<libc::c_void>(), bytes.len()) };
    unsafe { libc::close(write_fd) };
    if written == bytes.len() as isize {
        Ok(())
    } else if written < 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short PID handoff",
        ))
    }
}

fn require_cgroup_privileges() -> Result<(), WorkloadError> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(WorkloadError::Backend("cgroup launch requires root".into()));
    }
    let status = fs::read_to_string("/proc/self/status")?;
    let effective = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:\t"))
        .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
        .ok_or_else(|| WorkloadError::Backend("cannot read effective capabilities".into()))?;
    let required = (1u64 << 6) | (1u64 << 7) | (1u64 << 8);
    if effective & required != required {
        return Err(WorkloadError::Backend(
            "cgroup launch requires CAP_SETGID, CAP_SETUID, and CAP_SETPCAP".into(),
        ));
    }
    Ok(())
}

fn drop_privileges(uid: u32, gid: u32, cap_last: u32) -> io::Result<()> {
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    const PR_CAPBSET_DROP: libc::c_int = 24;
    for capability in 0..=cap_last {
        if unsafe { libc::prctl(PR_CAPBSET_DROP, capability, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if unsafe { libc::setresgid(gid, gid, gid) } != 0
        || unsafe { libc::setresuid(uid, uid, uid) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    clear_capabilities()?;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
    if unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
    if unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn clear_capabilities() -> io::Result<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION: u32 = 0x2008_0522;
    let mut header = CapHeader {
        version: VERSION,
        pid: 0,
    };
    let mut data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn cgroup_leaf(workload_id: &str) -> String {
    let digest = Sha256::digest(workload_id.as_bytes());
    format!("w-{}", &format!("{digest:x}")[..32])
}

/// A terminal journal record can outlive a failed cgroup launch cleanup. Clear
/// only an empty private subtree before a new revision; a populated or
/// unverifiable leaf must not be killed as part of replacement.
fn create_clean_workload_cgroup(
    manager: &CgroupManager,
    workload_id: &str,
    limits: Limits,
) -> io::Result<WorkloadCgroup> {
    let leaf = cgroup_leaf(workload_id);
    match manager.open_existing(&leaf) {
        Ok(existing) if existing.is_populated()? => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "refusing to replace a populated workload cgroup",
            ));
        }
        Ok(existing) => existing.remove_if_empty()?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    manager.create(&leaf, limits)
}

fn open_verified_executable(
    artifact: &RegisteredArtifact,
    expected_owner_uid: u32,
) -> Result<File, WorkloadError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let mut file = options.open(&artifact.executable).map_err(|error| {
        WorkloadError::Backend(format!("cannot open registered artifact: {error}"))
    })?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.mode() & 0o111 == 0
        || metadata.mode() & 0o222 != 0
        || metadata.uid() != expected_owner_uid
    {
        return Err(WorkloadError::Backend(format!(
            "registered artifact has unsafe file type, owner, or mode (file={}, uid={}, expected_uid={}, mode={:#o})",
            metadata.is_file(), metadata.uid(), expected_owner_uid, metadata.mode()
        )));
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0; 32 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = format!("{:x}", hasher.finalize());
    if digest != artifact.digest {
        return Err(WorkloadError::Backend(
            "registered artifact digest does not match executable bytes".into(),
        ));
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

fn signal_owned_group(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // Caller must still own an unreaped child with `pid` as its process-group
    // leader. That reserves the leader PID and prevents a new group reuse.
    let result = unsafe { libc::kill(-pid, signal) };
    if result == 0 {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(error)
        }
    }
}

fn process_group_exists(pgid: libc::pid_t) -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return true;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        match process_group_for_pid(name.as_str()) {
            Ok(found) if found == pgid => return true,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            // A permission or parse failure means we cannot prove that the
            // process group is empty; retain Lost instead of declaring stopped.
            Err(_) => return true,
        }
    }
    false
}

fn process_group_for_pid(pid: &str) -> io::Result<libc::pid_t> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let close = stat
        .rfind(')')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed proc stat record"))?;
    let mut fields = stat[close + 1..].split_whitespace();
    let _state = fields.next();
    let _ppid = fields.next();
    let pgrp = fields
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing process group"))?;
    pgrp.parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid process group"))
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn adoption_receipt_digest(
    id: &WorkloadId,
    revision: u64,
    binding: &AdoptionBinding,
    peer_pid: u32,
    reconnect_handle_digest: &str,
    capability_binding_digest: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ozmaos.native-worker-adoption-receipt.v1\0");
    for field in [
        id.as_str(),
        binding.dispatch_id.as_str(),
        reconnect_handle_digest,
        capability_binding_digest,
    ] {
        hasher.update((field.len() as u32).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.update(revision.to_be_bytes());
    hasher.update(binding.generation.to_be_bytes());
    hasher.update(binding.fencing_epoch.to_be_bytes());
    hasher.update(peer_pid.to_be_bytes());
    format!("{:x}", hasher.finalize())
}

fn workload_error_to_io(error: WorkloadError) -> io::Error {
    io::Error::other(error.to_string())
}

fn current_boot_id() -> Result<String, WorkloadError> {
    let value = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let value = value.trim();
    if value.len() != 36
        || !value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    {
        return Err(WorkloadError::CorruptState);
    }
    Ok(value.to_ascii_lowercase())
}

fn process_start_time(pid: u32) -> Result<u64, WorkloadError> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let after_comm = stat
        .rfind(')')
        .and_then(|end| stat.get(end + 1..))
        .ok_or(WorkloadError::CorruptState)?;
    // /proc/PID/stat field 22 (starttime), counting the state field after
    // the closing comm parenthesis as field 3.
    after_comm
        .split_whitespace()
        .nth(19)
        .and_then(|value| value.parse().ok())
        .ok_or(WorkloadError::CorruptState)
}

fn pidfd_is_live(pidfd: &File) -> Result<bool, WorkloadError> {
    let mut poll = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut poll, 1, 0) };
    if result < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(result == 0 && poll.revents == 0)
}

fn valid_env_key(key: &str) -> bool {
    !key.is_empty()
        && key.bytes().enumerate().all(|(i, byte)| {
            byte == b'_' || byte.is_ascii_uppercase() || (i > 0 && byte.is_ascii_digit())
        })
}

fn validate_record(record: &JournalRecord) -> Result<(), WorkloadError> {
    WorkloadId::parse(record.workload_id.clone()).map_err(|_| WorkloadError::CorruptState)?;
    if record.revision == 0 || !valid_digest(&record.artifact_digest) {
        return Err(WorkloadError::CorruptState);
    }
    let pid_valid = match record.state {
        JournalState::Running | JournalState::Stopping => record.pid.is_some(),
        JournalState::Uncertain => true,
        JournalState::Launching => record.pid.is_none() || record.identity.is_some(),
        JournalState::Stopped | JournalState::StartFailed | JournalState::Exited => {
            record.pid.is_none()
        }
    };
    if !pid_valid || record.pid == Some(0) {
        return Err(WorkloadError::CorruptState);
    }
    if let Some(identity) = &record.identity {
        if record.pid.is_none()
            || identity.pid_start_time == 0
            || (identity.workload_uid < 10_000 && !cfg!(test))
            || (identity.workload_gid < 10_000 && !cfg!(test))
            || identity.cgroup_leaf != cgroup_leaf(&record.workload_id)
        {
            return Err(WorkloadError::CorruptState);
        }
        validate_boot_id(&identity.boot_id)?;
        if identity
            .reconnect_handle_digest
            .as_ref()
            .is_some_and(|digest| !valid_digest(digest))
        {
            return Err(WorkloadError::CorruptState);
        }
        if let Some(receipt) = &identity.adoption_receipt {
            if receipt.version != 1
                || !valid_digest(&receipt.receipt_digest)
                || !valid_digest(&receipt.reconnect_handle_digest)
                || !valid_digest(&receipt.capability_binding_digest)
                || receipt.peer_pid == 0
                || identity.binding.as_ref() != Some(&receipt.binding)
                || identity.reconnect_handle_digest.as_deref()
                    != Some(receipt.reconnect_handle_digest.as_str())
                || receipt.receipt_digest
                    != adoption_receipt_digest(
                        &WorkloadId::parse(record.workload_id.clone())
                            .map_err(|_| WorkloadError::CorruptState)?,
                        record.revision,
                        &receipt.binding,
                        receipt.peer_pid,
                        &receipt.reconnect_handle_digest,
                        &receipt.capability_binding_digest,
                    )
            {
                return Err(WorkloadError::CorruptState);
            }
        }
    }
    Ok(())
}

fn validate_reclamation_samples(
    before: &crate::cgroup_v2::MemorySample,
    after: &crate::cgroup_v2::MemorySample,
) -> Result<(), WorkloadError> {
    validate_boot_id(&before.boot_id)?;
    if !before.populated || before.cgroup_dev == 0 || before.cgroup_ino == 0 {
        return Err(WorkloadError::CorruptState);
    }
    match before.compare_drained(after) {
        Ok(crate::cgroup_v2::ReclamationMeasurement::Reduced { .. }) => Ok(()),
        _ => Err(WorkloadError::CorruptState),
    }
}

fn validate_boot_id(value: &str) -> Result<(), WorkloadError> {
    if value.len() != 36
        || !value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    {
        return Err(WorkloadError::CorruptState);
    }
    Ok(())
}

fn open_journal(path: &Path) -> io::Result<File> {
    validate_journal_parent(path)?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal file must be service-owned and private",
        ));
    }
    Ok(file)
}

fn persist_journal(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    validate_journal_parent(path)?;
    let sequence = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp = parent.join(format!(
        ".native-process-{}-{sequence}.tmp",
        std::process::id()
    ));
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn validate_journal_parent(path: &Path) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal parent must be a private real directory",
        ));
    }
    Ok(())
}

#[cfg(test)]
fn digest_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 32 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "qemu-smoke")]
    use crate::capability_launch::CapabilityLaunchRegistry;
    #[cfg(feature = "qemu-smoke")]
    use crate::capability_worker_channel::{
        serve_worker_hello_shared_with_reconnect, NativeProcessWorkerPeerPolicy,
    };
    #[cfg(feature = "qemu-smoke")]
    use serde_json::json;
    #[cfg(feature = "qemu-smoke")]
    use std::io::Read;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    #[cfg(feature = "qemu-smoke")]
    use std::os::unix::net::UnixListener;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{mpsc, Arc, Mutex};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn fixture() -> (PathBuf, PathBuf, String) {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ozma-native-process-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let executable = dir.join("sleep");
        fs::copy("/bin/sleep", &executable).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o555)).unwrap();
        let digest = digest_file(&executable).unwrap();
        (dir.join("journal.json"), executable, digest)
    }

    #[test]
    fn reduced_memory_samples_survive_backend_restart_until_graph_receipt_commit() {
        let (journal, executable, digest) = fixture();
        let id = WorkloadId::parse("lease-19").unwrap();
        let boot_id = current_boot_id().unwrap();
        let before = crate::cgroup_v2::MemorySample {
            cgroup_dev: 7,
            cgroup_ino: 21,
            boot_id: boot_id.clone(),
            boottime_ns: 100,
            current_bytes: 4096,
            populated: true,
        };
        let after = crate::cgroup_v2::MemorySample {
            boottime_ns: 200,
            current_bytes: 2048,
            populated: false,
            ..before.clone()
        };
        let mut backend =
            NativeProcessBackend::open(&journal, registry(executable.clone(), digest.clone()))
                .unwrap();
        backend.reclamation_samples.insert(
            id.clone(),
            PersistedReclamationSamples {
                fence_revision: 19,
                before: before.clone(),
                after: after.clone(),
            },
        );
        backend
            .write_record(
                &id,
                JournalRecord {
                    workload_id: id.as_str().to_owned(),
                    revision: 19,
                    artifact_digest: digest.clone(),
                    state: JournalState::Stopped,
                    pid: None,
                    identity: None,
                },
            )
            .unwrap();
        drop(backend);

        let mut reopened =
            NativeProcessBackend::open(&journal, registry(executable.clone(), digest.clone()))
                .unwrap();
        assert_eq!(reopened.reclamation_samples(&id, 19), Some((before, after)));
        assert!(reopened.reclamation_samples(&id, 18).is_none());
        reopened.clear_reclamation_samples(&id).unwrap();
        drop(reopened);

        let reopened =
            NativeProcessBackend::open(journal.clone(), registry(executable, digest)).unwrap();
        assert!(reopened.reclamation_samples(&id, 19).is_none());
        drop(reopened);
        fs::remove_dir_all(journal.parent().unwrap()).unwrap();
    }

    fn fake_cgroup_manager(root: &Path) -> CgroupManager {
        fs::create_dir(root).unwrap();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        for (name, contents) in [
            ("cgroup.controllers", "cpu memory pids"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("cgroup.subtree_control", ""),
        ] {
            fs::write(root.join(name), contents).unwrap();
        }
        CgroupManager::open_delegated(root, unsafe { libc::geteuid() }).unwrap()
    }

    fn fake_cgroup(manager: &CgroupManager, workload_id: &str) -> WorkloadCgroup {
        let cgroup = manager
            .create(
                &cgroup_leaf(workload_id),
                Limits {
                    cpu_quota_us: 50_000,
                    cpu_period_us: 100_000,
                    memory_max_bytes: 1 << 20,
                    pids_max: 8,
                },
            )
            .unwrap();
        fs::write(cgroup.path().join("cgroup.events"), "populated 0\n").unwrap();
        cgroup
    }

    fn diagnostic_sleep_fixture() -> (PathBuf, PathBuf, String, PathBuf) {
        let (journal, executable, _) = fixture();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            &executable,
            br#"#!/bin/sh
log="$1"
shift
IFS=' ' read -r uptime rest < /proc/uptime
{ printf 'start pid=%s ppid=%s argv=' "$$" "$PPID"; printf ' <%s>' "$@"; printf '\nstart_uptime=%s\n' "$uptime"; printf 'capability_socket=%s\n' "$OZMA_CAPABILITY_SOCKET"; printf 'capability_handle=%s\n' "$OZMA_CAPABILITY_LAUNCH_HANDLE"; } >> "$log"
# Keep the fixture to one process in the owned group. A shell trap plus a
# background sleep can leave an orphaned zombie in the group after TERM,
# making the adapter correctly report uncertain ownership.
exec /bin/sleep "$@" 2>> "$log"
"#,
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o555)).unwrap();
        let digest = digest_file(&executable).unwrap();
        let diagnostics = executable.with_extension("diagnostics.log");
        (journal, executable, digest, diagnostics)
    }

    fn child_diagnostics(path: &Path) -> String {
        fs::read_to_string(path).unwrap_or_else(|error| format!("diagnostics unavailable: {error}"))
    }

    fn registry(path: PathBuf, digest: String) -> ArtifactRegistry {
        let mut registry = ArtifactRegistry::new(unsafe { libc::geteuid() });
        registry
            .register(
                RegisteredArtifact::new(digest, path, vec!["30".into()], BTreeMap::new()).unwrap(),
            )
            .unwrap();
        registry
    }

    fn diagnostic_registry(path: PathBuf, digest: String, diagnostics: &Path) -> ArtifactRegistry {
        let mut registry = ArtifactRegistry::new(unsafe { libc::geteuid() });
        registry
            .register(
                RegisteredArtifact::new(
                    digest,
                    path,
                    vec![diagnostics.to_string_lossy().into_owned(), "30".into()],
                    BTreeMap::new(),
                )
                .unwrap(),
            )
            .unwrap();
        registry
    }

    struct RecoveryFixture {
        journal: PathBuf,
        executable: PathBuf,
        digest: String,
        root: PathBuf,
        leaf: PathBuf,
        child: Child,
    }

    impl Drop for RecoveryFixture {
        fn drop(&mut self) {
            if !matches!(self.child.try_wait(), Ok(Some(_))) {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }

    #[cfg(feature = "qemu-smoke")]
    struct ChildGuard(Child);

    #[cfg(feature = "qemu-smoke")]
    impl std::ops::Deref for ChildGuard {
        type Target = Child;
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    #[cfg(feature = "qemu-smoke")]
    impl std::ops::DerefMut for ChildGuard {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.0
        }
    }

    #[cfg(feature = "qemu-smoke")]
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    #[cfg(feature = "qemu-smoke")]
    struct DirectoryGuard(PathBuf);

    #[cfg(feature = "qemu-smoke")]
    impl Drop for DirectoryGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    type IdentityTamper = Box<dyn Fn(&mut RecoveryFixture)>;

    fn recovery_fixture() -> RecoveryFixture {
        let (journal, executable, digest) = fixture();
        let root = journal.parent().unwrap().join("recovery-cgroup-root");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        for (name, contents) in [
            ("cgroup.controllers", "cpu memory pids"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("cgroup.subtree_control", ""),
        ] {
            fs::write(root.join(name), contents).unwrap();
        }
        let manager = CgroupManager::open_delegated(&root, unsafe { libc::geteuid() }).unwrap();
        let leaf_name = cgroup_leaf("test-sleep");
        let leaf = manager
            .create(
                &leaf_name,
                Limits {
                    cpu_quota_us: 50_000,
                    cpu_period_us: 100_000,
                    memory_max_bytes: 1 << 20,
                    pids_max: 8,
                },
            )
            .unwrap()
            .path()
            .to_path_buf();
        fs::write(leaf.join("cgroup.events"), "populated 1\n").unwrap();
        let child = Command::new(&executable).arg("30").spawn().unwrap();
        fs::write(leaf.join("cgroup.procs"), format!("{}\n", child.id())).unwrap();
        RecoveryFixture {
            journal,
            executable,
            digest,
            root,
            leaf,
            child,
        }
    }

    #[cfg(feature = "qemu-smoke")]
    fn current_process_recovery_fixture() -> RecoveryFixture {
        let (journal, obsolete_executable, _) = fixture();
        let _ = fs::remove_file(obsolete_executable);
        let executable = std::env::current_exe().unwrap();
        let digest = digest_file(&executable).unwrap();
        let root = journal.parent().unwrap().join("recovery-cgroup-root");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        for (name, contents) in [
            ("cgroup.controllers", "cpu memory pids"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("cgroup.subtree_control", ""),
        ] {
            fs::write(root.join(name), contents).unwrap();
        }
        let manager = CgroupManager::open_delegated(&root, unsafe { libc::geteuid() }).unwrap();
        let leaf = manager
            .create(
                &cgroup_leaf("test-sleep"),
                Limits {
                    cpu_quota_us: 50_000,
                    cpu_period_us: 100_000,
                    memory_max_bytes: 1 << 20,
                    pids_max: 8,
                },
            )
            .unwrap()
            .path()
            .to_path_buf();
        let pid = std::process::id();
        fs::write(leaf.join("cgroup.events"), "populated 1\n").unwrap();
        fs::write(leaf.join("cgroup.procs"), format!("{pid}\n")).unwrap();
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        RecoveryFixture {
            journal,
            executable,
            digest,
            root,
            leaf,
            child,
        }
    }

    fn prepare_recovery_journal(fixture: &RecoveryFixture, binding: Option<AdoptionBinding>) {
        prepare_recovery_journal_for_pid(fixture, binding, fixture.child.id());
    }

    fn prepare_recovery_journal_for_pid(
        fixture: &RecoveryFixture,
        binding: Option<AdoptionBinding>,
        pid: u32,
    ) {
        let mut backend = NativeProcessBackend::open(
            &fixture.journal,
            registry(fixture.executable.clone(), fixture.digest.clone()),
        )
        .unwrap();
        let id = WorkloadId::parse("test-sleep").unwrap();
        backend.records.insert(
            id.clone(),
            JournalRecord {
                workload_id: id.as_str().to_owned(),
                revision: 7,
                artifact_digest: fixture.digest.clone(),
                state: JournalState::Running,
                pid: Some(pid),
                identity: Some(AdoptionIdentity {
                    boot_id: current_boot_id().unwrap(),
                    pid_start_time: process_start_time(pid).unwrap(),
                    workload_uid: unsafe { libc::geteuid() },
                    workload_gid: unsafe { libc::getegid() },
                    cgroup_leaf: cgroup_leaf(id.as_str()),
                    binding,
                    reconnect_handle_digest: Some(format!(
                        "{:x}",
                        Sha256::digest(TEST_RECONNECT_HANDLE.as_bytes())
                    )),
                    adoption_receipt: None,
                }),
            },
        );
        backend.persist().unwrap();
    }

    const TEST_RECONNECT_HANDLE: &str = "development-reconnect-handle";

    fn reopen_recovery_fixture(
        fixture: &RecoveryFixture,
    ) -> Result<NativeProcessBackend, WorkloadError> {
        let mut backend = NativeProcessBackend::open(
            &fixture.journal,
            registry(fixture.executable.clone(), fixture.digest.clone()),
        )?;
        configure_recovery_fixture(fixture, &mut backend)?;
        backend.recover_cgroup_ownership()?;
        Ok(backend)
    }

    #[cfg(feature = "qemu-smoke")]
    fn restart_fixture_backend(root: &Path) -> io::Result<NativeProcessBackend> {
        let executable = std::env::current_exe()?;
        let digest = digest_file(&executable)?;
        let mut artifacts = ArtifactRegistry::new(unsafe { libc::geteuid() });
        artifacts
            .register(
                RegisteredArtifact::new(
                    digest,
                    executable,
                    vec![
                        "--exact".into(),
                        "native_process::tests::supervisor_process_restart_adopts_retained_worker"
                            .into(),
                        "--nocapture".into(),
                    ],
                    BTreeMap::new(),
                )
                .map_err(io::Error::other)?,
            )
            .map_err(io::Error::other)?;
        let mut backend = NativeProcessBackend::open(root.join("native-process.json"), artifacts)
            .map_err(io::Error::other)?;
        let manager = CgroupManager::open_delegated(root.join("recovery-cgroup-root"), unsafe {
            libc::geteuid()
        })?;
        let uid_allocator = WorkloadUidAllocator::open(
            root.join("recovery-uids.json"),
            100_000,
            100_010,
            unsafe { libc::geteuid() },
        )?;
        backend.cgroup = Some(CgroupLaunchConfig {
            manager,
            uid_allocator,
            limits: Limits {
                cpu_quota_us: 50_000,
                cpu_period_us: 100_000,
                memory_max_bytes: 1 << 20,
                pids_max: 8,
            },
        });
        backend
            .recover_cgroup_ownership()
            .map_err(io::Error::other)?;
        Ok(backend)
    }

    fn configure_recovery_fixture(
        fixture: &RecoveryFixture,
        backend: &mut NativeProcessBackend,
    ) -> Result<(), WorkloadError> {
        let manager = CgroupManager::open_delegated(&fixture.root, unsafe { libc::geteuid() })?;
        let uid_allocator = WorkloadUidAllocator::open(
            fixture.journal.with_extension("recovery-uids.json"),
            100_000,
            100_010,
            unsafe { libc::geteuid() },
        )?;
        backend.cgroup = Some(CgroupLaunchConfig {
            manager,
            uid_allocator,
            limits: Limits {
                cpu_quota_us: 50_000,
                cpu_period_us: 100_000,
                memory_max_bytes: 1 << 20,
                pids_max: 8,
            },
        });
        Ok(())
    }

    fn recovery_binding() -> AdoptionBinding {
        AdoptionBinding {
            dispatch_id: "dispatch-test".into(),
            generation: 7,
            fencing_epoch: 19,
        }
    }

    // These process lifecycle tests exercise the limited process-group
    // adapter's mechanics. They deliberately bypass the production hard
    // containment gate, which this adapter does not satisfy.
    fn test_backend(journal: PathBuf, artifacts: ArtifactRegistry) -> NativeProcessBackend {
        let mut backend = NativeProcessBackend::open(journal, artifacts).unwrap();
        backend.allow_uncontained_test_launch = true;
        backend
    }

    fn test_backend_with_stop_grace(
        journal: PathBuf,
        artifacts: ArtifactRegistry,
        grace: Duration,
    ) -> NativeProcessBackend {
        let mut backend =
            NativeProcessBackend::open_with_stop_grace(journal, artifacts, grace).unwrap();
        backend.allow_uncontained_test_launch = true;
        backend
    }

    fn desired(digest: &str, phase: DesiredPhase, revision: u64) -> WorkloadDesired {
        WorkloadDesired {
            id: WorkloadId::parse("test-sleep").unwrap(),
            revision,
            backend: BackendKind::NativeProcess,
            phase,
            artifact_digest: digest.to_owned(),
            requirements: Default::default(),
            admission_reservation_id: None,
        }
    }

    #[test]
    fn native_backend_refuses_hard_isolation_requirement_before_start() {
        let (journal, executable, digest) = fixture();
        let mut backend =
            NativeProcessBackend::open(journal, registry(executable, digest.clone())).unwrap();
        let mut request = desired(&digest, DesiredPhase::Running, 1);
        request
            .requirements
            .require_hard
            .insert(crate::workload::WorkloadCapability::ProcessTreeContainment);

        assert!(matches!(
            backend.apply(&request),
            Err(WorkloadError::RequirementsUnsatisfied(
                crate::workload::WorkloadCapability::ProcessTreeContainment
            ))
        ));
        assert_eq!(
            backend.inspect(&request.id).unwrap().phase,
            ObservedPhase::Absent
        );
    }

    #[test]
    fn cgroup_launch_reclaims_stale_empty_directory_before_create() {
        let (journal, _executable, _digest) = fixture();
        let root = journal.parent().unwrap().join("fake-cgroup-root");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        for (name, contents) in [
            ("cgroup.controllers", "cpu memory pids"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("cgroup.subtree_control", ""),
        ] {
            fs::write(root.join(name), contents).unwrap();
        }
        let manager = CgroupManager::open_delegated(&root, unsafe { libc::geteuid() }).unwrap();
        let limits = Limits {
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 1 << 20,
            pids_max: 8,
        };
        let workload_id = "cgroup-retry";
        let leaf = cgroup_leaf(workload_id);
        let stale = manager.create(&leaf, limits).unwrap();
        let stale_path = stale.path().to_path_buf();
        fs::write(stale_path.join("cgroup.events"), "populated 0\n").unwrap();
        drop(stale);

        let new_limits = Limits {
            cpu_quota_us: 25_000,
            ..limits
        };
        let fresh = create_clean_workload_cgroup(&manager, workload_id, new_limits).unwrap();
        assert_eq!(fresh.path(), stale_path);
        assert_eq!(
            fs::read_to_string(fresh.path().join("cpu.max")).unwrap(),
            "25000 100000"
        );
        fs::write(fresh.path().join("cgroup.events"), "populated 0\n").unwrap();
        fresh.remove_if_empty().unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restart_holds_exact_identity_candidate_without_killing_or_restarting() {
        let mut fixture = recovery_fixture();
        prepare_recovery_journal(&fixture, Some(recovery_binding()));
        let mut backend = reopen_recovery_fixture(&fixture).unwrap();
        let id = WorkloadId::parse("test-sleep").unwrap();

        assert!(backend.held_recovery.contains_key(&id));
        assert!(backend
            .recovery_binding_matches(&id, &recovery_binding())
            .unwrap());
        assert!(backend.active.is_empty());
        assert_eq!(
            fs::read_to_string(fixture.leaf.join("cgroup.kill")).unwrap(),
            ""
        );
        assert!(fixture.child.try_wait().unwrap().is_none());
        assert_eq!(backend.inspect(&id).unwrap().phase, ObservedPhase::Lost);

        drop(backend);
        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        fs::remove_dir_all(&fixture.root).unwrap();
        fs::remove_dir_all(fixture.journal.parent().unwrap()).unwrap();
    }

    #[cfg(feature = "qemu-smoke")]
    #[test]
    fn adoption_receipt_requires_exact_authenticated_candidate_and_survives_reopen() {
        let mut fixture = recovery_fixture();
        prepare_recovery_journal(&fixture, Some(recovery_binding()));
        let mut backend = reopen_recovery_fixture(&fixture).unwrap();
        let id = WorkloadId::parse("test-sleep").unwrap();
        let launch_binding = crate::capability_launch::CapabilityLaunchBinding {
            dispatch_id: recovery_binding().dispatch_id,
            generation: recovery_binding().generation,
            workload_id: id.as_str().to_owned(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![crate::capability_dispatch::SdkServiceDispatchLease {
                resource_id: "grid".into(),
                lease_id: "sdk-grid-lease".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
                scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Session,
                scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                    crate::capability_dispatch::QualifiedRef {
                        mesh: "mesh-a".into(),
                        id: "session-a".into(),
                    },
                ),
            }],
            resource_lease_id: "resource-lease-a".into(),
            resource_fencing_epoch: recovery_binding().fencing_epoch,
        };
        let proof = crate::capability_worker_channel::AuthenticatedWorkerReconnect {
            binding: launch_binding.clone(),
            peer_pid: fixture.child.id(),
            reconnect_handle_digest: format!(
                "{:x}",
                Sha256::digest(TEST_RECONNECT_HANDLE.as_bytes())
            ),
        };
        let mut wrong_peer = proof.clone();
        wrong_peer.peer_pid = fixture.child.id().saturating_add(1);
        assert!(backend
            .commit_recovery_adoption_receipt(&id, &wrong_peer)
            .is_err());
        let mut wrong_handle = proof.clone();
        wrong_handle.reconnect_handle_digest = "0".repeat(64);
        assert!(backend
            .commit_recovery_adoption_receipt(&id, &wrong_handle)
            .is_err());
        assert!(backend
            .records
            .get(&id)
            .unwrap()
            .identity
            .as_ref()
            .unwrap()
            .adoption_receipt
            .is_none());

        let receipt = backend
            .commit_recovery_adoption_receipt(&id, &proof)
            .unwrap();
        assert_eq!(backend.inspect(&id).unwrap().phase, ObservedPhase::Lost);
        assert!(fixture.child.try_wait().unwrap().is_none());
        drop(backend);

        let mut reopened = reopen_recovery_fixture(&fixture).unwrap();
        assert_eq!(reopened.inspect(&id).unwrap().phase, ObservedPhase::Lost);
        assert_eq!(
            reopened
                .commit_recovery_adoption_receipt(&id, &proof)
                .unwrap(),
            receipt
        );
        assert!(fixture.child.try_wait().unwrap().is_none());

        let valid_readmission = crate::mesh_local_admission::ResourceLeaseReadmissionProof {
            binding: launch_binding.clone(),
            lease: crate::resource_graph_lease::ResourceLease {
                lease_id: launch_binding.resource_lease_id.clone(),
                request_id: "request-adopt".into(),
                owner: "owner-adopt".into(),
                workload_digest: fixture.digest.clone(),
                policy_digest: "b".repeat(64),
                issuer: "issuer-adopt".into(),
                node_id: "node-adopt".into(),
                claim: crate::placement_model::ResourceVector {
                    cpu_millis: 1,
                    memory_bytes: 1,
                    process_count: 1,
                },
                permitted_operations: ["start".to_owned()].into_iter().collect(),
                issued_at_ms: 100,
                expires_at_ms: 1_000,
                fencing_token: launch_binding.resource_fencing_epoch,
                lease_epoch: 1,
                boot_epoch: None,
                phase: crate::resource_graph_lease::LeasePhase::Active,
            },
            readmitted_at_ms: 500,
        };
        let mut expired_readmission = valid_readmission.clone();
        expired_readmission.lease.expires_at_ms = 500;
        assert!(reopened
            .activate_recovery_adoption(&id, &receipt, &expired_readmission)
            .is_err());
        assert!(reopened.held_recovery.contains_key(&id));
        assert_eq!(reopened.inspect(&id).unwrap().phase, ObservedPhase::Lost);

        let mut wrong_epoch = valid_readmission.clone();
        wrong_epoch.lease.fencing_token += 1;
        assert!(reopened
            .activate_recovery_adoption(&id, &receipt, &wrong_epoch)
            .is_err());
        assert!(reopened.held_recovery.contains_key(&id));

        assert!(valid_readmission.lease.expires_at_ms > valid_readmission.readmitted_at_ms);
        reopened
            .activate_recovery_adoption(&id, &receipt, &valid_readmission)
            .unwrap();
        assert!(!reopened.held_recovery.contains_key(&id));
        assert!(reopened.adopted.contains_key(&id));
        assert_eq!(reopened.inspect(&id).unwrap().phase, ObservedPhase::Running);
        reopened
            .apply(&desired(&fixture.digest, DesiredPhase::Running, 7))
            .unwrap();
        assert_eq!(reopened.adopted.get(&id).unwrap().pid, fixture.child.id());
        assert_eq!(
            reopened
                .commit_recovery_adoption_receipt(&id, &proof)
                .unwrap(),
            receipt,
            "lost acceptance retry must replay the exact durable receipt"
        );
        reopened
            .activate_recovery_adoption(&id, &receipt, &valid_readmission)
            .unwrap();
        assert_eq!(reopened.adopted.len(), 1, "retry must keep one owner");

        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        fs::write(fixture.leaf.join("cgroup.events"), "populated 0\n").unwrap();
        reopened
            .apply(&desired(&fixture.digest, DesiredPhase::Stopped, 8))
            .unwrap();
        assert!(!reopened.adopted.contains_key(&id));
        assert_eq!(reopened.inspect(&id).unwrap().phase, ObservedPhase::Stopped);
        drop(reopened);
        fs::remove_dir_all(&fixture.root).unwrap();
        fs::remove_dir_all(fixture.journal.parent().unwrap()).unwrap();
    }

    #[cfg(feature = "qemu-smoke")]
    #[test]
    fn supervisor_process_restart_adopts_retained_worker() {
        use crate::capability_dispatch::{
            CapabilityDispatchRecord, CapabilityDispatchStore, QualifiedRef, SdkLeaseScope,
            SdkLeaseScopeKind, SdkServiceDispatchLease,
        };
        use crate::mesh_local_admission::{tests as mesh_tests, MeshWorkloadSubmit};
        use crate::resource_graph_lease::{FenceAcknowledgement, FenceCommand, ResourceLease};
        use crate::workload::{BackendKind, WorkloadId};
        use std::process::Stdio;

        const TEST_NAME: &str =
            "native_process::tests::supervisor_process_restart_adopts_retained_worker";
        const DISPATCH_ID: &str = "dispatch-process-restart";
        const WORKLOAD_ID: &str = "test-sleep";

        if let Ok(role) = std::env::var("O1_RESTART_ROLE") {
            let root = PathBuf::from(std::env::var_os("O1_RESTART_ROOT").unwrap());
            match role.as_str() {
                "worker" => restart_fixture_worker(&root),
                "supervisor-one" => restart_fixture_supervisor_one(&root),
                "supervisor-two" => restart_fixture_supervisor_two(&root, DISPATCH_ID, WORKLOAD_ID),
                other => panic!("unknown restart fixture role: {other}"),
            }
            return;
        }

        fn wait_for(path: &Path, process: &mut Child) {
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if path.is_file() {
                    return;
                }
                if let Some(status) = process.try_wait().unwrap() {
                    panic!("fixture process exited before {}: {status}", path.display());
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("timed out waiting for {}", path.display());
        }

        let (old_journal, obsolete_artifact, _) = fixture();
        let _ = fs::remove_file(obsolete_artifact);
        let root = old_journal.parent().unwrap().to_path_buf();
        let _directory_guard = DirectoryGuard(root.clone());
        let executable = std::env::current_exe().unwrap();
        let digest = digest_file(&executable).unwrap();
        let journal = root.join("native-process.json");
        let cgroup_root = root.join("recovery-cgroup-root");
        let manager = fake_cgroup_manager(&cgroup_root);
        let leaf = manager
            .create(
                &cgroup_leaf(WORKLOAD_ID),
                Limits {
                    cpu_quota_us: 50_000,
                    cpu_period_us: 100_000,
                    memory_max_bytes: 1 << 20,
                    pids_max: 8,
                },
            )
            .unwrap()
            .path()
            .to_path_buf();

        let worker = Command::new(&executable)
            .arg("--exact")
            .arg(TEST_NAME)
            .arg("--nocapture")
            .env("O1_RESTART_ROLE", "worker")
            .env("O1_RESTART_ROOT", &root)
            .env("OZMA_CAPABILITY_RECONNECT_HANDLE", TEST_RECONNECT_HANDLE)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        fs::write(leaf.join("cgroup.events"), "populated 1\n").unwrap();
        fs::write(leaf.join("cgroup.procs"), format!("{}\n", worker.id())).unwrap();

        let mut fixture = RecoveryFixture {
            journal: journal.clone(),
            executable: executable.clone(),
            digest: digest.clone(),
            root: cgroup_root,
            leaf,
            child: worker,
        };
        // Persist the exact resource lease and dispatch that both fresh
        // Supervisor processes must re-open and validate.
        let mesh_dir = root.join("mesh-fixture");
        let mesh = mesh_tests::fixtures_at(mesh_dir.clone());
        let credential = mesh_tests::workload_credential(&mesh);
        let mut trusted = mesh_tests::context(mesh.identity.clone());
        trusted.request_id = "restart-owner-request".into();
        trusted.workload_digest = digest.clone();
        trusted.ttl_ms = 30_000;
        let time = mesh_tests::admission_time(mesh.now, 1_800_000_100_000);
        struct PrepareOnlyBackend;
        impl crate::local_lease_coordinator::LocalLeaseBackend for PrepareOnlyBackend {
            fn start(&mut self, _lease: &ResourceLease) -> Result<(), String> {
                Err("unexpected start during restart fixture preparation".into())
            }

            fn fence_and_drain(
                &mut self,
                lease: &ResourceLease,
                command: &FenceCommand,
            ) -> Result<Option<FenceAcknowledgement>, String> {
                Ok(Some(FenceAcknowledgement {
                    node_id: lease.node_id.clone(),
                    accepted_token: command.required_token,
                    outstanding_effects_drained: true,
                }))
            }
        }
        let mut service = mesh_tests::build_workload_service(&mesh, false);
        let lease = service
            .prepare(
                &mut PrepareOnlyBackend,
                &credential,
                &trusted,
                MeshWorkloadSubmit {
                    selected_node_id: "node-local".into(),
                    request_id: "restart-workload-prepare".into(),
                    expected_store_revision: 0,
                    workload_id: WorkloadId::parse(WORKLOAD_ID).unwrap(),
                    backend: BackendKind::NativeProcess,
                    artifact_digest: digest.clone(),
                },
                time,
            )
            .unwrap();
        let binding = AdoptionBinding {
            dispatch_id: DISPATCH_ID.into(),
            generation: 7,
            fencing_epoch: lease.fencing_token,
        };
        prepare_recovery_journal_for_pid(&fixture, Some(binding), fixture.child.id());
        fs::write(root.join("expected-resource-lease"), &lease.lease_id).unwrap();
        let sdk_lease = SdkServiceDispatchLease {
            resource_id: "grid".into(),
            lease_id: "sdk-grid-process-restart".into(),
            use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
            epoch: Some(1),
            scope_kind: SdkLeaseScopeKind::Session,
            scope: SdkLeaseScope::Qualified(QualifiedRef {
                mesh: "mesh-test".into(),
                id: "session-test".into(),
            }),
        };
        let dispatch_path = root.join("dispatch.json");
        let mut dispatches = CapabilityDispatchStore::open(&dispatch_path).unwrap();
        dispatches
            .prepare(
                "restart-dispatch-prepare",
                CapabilityDispatchRecord {
                    schema_version: 6,
                    controller_id: "controller-restart-fixture".into(),
                    dispatch_id: DISPATCH_ID.into(),
                    manifest_digest: "a".repeat(64),
                    template_id: "grid.read".into(),
                    principal: QualifiedRef {
                        mesh: "mesh-test".into(),
                        id: "principal-test".into(),
                    },
                    instance: QualifiedRef {
                        mesh: "mesh-test".into(),
                        id: "instance-test".into(),
                    },
                    session: QualifiedRef {
                        mesh: "mesh-test".into(),
                        id: "session-test".into(),
                    },
                    sdk_leases: vec![sdk_lease],
                    ozma_workload_id: WORKLOAD_ID.into(),
                    ozma_resource_lease_id: lease.lease_id.clone(),
                    ozma_resource_fencing_epoch: lease.fencing_token,
                },
            )
            .unwrap();
        dispatches
            .record_launch_issued("restart-launch", DISPATCH_ID, 7)
            .unwrap();
        dispatches
            .record_start_intent(
                "restart-start",
                DISPATCH_ID,
                7,
                &lease.lease_id,
                lease.fencing_token,
            )
            .unwrap();
        dispatches
            .record_uncertain("restart-uncertain", DISPATCH_ID)
            .unwrap();
        drop(dispatches);
        drop(service);

        let start_helper = |role: &str| {
            Command::new(&executable)
                .arg("--exact")
                .arg(TEST_NAME)
                .arg("--nocapture")
                .env("O1_RESTART_ROLE", role)
                .env("O1_RESTART_ROOT", &root)
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap()
        };
        let mut supervisor_one = ChildGuard(start_helper("supervisor-one"));
        wait_for(&root.join("supervisor-one-ready"), &mut supervisor_one);
        supervisor_one.kill().unwrap();
        supervisor_one.wait().unwrap();

        let mut supervisor_two = ChildGuard(start_helper("supervisor-two"));
        wait_for(&root.join("supervisor-two-ready"), &mut supervisor_two);
        fs::write(root.join("allow-worker-reconnect"), "go").unwrap();
        wait_for(
            &root.join("supervisor-two-adopted.json"),
            &mut supervisor_two,
        );

        let audit: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("supervisor-two-adopted.json")).unwrap())
                .unwrap();
        assert_eq!(audit["pid"].as_u64(), Some(fixture.child.id() as u64));
        assert_eq!(audit["held_or_adopted_owners"].as_u64(), Some(1));
        assert_eq!(audit["receipt_replayed"], true);
        assert_eq!(audit["dispatch_record_reopened"], true);
        assert_eq!(audit["resource_lease_reopened"], true);
        assert_eq!(audit["first_receipt"], audit["retry_receipt"]);
        let starts = fs::read_to_string(root.join("worker-starts")).unwrap();
        assert_eq!(starts.lines().count(), 1, "worker must not be relaunched");
        assert_eq!(starts.trim(), fixture.child.id().to_string());

        // The report is written only after a second authenticated reconnect
        // returned the exact receipt committed by the first lost reply.
        let persisted: PersistedJournal =
            serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
        let record = persisted
            .records
            .iter()
            .find(|record| record.workload_id == WORKLOAD_ID)
            .unwrap();
        assert_eq!(record.pid, Some(fixture.child.id()));
        assert_eq!(record.state, JournalState::Running);
        let durable_receipt = record
            .identity
            .as_ref()
            .and_then(|identity| identity.adoption_receipt.as_ref())
            .map(|receipt| receipt.receipt_digest.as_str());
        assert_eq!(durable_receipt, audit["retry_receipt"].as_str());
        assert_eq!(
            unsafe { libc::kill(fixture.child.id() as libc::pid_t, 0) },
            0
        );
        eprintln!(
            "p2-supervisor-process-restart=passed supervisor_one_pid={} supervisor_two_pid={} worker_pid={} launch_count=1 dispatch_reopened=true resource_lease_reopened=true receipt_replayed=true receipt_digest={} containment=synthetic-cgroup qualification=none",
            supervisor_one.id(),
            supervisor_two.id(),
            fixture.child.id(),
            durable_receipt.unwrap()
        );

        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        supervisor_two.kill().unwrap();
        supervisor_two.wait().unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(feature = "qemu-smoke")]
    fn restart_fixture_worker(root: &Path) {
        let pid = std::process::id();
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("worker-starts"))
            .unwrap()
            .write_all(format!("{pid}\n").as_bytes())
            .unwrap();
        while !root.join("allow-worker-reconnect").exists() {
            thread::sleep(Duration::from_millis(10));
        }
        let socket = root.join("worker.sock");
        let reconnect = std::env::var("OZMA_CAPABILITY_RECONNECT_HANDLE").unwrap();
        for attempt in 0..20 {
            let mut stream = match UnixStream::connect(&socket) {
                Ok(stream) => stream,
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
            };
            let body = serde_json::to_vec(&json!({
                "schema_version": crate::capability_worker_channel::CAPABILITY_WORKER_HANDSHAKE_VERSION,
                "launch_handle": null,
                "reconnect_handle": reconnect,
            }))
            .unwrap();
            stream
                .write_all(&(body.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&body).unwrap();
            if attempt == 0 {
                // Simulate a lost acceptance reply after the Supervisor has
                // durably committed adoption.
                stream.shutdown(std::net::Shutdown::Read).unwrap();
                thread::sleep(Duration::from_millis(250));
                drop(stream);
                continue;
            }
            let mut prefix = [0u8; 4];
            stream.read_exact(&mut prefix).unwrap();
            let length = u32::from_be_bytes(prefix) as usize;
            assert!((1..=4096).contains(&length));
            let mut response = vec![0; length];
            stream.read_exact(&mut response).unwrap();
            let response: serde_json::Value = serde_json::from_slice(&response).unwrap();
            if response["accepted"] != true {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            assert_eq!(
                response["binding"]["dispatch_id"],
                "dispatch-process-restart"
            );
            assert_eq!(response["binding"]["generation"], 7);
            fs::write(root.join("worker-accepted"), pid.to_string()).unwrap();
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }
        panic!("worker did not reconnect to restarted Supervisor");
    }

    #[cfg(feature = "qemu-smoke")]
    fn restart_fixture_supervisor_one(root: &Path) {
        let backend = restart_fixture_backend(root).unwrap();
        let id = crate::workload::WorkloadId::parse("test-sleep").unwrap();
        assert_eq!(backend.held_recovery.len(), 1);
        assert!(backend.held_recovery.contains_key(&id));
        fs::write(root.join("supervisor-one-ready"), "holding previous owner").unwrap();
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }

    #[cfg(feature = "qemu-smoke")]
    fn restart_fixture_supervisor_two(root: &Path, dispatch_id: &str, workload_id: &str) {
        let backend = Arc::new(Mutex::new(restart_fixture_backend(root).unwrap()));
        let id = crate::workload::WorkloadId::parse(workload_id).unwrap();
        assert_eq!(backend.lock().unwrap().held_recovery.len(), 1);
        let mesh = crate::mesh_local_admission::tests::fixtures_at(root.join("mesh-fixture"));
        let credential = crate::mesh_local_admission::tests::workload_credential(&mesh);
        let mut trusted = crate::mesh_local_admission::tests::context(mesh.identity.clone());
        trusted.request_id = "restart-owner-request".into();
        let record: PersistedJournal =
            serde_json::from_slice(&fs::read(root.join("native-process.json")).unwrap()).unwrap();
        trusted.workload_digest = record.records[0].artifact_digest.clone();
        trusted.ttl_ms = 30_000;
        let time = crate::mesh_local_admission::tests::admission_time(mesh.now, 1_800_000_100_000);
        let service = crate::mesh_local_admission::tests::build_workload_service(&mesh, false);
        let control = crate::capability_worker_control::CapabilityWorkerControl::open(
            root.join("dispatch.json"),
        )
        .unwrap();
        let entries = control.recovery_entries();
        assert_eq!(
            entries.len(),
            1,
            "fresh Supervisor must reopen one dispatch"
        );
        assert!(entries[0].recovery_required);
        assert_eq!(entries[0].record.dispatch_id, dispatch_id);
        assert_eq!(entries[0].record.ozma_workload_id, workload_id);
        let expected_lease_id = fs::read_to_string(root.join("expected-resource-lease")).unwrap();
        assert_eq!(entries[0].record.ozma_resource_lease_id, expected_lease_id);
        let reconnect_now = mesh.now;
        let owner = crate::capability_control_lifecycle::CapabilityWorkerReconnectOwner::new_with_time_source(
            control,
            service,
            Arc::clone(&backend),
            Arc::new(move || Ok((reconnect_now, 1_800_000_100_000))),
        );
        let authorized = crate::capability_control_lifecycle::AuthorizedCapabilityLifecycle::from_verified_policy(
            crate::capability_control_lifecycle::VerifiedCapabilityLifecycleContext {
                operation: crate::capability_control_protocol::CapabilityControlOperation::Reconcile,
                controller_id: "controller-restart-fixture".into(),
                dispatch_id: dispatch_id.into(),
                request_id: "restart-current-authority".into(),
                generation: 7,
                credential,
                trusted,
                time,
            },
        )
        .unwrap();
        owner.set_current_authority(&authorized).unwrap();
        let socket = root.join("worker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let registry = Arc::new(Mutex::new(
            CapabilityLaunchRegistry::new(socket.to_string_lossy().into_owned()).unwrap(),
        ));
        fs::write(root.join("supervisor-two-ready"), "fresh owner listening").unwrap();
        let mut first_receipt = None;
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let policy_backend = Arc::clone(&backend);
                    let mut policy = NativeProcessWorkerPeerPolicy::new(policy_backend);
                    let result = serve_worker_hello_shared_with_reconnect(
                        &mut stream,
                        Duration::from_secs(2),
                        &registry,
                        &mut policy,
                        Some(&owner),
                    );
                    let receipt = backend
                        .lock()
                        .unwrap()
                        .records
                        .get(&id)
                        .and_then(|record| record.identity.as_ref())
                        .and_then(|identity| identity.adoption_receipt.as_ref())
                        .map(|receipt| receipt.receipt_digest.clone());
                    let Some(receipt) = receipt else {
                        assert!(result.is_err(), "worker must not authenticate before proof");
                        continue;
                    };
                    if let Some(first) = first_receipt.as_ref() {
                        if let Ok(session) = result {
                            assert_eq!(first, &receipt, "exact retry must replay receipt");
                            assert_eq!(session.binding().dispatch_id, dispatch_id);
                            assert_eq!(
                                backend.lock().unwrap().adopted.len(),
                                1,
                                "restart retry must preserve one backend owner"
                            );
                            let report = json!({
                                "pid": session.peer().pid,
                                "dispatch_id": dispatch_id,
                                "generation": session.binding().generation,
                                "held_or_adopted_owners": backend.lock().unwrap().adopted.len(),
                                "receipt_replayed": true,
                                "first_receipt": first,
                                "retry_receipt": receipt,
                                "dispatch_record_reopened": true,
                                "resource_lease_reopened": true,
                                "resource_lease_id": expected_lease_id,
                            });
                            fs::write(
                                root.join("supervisor-two-adopted.json"),
                                serde_json::to_vec_pretty(&report).unwrap(),
                            )
                            .unwrap();
                            loop {
                                thread::sleep(Duration::from_secs(1));
                            }
                        }
                    } else {
                        first_receipt = Some(receipt.clone());
                        // Close an unexpectedly successful first response;
                        // the worker intentionally does not read it and must
                        // retry the same secret on a fresh stream.
                        if let Ok(session) = result {
                            registry.lock().unwrap().close_session(&session);
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => panic!("restarted worker listener failed: {error}"),
            }
        }
    }

    #[cfg(feature = "qemu-smoke")]
    #[test]
    fn reconnect_listener_retry_after_lost_acceptance_reuses_adopted_owner() {
        use crate::capability_control_lifecycle::{
            AuthorizedCapabilityLifecycle, CapabilityWorkerReconnectOwner,
            VerifiedCapabilityLifecycleContext,
        };
        use crate::capability_dispatch::{
            CapabilityDispatchRecord, CapabilityDispatchStore, QualifiedRef, SdkLeaseScope,
            SdkLeaseScopeKind, SdkServiceDispatchLease,
        };
        use crate::capability_launch::CapabilityLaunchRegistry;
        use crate::capability_worker_channel::{
            serve_worker_hello_shared_with_reconnect, NativeProcessWorkerPeerPolicy,
        };
        use crate::capability_worker_control::CapabilityWorkerControl;
        use crate::local_lease_coordinator::LocalLeaseBackend;
        use crate::mesh_local_admission::{tests as mesh_tests, MeshWorkloadSubmit};
        use crate::resource_graph_lease::{FenceAcknowledgement, FenceCommand, ResourceLease};
        use crate::workload::{BackendKind, WorkloadId};
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        use std::sync::{Arc, Mutex};

        let mut fixture = current_process_recovery_fixture();
        let mesh_fixture = mesh_tests::fixtures();
        let credential = mesh_tests::workload_credential(&mesh_fixture);
        let mut trusted = mesh_tests::context(mesh_fixture.identity.clone());
        trusted.request_id = "reconnect-owner-request".into();
        trusted.workload_digest = fixture.digest.clone();
        trusted.ttl_ms = 30_000;
        let time = mesh_tests::admission_time(mesh_fixture.now, 1_800_000_100_000);
        let mut service = mesh_tests::build_workload_service(&mesh_fixture, false);
        #[derive(Default)]
        struct LeasePreparationBackend;
        impl LocalLeaseBackend for LeasePreparationBackend {
            fn start(&mut self, _lease: &ResourceLease) -> Result<(), String> {
                Err("unexpected start during preparation".into())
            }

            fn fence_and_drain(
                &mut self,
                lease: &ResourceLease,
                command: &FenceCommand,
            ) -> Result<Option<FenceAcknowledgement>, String> {
                Ok(Some(FenceAcknowledgement {
                    node_id: lease.node_id.clone(),
                    accepted_token: command.required_token,
                    outstanding_effects_drained: true,
                }))
            }
        }
        let prepared_lease = service
            .prepare(
                &mut LeasePreparationBackend,
                &credential,
                &trusted,
                MeshWorkloadSubmit {
                    selected_node_id: "node-local".into(),
                    request_id: "workload-reconnect-prepare".into(),
                    expected_store_revision: 0,
                    workload_id: WorkloadId::parse("test-sleep").unwrap(),
                    backend: BackendKind::NativeProcess,
                    artifact_digest: fixture.digest.clone(),
                },
                time,
            )
            .unwrap();
        let lease_id = prepared_lease.lease_id.clone();
        let resource_fencing_epoch = prepared_lease.fencing_token;
        let dispatch_id = "dispatch-test";
        let generation = 7;
        let binding = AdoptionBinding {
            dispatch_id: dispatch_id.into(),
            generation,
            fencing_epoch: resource_fencing_epoch,
        };
        let pid = std::process::id();
        prepare_recovery_journal_for_pid(&fixture, Some(binding), pid);
        let backend = Arc::new(Mutex::new(reopen_recovery_fixture(&fixture).unwrap()));

        let dispatch_path = mesh_fixture.directory.join("reconnect-owner-dispatch.json");
        let mut dispatch_store = CapabilityDispatchStore::open(&dispatch_path).unwrap();
        let sdk_lease = SdkServiceDispatchLease {
            resource_id: "grid".into(),
            lease_id: "sdk-grid-lease".into(),
            use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
            epoch: Some(1),
            scope_kind: SdkLeaseScopeKind::Session,
            scope: SdkLeaseScope::Qualified(QualifiedRef {
                mesh: "mesh-test".into(),
                id: "session-test".into(),
            }),
        };
        dispatch_store
            .prepare(
                "dispatch-prepare",
                CapabilityDispatchRecord {
                    schema_version: 6,
                    controller_id: "controller-test".into(),
                    dispatch_id: dispatch_id.into(),
                    manifest_digest: "a".repeat(64),
                    template_id: "grid.read".into(),
                    principal: QualifiedRef {
                        mesh: "mesh-test".into(),
                        id: "principal-test".into(),
                    },
                    instance: QualifiedRef {
                        mesh: "mesh-test".into(),
                        id: "instance-test".into(),
                    },
                    session: QualifiedRef {
                        mesh: "mesh-test".into(),
                        id: "session-test".into(),
                    },
                    sdk_leases: vec![sdk_lease],
                    ozma_workload_id: "test-sleep".into(),
                    ozma_resource_lease_id: lease_id.clone(),
                    ozma_resource_fencing_epoch: resource_fencing_epoch,
                },
            )
            .unwrap();
        dispatch_store
            .record_launch_issued("dispatch-launch", dispatch_id, generation)
            .unwrap();
        dispatch_store
            .record_start_intent(
                "dispatch-start",
                dispatch_id,
                generation,
                &lease_id,
                resource_fencing_epoch,
            )
            .unwrap();
        dispatch_store
            .record_uncertain("dispatch-uncertain", dispatch_id)
            .unwrap();
        drop(dispatch_store);

        let control = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        let reconnect_now = mesh_fixture.now;
        let owner = CapabilityWorkerReconnectOwner::new_with_time_source(
            control,
            service,
            Arc::clone(&backend),
            Arc::new(move || Ok((reconnect_now, 1_800_000_100_000))),
        );
        let authorized = AuthorizedCapabilityLifecycle::from_verified_policy(
            VerifiedCapabilityLifecycleContext {
                operation:
                    crate::capability_control_protocol::CapabilityControlOperation::Reconcile,
                controller_id: "controller-test".into(),
                dispatch_id: dispatch_id.into(),
                request_id: "reconnect-current-authority".into(),
                generation,
                credential,
                trusted,
                time,
            },
        )
        .unwrap();
        owner.set_current_authority(&authorized).unwrap();
        let registry = Arc::new(Mutex::new(
            CapabilityLaunchRegistry::new("/run/ozmad/worker.sock".into()).unwrap(),
        ));
        let policy_backend = Arc::clone(&backend);
        let policy =
            Arc::new(move || NativeProcessWorkerPeerPolicy::new(Arc::clone(&policy_backend)));

        let send_reconnect = |stream: &mut UnixStream| {
            let body = serde_json::to_vec(&serde_json::json!({
                "schema_version": crate::capability_worker_channel::CAPABILITY_WORKER_HANDSHAKE_VERSION,
                "launch_handle": null,
                "reconnect_handle": TEST_RECONNECT_HANDLE,
            }))
            .unwrap();
            stream
                .write_all(&(body.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&body).unwrap();
        };

        // The first owner call commits receipt and activates the backend, but
        // the worker has closed its receive side so it cannot see acceptance.
        let (mut server, mut worker) = UnixStream::pair().unwrap();
        send_reconnect(&mut worker);
        worker.shutdown(std::net::Shutdown::Read).unwrap();
        assert!(serve_worker_hello_shared_with_reconnect(
            &mut server,
            Duration::from_secs(1),
            &registry,
            &mut policy(),
            Some(&owner),
        )
        .is_err());
        assert_eq!(registry.lock().unwrap().active_sessions(), 0);
        assert_eq!(backend.lock().unwrap().adopted.len(), 1);
        let receipt = backend
            .lock()
            .unwrap()
            .records
            .get(&WorkloadId::parse("test-sleep").unwrap())
            .unwrap()
            .identity
            .as_ref()
            .unwrap()
            .adoption_receipt
            .as_ref()
            .unwrap()
            .receipt_digest
            .clone();

        // The exact retry resolves the now-adopted pidfd owner, replays its
        // receipt, and returns one fresh session without a second process.
        let (mut server, mut worker) = UnixStream::pair().unwrap();
        send_reconnect(&mut worker);
        let session = serve_worker_hello_shared_with_reconnect(
            &mut server,
            Duration::from_secs(1),
            &registry,
            &mut policy(),
            Some(&owner),
        )
        .unwrap();
        assert_eq!(session.binding().dispatch_id, dispatch_id);
        assert_eq!(registry.lock().unwrap().active_sessions(), 1);
        let backend = backend.lock().unwrap();
        assert_eq!(backend.adopted.len(), 1);
        assert_eq!(
            backend.records[&WorkloadId::parse("test-sleep").unwrap()]
                .identity
                .as_ref()
                .unwrap()
                .adoption_receipt
                .as_ref()
                .unwrap()
                .receipt_digest,
            receipt
        );
        drop(backend);
        registry.lock().unwrap().close_session(&session);
        drop(owner);
        drop(registry);
        drop(policy);
        fs::remove_dir_all(&fixture.root).unwrap();
        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        fs::remove_dir_all(fixture.journal.parent().unwrap()).unwrap();
        fs::remove_dir_all(mesh_fixture.directory).unwrap();
    }

    #[test]
    fn restart_can_hold_durable_launching_identity_after_pre_exec_commit() {
        let mut fixture = recovery_fixture();
        prepare_recovery_journal(&fixture, Some(recovery_binding()));
        {
            let mut backend = NativeProcessBackend::open(
                &fixture.journal,
                registry(fixture.executable.clone(), fixture.digest.clone()),
            )
            .unwrap();
            let id = WorkloadId::parse("test-sleep").unwrap();
            backend.records.get_mut(&id).unwrap().state = JournalState::Launching;
            backend.persist().unwrap();
        }
        let backend = reopen_recovery_fixture(&fixture).unwrap();
        let id = WorkloadId::parse("test-sleep").unwrap();
        assert!(backend.held_recovery.contains_key(&id));
        assert!(backend
            .recovery_binding_matches(&id, &recovery_binding())
            .unwrap());

        drop(backend);
        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        fs::remove_dir_all(&fixture.root).unwrap();
        fs::remove_dir_all(fixture.journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn contained_child_executes_only_after_launch_identity_is_persisted() {
        let (journal, _artifact, digest) = fixture();
        let dir = journal.parent().unwrap();
        let manager = fake_cgroup_manager(&dir.join("launch-cgroup-root"));
        let cgroup = fake_cgroup(&manager, "launch-before-exec");
        let executable = File::open("/bin/sh").unwrap();
        let executable_fd = executable.as_raw_fd();
        let ran_marker = dir.join("child-ran");
        let command_path = format!("/proc/self/fd/{executable_fd}");
        let mut command = Command::new(command_path);
        command.arg("-c").arg(format!(
            "test -s '{}' && echo ran > '{}'",
            journal.display(),
            ran_marker.display()
        ));
        let binding = recovery_binding();
        let (mut child, cgroup) = spawn_contained(
            command,
            executable_fd,
            crate::cgroup_v2::WorkloadIdentity {
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
            },
            cgroup,
            |pid| {
                assert!(!ran_marker.exists(), "child executed before its commit");
                let record = JournalRecord {
                    workload_id: "launch-before-exec".into(),
                    revision: 1,
                    artifact_digest: digest,
                    state: JournalState::Launching,
                    pid: Some(pid),
                    identity: Some(AdoptionIdentity {
                        boot_id: current_boot_id().unwrap(),
                        pid_start_time: process_start_time(pid).unwrap(),
                        workload_uid: unsafe { libc::geteuid() },
                        workload_gid: unsafe { libc::getegid() },
                        cgroup_leaf: cgroup_leaf("launch-before-exec"),
                        binding: Some(binding),
                        reconnect_handle_digest: None,
                        adoption_receipt: None,
                    }),
                };
                validate_record(&record).unwrap();
                let bytes = serde_json::to_vec(&PersistedJournal {
                    format: JOURNAL_FORMAT,
                    records: vec![record],
                    reclamation_samples: BTreeMap::new(),
                })
                .unwrap();
                persist_journal(&journal, &bytes)
            },
        )
        .unwrap();
        assert!(child.wait().unwrap().success());
        assert!(ran_marker.is_file());
        let persisted: PersistedJournal =
            serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
        let record = &persisted.records[0];
        assert_eq!(record.state, JournalState::Launching);
        assert_eq!(record.pid, Some(child.id()));
        assert_eq!(
            record
                .identity
                .as_ref()
                .and_then(|identity| identity.binding.as_ref()),
            Some(&recovery_binding())
        );
        fs::write(
            cgroup.as_ref().unwrap().path().join("cgroup.events"),
            "populated 0\n",
        )
        .unwrap();
        cgroup.unwrap().remove_if_empty().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_pre_release_commit_does_not_execute_the_child() {
        let (journal, _artifact, _digest) = fixture();
        let dir = journal.parent().unwrap();
        let manager = fake_cgroup_manager(&dir.join("failed-launch-cgroup-root"));
        let cgroup = fake_cgroup(&manager, "failed-before-exec");
        let executable = File::open("/bin/sh").unwrap();
        let executable_fd = executable.as_raw_fd();
        let ran_marker = dir.join("must-not-run");
        let command_path = format!("/proc/self/fd/{executable_fd}");
        let mut command = Command::new(command_path);
        command
            .arg("-c")
            .arg(format!("echo ran > '{}'", ran_marker.display()));
        let error = spawn_contained(
            command,
            executable_fd,
            crate::cgroup_v2::WorkloadIdentity {
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
            },
            cgroup,
            |_| Err(io::Error::other("injected durable identity failure")),
        )
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("injected durable identity failure"));
        assert!(!ran_marker.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cgroup_root_lock_excludes_other_journals_for_the_same_root() {
        let (journal, artifact, digest) = fixture();
        let dir = journal.parent().unwrap();
        let lock_dir = dir.join("locks");
        fs::create_dir(&lock_dir).unwrap();
        fs::set_permissions(&lock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let cgroup_root = dir.join("locked-cgroup-root");
        let manager = fake_cgroup_manager(&cgroup_root);
        let same_root_alias =
            CgroupManager::open_delegated(&cgroup_root, unsafe { libc::geteuid() }).unwrap();
        let mut first =
            NativeProcessBackend::open(&journal, registry(artifact.clone(), digest.clone()))
                .unwrap();
        let second_journal = dir.join("another-journal.json");
        let mut second =
            NativeProcessBackend::open(&second_journal, registry(artifact, digest)).unwrap();
        first.hold_cgroup_owner_lock(&manager, &lock_dir).unwrap();
        let blocked = second
            .hold_cgroup_owner_lock(&same_root_alias, &lock_dir)
            .unwrap_err();
        assert_eq!(blocked.kind(), io::ErrorKind::AddrInUse);
        drop(first);

        let separate = fake_cgroup_manager(&dir.join("separate-cgroup-root"));
        let separate_lock = open_cgroup_owner_lock(&separate, &lock_dir).unwrap();
        drop((second, separate_lock));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unverifiable_populated_cgroup_is_preserved_without_kill_or_replacement() {
        let mut fixture = recovery_fixture();
        prepare_recovery_journal(&fixture, None);
        let mut backend = reopen_recovery_fixture(&fixture).unwrap();
        let id = WorkloadId::parse("test-sleep").unwrap();

        assert!(backend.held_recovery.is_empty());
        assert!(backend.recovered_uncertain.contains(&id));
        assert!(backend.active.is_empty());
        assert_eq!(backend.inspect(&id).unwrap().phase, ObservedPhase::Lost);
        assert_eq!(
            fs::read_to_string(fixture.leaf.join("cgroup.kill")).unwrap(),
            ""
        );
        assert!(fixture.child.try_wait().unwrap().is_none());

        drop(backend);
        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        fs::remove_dir_all(&fixture.root).unwrap();
        fs::remove_dir_all(fixture.journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn recovery_rejects_stale_or_tampered_identity_and_binding_without_start() {
        let cases: [(&str, IdentityTamper); 8] = [
            (
                "PID absent from exact cgroup",
                Box::new(|fixture| {
                    let mut backend = NativeProcessBackend::open(
                        &fixture.journal,
                        registry(fixture.executable.clone(), fixture.digest.clone()),
                    )
                    .unwrap();
                    let id = WorkloadId::parse("test-sleep").unwrap();
                    backend.records.get_mut(&id).unwrap().pid = Some(fixture.child.id() + 10_000);
                    backend.persist().unwrap();
                }),
            ),
            (
                "stale pid start time",
                Box::new(|fixture| {
                    let mut backend = NativeProcessBackend::open(
                        &fixture.journal,
                        registry(fixture.executable.clone(), fixture.digest.clone()),
                    )
                    .unwrap();
                    let id = WorkloadId::parse("test-sleep").unwrap();
                    backend
                        .records
                        .get_mut(&id)
                        .unwrap()
                        .identity
                        .as_mut()
                        .unwrap()
                        .pid_start_time += 1;
                    backend.persist().unwrap();
                }),
            ),
            (
                "wrong boot ID",
                Box::new(|fixture| {
                    let mut backend = NativeProcessBackend::open(
                        &fixture.journal,
                        registry(fixture.executable.clone(), fixture.digest.clone()),
                    )
                    .unwrap();
                    let id = WorkloadId::parse("test-sleep").unwrap();
                    backend
                        .records
                        .get_mut(&id)
                        .unwrap()
                        .identity
                        .as_mut()
                        .unwrap()
                        .boot_id = "00000000-0000-0000-0000-000000000000".into();
                    backend.persist().unwrap();
                }),
            ),
            (
                "wrong UID",
                Box::new(|fixture| {
                    let mut backend = NativeProcessBackend::open(
                        &fixture.journal,
                        registry(fixture.executable.clone(), fixture.digest.clone()),
                    )
                    .unwrap();
                    let id = WorkloadId::parse("test-sleep").unwrap();
                    backend
                        .records
                        .get_mut(&id)
                        .unwrap()
                        .identity
                        .as_mut()
                        .unwrap()
                        .workload_uid += 1;
                    backend.persist().unwrap();
                }),
            ),
            (
                "wrong GID",
                Box::new(|fixture| {
                    let mut backend = NativeProcessBackend::open(
                        &fixture.journal,
                        registry(fixture.executable.clone(), fixture.digest.clone()),
                    )
                    .unwrap();
                    let id = WorkloadId::parse("test-sleep").unwrap();
                    backend
                        .records
                        .get_mut(&id)
                        .unwrap()
                        .identity
                        .as_mut()
                        .unwrap()
                        .workload_gid += 1;
                    backend.persist().unwrap();
                }),
            ),
            (
                "missing trusted binding",
                Box::new(|fixture| {
                    let mut backend = NativeProcessBackend::open(
                        &fixture.journal,
                        registry(fixture.executable.clone(), fixture.digest.clone()),
                    )
                    .unwrap();
                    let id = WorkloadId::parse("test-sleep").unwrap();
                    backend
                        .records
                        .get_mut(&id)
                        .unwrap()
                        .identity
                        .as_mut()
                        .unwrap()
                        .binding = None;
                    backend.persist().unwrap();
                }),
            ),
            (
                "artifact absent from trusted registry",
                Box::new(|fixture| {
                    let mut backend = NativeProcessBackend::open(
                        &fixture.journal,
                        registry(fixture.executable.clone(), fixture.digest.clone()),
                    )
                    .unwrap();
                    let id = WorkloadId::parse("test-sleep").unwrap();
                    backend.records.get_mut(&id).unwrap().artifact_digest = "0".repeat(64);
                    backend.persist().unwrap();
                }),
            ),
            (
                "running executable differs from registered artifact",
                Box::new(|fixture| {
                    let mut backend = NativeProcessBackend::open(
                        &fixture.journal,
                        registry(fixture.executable.clone(), fixture.digest.clone()),
                    )
                    .unwrap();
                    let other = fixture.journal.parent().unwrap().join("other-artifact");
                    fs::write(
                        &other,
                        b"#!/bin/sh\n# unique recovery fixture artifact\nexit 0\n",
                    )
                    .unwrap();
                    fs::set_permissions(&other, fs::Permissions::from_mode(0o555)).unwrap();
                    let other_digest = digest_file(&other).unwrap();
                    backend
                        .registry
                        .register(
                            RegisteredArtifact::new(
                                other_digest.clone(),
                                other,
                                Vec::new(),
                                BTreeMap::new(),
                            )
                            .unwrap(),
                        )
                        .unwrap();
                    let id = WorkloadId::parse("test-sleep").unwrap();
                    backend.records.get_mut(&id).unwrap().artifact_digest = other_digest;
                    backend.persist().unwrap();
                }),
            ),
        ];

        for (name, tamper) in cases {
            let mut fixture = recovery_fixture();
            prepare_recovery_journal(&fixture, Some(recovery_binding()));
            tamper(&mut fixture);
            let mut backend = reopen_recovery_fixture(&fixture).unwrap();
            let id = WorkloadId::parse("test-sleep").unwrap();
            assert!(backend.held_recovery.is_empty(), "{name}");
            assert!(backend.recovered_uncertain.contains(&id), "{name}");
            assert_eq!(
                backend.inspect(&id).unwrap().phase,
                ObservedPhase::Lost,
                "{name}"
            );
            assert!(backend.active.is_empty(), "{name}");
            assert!(fixture.child.try_wait().unwrap().is_none(), "{name}");
            assert_eq!(
                fs::read_to_string(fixture.leaf.join("cgroup.kill")).unwrap(),
                "",
                "{name}"
            );
            drop(backend);
            fixture.child.kill().unwrap();
            fixture.child.wait().unwrap();
            fs::remove_dir_all(&fixture.root).unwrap();
            fs::remove_dir_all(fixture.journal.parent().unwrap()).unwrap();
        }

        let mut fixture = recovery_fixture();
        prepare_recovery_journal(&fixture, Some(recovery_binding()));
        let backend = reopen_recovery_fixture(&fixture).unwrap();
        let id = WorkloadId::parse("test-sleep").unwrap();
        assert!(backend.held_recovery.contains_key(&id));
        assert!(!backend
            .recovery_binding_matches(
                &id,
                &AdoptionBinding {
                    fencing_epoch: recovery_binding().fencing_epoch + 1,
                    ..recovery_binding()
                }
            )
            .unwrap());
        drop(backend);
        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        fs::remove_dir_all(&fixture.root).unwrap();
        fs::remove_dir_all(fixture.journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn competing_native_backend_owner_is_rejected_without_start() {
        let mut fixture = recovery_fixture();
        prepare_recovery_journal(&fixture, Some(recovery_binding()));
        let first = NativeProcessBackend::open(
            &fixture.journal,
            registry(fixture.executable.clone(), fixture.digest.clone()),
        )
        .unwrap();
        assert!(NativeProcessBackend::open(
            &fixture.journal,
            registry(fixture.executable.clone(), fixture.digest.clone()),
        )
        .is_err());
        assert!(first.active.is_empty());
        assert!(fixture.child.try_wait().unwrap().is_none());
        assert_eq!(
            fs::read_to_string(fixture.leaf.join("cgroup.kill")).unwrap(),
            ""
        );
        drop(first);
        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        fs::remove_dir_all(&fixture.root).unwrap();
        fs::remove_dir_all(fixture.journal.parent().unwrap()).unwrap();
    }

    #[test]
    fn public_open_fails_closed_for_native_process_without_containment_requirement() {
        let (journal, executable, digest) = fixture();
        let mut backend =
            NativeProcessBackend::open(journal, registry(executable, digest.clone())).unwrap();
        let request = desired(&digest, DesiredPhase::Running, 1);

        assert!(matches!(
            backend.apply(&request),
            Err(WorkloadError::RequirementsUnsatisfied(
                crate::workload::WorkloadCapability::ProcessTreeContainment
            ))
        ));
        assert!(backend.active.is_empty());
        assert_eq!(
            backend.inspect(&request.id).unwrap().phase,
            ObservedPhase::Absent
        );
    }

    #[test]
    fn rejects_executable_digest_mismatch() {
        let (journal, executable, digest) = fixture();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&executable, b"changed after registration").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o555)).unwrap();
        let mut backend = test_backend(journal, registry(executable, digest.clone()));
        assert!(backend
            .apply(&desired(&digest, DesiredPhase::Running, 1))
            .is_err());
        assert!(backend.active.is_empty());
    }

    #[test]
    fn rejects_group_or_world_writable_executable() {
        let (journal, executable, digest) = fixture();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o777)).unwrap();
        let mut backend = test_backend(journal, registry(executable, digest.clone()));
        assert!(backend
            .apply(&desired(&digest, DesiredPhase::Running, 1))
            .is_err());
        assert!(backend.active.is_empty());
    }

    #[test]
    fn registry_rejects_symlinked_executable() {
        use std::os::unix::fs::symlink;
        let (_journal, executable, digest) = fixture();
        let link = executable.with_extension("link");
        symlink(&executable, &link).unwrap();
        let artifact =
            RegisteredArtifact::new(digest, link, vec!["30".into()], BTreeMap::new()).unwrap();
        let mut registry = ArtifactRegistry::new(unsafe { libc::geteuid() });
        registry.register(artifact).unwrap();
        assert!(open_verified_executable(
            registry.artifacts.values().next().unwrap(),
            registry.expected_owner_uid
        )
        .is_err());
    }

    #[test]
    fn duplicate_artifact_registration_preserves_original() {
        let (_journal, executable, digest) = fixture();
        let mut registry = registry(executable.clone(), digest.clone());
        let duplicate = RegisteredArtifact::new(
            digest.clone(),
            executable.with_extension("missing"),
            vec![],
            BTreeMap::new(),
        )
        .unwrap();
        assert!(registry.register(duplicate).is_err());
        assert_eq!(registry.get(&digest).unwrap().executable, executable);
    }

    #[test]
    fn rejects_nul_in_registered_arguments() {
        let (_journal, executable, digest) = fixture();
        assert!(RegisteredArtifact::new(
            digest,
            executable,
            vec!["bad\0arg".into()],
            BTreeMap::new(),
        )
        .is_err());
    }

    #[test]
    fn starts_idempotently_and_stops_owned_process_group() {
        let (journal, executable, digest, diagnostics) = diagnostic_sleep_fixture();
        let mut backend = test_backend_with_stop_grace(
            journal,
            diagnostic_registry(executable, digest.clone(), &diagnostics),
            Duration::from_secs(2),
        );
        let running = desired(&digest, DesiredPhase::Running, 1);
        if let Err(error) = backend.apply(&running) {
            panic!(
                "idempotent running apply failed: {error}; child process diagnostics: {}",
                child_diagnostics(&diagnostics)
            );
        }
        let pid = backend.active.get(&running.id).unwrap().child.id();
        assert_eq!(
            unsafe { libc::getsid(pid as libc::pid_t) },
            pid as libc::pid_t
        );
        if let Err(error) = backend.apply(&running) {
            panic!(
                "second idempotent running apply failed: {error}; child process diagnostics: {}",
                child_diagnostics(&diagnostics)
            );
        }
        assert_eq!(backend.active.get(&running.id).unwrap().child.id(), pid);
        assert_eq!(
            backend.inspect(&running.id).unwrap().phase,
            ObservedPhase::Running,
            "child process diagnostics: {}",
            child_diagnostics(&diagnostics)
        );

        backend
            .apply(&desired(&digest, DesiredPhase::Stopped, 2))
            .unwrap();
        assert_eq!(
            backend.inspect(&running.id).unwrap().phase,
            ObservedPhase::Stopped
        );
        assert!(backend.active.is_empty());
    }

    #[test]
    fn one_shot_launch_authority_reaches_child_but_not_journal() {
        let (journal, executable, digest, diagnostics) = diagnostic_sleep_fixture();
        let mut backend = test_backend(
            journal.clone(),
            diagnostic_registry(executable, digest.clone(), &diagnostics),
        );
        let running = desired(&digest, DesiredPhase::Running, 1);
        let handle = "generation-handle-secret";
        backend
            .prepare_launch(
                &running.id,
                LaunchSecret::new("/run/ozmad/capability.sock".into(), handle.into()).unwrap(),
            )
            .unwrap();
        assert!(backend
            .prepare_launch(
                &running.id,
                LaunchSecret::new(
                    "/run/ozmad/capability.sock".into(),
                    "duplicate-handle".into(),
                )
                .unwrap(),
            )
            .is_err());
        backend.cancel_launch(&running.id).unwrap();
        assert!(!backend.pending_launches.contains_key(&running.id));
        backend
            .prepare_launch(
                &running.id,
                LaunchSecret::new("/run/ozmad/capability.sock".into(), handle.into()).unwrap(),
            )
            .unwrap();
        backend.apply(&running).unwrap();
        let launched_pid = backend.active.get(&running.id).unwrap().child.id();
        assert!(backend
            .is_live_direct_worker(&running.id, launched_pid)
            .unwrap());
        assert!(!backend
            .is_live_direct_worker(&running.id, launched_pid.saturating_add(1))
            .unwrap());

        let deadline = Instant::now() + Duration::from_secs(2);
        let socket_marker = "capability_socket=/run/ozmad/capability.sock";
        let handle_marker = "capability_handle=generation-handle-secret";
        let mut output = String::new();
        while Instant::now() < deadline {
            output = child_diagnostics(&diagnostics);
            if output.contains(socket_marker) && output.contains(handle_marker) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            output.contains(socket_marker),
            "child diagnostics: {output:?}"
        );
        assert!(
            output.contains(handle_marker),
            "child diagnostics: {output:?}"
        );
        assert!(!backend.pending_launches.contains_key(&running.id));
        assert!(!fs::read_to_string(&journal).unwrap().contains(handle));

        backend
            .apply(&desired(&digest, DesiredPhase::Stopped, 2))
            .unwrap();
        assert!(!backend
            .is_live_direct_worker(&running.id, launched_pid)
            .unwrap());
    }

    struct ReadinessWorkerHandler(mpsc::Sender<(u32, String)>);

    impl crate::capability_worker_channel::CapabilityWorkerChannelHandler for ReadinessWorkerHandler {
        fn serve(
            &self,
            stream: &mut UnixStream,
            session: &crate::capability_launch::CapabilityWorkerSession,
            registry: Arc<Mutex<crate::capability_launch::CapabilityLaunchRegistry>>,
            shutdown: Arc<AtomicBool>,
        ) {
            use std::io::Read;
            if shutdown.load(Ordering::Acquire) {
                return;
            }
            let Ok(state) = registry.lock() else {
                return;
            };
            let Ok(peer) = crate::capability_worker_channel::require_active_worker_session(
                stream, &state, session,
            ) else {
                return;
            };
            drop(state);

            let mut prefix = [0; 4];
            if stream.read_exact(&mut prefix).is_err() {
                return;
            }
            let length = u32::from_be_bytes(prefix) as usize;
            if length == 0 || length > 4096 {
                return;
            }
            let mut body = vec![0; length];
            if stream.read_exact(&mut body).is_err()
                || serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|value| value.get("ready").and_then(|value| value.as_bool()))
                    != Some(true)
            {
                return;
            }
            let Ok(binding) = crate::capability_worker_channel::with_authenticated_worker_effect(
                stream,
                &mut registry.lock().unwrap(),
                session,
                |binding| binding.workload_id.clone(),
            ) else {
                return;
            };
            let _ = self.0.send((peer.pid, binding));
        }
    }

    fn write_worker_frame(stream: &mut UnixStream, value: &serde_json::Value) {
        let body = serde_json::to_vec(value).unwrap();
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
    }

    fn read_worker_frame(stream: &mut UnixStream) -> serde_json::Value {
        use std::io::Read;
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).unwrap();
        let length = u32::from_be_bytes(prefix) as usize;
        assert!((1..=4096).contains(&length));
        let mut body = vec![0; length];
        stream.read_exact(&mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// The test binary can run itself as the registered worker. Without the
    /// launch environment it is a no-op in the parent test suite.
    #[test]
    fn capability_worker_child_connects_and_reports_ready() {
        let (Ok(socket), Ok(handle)) = (
            std::env::var(crate::workload::LaunchSecret::SOCKET_ENV),
            std::env::var(crate::workload::LaunchSecret::HANDLE_ENV),
        ) else {
            return;
        };
        let mut stream = UnixStream::connect(socket).unwrap();
        write_worker_frame(
            &mut stream,
            &serde_json::json!({
                "schema_version": crate::capability_worker_channel::CAPABILITY_WORKER_HANDSHAKE_VERSION,
                "launch_handle": handle
            }),
        );
        assert_eq!(read_worker_frame(&mut stream)["accepted"], true);
        write_worker_frame(&mut stream, &serde_json::json!({"ready": true}));
    }

    #[test]
    fn launched_child_authenticates_handle_and_reports_bound_readiness() {
        let (journal, _fixture_executable, _fixture_digest) = fixture();
        let directory = journal.parent().unwrap().to_path_buf();
        let socket_path = directory.join("capability-worker.sock");
        let listener =
            crate::broker_listener::BrokerListener::bind(&socket_path, Duration::from_secs(2))
                .unwrap();

        let executable = directory.join("worker-test-executable");
        fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o555)).unwrap();
        let digest = digest_file(&executable).unwrap();
        let mut artifacts = ArtifactRegistry::new(unsafe { libc::geteuid() });
        artifacts
            .register(
                RegisteredArtifact::new(
                    digest.clone(),
                    executable,
                    vec![
                        "--exact".into(),
                        "native_process::tests::capability_worker_child_connects_and_reports_ready"
                            .into(),
                        "--nocapture".into(),
                    ],
                    BTreeMap::new(),
                )
                .unwrap(),
            )
            .unwrap();
        let backend = Arc::new(Mutex::new(test_backend(journal.clone(), artifacts)));
        let registry = Arc::new(Mutex::new(
            crate::capability_launch::CapabilityLaunchRegistry::new(
                socket_path.to_string_lossy().into_owned(),
            )
            .unwrap(),
        ));
        let workload_id = WorkloadId::parse("capability-worker-e2e").unwrap();
        let binding = crate::capability_launch::CapabilityLaunchBinding {
            dispatch_id: "dispatch-worker-e2e".into(),
            generation: 1,
            workload_id: workload_id.as_str().into(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![crate::capability_dispatch::SdkServiceDispatchLease {
                resource_id: "pty".into(),
                lease_id: "sdk-lease-e2e".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
                scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Session,
                scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                    crate::capability_dispatch::QualifiedRef {
                        mesh: "mesh-e2e".into(),
                        id: "session-e2e".into(),
                    },
                ),
            }],
            resource_lease_id: "resource-lease-e2e".into(),
            resource_fencing_epoch: 3,
        };
        let secret = registry.lock().unwrap().mint(binding.clone()).unwrap();
        let raw_handle = secret
            .environment()
            .into_iter()
            .find(|(key, _)| *key == crate::workload::LaunchSecret::HANDLE_ENV)
            .unwrap()
            .1
            .to_owned();
        let (ready_tx, ready_rx) = mpsc::channel();
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown);
        let worker_registry = Arc::clone(&registry);
        let worker_backend = Arc::clone(&backend);
        let worker = std::thread::spawn(move || {
            listener.run_capability_workers(
                worker_shutdown,
                worker_registry,
                Arc::new(move || {
                    crate::capability_worker_channel::NativeProcessWorkerPeerPolicy::new(
                        Arc::clone(&worker_backend),
                    )
                }),
                Arc::new(ReadinessWorkerHandler(ready_tx)),
                Duration::from_secs(2),
                2,
            )
        });

        // A same-UID sibling cannot spend the one-use handle intended for the
        // child. Rejection leaves the handle available for the real process.
        let mut sibling = UnixStream::connect(&socket_path).unwrap();
        write_worker_frame(
            &mut sibling,
            &serde_json::json!({
                "schema_version": crate::capability_worker_channel::CAPABILITY_WORKER_HANDSHAKE_VERSION,
                "launch_handle": raw_handle
            }),
        );
        assert_eq!(read_worker_frame(&mut sibling)["accepted"], false);
        assert_eq!(registry.lock().unwrap().pending_handles(), 1);

        let workload = WorkloadDesired {
            id: workload_id.clone(),
            revision: 1,
            backend: BackendKind::NativeProcess,
            phase: DesiredPhase::Running,
            artifact_digest: digest,
            requirements: Default::default(),
            admission_reservation_id: None,
        };
        {
            let mut backend = backend.lock().unwrap();
            backend.prepare_launch(&workload_id, secret).unwrap();
            backend.apply(&workload).unwrap();
        }

        let (peer_pid, readiness_workload) = ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(readiness_workload, workload_id.as_str());
        assert!(backend
            .lock()
            .unwrap()
            .is_live_direct_worker(&workload_id, peer_pid)
            .unwrap());
        assert_eq!(registry.lock().unwrap().pending_handles(), 0);
        let deadline = Instant::now() + Duration::from_secs(1);
        while registry.lock().unwrap().active_sessions() != 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(registry.lock().unwrap().active_sessions(), 0);

        backend
            .lock()
            .unwrap()
            .apply(&WorkloadDesired {
                revision: 2,
                phase: DesiredPhase::Stopped,
                ..workload
            })
            .unwrap();
        shutdown.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        drop(registry);
        drop(backend);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn native_process_adapter_passes_shared_lifecycle_conformance() {
        let (journal, executable, digest, diagnostics) = diagnostic_sleep_fixture();
        // This invokes the shared behavioral checks with the existing
        // test-only uncontained launch bypass. It does not qualify the
        // production hard-containment requirement.
        let mut backend = test_backend(
            journal,
            diagnostic_registry(executable, digest.clone(), &diagnostics),
        );
        let running = desired(&digest, DesiredPhase::Running, 1);
        let stopped = desired(&digest, DesiredPhase::Stopped, 2);
        if let Err(error) =
            crate::workload::conformance::assert_basic_lifecycle(&mut backend, &running, &stopped)
        {
            panic!(
                "lifecycle conformance failed: {error}; child process diagnostics: {}",
                child_diagnostics(&diagnostics)
            );
        }
        assert!(backend.active.is_empty());
    }

    #[test]
    fn child_exit_is_failed_and_same_revision_is_not_restarted() {
        let (journal, executable, digest) = fixture();
        let mut backend = test_backend(journal, registry(executable, digest.clone()));
        let running = desired(&digest, DesiredPhase::Running, 1);
        let entry = backend.registry.artifacts.get_mut(&digest).unwrap();
        entry.arguments = vec!["0.05".into()];
        backend.apply(&running).unwrap();
        thread::sleep(Duration::from_millis(200));
        assert_eq!(
            backend.inspect(&running.id).unwrap().phase,
            ObservedPhase::Failed
        );
        assert!(backend.apply(&running).is_err());
    }

    #[test]
    fn restart_reports_lost_and_never_signals_recovered_group() {
        let (journal, executable, digest) = fixture();
        let running = desired(&digest, DesiredPhase::Running, 1);
        let pid = {
            let mut backend = test_backend(
                journal.clone(),
                registry(executable.clone(), digest.clone()),
            );
            backend.apply(&running).unwrap();
            backend.active.get(&running.id).unwrap().child.id()
        };
        // Drop simulates a Supervisor crash: the child is still alive, and the
        // new adapter must not issue any signal to its persisted numeric PID.
        let mut recovered =
            NativeProcessBackend::open(journal, registry(executable, digest.clone())).unwrap();
        assert_eq!(
            recovered.inspect(&running.id).unwrap().phase,
            ObservedPhase::Lost
        );
        assert!(matches!(
            recovered.apply(&running),
            Err(WorkloadError::Lost)
        ));
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    }

    #[test]
    fn leader_exit_with_a_background_descendant_is_lost_not_stopped() {
        let (journal, executable, _sleep_digest) = fixture();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&executable, b"#!/bin/sh\n/bin/sleep 30 &\nexit 0\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o555)).unwrap();
        let digest = digest_file(&executable).unwrap();
        let mut artifacts = ArtifactRegistry::new(unsafe { libc::geteuid() });
        artifacts
            .register(
                RegisteredArtifact::new(
                    digest.clone(),
                    executable.clone(),
                    vec![],
                    BTreeMap::new(),
                )
                .unwrap(),
            )
            .unwrap();
        let mut backend = test_backend(journal.clone(), artifacts);
        let running = desired(&digest, DesiredPhase::Running, 1);
        backend.apply(&running).unwrap();
        let pgid = backend.active.get(&running.id).unwrap().child.id() as libc::pid_t;
        thread::sleep(Duration::from_millis(150));

        let observation = backend.inspect(&running.id).unwrap();
        assert_eq!(observation.phase, ObservedPhase::Lost);
        assert!(process_group_exists(pgid));
        assert!(matches!(
            backend.apply(&desired(&digest, DesiredPhase::Stopped, 2)),
            Err(WorkloadError::Lost)
        ));
        drop(backend);
        let executable = executable.clone();
        let mut restarted =
            NativeProcessBackend::open(journal, registry(executable, digest.clone())).unwrap();
        assert_eq!(
            restarted.inspect(&running.id).unwrap().phase,
            ObservedPhase::Lost
        );
        assert!(matches!(
            restarted.apply(&running),
            Err(WorkloadError::Lost)
        ));

        // Test cleanup owns the original PGID context and leaves the backend's
        // production behavior (no signal after leader reaping) under test.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
        let deadline = Instant::now() + Duration::from_secs(2);
        while process_group_exists(pgid) && Instant::now() < deadline {
            thread::sleep(POLL_INTERVAL);
        }
        assert!(!process_group_exists(pgid), "test helper child leaked");
    }

    #[test]
    fn journal_rejects_group_or_other_accessible_parent() {
        let (journal, executable, _digest) = fixture();
        let parent = journal.parent().unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).unwrap();
        let result =
            NativeProcessBackend::open(journal, ArtifactRegistry::new(unsafe { libc::geteuid() }));
        assert!(matches!(
            result,
            Err(WorkloadError::Io(ref error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        let _ = fs::remove_file(executable);
    }

    #[test]
    fn journal_failure_after_lost_exit_still_blocks_replacement_in_memory() {
        let (journal, executable, _sleep_digest) = fixture();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&executable, b"#!/bin/sh\n/bin/sleep 30 &\nexit 0\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o555)).unwrap();
        let digest = digest_file(&executable).unwrap();
        let mut artifacts = ArtifactRegistry::new(unsafe { libc::geteuid() });
        artifacts
            .register(
                RegisteredArtifact::new(digest.clone(), executable, vec![], BTreeMap::new())
                    .unwrap(),
            )
            .unwrap();
        let parent = journal.parent().unwrap().to_path_buf();
        let mut backend = test_backend(journal, artifacts);
        let running = desired(&digest, DesiredPhase::Running, 1);
        backend.apply(&running).unwrap();
        let pgid = backend.active.get(&running.id).unwrap().child.id() as libc::pid_t;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_persistence_error = false;
        while Instant::now() < deadline {
            match backend.inspect(&running.id) {
                Err(WorkloadError::Io(error))
                    if error.kind() == io::ErrorKind::PermissionDenied =>
                {
                    saw_persistence_error = true;
                    break;
                }
                Ok(observation) if observation.phase == ObservedPhase::Running => {
                    thread::sleep(POLL_INTERVAL);
                }
                result => panic!("unexpected backend observation: {result:?}"),
            }
        }
        assert!(
            saw_persistence_error,
            "expected private-journal write denial"
        );
        assert!(matches!(backend.apply(&running), Err(WorkloadError::Lost)));

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
        let deadline = Instant::now() + Duration::from_secs(2);
        while process_group_exists(pgid) && Instant::now() < deadline {
            thread::sleep(POLL_INTERVAL);
        }
        assert!(!process_group_exists(pgid), "test helper child leaked");
    }
}
