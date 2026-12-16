//! Backend-neutral desired/observed workload state and local persistence.
//!
//! This module does not launch processes, configure cgroups, or establish
//! isolation. A backend adapter must provide those guarantees separately.
//! Callers must serialize writers to a store path. Persistence is designed for
//! process-crash recovery on a local filesystem that honors file and directory
//! `sync_all`; host reset and power-loss durability are not qualified here.

use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

const FORMAT_VERSION: u32 = 4;
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WORKLOADS: usize = 4096;
const MAX_ID_BYTES: usize = 128;
const MAX_MUTATION_RECEIPTS: usize = 4096;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Stable workload identifier. It is deliberately not a path or command line.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WorkloadId(String);

impl WorkloadId {
    pub fn parse(value: impl Into<String>) -> Result<Self, WorkloadError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_ID_BYTES
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(WorkloadError::Invalid("workload id"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Stable authorization principal returned by the trusted broker context.
/// This is an owner scope, not a Unix UID or caller-supplied request field.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WorkloadOwnerId(String);

impl WorkloadOwnerId {
    pub fn parse(value: impl Into<String>) -> Result<Self, WorkloadError> {
        let value = value.into();
        if value.is_empty()
            || value == "system"
            || value.len() > MAX_ID_BYTES
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-:@".contains(&byte))
        {
            return Err(WorkloadError::Invalid("workload owner"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Owner scope for existing internal/system-managed workloads.
    pub(crate) fn system() -> Self {
        Self("system".into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    NativeProcess,
    OciContainer,
    VirtualMachine,
    Wasm,
}

/// Workload guarantees whose enforcement can be evaluated before a backend
/// operation. A capability is advertised only when the adapter can enforce it
/// for the whole workload instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadCapability {
    TrustedArtifactVerification,
    ProcessTreeContainment,
    CpuMemoryLimits,
    FilesystemIsolation,
    NetworkIsolation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementLevel {
    Hard,
    BestEffort,
    ObservedOnly,
    Unsupported,
}

/// Versioned hard requirements. Empty requirements preserve the current
/// development behavior; non-empty requirements are never silently weakened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadRequirements {
    pub version: u32,
    #[serde(default)]
    pub require_hard: std::collections::BTreeSet<WorkloadCapability>,
}

impl Default for WorkloadRequirements {
    fn default() -> Self {
        Self {
            version: 1,
            require_hard: std::collections::BTreeSet::new(),
        }
    }
}

impl WorkloadRequirements {
    pub fn validate(&self) -> Result<(), WorkloadError> {
        if self.version != 1 {
            return Err(WorkloadError::Invalid("requirements version"));
        }
        Ok(())
    }
}

/// Add immutable local requirements that cannot be omitted by callers or old
/// persisted records. Hard process-tree containment is advertised only by a
/// backend configured with an enforcing adapter; the default native mode does
/// not satisfy that requirement.
pub fn effective_requirements(desired: &WorkloadDesired) -> WorkloadRequirements {
    let mut requirements = desired.requirements.clone();
    requirements
        .require_hard
        .insert(WorkloadCapability::TrustedArtifactVerification);
    if desired.backend == BackendKind::NativeProcess && desired.phase == DesiredPhase::Running {
        requirements
            .require_hard
            .insert(WorkloadCapability::ProcessTreeContainment);
    }
    requirements
}

/// Backend-provided enforcement declaration. Missing entries are
/// `unsupported`; only `Hard` satisfies a mandatory requirement.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendCapabilities {
    enforcement: BTreeMap<WorkloadCapability, EnforcementLevel>,
}

impl BackendCapabilities {
    pub fn declare(&mut self, capability: WorkloadCapability, enforcement: EnforcementLevel) {
        self.enforcement.insert(capability, enforcement);
    }

    pub fn enforcement(&self, capability: WorkloadCapability) -> EnforcementLevel {
        self.enforcement
            .get(&capability)
            .copied()
            .unwrap_or(EnforcementLevel::Unsupported)
    }

    pub fn check_requirements(
        &self,
        requirements: &WorkloadRequirements,
    ) -> Result<(), WorkloadError> {
        requirements.validate()?;
        // Trusted local policy floor: every running workload must execute an
        // artifact selected from a locally approved immutable registry and
        // verified at the effect boundary. Request data and legacy records
        // cannot remove this floor.
        if self.enforcement(WorkloadCapability::TrustedArtifactVerification)
            != EnforcementLevel::Hard
        {
            return Err(WorkloadError::RequirementsUnsatisfied(
                WorkloadCapability::TrustedArtifactVerification,
            ));
        }
        for capability in &requirements.require_hard {
            if self.enforcement(*capability) != EnforcementLevel::Hard {
                return Err(WorkloadError::RequirementsUnsatisfied(*capability));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesiredPhase {
    /// Admitted and durably reserved, but not eligible for backend apply.
    Prepared,
    Running,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedPhase {
    Absent,
    Running,
    Stopped,
    Failed,
    /// The backend cannot safely prove whether a previous owner still exists.
    /// Reconciliation must not create a replacement owner in this state.
    Lost,
}

/// A bounded, backend-neutral workload request. `artifact_digest` identifies
/// an already-admitted immutable artifact; this record is not an admission
/// decision and must not be treated as executable input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadDesired {
    pub id: WorkloadId,
    pub revision: u64,
    pub backend: BackendKind,
    pub phase: DesiredPhase,
    pub artifact_digest: String,
    /// Added in persisted-state format 2; omitted fields in format 1 records
    /// decode as empty requirements.
    #[serde(default)]
    pub requirements: WorkloadRequirements,
    /// Admission reservation held for this workload. Missing on old or
    /// system-owned records; an app coordinator writes it before launch.
    #[serde(default)]
    pub admission_reservation_id: Option<String>,
}

impl WorkloadDesired {
    pub fn validate(&self) -> Result<(), WorkloadError> {
        WorkloadId::parse(self.id.0.clone())?;
        if self.revision == 0 {
            return Err(WorkloadError::Invalid("desired revision"));
        }
        if self.artifact_digest.len() != 64
            || !self
                .artifact_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(WorkloadError::Invalid("artifact digest"));
        }
        self.requirements.validate()?;
        if self.phase == DesiredPhase::Prepared && self.admission_reservation_id.is_none() {
            return Err(WorkloadError::Invalid("prepared workload reservation"));
        }
        if self.admission_reservation_id.as_ref().is_some_and(|value| {
            value.is_empty()
                || value.len() > 128
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        }) {
            return Err(WorkloadError::Invalid("admission reservation ID"));
        }
        Ok(())
    }
}

/// Observation returned by an adapter. `applied_revision` is meaningful only
/// when the adapter can identify the desired revision it has applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadObserved {
    pub phase: ObservedPhase,
    pub applied_revision: Option<u64>,
    pub failure: Option<FailureCode>,
}

/// One-shot local launch authority for a capability worker. It is supplied
/// over the authenticated provider path, kept only in backend memory, and is
/// never serialized into workload desired state or journals.
pub struct LaunchSecret {
    socket: String,
    handle: Zeroizing<String>,
    reconnect_handle: Option<Zeroizing<String>>,
}

impl LaunchSecret {
    pub const SOCKET_ENV: &'static str = "OZMA_CAPABILITY_SOCKET";
    pub const HANDLE_ENV: &'static str = "OZMA_CAPABILITY_LAUNCH_HANDLE";
    pub const RECONNECT_HANDLE_ENV: &'static str = "OZMA_CAPABILITY_RECONNECT_HANDLE";

    #[cfg(any(test, feature = "qemu-smoke"))]
    pub(crate) fn new(socket: String, handle: String) -> Result<Self, WorkloadError> {
        if socket.is_empty()
            || socket.len() > 107
            || !Path::new(&socket).is_absolute()
            || socket.contains('\0')
            || handle.is_empty()
            || handle.len() > 4096
            || handle.contains('\0')
        {
            return Err(WorkloadError::Invalid("capability launch secret"));
        }
        Ok(Self {
            socket,
            handle: Zeroizing::new(handle),
            reconnect_handle: None,
        })
    }

    #[cfg(any(test, feature = "qemu-smoke"))]
    pub(crate) fn new_with_reconnect(
        socket: String,
        handle: String,
        reconnect_handle: String,
    ) -> Result<Self, WorkloadError> {
        let mut secret = Self::new(socket, handle)?;
        if reconnect_handle.is_empty()
            || reconnect_handle.len() > 4096
            || reconnect_handle.contains('\0')
        {
            return Err(WorkloadError::Invalid("capability reconnect secret"));
        }
        secret.reconnect_handle = Some(Zeroizing::new(reconnect_handle));
        Ok(secret)
    }

    pub(crate) fn environment(&self) -> Vec<(&'static str, &str)> {
        let mut values = vec![
            (Self::SOCKET_ENV, self.socket.as_str()),
            (Self::HANDLE_ENV, self.handle.as_str()),
        ];
        if let Some(handle) = self.reconnect_handle.as_ref() {
            values.push((Self::RECONNECT_HANDLE_ENV, handle.as_str()));
        }
        values
    }

    pub(crate) fn reconnect_handle_digest(&self) -> Option<String> {
        self.reconnect_handle
            .as_ref()
            .map(|handle| format!("{:x}", sha2::Sha256::digest(handle.as_bytes())))
    }
}

impl std::fmt::Debug for LaunchSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LaunchSecret")
            .field("socket", &self.socket)
            .field("handle", &"[REDACTED]")
            .field("reconnect_handle", &"[REDACTED]")
            .finish()
    }
}

impl WorkloadObserved {
    pub fn absent() -> Self {
        Self {
            phase: ObservedPhase::Absent,
            applied_revision: None,
            failure: None,
        }
    }

    fn validate(&self, desired_revision: u64) -> Result<(), WorkloadError> {
        if self
            .applied_revision
            .is_some_and(|revision| revision == 0 || revision > desired_revision)
        {
            return Err(WorkloadError::Invalid("observed revision"));
        }
        let failure_required = matches!(self.phase, ObservedPhase::Failed | ObservedPhase::Lost);
        if failure_required != self.failure.is_some() {
            return Err(WorkloadError::Invalid("observed failure"));
        }
        Ok(())
    }

    pub(crate) fn satisfies(&self, desired: &WorkloadDesired) -> bool {
        match desired.phase {
            DesiredPhase::Prepared => {
                (self.phase == ObservedPhase::Absent && self.applied_revision.is_none())
                    || self.phase == ObservedPhase::Stopped
            }
            DesiredPhase::Running => {
                self.applied_revision == Some(desired.revision)
                    && self.phase == ObservedPhase::Running
            }
            DesiredPhase::Stopped => {
                self.applied_revision == Some(desired.revision)
                    && self.phase == ObservedPhase::Stopped
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCode {
    BackendUnavailable,
    InvalidArtifact,
    ResourceDenied,
    StartFailed,
    StopFailed,
    ProcessExited,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadRecord {
    desired: WorkloadDesired,
    observed: WorkloadObserved,
    #[serde(default = "WorkloadOwnerId::system")]
    owner: WorkloadOwnerId,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorkloadSnapshot {
    revision: u64,
    workloads: BTreeMap<WorkloadId, WorkloadRecord>,
    mutation_receipts: Vec<StoredMutationReceipt>,
}

impl WorkloadSnapshot {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn desired(&self, id: &WorkloadId) -> Option<&WorkloadDesired> {
        self.workloads.get(id).map(|record| &record.desired)
    }

    pub fn observed(&self, id: &WorkloadId) -> Option<&WorkloadObserved> {
        self.workloads.get(id).map(|record| &record.observed)
    }

    /// Admission coordinators use this read-only receipt index to distinguish
    /// an exact replay from a new request before reserving additional capacity.
    pub fn mutation_receipt_digest(
        &self,
        owner: &WorkloadOwnerId,
        request_id: &str,
    ) -> Option<&str> {
        self.mutation_receipts
            .iter()
            .find(|receipt| receipt.owner == *owner && receipt.request_id == request_id)
            .map(|receipt| receipt.request_digest.as_str())
    }

    /// The static Supervisor backend is restricted to root-owned system
    /// records until authenticated app admission is wired into execution.
    pub fn all_system_owned(&self) -> bool {
        self.workloads
            .values()
            .all(|record| record.owner.0 == "system")
    }

    pub fn iter(&self) -> impl Iterator<Item = (&WorkloadId, &WorkloadDesired, &WorkloadObserved)> {
        self.workloads
            .iter()
            .map(|(id, record)| (id, &record.desired, &record.observed))
    }

    fn validate(&self) -> Result<(), WorkloadError> {
        if self.workloads.len() > MAX_WORKLOADS {
            return Err(WorkloadError::Invalid("workload count"));
        }
        for (id, record) in &self.workloads {
            WorkloadId::parse(id.0.clone())?;
            record.desired.validate()?;
            if &record.desired.id != id || record.desired.revision > self.revision {
                return Err(WorkloadError::Invalid("workload identity or revision"));
            }
            record.observed.validate(record.desired.revision)?;
            if record.owner.0 != "system" {
                WorkloadOwnerId::parse(record.owner.0.clone())?;
            }
        }
        if self.mutation_receipts.len() > MAX_MUTATION_RECEIPTS {
            return Err(WorkloadError::CorruptState);
        }
        let mut receipt_ids = std::collections::BTreeSet::new();
        for receipt in &self.mutation_receipts {
            WorkloadOwnerId::parse(receipt.owner.0.clone())?;
            validate_request_id(&receipt.request_id)?;
            if receipt.request_digest.len() != 64
                || !receipt
                    .request_digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
                || receipt.result.store_revision > self.revision
                || receipt
                    .result
                    .workload_revision
                    .is_some_and(|revision| revision > self.revision)
                || !receipt_ids.insert((receipt.owner.clone(), receipt.request_id.clone()))
            {
                return Err(WorkloadError::CorruptState);
            }
        }
        Ok(())
    }

    pub fn owner(&self, id: &WorkloadId) -> Option<&WorkloadOwnerId> {
        self.workloads.get(id).map(|record| &record.owner)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationDisposition {
    DesiredCommitted,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadMutationResult {
    pub disposition: MutationDisposition,
    pub store_revision: u64,
    pub workload_revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadMutationReply {
    pub result: WorkloadMutationResult,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadSubmitMutation {
    pub owner: WorkloadOwnerId,
    pub request_id: String,
    pub request_digest: String,
    pub expected_store_revision: u64,
    pub id: WorkloadId,
    pub backend: BackendKind,
    pub phase: DesiredPhase,
    pub artifact_digest: String,
    pub requirements: WorkloadRequirements,
    pub admission_reservation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadStopMutation {
    pub owner: WorkloadOwnerId,
    pub request_id: String,
    pub request_digest: String,
    pub id: WorkloadId,
    pub expected_workload_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredMutationReceipt {
    owner: WorkloadOwnerId,
    request_id: String,
    /// SHA-256 of the canonical typed request encoding.
    request_digest: String,
    result: WorkloadMutationResult,
}

fn validate_request_id(value: &str) -> Result<(), WorkloadError> {
    if value.is_empty()
        || value.len() > MAX_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(WorkloadError::Invalid("mutation request ID"));
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedSnapshot {
    format: u32,
    revision: u64,
    workloads: Vec<WorkloadRecord>,
    #[serde(default)]
    mutation_receipts: Vec<StoredMutationReceipt>,
}

impl TryFrom<PersistedSnapshot> for WorkloadSnapshot {
    type Error = WorkloadError;

    fn try_from(value: PersistedSnapshot) -> Result<Self, Self::Error> {
        // Format 1 predates explicit requirements. Serde's field default
        // migrates those records to a version-1 empty requirement set.
        if !matches!(value.format, 1 | 2 | 3 | FORMAT_VERSION)
            || value.workloads.len() > MAX_WORKLOADS
            || value.mutation_receipts.len() > MAX_MUTATION_RECEIPTS
        {
            return Err(WorkloadError::CorruptState);
        }
        let mut workloads = BTreeMap::new();
        for record in value.workloads {
            record
                .desired
                .validate()
                .map_err(|_| WorkloadError::CorruptState)?;
            let id = record.desired.id.clone();
            if workloads.insert(id, record).is_some() {
                return Err(WorkloadError::CorruptState);
            }
        }
        let snapshot = Self {
            revision: value.revision,
            workloads,
            mutation_receipts: value.mutation_receipts,
        };
        snapshot
            .validate()
            .map_err(|_| WorkloadError::CorruptState)?;
        Ok(snapshot)
    }
}

impl From<&WorkloadSnapshot> for PersistedSnapshot {
    fn from(value: &WorkloadSnapshot) -> Self {
        Self {
            format: FORMAT_VERSION,
            revision: value.revision,
            workloads: value.workloads.values().cloned().collect(),
            mutation_receipts: value.mutation_receipts.clone(),
        }
    }
}

#[derive(Debug)]
pub enum WorkloadError {
    Io(io::Error),
    Invalid(&'static str),
    CorruptState,
    RevisionExhausted,
    MissingWorkload,
    Backend(String),
    NotConverged,
    Lost,
    RequirementsUnsatisfied(WorkloadCapability),
    RequestIdReuse,
    ReceiptCapacity,
    AdmissionReservationRequired,
    ResourceExhausted,
    AccessDenied,
}

impl std::fmt::Display for WorkloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "workload state I/O failed: {error}"),
            Self::Invalid(field) => write!(f, "invalid workload {field}"),
            Self::CorruptState => write!(f, "workload state is corrupt or unsupported"),
            Self::RevisionExhausted => write!(f, "workload revision exhausted"),
            Self::MissingWorkload => write!(f, "workload does not exist"),
            Self::Backend(message) => write!(f, "workload backend failed: {message}"),
            Self::NotConverged => write!(f, "workload backend did not reach desired state"),
            Self::Lost => write!(
                f,
                "workload owner is uncertain; refusing automatic replacement"
            ),
            Self::RequirementsUnsatisfied(capability) => write!(
                f,
                "backend cannot hard-enforce required capability {capability:?}"
            ),
            Self::RequestIdReuse => write!(f, "mutation request ID reused with different content"),
            Self::ReceiptCapacity => write!(f, "mutation receipt capacity exhausted"),
            Self::AdmissionReservationRequired => {
                write!(
                    f,
                    "existing workload admission reservation must be retained"
                )
            }
            Self::ResourceExhausted => write!(f, "serialized workload state limit exhausted"),
            Self::AccessDenied => write!(f, "workload is owned by another principal"),
        }
    }
}

impl std::error::Error for WorkloadError {}

impl From<io::Error> for WorkloadError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Single-writer local persistence. Use one store writer per path and keep the
/// containing directory private to the Ozma supervisor.
pub struct LocalWorkloadStore {
    path: PathBuf,
    snapshot: WorkloadSnapshot,
}

impl LocalWorkloadStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WorkloadError> {
        let path = path.as_ref().to_path_buf();
        validate_store_parent(&path)?;
        let snapshot = match open_state_file(&path) {
            Ok(file) => {
                let metadata = file.metadata()?;
                if !metadata.is_file() {
                    return Err(WorkloadError::CorruptState);
                }
                #[cfg(unix)]
                if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
                    return Err(WorkloadError::CorruptState);
                }
                if metadata.len() > MAX_STATE_BYTES {
                    return Err(WorkloadError::CorruptState);
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_STATE_BYTES {
                    return Err(WorkloadError::CorruptState);
                }
                let persisted: PersistedSnapshot =
                    serde_json::from_slice(&bytes).map_err(|_| WorkloadError::CorruptState)?;
                persisted.try_into()?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => WorkloadSnapshot::default(),
            Err(error) => return Err(error.into()),
        };
        Ok(Self { path, snapshot })
    }

    pub fn snapshot(&self) -> &WorkloadSnapshot {
        &self.snapshot
    }

    pub fn set_desired(
        &mut self,
        id: WorkloadId,
        backend: BackendKind,
        phase: DesiredPhase,
        artifact_digest: impl Into<String>,
    ) -> Result<u64, WorkloadError> {
        self.set_desired_with_requirements(
            id,
            backend,
            phase,
            artifact_digest,
            WorkloadRequirements::default(),
        )
    }

    pub fn set_desired_with_requirements(
        &mut self,
        id: WorkloadId,
        backend: BackendKind,
        phase: DesiredPhase,
        artifact_digest: impl Into<String>,
        requirements: WorkloadRequirements,
    ) -> Result<u64, WorkloadError> {
        let revision = self
            .snapshot
            .revision
            .checked_add(1)
            .ok_or(WorkloadError::RevisionExhausted)?;
        let desired = WorkloadDesired {
            id: id.clone(),
            revision,
            backend,
            phase,
            artifact_digest: artifact_digest.into(),
            requirements,
            admission_reservation_id: self
                .snapshot
                .workloads
                .get(&id)
                .and_then(|record| record.desired.admission_reservation_id.clone()),
        };
        desired.validate()?;
        let observed = self
            .snapshot
            .workloads
            .get(&id)
            .map(|record| record.observed.clone())
            .unwrap_or_else(WorkloadObserved::absent);
        let mut candidate = self.snapshot.clone();
        candidate.revision = revision;
        let owner = candidate
            .workloads
            .get(&id)
            .map(|record| record.owner.clone())
            .unwrap_or_else(WorkloadOwnerId::system);
        candidate.workloads.insert(
            id,
            WorkloadRecord {
                desired,
                observed,
                owner,
            },
        );
        candidate.validate()?;
        self.persist(&candidate)?;
        self.snapshot = candidate;
        Ok(revision)
    }

    /// Atomically commit a new desired record and its request receipt.
    /// `request_digest` must be SHA-256 over the canonical typed request
    /// encoding produced by the broker service. A replay with identical
    /// content returns the original disposition before checking current CAS;
    /// conflicting reuse and receipt exhaustion fail without changing state.
    pub fn submit_idempotent(
        &mut self,
        mutation: WorkloadSubmitMutation,
    ) -> Result<WorkloadMutationReply, WorkloadError> {
        let WorkloadSubmitMutation {
            owner,
            request_id,
            request_digest,
            expected_store_revision,
            id,
            backend,
            phase,
            artifact_digest,
            requirements,
            admission_reservation_id,
        } = mutation;
        WorkloadOwnerId::parse(owner.0.clone())?;
        validate_request_id(&request_id)?;
        if request_digest.len() != 64
            || !request_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(WorkloadError::Invalid("mutation request digest"));
        }
        if let Some(receipt) = self
            .snapshot
            .mutation_receipts
            .iter()
            .find(|receipt| receipt.owner == owner && receipt.request_id == request_id)
        {
            if receipt.request_digest != request_digest {
                return Err(WorkloadError::RequestIdReuse);
            }
            return Ok(WorkloadMutationReply {
                result: receipt.result.clone(),
                replayed: true,
            });
        }
        if self.snapshot.mutation_receipts.len() >= MAX_MUTATION_RECEIPTS {
            return Err(WorkloadError::ReceiptCapacity);
        }
        if let Some(record) = self.snapshot.workloads.get(&id) {
            if record.owner != owner {
                return Err(WorkloadError::AccessDenied);
            }
            if let Some(existing_reservation) = &record.desired.admission_reservation_id {
                if admission_reservation_id.as_deref() != Some(existing_reservation.as_str())
                    && (admission_reservation_id.is_none()
                        || record.desired.phase != DesiredPhase::Stopped
                        || record.observed.phase != ObservedPhase::Stopped
                        || record.observed.applied_revision != Some(record.desired.revision))
                {
                    return Err(WorkloadError::AdmissionReservationRequired);
                }
            }
            if phase == DesiredPhase::Prepared
                && (record.desired.phase != DesiredPhase::Stopped
                    || record.observed.phase != ObservedPhase::Stopped
                    || record.observed.applied_revision != Some(record.desired.revision))
            {
                return Err(WorkloadError::AdmissionReservationRequired);
            }
            if record.desired.phase == DesiredPhase::Prepared
                && phase == DesiredPhase::Running
                && (record.observed.phase == ObservedPhase::Running
                    || record.observed.phase == ObservedPhase::Failed
                    || record.observed.phase == ObservedPhase::Lost
                    || record.desired.backend != backend
                    || record.desired.artifact_digest != artifact_digest
                    || record.desired.requirements != requirements
                    || record.desired.admission_reservation_id != admission_reservation_id)
            {
                return Err(WorkloadError::Lost);
            }
        }

        let candidate_desired = WorkloadDesired {
            id: id.clone(),
            revision: self
                .snapshot
                .revision
                .checked_add(1)
                .ok_or(WorkloadError::RevisionExhausted)?,
            backend,
            phase,
            artifact_digest,
            requirements,
            admission_reservation_id,
        };
        candidate_desired.validate()?;

        let mut candidate = self.snapshot.clone();
        let result = if expected_store_revision != self.snapshot.revision {
            WorkloadMutationResult {
                disposition: MutationDisposition::Conflict,
                store_revision: self.snapshot.revision,
                workload_revision: self
                    .snapshot
                    .workloads
                    .get(&id)
                    .map(|record| record.desired.revision),
            }
        } else {
            let revision = candidate_desired.revision;
            let observed = self
                .snapshot
                .workloads
                .get(&id)
                .map(|record| record.observed.clone())
                .unwrap_or_else(WorkloadObserved::absent);
            candidate.revision = revision;
            candidate.workloads.insert(
                id,
                WorkloadRecord {
                    desired: candidate_desired,
                    observed,
                    owner: owner.clone(),
                },
            );
            WorkloadMutationResult {
                disposition: MutationDisposition::DesiredCommitted,
                store_revision: revision,
                workload_revision: Some(revision),
            }
        };
        candidate.mutation_receipts.push(StoredMutationReceipt {
            owner,
            request_id,
            request_digest,
            result: result.clone(),
        });
        candidate.validate()?;
        self.persist(&candidate)?;
        self.snapshot = candidate;
        Ok(WorkloadMutationReply {
            result,
            replayed: false,
        })
    }

    /// Atomically commit a stopped desired state and durable request receipt.
    /// A workload revision mismatch is recorded as a replayable conflict.
    pub fn stop_idempotent(
        &mut self,
        mutation: WorkloadStopMutation,
    ) -> Result<WorkloadMutationReply, WorkloadError> {
        let WorkloadStopMutation {
            owner,
            request_id,
            request_digest,
            id,
            expected_workload_revision,
        } = mutation;
        WorkloadOwnerId::parse(owner.0.clone())?;
        validate_request_id(&request_id)?;
        if request_digest.len() != 64
            || !request_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(WorkloadError::Invalid("mutation request digest"));
        }
        if let Some(receipt) = self
            .snapshot
            .mutation_receipts
            .iter()
            .find(|receipt| receipt.owner == owner && receipt.request_id == request_id)
        {
            if receipt.request_digest != request_digest {
                return Err(WorkloadError::RequestIdReuse);
            }
            return Ok(WorkloadMutationReply {
                result: receipt.result.clone(),
                replayed: true,
            });
        }
        if self.snapshot.mutation_receipts.len() >= MAX_MUTATION_RECEIPTS {
            return Err(WorkloadError::ReceiptCapacity);
        }
        let record = self
            .snapshot
            .workloads
            .get(&id)
            .ok_or(WorkloadError::MissingWorkload)?;
        if record.owner != owner {
            return Err(WorkloadError::AccessDenied);
        }
        let current = &record.desired;
        let result = if current.revision != expected_workload_revision {
            WorkloadMutationResult {
                disposition: MutationDisposition::Conflict,
                store_revision: self.snapshot.revision,
                workload_revision: Some(current.revision),
            }
        } else {
            let revision = self
                .snapshot
                .revision
                .checked_add(1)
                .ok_or(WorkloadError::RevisionExhausted)?;
            WorkloadMutationResult {
                disposition: MutationDisposition::DesiredCommitted,
                store_revision: revision,
                workload_revision: Some(revision),
            }
        };
        let mut candidate = self.snapshot.clone();
        if result.disposition == MutationDisposition::DesiredCommitted {
            let revision = result.store_revision;
            let record = candidate
                .workloads
                .get_mut(&id)
                .ok_or(WorkloadError::MissingWorkload)?;
            record.desired.revision = revision;
            record.desired.phase = DesiredPhase::Stopped;
            candidate.revision = revision;
        }
        candidate.mutation_receipts.push(StoredMutationReceipt {
            owner,
            request_id,
            request_digest,
            result: result.clone(),
        });
        candidate.validate()?;
        self.persist(&candidate)?;
        self.snapshot = candidate;
        Ok(WorkloadMutationReply {
            result,
            replayed: false,
        })
    }

    pub(crate) fn set_observed(
        &mut self,
        id: &WorkloadId,
        observed: WorkloadObserved,
    ) -> Result<(), WorkloadError> {
        let mut candidate = self.snapshot.clone();
        let record = candidate
            .workloads
            .get_mut(id)
            .ok_or(WorkloadError::MissingWorkload)?;
        observed.validate(record.desired.revision)?;
        record.observed = observed;
        candidate.validate()?;
        self.persist(&candidate)?;
        self.snapshot = candidate;
        Ok(())
    }

    fn persist(&self, snapshot: &WorkloadSnapshot) -> Result<(), WorkloadError> {
        let bytes = serde_json::to_vec(&PersistedSnapshot::from(snapshot))
            .map_err(|_| WorkloadError::CorruptState)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(WorkloadError::ResourceExhausted);
        }
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(".workloads-{}-{sequence}.tmp", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let result = (|| -> io::Result<()> {
            let mut file = options.open(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, &self.path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result.map_err(WorkloadError::Io)
    }
}

fn open_state_file(path: &Path) -> io::Result<File> {
    validate_store_parent(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    options.open(path)
}

#[cfg(unix)]
fn validate_store_parent(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "workload store parent must be owned and not group/world writable",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_store_parent(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Backend operations must be idempotent for `(workload id, desired revision)`.
/// This trait does not itself provide process, cgroup, namespace, or VM safety.
pub trait WorkloadBackend {
    /// Returns enforcement actually provided by this adapter. The default is
    /// empty (unsupported), so a new adapter cannot accidentally satisfy hard
    /// requirements by omission.
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::default()
    }
    fn inspect(&mut self, id: &WorkloadId) -> Result<WorkloadObserved, WorkloadError>;

    /// Bind a new process launch to trusted lifecycle identity for later
    /// same-owner recovery. Backends without an adoption path may ignore this;
    /// that leaves recovery fail-closed and cannot activate a worker session.
    fn bind_adoption_context(
        &mut self,
        _id: &WorkloadId,
        _dispatch_id: &str,
        _generation: u64,
        _fencing_epoch: u64,
    ) -> Result<(), WorkloadError> {
        Ok(())
    }

    /// Attach one-shot launch authority to the next start of `id`. Backends
    /// that cannot deliver capability launch authority fail closed by default.
    fn prepare_launch(
        &mut self,
        _id: &WorkloadId,
        _secret: LaunchSecret,
    ) -> Result<(), WorkloadError> {
        Err(WorkloadError::Backend(
            "backend does not support capability launch delivery".into(),
        ))
    }

    /// Drop an unconsumed launch grant after a failed or cancelled start.
    fn cancel_launch(&mut self, _id: &WorkloadId) -> Result<(), WorkloadError> {
        Err(WorkloadError::Backend(
            "backend does not support capability launch cancellation".into(),
        ))
    }

    fn apply(&mut self, desired: &WorkloadDesired) -> Result<(), WorkloadError>;
}

/// Explicit fail-closed backend used while the Supervisor has no configured
/// runtime adapter. It advertises no capabilities and never launches or
/// inspects processes. Reconciliation records the unsupported requirement on
/// desired Running workloads before making any backend call.
#[derive(Debug, Default)]
pub struct UnavailableBackend;

impl WorkloadBackend for UnavailableBackend {
    fn inspect(&mut self, _: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
        Err(WorkloadError::Backend(
            "no workload backend configured".into(),
        ))
    }

    fn apply(&mut self, _: &WorkloadDesired) -> Result<(), WorkloadError> {
        Err(WorkloadError::Backend(
            "no workload backend configured".into(),
        ))
    }
}

/// Reusable unit-test contract checks for backend adapters. Callers may use
/// this with a fake adapter or an OS adapter configured by a test fixture;
/// any capability bypass used by the fixture is test-only and is not evidence
/// that production policy accepts that configuration.
#[cfg(test)]
pub(crate) mod conformance {
    use super::{
        reconcile_workload, DesiredPhase, LocalWorkloadStore, ObservedPhase, WorkloadBackend,
        WorkloadDesired, WorkloadError, WorkloadId,
    };

    /// Exercises the idempotent backend apply contract for one running and
    /// stopped revision. This checks observable lifecycle state, while an
    /// adapter-specific test should additionally check resource ownership,
    /// process identity, containment, and effect drain where applicable.
    pub(crate) fn assert_basic_lifecycle<B: WorkloadBackend>(
        backend: &mut B,
        running: &WorkloadDesired,
        stopped: &WorkloadDesired,
    ) -> Result<(), WorkloadError> {
        assert_eq!(running.id, stopped.id);
        assert_eq!(running.phase, DesiredPhase::Running);
        assert_eq!(stopped.phase, DesiredPhase::Stopped);
        assert!(stopped.revision > running.revision);
        assert_eq!(running.backend, stopped.backend);
        assert_eq!(running.artifact_digest, stopped.artifact_digest);
        assert_eq!(
            backend.inspect(&running.id)?.phase,
            ObservedPhase::Absent,
            "fixture must begin without an owner"
        );

        backend.apply(running)?;
        assert!(backend.inspect(&running.id)?.satisfies(running));
        backend.apply(running)?;
        assert!(backend.inspect(&running.id)?.satisfies(running));

        backend.apply(stopped)?;
        assert!(backend.inspect(&stopped.id)?.satisfies(stopped));
        backend.apply(stopped)?;
        assert!(backend.inspect(&stopped.id)?.satisfies(stopped));
        Ok(())
    }

    /// Exercises the crash-uncertainty contract for an adapter that reports a
    /// previously owned workload as `Lost` after restart. Reconciliation must
    /// preserve that observation and refuse to apply desired state again.
    /// Adapter fixtures should also assert their apply counter remains zero.
    pub(crate) fn assert_lost_owner_is_held<B: WorkloadBackend>(
        store: &mut LocalWorkloadStore,
        backend: &mut B,
        id: &WorkloadId,
    ) -> Result<(), WorkloadError> {
        match reconcile_workload(store, backend, id) {
            Err(WorkloadError::Lost) => {}
            Err(error) => return Err(error),
            Ok(()) => return Err(WorkloadError::NotConverged),
        }
        let observed = store
            .snapshot()
            .observed(id)
            .ok_or(WorkloadError::MissingWorkload)?;
        if observed.phase != ObservedPhase::Lost {
            return Err(WorkloadError::NotConverged);
        }
        Ok(())
    }
}

/// Reconcile each workload in stable ID order. Desired state is already
/// durable before this is called. An interrupted apply is safe to retry only
/// when the adapter honors the idempotency contract above.
pub fn reconcile_once<B: WorkloadBackend + ?Sized>(
    store: &mut LocalWorkloadStore,
    backend: &mut B,
) -> Result<(), WorkloadError> {
    let desired: Vec<_> = store
        .snapshot
        .iter()
        .map(|(_, desired, _)| desired.clone())
        .collect();
    for request in desired {
        reconcile_desired(store, backend, request)?;
    }
    Ok(())
}

/// Reconcile system-owned desired records in stable ID order while leaving
/// app-owned records for their authenticated admission path.
pub fn reconcile_system_owned_once<B: WorkloadBackend + ?Sized>(
    store: &mut LocalWorkloadStore,
    backend: &mut B,
) -> Result<(), WorkloadError> {
    let system_ids: Vec<_> = store
        .snapshot
        .workloads
        .iter()
        .filter(|(_, record)| record.owner.0 == "system")
        .map(|(id, _)| id.clone())
        .collect();
    for id in system_ids {
        reconcile_workload(store, backend, &id)?;
    }
    Ok(())
}

/// Reconcile one previously committed desired record. This is useful for a
/// broker mutation that must not trigger side effects for unrelated owners.
pub fn reconcile_workload<B: WorkloadBackend + ?Sized>(
    store: &mut LocalWorkloadStore,
    backend: &mut B,
    id: &WorkloadId,
) -> Result<(), WorkloadError> {
    let request = store
        .snapshot
        .desired(id)
        .cloned()
        .ok_or(WorkloadError::MissingWorkload)?;
    reconcile_desired(store, backend, request)
}

fn reconcile_desired<B: WorkloadBackend + ?Sized>(
    store: &mut LocalWorkloadStore,
    backend: &mut B,
    request: WorkloadDesired,
) -> Result<(), WorkloadError> {
    if request.phase == DesiredPhase::Prepared {
        let observed = backend.inspect(&request.id)?;
        observed.validate(request.revision)?;
        if (observed.phase == ObservedPhase::Absent && observed.applied_revision.is_none())
            || observed.phase == ObservedPhase::Stopped
        {
            store.set_observed(&request.id, observed)?;
            return Ok(());
        }
        let lost = WorkloadObserved {
            phase: ObservedPhase::Lost,
            applied_revision: observed.applied_revision,
            failure: Some(FailureCode::Unknown),
        };
        store.set_observed(&request.id, lost)?;
        return Err(WorkloadError::Lost);
    }
    if request.phase == DesiredPhase::Running {
        if let Err(error) = backend
            .capabilities()
            .check_requirements(&effective_requirements(&request))
        {
            // Record a local denial before returning. No backend inspect,
            // prepare, or apply call has happened for this request.
            store.set_observed(
                &request.id,
                WorkloadObserved {
                    phase: ObservedPhase::Failed,
                    applied_revision: None,
                    failure: Some(FailureCode::ResourceDenied),
                },
            )?;
            return Err(error);
        }
    }
    let observed = backend.inspect(&request.id)?;
    observed.validate(request.revision)?;
    if observed.phase == ObservedPhase::Lost {
        store.set_observed(&request.id, observed)?;
        return Err(WorkloadError::Lost);
    }
    store.set_observed(&request.id, observed.clone())?;
    if !observed.satisfies(&request) {
        if let Err(apply_error) = backend.apply(&request) {
            // Persist the backend's post-error observation when possible.
            // A lost reply may follow a committed external side effect;
            // retaining observed state prevents a blind duplicate launch.
            if let Ok(after_error) = backend.inspect(&request.id) {
                if after_error.validate(request.revision).is_ok() {
                    let _ = store.set_observed(&request.id, after_error);
                }
            }
            return Err(apply_error);
        }
    }
    let observed = backend.inspect(&request.id)?;
    observed.validate(request.revision)?;
    if observed.phase == ObservedPhase::Lost {
        store.set_observed(&request.id, observed)?;
        return Err(WorkloadError::Lost);
    }
    if !observed.satisfies(&request) {
        let _ = store.set_observed(&request.id, observed);
        return Err(WorkloadError::NotConverged);
    }
    store.set_observed(&request.id, observed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn temp_path(label: &str) -> PathBuf {
        let n = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ozma-workload-{label}-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir.join("state.json")
    }

    fn id(value: &str) -> WorkloadId {
        WorkloadId::parse(value).unwrap()
    }

    #[test]
    fn launch_secret_bounds_socket_and_redacts_handle_debug() {
        assert!(LaunchSecret::new("relative.sock".into(), "token".into()).is_err());
        assert!(LaunchSecret::new(format!("/{}", "s".repeat(108)), "token".into(),).is_err());
        assert!(LaunchSecret::new("/run/ozmad.sock".into(), "bad\0token".into()).is_err());

        let secret = LaunchSecret::new("/run/ozmad.sock".into(), "sensitive-token".into()).unwrap();
        let debug = format!("{secret:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("sensitive-token"));
    }

    #[derive(Default)]
    struct FakeBackend {
        states: BTreeMap<WorkloadId, WorkloadObserved>,
        applies: usize,
        fail_after_apply_once: bool,
    }

    impl WorkloadBackend for FakeBackend {
        fn capabilities(&self) -> BackendCapabilities {
            let mut capabilities = BackendCapabilities::default();
            for capability in [
                WorkloadCapability::TrustedArtifactVerification,
                WorkloadCapability::ProcessTreeContainment,
                WorkloadCapability::CpuMemoryLimits,
                WorkloadCapability::FilesystemIsolation,
                WorkloadCapability::NetworkIsolation,
            ] {
                capabilities.declare(capability, EnforcementLevel::Hard);
            }
            capabilities
        }

        fn inspect(&mut self, id: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
            Ok(self
                .states
                .get(id)
                .cloned()
                .unwrap_or_else(WorkloadObserved::absent))
        }
        fn apply(&mut self, desired: &WorkloadDesired) -> Result<(), WorkloadError> {
            if desired.phase == DesiredPhase::Prepared {
                return Err(WorkloadError::Lost);
            }
            self.applies += 1;
            let phase = match desired.phase {
                DesiredPhase::Prepared => return Err(WorkloadError::Lost),
                DesiredPhase::Running => ObservedPhase::Running,
                DesiredPhase::Stopped => ObservedPhase::Stopped,
            };
            self.states.insert(
                desired.id.clone(),
                WorkloadObserved {
                    phase,
                    applied_revision: Some(desired.revision),
                    failure: None,
                },
            );
            if self.fail_after_apply_once {
                self.fail_after_apply_once = false;
                return Err(WorkloadError::Backend("simulated lost reply".into()));
            }
            Ok(())
        }
    }

    #[test]
    fn fake_adapter_passes_reusable_lifecycle_conformance() {
        let running = WorkloadDesired {
            id: id("conformance-worker"),
            revision: 1,
            backend: BackendKind::OciContainer,
            phase: DesiredPhase::Running,
            artifact_digest: DIGEST.into(),
            requirements: WorkloadRequirements::default(),
            admission_reservation_id: None,
        };
        let stopped = WorkloadDesired {
            phase: DesiredPhase::Stopped,
            revision: 2,
            ..running.clone()
        };
        let mut backend = FakeBackend::default();
        conformance::assert_basic_lifecycle(&mut backend, &running, &stopped).unwrap();
        assert_eq!(
            backend.applies, 4,
            "the harness retries both desired states"
        );
    }

    #[test]
    fn workload_id_is_not_a_path_or_command() {
        for invalid in ["", "../x", "a/b", "a b", "λ", "x\n"] {
            assert!(WorkloadId::parse(invalid).is_err(), "accepted {invalid:?}");
        }
        assert_eq!(
            WorkloadId::parse("svc.api-1").unwrap().as_str(),
            "svc.api-1"
        );
        assert_eq!(WorkloadId::parse("system").unwrap().as_str(), "system");
        assert!(WorkloadOwnerId::parse("system").is_err());
    }

    #[test]
    fn startup_reconciliation_skips_app_owned_records_in_mixed_store() {
        #[derive(Default)]
        struct RecordingBackend {
            inspected: Vec<WorkloadId>,
            applied: Vec<WorkloadId>,
            states: BTreeMap<WorkloadId, WorkloadObserved>,
        }
        impl WorkloadBackend for RecordingBackend {
            fn inspect(&mut self, id: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
                self.inspected.push(id.clone());
                Ok(self
                    .states
                    .get(id)
                    .cloned()
                    .unwrap_or_else(WorkloadObserved::absent))
            }

            fn apply(&mut self, desired: &WorkloadDesired) -> Result<(), WorkloadError> {
                if desired.phase == DesiredPhase::Prepared {
                    return Err(WorkloadError::Lost);
                }
                self.applied.push(desired.id.clone());
                let phase = match desired.phase {
                    DesiredPhase::Prepared => return Err(WorkloadError::Lost),
                    DesiredPhase::Running => ObservedPhase::Running,
                    DesiredPhase::Stopped => ObservedPhase::Stopped,
                };
                self.states.insert(
                    desired.id.clone(),
                    WorkloadObserved {
                        phase,
                        applied_revision: Some(desired.revision),
                        failure: None,
                    },
                );
                Ok(())
            }
        }

        let path = temp_path("mixed-owner-startup-reconcile");
        let mut store = LocalWorkloadStore::open(&path).unwrap();
        store
            .set_desired(
                id("system-service"),
                BackendKind::NativeProcess,
                DesiredPhase::Stopped,
                DIGEST,
            )
            .unwrap();
        let expected_store_revision = store.snapshot().revision();
        store
            .submit_idempotent(WorkloadSubmitMutation {
                owner: WorkloadOwnerId::parse("app.example").unwrap(),
                request_id: "app-submit".into(),
                request_digest: "a".repeat(64),
                expected_store_revision,
                id: id("app-worker"),
                backend: BackendKind::NativeProcess,
                phase: DesiredPhase::Running,
                artifact_digest: DIGEST.into(),
                requirements: WorkloadRequirements::default(),
                admission_reservation_id: Some("reservation-1".into()),
            })
            .unwrap();

        assert!(!store.snapshot().all_system_owned());
        let app_before = store.snapshot().desired(&id("app-worker")).unwrap().clone();
        let app_observed_before = store
            .snapshot()
            .observed(&id("app-worker"))
            .unwrap()
            .clone();
        let mut backend = RecordingBackend::default();

        reconcile_system_owned_once(&mut store, &mut backend).unwrap();

        assert_eq!(
            backend.inspected,
            vec![id("system-service"), id("system-service")]
        );
        assert_eq!(backend.applied, vec![id("system-service")]);
        assert_eq!(
            store.snapshot().desired(&id("app-worker")),
            Some(&app_before)
        );
        assert_eq!(
            store.snapshot().observed(&id("app-worker")),
            Some(&app_observed_before)
        );
        assert_eq!(
            store.snapshot().owner(&id("app-worker")).unwrap().as_str(),
            "app.example"
        );
    }

    #[test]
    fn desired_state_validation_rejects_bad_revision_and_digest() {
        let mut desired = WorkloadDesired {
            id: id("svc"),
            revision: 1,
            backend: BackendKind::NativeProcess,
            phase: DesiredPhase::Running,
            artifact_digest: DIGEST.into(),
            requirements: WorkloadRequirements::default(),
            admission_reservation_id: None,
        };
        assert!(desired.validate().is_ok());
        desired.revision = 0;
        assert!(desired.validate().is_err());
        desired.revision = 1;
        desired.artifact_digest = "../../x".into();
        assert!(desired.validate().is_err());
    }

    #[test]
    fn old_persisted_formats_migrate_requirements_owner_and_receipts() {
        for format in [1, 2, 3] {
            let path = temp_path(&format!("format-{format}-migration"));
            let old_state = format!(
                r#"{{"format":{format},"revision":1,"workloads":[{{"desired":{{"id":"svc","revision":1,"backend":"native_process","phase":"stopped","artifact_digest":"{DIGEST}"}},"observed":{{"phase":"absent","applied_revision":null,"failure":null}}}}]}}"#
            );
            fs::write(&path, old_state).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let store = LocalWorkloadStore::open(path).unwrap();
            let desired = store.snapshot().desired(&id("svc")).unwrap();
            assert_eq!(desired.requirements, WorkloadRequirements::default());
            assert_eq!(
                store.snapshot().owner(&id("svc")),
                Some(&WorkloadOwnerId::system())
            );
            assert!(store.snapshot().mutation_receipts.is_empty());
        }
    }

    #[test]
    fn receipt_capacity_exhaustion_rejects_mutation_without_state_change() {
        let path = temp_path("receipt-capacity");
        let mut store = LocalWorkloadStore::open(path).unwrap();
        let owner = WorkloadOwnerId::parse("app.alpha").unwrap();
        for index in 0..MAX_MUTATION_RECEIPTS {
            store
                .snapshot
                .mutation_receipts
                .push(StoredMutationReceipt {
                    owner: owner.clone(),
                    request_id: format!("r{index}"),
                    request_digest: "a".repeat(64),
                    result: WorkloadMutationResult {
                        disposition: MutationDisposition::Conflict,
                        store_revision: 0,
                        workload_revision: None,
                    },
                });
        }

        assert!(matches!(
            store.submit_idempotent(WorkloadSubmitMutation {
                owner,
                request_id: "one-more".into(),
                request_digest: "b".repeat(64),
                expected_store_revision: 0,
                id: id("svc"),
                backend: BackendKind::NativeProcess,
                phase: DesiredPhase::Running,
                artifact_digest: DIGEST.into(),
                requirements: WorkloadRequirements::default(),
                admission_reservation_id: None,
            },),
            Err(WorkloadError::ReceiptCapacity)
        ));
        assert_eq!(store.snapshot().revision(), 0);
        assert!(store.snapshot().desired(&id("svc")).is_none());
    }

    #[test]
    fn incapable_backend_is_rejected_before_inspection_or_apply() {
        struct IncapableBackend {
            inspections: usize,
            applies: usize,
        }
        impl WorkloadBackend for IncapableBackend {
            fn capabilities(&self) -> BackendCapabilities {
                let mut capabilities = BackendCapabilities::default();
                capabilities.declare(
                    WorkloadCapability::TrustedArtifactVerification,
                    EnforcementLevel::Hard,
                );
                capabilities
            }

            fn inspect(&mut self, _: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
                self.inspections += 1;
                Ok(WorkloadObserved::absent())
            }
            fn apply(&mut self, _: &WorkloadDesired) -> Result<(), WorkloadError> {
                self.applies += 1;
                Ok(())
            }
        }

        let path = temp_path("requirements-gate");
        let mut store = LocalWorkloadStore::open(&path).unwrap();
        let mut requirements = WorkloadRequirements::default();
        requirements
            .require_hard
            .insert(WorkloadCapability::ProcessTreeContainment);
        store
            .set_desired_with_requirements(
                id("svc"),
                BackendKind::NativeProcess,
                DesiredPhase::Running,
                DIGEST,
                requirements,
            )
            .unwrap();
        let mut backend = IncapableBackend {
            inspections: 0,
            applies: 0,
        };

        assert!(matches!(
            reconcile_once(&mut store, &mut backend),
            Err(WorkloadError::RequirementsUnsatisfied(
                WorkloadCapability::ProcessTreeContainment
            ))
        ));
        assert_eq!((backend.inspections, backend.applies), (0, 0));
        let observed = store.snapshot().observed(&id("svc")).unwrap();
        assert_eq!(observed.phase, ObservedPhase::Failed);
        assert_eq!(observed.failure, Some(FailureCode::ResourceDenied));
        let reopened = LocalWorkloadStore::open(path).unwrap();
        assert_eq!(reopened.snapshot().observed(&id("svc")).unwrap(), observed);
        assert!(reopened
            .snapshot()
            .desired(&id("svc"))
            .unwrap()
            .requirements
            .require_hard
            .contains(&WorkloadCapability::ProcessTreeContainment));
    }

    #[test]
    fn empty_requirements_cannot_bypass_trusted_baseline() {
        struct UndeclaredBackend {
            operations: usize,
        }
        impl WorkloadBackend for UndeclaredBackend {
            fn inspect(&mut self, _: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
                self.operations += 1;
                Ok(WorkloadObserved::absent())
            }
            fn apply(&mut self, _: &WorkloadDesired) -> Result<(), WorkloadError> {
                self.operations += 1;
                Ok(())
            }
        }

        let path = temp_path("baseline-requirement");
        let mut store = LocalWorkloadStore::open(&path).unwrap();
        store
            .set_desired(
                id("legacy"),
                BackendKind::NativeProcess,
                DesiredPhase::Running,
                DIGEST,
            )
            .unwrap();
        let mut backend = UndeclaredBackend { operations: 0 };

        assert!(matches!(
            reconcile_once(&mut store, &mut backend),
            Err(WorkloadError::RequirementsUnsatisfied(
                WorkloadCapability::TrustedArtifactVerification
            ))
        ));
        assert_eq!(backend.operations, 0);
    }

    #[test]
    fn unavailable_backend_preserves_pending_desired_state_without_launch() {
        let path = temp_path("unavailable-backend");
        let mut store = LocalWorkloadStore::open(&path).unwrap();
        store
            .set_desired(
                id("pending"),
                BackendKind::NativeProcess,
                DesiredPhase::Running,
                DIGEST,
            )
            .unwrap();
        let mut backend = UnavailableBackend;
        assert!(matches!(
            reconcile_once(&mut store, &mut backend),
            Err(WorkloadError::RequirementsUnsatisfied(
                WorkloadCapability::TrustedArtifactVerification
            ))
        ));
        let observed = store.snapshot().observed(&id("pending")).unwrap().clone();
        assert_eq!(observed.phase, ObservedPhase::Failed);
        assert_eq!(observed.failure, Some(FailureCode::ResourceDenied));
        drop(store);
        let recovered = LocalWorkloadStore::open(path).unwrap();
        let snapshot = recovered.snapshot();
        assert_eq!(
            snapshot.desired(&id("pending")).unwrap().phase,
            DesiredPhase::Running
        );
        assert_eq!(snapshot.observed(&id("pending")).unwrap(), &observed);
    }

    #[test]
    fn best_effort_capability_does_not_satisfy_hard_requirement() {
        let mut requirements = WorkloadRequirements::default();
        requirements
            .require_hard
            .insert(WorkloadCapability::CpuMemoryLimits);
        let mut capabilities = BackendCapabilities::default();
        capabilities.declare(
            WorkloadCapability::TrustedArtifactVerification,
            EnforcementLevel::Hard,
        );
        capabilities.declare(
            WorkloadCapability::CpuMemoryLimits,
            EnforcementLevel::BestEffort,
        );
        assert!(matches!(
            capabilities.check_requirements(&requirements),
            Err(WorkloadError::RequirementsUnsatisfied(
                WorkloadCapability::CpuMemoryLimits
            ))
        ));
    }

    #[test]
    fn desired_state_is_durable_and_revisions_increase() {
        let path = temp_path("durable");
        let mut store = LocalWorkloadStore::open(&path).unwrap();
        assert_eq!(
            store
                .set_desired(
                    id("svc"),
                    BackendKind::NativeProcess,
                    DesiredPhase::Running,
                    DIGEST
                )
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .set_desired(
                    id("svc"),
                    BackendKind::NativeProcess,
                    DesiredPhase::Stopped,
                    DIGEST
                )
                .unwrap(),
            2
        );
        drop(store);
        let reopened = LocalWorkloadStore::open(&path).unwrap();
        assert_eq!(reopened.snapshot().revision(), 2);
        assert_eq!(
            reopened.snapshot().desired(&id("svc")).unwrap().phase,
            DesiredPhase::Stopped
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn corrupt_or_duplicate_state_fails_closed() {
        let path = temp_path("corrupt");
        fs::write(&path, b"{broken").unwrap();
        assert!(matches!(
            LocalWorkloadStore::open(&path),
            Err(WorkloadError::CorruptState)
        ));

        let duplicate = format!(
            r#"{{"format":1,"revision":1,"workloads":[{{"desired":{{"id":"svc","revision":1,"backend":"native_process","phase":"running","artifact_digest":"{DIGEST}"}},"observed":{{"phase":"absent","applied_revision":null,"failure":null}}}},{{"desired":{{"id":"svc","revision":1,"backend":"native_process","phase":"running","artifact_digest":"{DIGEST}"}},"observed":{{"phase":"absent","applied_revision":null,"failure":null}}}}]}}"#
        );
        fs::write(&path, duplicate).unwrap();
        assert!(matches!(
            LocalWorkloadStore::open(&path),
            Err(WorkloadError::CorruptState)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_store_is_rejected() {
        use std::os::unix::fs::symlink;
        let target = temp_path("symlink-target");
        fs::write(&target, b"{}").unwrap();
        let link = target.with_extension("link");
        symlink(&target, &link).unwrap();
        assert!(LocalWorkloadStore::open(link).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn workload_store_rejects_group_world_writable_parent() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("writable-parent");
        fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            LocalWorkloadStore::open(&path),
            Err(WorkloadError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn reconciler_applies_running_and_stopped_without_launching_real_work() {
        let path = temp_path("reconcile");
        let mut store = LocalWorkloadStore::open(path).unwrap();
        store
            .set_desired(
                id("svc"),
                BackendKind::NativeProcess,
                DesiredPhase::Running,
                DIGEST,
            )
            .unwrap();
        let mut backend = FakeBackend::default();
        reconcile_once(&mut store, &mut backend).unwrap();
        assert_eq!(
            store.snapshot().observed(&id("svc")).unwrap().phase,
            ObservedPhase::Running
        );
        store
            .set_desired(
                id("svc"),
                BackendKind::NativeProcess,
                DesiredPhase::Stopped,
                DIGEST,
            )
            .unwrap();
        reconcile_once(&mut store, &mut backend).unwrap();
        assert_eq!(
            store.snapshot().observed(&id("svc")).unwrap().phase,
            ObservedPhase::Stopped
        );
        assert_eq!(backend.applies, 2);
    }

    #[test]
    fn interrupted_apply_is_recovered_by_inspection_on_retry() {
        let path = temp_path("retry");
        let mut store = LocalWorkloadStore::open(path).unwrap();
        store
            .set_desired(
                id("svc"),
                BackendKind::NativeProcess,
                DesiredPhase::Running,
                DIGEST,
            )
            .unwrap();
        let mut backend = FakeBackend {
            fail_after_apply_once: true,
            ..FakeBackend::default()
        };
        assert!(matches!(
            reconcile_once(&mut store, &mut backend),
            Err(WorkloadError::Backend(_))
        ));
        assert_eq!(
            store.snapshot().observed(&id("svc")).unwrap().phase,
            ObservedPhase::Running
        );
        reconcile_once(&mut store, &mut backend).unwrap();
        assert_eq!(
            backend.applies, 1,
            "inspection should discover the already-applied revision"
        );
        assert_eq!(
            store.snapshot().observed(&id("svc")).unwrap().phase,
            ObservedPhase::Running
        );
    }

    #[test]
    fn backend_must_converge_to_requested_revision() {
        let path = temp_path("no-converge");
        let mut store = LocalWorkloadStore::open(path).unwrap();
        store
            .set_desired(
                id("svc"),
                BackendKind::NativeProcess,
                DesiredPhase::Running,
                DIGEST,
            )
            .unwrap();
        struct Noop;
        impl WorkloadBackend for Noop {
            fn capabilities(&self) -> BackendCapabilities {
                let mut capabilities = BackendCapabilities::default();
                capabilities.declare(
                    WorkloadCapability::TrustedArtifactVerification,
                    EnforcementLevel::Hard,
                );
                capabilities.declare(
                    WorkloadCapability::ProcessTreeContainment,
                    EnforcementLevel::Hard,
                );
                capabilities
            }

            fn inspect(&mut self, _: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
                Ok(WorkloadObserved::absent())
            }
            fn apply(&mut self, _: &WorkloadDesired) -> Result<(), WorkloadError> {
                Ok(())
            }
        }
        assert!(matches!(
            reconcile_once(&mut store, &mut Noop),
            Err(WorkloadError::NotConverged)
        ));
    }

    #[test]
    fn lost_owner_is_persisted_and_never_automatically_replaced() {
        let path = temp_path("lost-owner");
        let mut store = LocalWorkloadStore::open(&path).unwrap();
        store
            .set_desired(
                id("svc"),
                BackendKind::NativeProcess,
                DesiredPhase::Running,
                DIGEST,
            )
            .unwrap();
        let mut backend = FakeBackend::default();
        backend.states.insert(
            id("svc"),
            WorkloadObserved {
                phase: ObservedPhase::Lost,
                applied_revision: Some(1),
                failure: Some(FailureCode::Unknown),
            },
        );
        conformance::assert_lost_owner_is_held(&mut store, &mut backend, &id("svc")).unwrap();
        assert_eq!(backend.applies, 0);
        assert_eq!(
            store.snapshot().observed(&id("svc")).unwrap().phase,
            ObservedPhase::Lost
        );
    }

    #[test]
    fn apply_error_keeps_backend_failure_observation_when_available() {
        let mut store = LocalWorkloadStore::open(temp_path("apply-error-observed")).unwrap();
        store
            .set_desired(
                id("svc"),
                BackendKind::NativeProcess,
                DesiredPhase::Running,
                DIGEST,
            )
            .unwrap();
        struct FailedStart;
        impl WorkloadBackend for FailedStart {
            fn capabilities(&self) -> BackendCapabilities {
                let mut capabilities = BackendCapabilities::default();
                capabilities.declare(
                    WorkloadCapability::TrustedArtifactVerification,
                    EnforcementLevel::Hard,
                );
                capabilities.declare(
                    WorkloadCapability::ProcessTreeContainment,
                    EnforcementLevel::Hard,
                );
                capabilities
            }

            fn inspect(&mut self, _: &WorkloadId) -> Result<WorkloadObserved, WorkloadError> {
                Ok(WorkloadObserved {
                    phase: ObservedPhase::Failed,
                    applied_revision: Some(1),
                    failure: Some(FailureCode::StartFailed),
                })
            }
            fn apply(&mut self, _: &WorkloadDesired) -> Result<(), WorkloadError> {
                Err(WorkloadError::Backend("start rejected".into()))
            }
        }
        assert!(matches!(
            reconcile_once(&mut store, &mut FailedStart),
            Err(WorkloadError::Backend(_))
        ));
        let persisted = LocalWorkloadStore::open(&store.path).unwrap();
        let observed = persisted.snapshot().observed(&id("svc")).unwrap();
        assert_eq!(observed.phase, ObservedPhase::Failed);
        assert_eq!(observed.failure, Some(FailureCode::StartFailed));
    }
}
